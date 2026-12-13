use super::{Detail, Event, merge_warning, push_history};
use std::{
    collections::VecDeque,
    fs::{File, OpenOptions},
    io::{self, Read as _, Write as _},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const FILE_LIMIT: u64 = 2 * 1024 * 1024;
const FILES: [&str; 4] = ["events.jsonl", "events.1.jsonl", "events.2.jsonl", "events.3.jsonl"];
pub(super) const DISK_LIMIT_BYTES: u64 = FILE_LIMIT * FILES.len() as u64;

pub(super) fn directory() -> anyhow::Result<PathBuf> {
    Ok(crate::utils::dirs::app_home_dir()?.join("diagnostics"))
}

struct Directory {
    #[cfg(unix)]
    handle: File,
    #[cfg(not(unix))]
    path: PathBuf,
}
impl Directory {
    fn open(path: &Path, create: bool) -> io::Result<Self> {
        if create && !path.exists() {
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            match builder.create(path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
            let handle = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
                .open(path)?;
            let metadata = handle.metadata()?;
            if metadata.uid() != unsafe { libc::geteuid() } || metadata.permissions().mode() & 0o777 != 0o700 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "diagnostics directory is not private",
                ));
            }
            Ok(Self { handle })
        }
        #[cfg(not(unix))]
        {
            if !path.symlink_metadata()?.is_dir() {
                return Err(io::Error::other("diagnostics directory is invalid"));
            }
            Ok(Self {
                path: path.to_path_buf(),
            })
        }
    }
    fn file(&self, name: &str, write: bool) -> io::Result<File> {
        #[cfg(unix)]
        {
            use std::os::{
                fd::{AsRawFd as _, FromRawFd as _},
                unix::fs::{MetadataExt as _, PermissionsExt as _},
            };
            let name = std::ffi::CString::new(name).map_err(io::Error::other)?;
            let flags = if write {
                libc::O_RDWR | libc::O_APPEND | libc::O_CREAT
            } else {
                libc::O_RDONLY
            };
            let fd = unsafe {
                libc::openat(
                    self.handle.as_raw_fd(),
                    name.as_ptr(),
                    flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0o600,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let file = unsafe { File::from_raw_fd(fd) };
            let metadata = file.metadata()?;
            if !metadata.is_file()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.permissions().mode() & 0o777 != 0o600
                || metadata.nlink() != 1
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "diagnostics file is not private",
                ));
            }
            Ok(file)
        }
        #[cfg(windows)]
        {
            let path = self.path.join(name);
            if write && !path.exists() {
                crate::core::owner_identity::create_private_current_user_file(&path).map_err(io::Error::other)
            } else {
                crate::core::owner_identity::open_private_current_user_file(&path).map_err(io::Error::other)
            }
        }
    }
    fn rotate(&self) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd as _;
            let fd = self.handle.as_raw_fd();
            for pair in FILES.windows(2).rev() {
                let source = std::ffi::CString::new(pair[0]).map_err(io::Error::other)?;
                let target = std::ffi::CString::new(pair[1]).map_err(io::Error::other)?;
                if unsafe { libc::renameat(fd, source.as_ptr(), fd, target.as_ptr()) } != 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() != io::ErrorKind::NotFound {
                        return Err(error);
                    }
                }
            }
            self.handle.sync_all()
        }
        #[cfg(not(unix))]
        {
            for pair in FILES.windows(2).rev() {
                let target = self.path.join(pair[1]);
                if target.exists() {
                    std::fs::remove_file(&target)?;
                }
                match std::fs::rename(self.path.join(pair[0]), target) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        }
    }
}

pub(super) struct History {
    pub events: VecDeque<Event>,
    pub malformed: u64,
    pub readable: bool,
}
pub(super) fn read(path: &Path) -> History {
    let mut history = History {
        events: VecDeque::new(),
        malformed: 0,
        readable: true,
    };
    let directory = match Directory::open(path, false) {
        Ok(directory) => directory,
        Err(error) => {
            history.readable = error.kind() == io::ErrorKind::NotFound;
            return history;
        }
    };
    for name in FILES.iter().rev() {
        let file = match directory.file(name, false) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                history.readable = false;
                continue;
            }
        };
        let mut bytes = Vec::new();
        if file.take(FILE_LIMIT + 1).read_to_end(&mut bytes).is_err() || bytes.len() as u64 > FILE_LIMIT {
            history.readable = false;
            continue;
        }
        for line in bytes.split(|byte| *byte == b'\n').filter(|line| !line.is_empty()) {
            if line.len() > 8192 {
                history.malformed += 1;
                continue;
            }
            match serde_json::from_slice::<Event>(line) {
                Ok(event) if event.schema_version == 1 && event.session.len() <= 32 => {
                    push_history(&mut history.events, event);
                }
                _ => history.malformed += 1,
            }
        }
    }
    history
}

pub(super) struct Writer {
    directory: Directory,
    file: File,
    bytes: u64,
    pending: Option<Event>,
    pending_since: Instant,
    persisted_at_ms: u64,
}
impl Writer {
    pub fn open(path: &Path) -> io::Result<Self> {
        let directory = Directory::open(path, true)?;
        let mut file = directory.file(FILES[0], true)?;
        let mut bytes = file.metadata()?.len();
        if bytes >= FILE_LIMIT {
            directory.rotate()?;
            file = directory.file(FILES[0], true)?;
            bytes = 0;
        } else if bytes > 0 {
            use std::io::{Seek as _, SeekFrom};
            file.seek(SeekFrom::End(-1))?;
            let mut last = [0u8; 1];
            file.read_exact(&mut last)?;
            // A killed process can leave a partial final record; keep it separate.
            if last[0] != b'\n' {
                file.write_all(b"\n")?;
                bytes += 1;
            }
        }
        Ok(Self {
            directory,
            file,
            bytes,
            pending: None,
            pending_since: Instant::now(),
            persisted_at_ms: 0,
        })
    }
    pub fn append(&mut self, event: &Event) -> io::Result<()> {
        if matches!(event.detail, Detail::CoreWarning { .. }) {
            if !self
                .pending
                .as_mut()
                .is_some_and(|pending| merge_warning(pending, event))
            {
                self.flush_pending()?;
                self.pending = Some(event.clone());
                self.pending_since = Instant::now();
            }
            if self.pending_since.elapsed() >= Duration::from_secs(1) {
                self.flush_pending()?;
            }
            return Ok(());
        }
        self.flush_pending()?;
        self.write(event)
    }
    fn write(&mut self, event: &Event) -> io::Result<()> {
        let mut line = serde_json::to_vec(event).map_err(io::Error::other)?;
        line.push(b'\n');
        if self.bytes + line.len() as u64 > FILE_LIMIT {
            self.file.sync_data()?;
            self.directory.rotate()?;
            self.file = self.directory.file(FILES[0], true)?;
            self.bytes = self.file.metadata()?.len();
        }
        self.file.write_all(&line)?;
        self.bytes += line.len() as u64;
        self.persisted_at_ms = match &event.detail {
            Detail::CoreWarning { last_seen_at_ms, .. } => last_seen_at_ms.unwrap_or(event.at_ms),
            _ => event.at_ms,
        };
        Ok(())
    }
    pub fn flush_pending(&mut self) -> io::Result<()> {
        if let Some(event) = self.pending.take() {
            self.write(&event)?;
        }
        Ok(())
    }
    pub const fn last_persisted_at_ms(&self) -> u64 {
        self.persisted_at_ms
    }
    pub fn flush(&mut self) -> io::Result<()> {
        self.flush_pending()?;
        self.file.sync_data()
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn journal_survives_reopen_rotates_and_rejects_symlinks() {
        let root = std::env::temp_dir().join(format!("ts-clash-diagnostics-{}", nanoid::nanoid!(10)));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("diagnostics");
        let event = Event {
            schema_version: 1,
            app_version: "test".into(),
            build_revision: None,
            session: "test-session".into(),
            sequence: 1,
            at_ms: 10,
            uptime_ms: 0,
            pid: 1,
            detail: super::super::Detail::Lifecycle {
                code: super::super::Code::new("application_started"),
                previous_shutdown_confirmed: None,
            },
        };
        let mut writer = Writer::open(&path).unwrap();
        writer.append(&event).unwrap();
        writer.flush().unwrap();
        drop(writer);
        assert_eq!(read(&path).events.len(), 1);
        let mut writer = Writer::open(&path).unwrap();
        writer.bytes = FILE_LIMIT;
        writer.append(&event).unwrap();
        drop(writer);
        assert_eq!(read(&path).events.len(), 2);
        let mut writer = Writer::open(&path).unwrap();
        let mut warning = event.clone();
        warning.detail = super::super::Detail::CoreWarning {
            scope: super::super::Code::new("private_network"),
            route: super::super::Code::new("direct"),
            reason: super::super::Code::new("tcp_timeout"),
            occurrences: 1,
            last_seen_at_ms: None,
        };
        for sequence in 2..=3 {
            warning.sequence = sequence;
            warning.at_ms = sequence * 10;
            writer.append(&warning).unwrap();
        }
        assert_eq!(std::fs::read_to_string(path.join(FILES[0])).unwrap().lines().count(), 1);
        let mut critical = event.clone();
        critical.sequence = 4;
        critical.at_ms = 40;
        writer.append(&critical).unwrap();
        assert_eq!(std::fs::read_to_string(path.join(FILES[0])).unwrap().lines().count(), 3);
        writer.flush().unwrap();
        assert_eq!(writer.last_persisted_at_ms(), 40);
        drop(writer);
        let history = read(&path);
        assert_eq!(history.events.len(), 4);
        let summary = serde_json::to_value(&history.events[2]).unwrap();
        assert_eq!(summary["occurrences"], 2);
        assert_eq!(summary["last_seen_at_ms"], 30);
        std::fs::remove_file(path.join(FILES[0])).unwrap();
        std::os::unix::fs::symlink(path.join(FILES[1]), path.join(FILES[0])).unwrap();
        assert!(Writer::open(&path).is_err());
        assert!(!read(&path).readable);
        std::fs::remove_dir_all(root).unwrap();
    }
}
