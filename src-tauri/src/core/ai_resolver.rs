//! One-shot administrator transaction. Never elevates or installs a persistent helper.
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::Write as _,
    os::unix::{
        fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
        io::AsRawFd as _,
    },
    path::{Path, PathBuf},
};
const ROOT: &str = "/etc/resolver";
const STATE: &str = "/var/db/ai-residential-guard-resolvers";
const MARK: &str = "# AI Residential Guard resolver lease ";
// Retired routing scopes remain enrolled for exact cleanup of their existing leases.
const ENROLLED_DOMAINS: [&str; 9] = [
    "claude.ai",
    "claude.com",
    "anthropic.com",
    "claudeusercontent.com",
    "claudemcpcontent.com",
    "chatgpt.com",
    "openai.com",
    "oaistatic.com",
    "oaiusercontent.com",
];
const LEGACY_SCOPES: [&[&str]; 2] = [
    &["claude.ai", "anthropic.com", "claudeusercontent.com"],
    &["claude.ai", "anthropic.com", "claudeusercontent.com", "chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"],
];
fn domains() -> Vec<String> {
    let all: Vec<_> = clash_verge_ai_guard::config::SCOPES
        .iter()
        .flat_map(|(_, ds, _)| ds.iter().copied())
        .collect();
    all.iter()
        .filter(|d| !all.iter().any(|other| d != &other && d.ends_with(&format!(".{other}"))))
        .map(|d| (*d).to_owned())
        .collect()
}
fn content(domain: &str, token: &str) -> String {
    format!("{MARK}{token}\ndomain {domain}\nnameserver 127.0.0.1\nport 17874\ntimeout 1\n")
}
fn hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}
#[derive(Clone, Serialize, Deserialize)]
struct Snapshot {
    bytes: Vec<u8>,
    hash: String,
    mode: u32,
    uid: u32,
    gid: u32,
    inode: u64,
}
fn read(path: &Path) -> Result<Option<Snapshot>> {
    let mut options = OpenOptions::new();
    options.read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = match options.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() <= 8192 && meta.nlink() == 1,
        "Unsafe resolver file"
    );
    use std::io::Read as _;
    let mut bytes = Vec::new();
    file.take(8193).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 8192, "Resolver too large");
    Ok(Some(Snapshot {
        hash: hash(&bytes),
        bytes,
        mode: meta.mode() & 0o7777,
        uid: meta.uid(),
        gid: meta.gid(),
        inode: meta.ino(),
    }))
}
fn directory(path: &Path, uid: u32) -> Result<()> {
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_dir() && !m.file_type().is_symlink() && m.uid() == uid && m.mode() & 0o022 == 0,
        "Unsafe resolver directory"
    );
    Ok(())
}
#[derive(Serialize, Deserialize)]
struct Lease {
    version: u8,
    token: String,
    domains: Vec<String>,
    phase: String,
    original: Vec<Option<Snapshot>>,
}
struct Store {
    root: PathBuf,
    state: PathBuf,
    uid: u32,
    _lock: File,
    root_identity: (u64, u64),
    state_identity: (u64, u64),
}
impl Store {
    fn open(root: PathBuf, state: PathBuf, uid: u32) -> Result<Self> {
        directory(&root, uid)?;
        if !state.exists() {
            fs::create_dir(&state)?;
            fs::set_permissions(&state, fs::Permissions::from_mode(0o700))?;
        }
        directory(&state, uid)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(state.join("lock"))?;
        ensure!(
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
            "Resolver transaction busy"
        );
        let root_meta = fs::symlink_metadata(&root)?;
        let state_meta = fs::symlink_metadata(&state)?;
        let lock_meta = lock.metadata()?;
        ensure!(
            lock_meta.is_file() && lock_meta.nlink() == 1 && lock_meta.uid() == uid && lock_meta.mode() & 0o077 == 0,
            "Unsafe transaction lock"
        );
        Ok(Self {
            root_identity: (root_meta.dev(), root_meta.ino()),
            state_identity: (state_meta.dev(), state_meta.ino()),
            root,
            state,
            uid,
            _lock: lock,
        })
    }
    fn validate_directories(&self) -> Result<()> {
        for (path, expected) in [(&self.root, self.root_identity), (&self.state, self.state_identity)] {
            directory(path, self.uid)?;
            let m = fs::symlink_metadata(path)?;
            ensure!((m.dev(), m.ino()) == expected, "Transaction directory replaced");
        }
        Ok(())
    }
    fn load(&self) -> Result<Option<Lease>> {
        self.validate_directories()?;
        match read(&self.state.join("lease.json")) {
            Ok(Some(snapshot)) => {
                ensure!(
                    snapshot.uid == self.uid && snapshot.mode == 0o600,
                    "Unsafe transaction journal"
                );
                let b = snapshot.bytes;
                let l: Lease = serde_json::from_slice(&b)?;
                ensure!(
                    l.version == 1
                        && (l.domains == domains()
                            || l.domains.iter().map(String::as_str).eq(ENROLLED_DOMAINS)
                            || LEGACY_SCOPES.iter().any(|scope| l.domains.iter().map(String::as_str).eq(scope.iter().copied())))
                        && l.original.len() == l.domains.len()
                        && l.original.iter().all(Option::is_none),
                    "Invalid journal"
                );
                ensure!(
                    l.token.len() == 32 && l.token.bytes().all(|b| b.is_ascii_hexdigit()),
                    "Invalid token"
                );
                Ok(Some(l))
            }
            Ok(None) => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn save(&self, l: &Lease) -> Result<()> {
        self.validate_directories()?;
        let p = self.state.join("lease.pending");
        if p.exists() {
            fs::remove_file(&p)?;
        }
        let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&p)?;
        f.write_all(&serde_json::to_vec(l)?)?;
        f.sync_all()?;
        fs::rename(p, self.state.join("lease.json"))?;
        File::open(&self.state)?.sync_all()?;
        Ok(())
    }
    fn create(&self, name: &str, token: &str) -> Result<()> {
        self.validate_directories()?;
        let tmp = self.state.join(format!("pending-{token}-{name}"));
        let mut f = OpenOptions::new().write(true).create_new(true).mode(0o644).open(&tmp)?;
        f.set_permissions(fs::Permissions::from_mode(0o644))?;
        f.write_all(content(name, token).as_bytes())?;
        f.sync_all()?;
        let result = fs::hard_link(&tmp, self.root.join(name));
        let cleanup = fs::remove_file(tmp);
        result?;
        cleanup?;
        File::open(&self.root)?.sync_all()?;
        Ok(())
    }
    fn owned(&self, s: &Snapshot, name: &str, token: &str) -> bool {
        s.uid == self.uid
            && s.gid == unsafe { libc::getegid() }
            && s.mode == 0o644
            && s.hash == hash(content(name, token).as_bytes())
    }
    fn remove_owned(&self, name: &str, token: &str) -> Result<()> {
        self.validate_directories()?;
        let path = self.root.join(name);
        let recovery = self.state.join(format!("recovery-{name}"));
        ensure!(!recovery.exists(), "Recovery file requires inspection");
        let Some(before) = read(&path)? else { return Ok(()) };
        ensure!(self.owned(&before, name, token), "External modification retained");
        // Retain a recoverable copy before removal. A competing administrator's edit is never discarded.
        fs::rename(&path, &recovery)?;
        let after = read(&recovery)?.ok_or_else(|| anyhow::anyhow!("Recovery file missing"))?;
        if after.inode != before.inode || !self.owned(&after, name, token) {
            let restored = fs::hard_link(&recovery, &path);
            if restored.is_ok() {
                fs::remove_file(&recovery)?;
            }
            bail!("Concurrent change retained; inspect recovery state");
        }
        fs::remove_file(recovery)?;
        File::open(&self.root)?.sync_all()?;
        Ok(())
    }
    fn disable(&self) -> Result<()> {
        let Some(mut lease) = self.load()? else { return Ok(()) };
        lease.phase = "restoring".into();
        self.save(&lease)?;
        let mut failed = false;
        for name in &lease.domains {
            if self.remove_owned(name, &lease.token).is_err() {
                failed = true;
            }
        }
        if failed {
            lease.phase = "conflict".into();
            self.save(&lease)?;
            bail!("Modified files retained; recovery incomplete");
        }
        fs::remove_file(self.state.join("lease.json"))?;
        File::open(&self.state)?.sync_all()?;
        Ok(())
    }
    fn enable(&self, ready: impl FnOnce() -> Result<()>, fail_after: Option<usize>) -> Result<()> {
        ensure!(
            self.load()?.is_none(),
            "Existing lease: inspect or restore before enabling"
        );
        ready()?;
        let names = domains();
        let snapshots: Vec<_> = names.iter().map(|d| read(&self.root.join(d))).collect::<Result<_>>()?;
        ensure!(
            snapshots.iter().all(Option::is_none),
            "Existing domain resolver retained; automatic replacement refused"
        );
        let token = hash(nanoid::nanoid!().as_bytes())[..32].to_owned();
        let mut lease = Lease {
            version: 1,
            token,
            domains: names,
            phase: "applying".into(),
            original: snapshots,
        };
        self.save(&lease)?;
        for (i, name) in lease.domains.iter().enumerate() {
            if fail_after == Some(i) || self.create(name, &lease.token).is_err() {
                let rollback = self.disable();
                ensure!(rollback.is_ok(), "Apply failed; rollback requires inspection");
                bail!("Apply failed and rolled back");
            }
        }
        lease.phase = "configured_unverified".into();
        self.save(&lease)
    }
}
/// Read-only file evidence, never claims that macOS routed a request through this listener.
pub fn status() -> &'static str {
    if !super::ai_isolation::ENABLED {
        return "inactive";
    }
    let raw = inspect(Path::new(ROOT));
    if raw == "configured_unverified"
        && VERIFIED.lock().is_ok_and(|p| {
            p.as_ref().is_some_and(|p| {
                p.matches(
                    fingerprint(Path::new(ROOT)).ok().as_deref(),
                    super::ai_dns::saw_system_probe,
                )
            })
        })
    {
        "verified"
    } else {
        raw
    }
}
fn inspect(root: &Path) -> &'static str {
    let active = domains();
    let mut present = 0;
    let mut retired = false;
    let mut external = false;
    for d in ENROLLED_DOMAINS {
        match read(&root.join(d)) {
            Ok(None) => {}
            Ok(Some(s)) => {
                let own = std::str::from_utf8(&s.bytes)
                    .ok()
                    .and_then(|text| {
                        text.lines()
                            .next()
                            .and_then(|line| line.strip_prefix(MARK))
                            .map(|token| (text, token))
                    })
                    .is_some_and(|(text, token)| {
                        token.len() == 32
                            && token.bytes().all(|b| b.is_ascii_hexdigit())
                            && text == content(d, token)
                            && s.uid == 0
                            && s.gid == 0
                            && s.mode == 0o644
                    });
                if own {
                    if active.iter().any(|name| name == d) {
                        present += 1;
                    } else {
                        retired = true;
                    }
                } else {
                    external = true;
                }
            }
            Err(_) => return "unknown",
        }
    }
    if present == active.len() && !retired && !external {
        "configured_unverified"
    } else if present > 0 || retired {
        "partial"
    } else if external {
        "external"
    } else {
        "inactive"
    }
}
pub fn cli(action: &str) -> Result<()> {
    ensure!(super::ai_isolation::ENABLED, "Only isolated Guard supports this action");
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "Administrator execution required; no elevation was attempted"
    );
    ensure!(
        (matches!(action, "enable" | "disable" | "status") || action.starts_with("session:")),
        "Unsupported resolver action"
    );
    let store = Store::open(ROOT.into(), STATE.into(), 0)?;
    if let Some(spec) = action.strip_prefix("session:") {
        ensure!(store.load()?.is_none(), "Existing DNS lease must be restored first");
        return super::ai_resolver_ui::session(
            spec,
            || {
                store.enable(
                    || {
                        ensure!(
                            super::ai_dns::probe_public_blocked(),
                            "Guard DNS blocking not confirmed"
                        );
                        Ok(())
                    },
                    None,
                )
            },
            || store.disable(),
        );
    }
    match action {
        "enable" => store.enable(
            || {
                ensure!(
                    super::ai_dns::probe_public_blocked(),
                    "Guard DNS blocking not confirmed"
                );
                Ok(())
            },
            None,
        ),
        "disable" => store.disable(),
        _ => {
            println!("{}", status());
            Ok(())
        }
    }
}
pub(super) fn service_uninstall(remove_service: impl FnOnce() -> Result<()>) -> Result<()> {
    ensure!(unsafe { libc::geteuid() } == 0, "Administrator required");
    let store = Store::open(ROOT.into(), STATE.into(), 0)?;
    store.disable()?;
    ensure!(store.load()?.is_none(), "DNS removal unconfirmed");
    remove_service()
}

pub(super) fn service_request(
    enabled: bool,
    stream: &mut std::os::unix::net::UnixStream,
    check: impl Fn(&std::os::unix::net::UnixStream) -> Result<()>,
) -> Result<()> {
    ensure!(unsafe { libc::geteuid() } == 0, "Administrator service required");
    ensure!(
        !enabled || domains().iter().all(|name| ENROLLED_DOMAINS.contains(&name.as_str())),
        "Service domain scope differs from enrollment"
    );
    let store = Store::open(ROOT.into(), STATE.into(), 0)?;
    check(stream)?;
    if !enabled {
        store.disable()?;
        stream.write_all(b"disabled\n")?;
        return Ok(());
    }
    super::ai_dns_service::transaction(
        stream,
        check,
        || {
            store.enable(
                || {
                    ensure!(
                        super::ai_dns::probe_public_blocked(),
                        "Guard DNS blocking not confirmed"
                    );
                    Ok(())
                },
                None,
            )
        },
        || store.disable(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn store() -> (Store, PathBuf) {
        let base = std::env::temp_dir().join(format!("guard-resolver-test-{}", nanoid::nanoid!()));
        fs::create_dir(&base).unwrap();
        let root = base.join("resolver");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        (
            Store::open(root, base.join("state"), unsafe { libc::geteuid() }).unwrap(),
            base,
        )
    }
    #[test]
    fn helper_stream_rolls_back_real_isolated_files_on_disconnect() {
        let (s, b) = store();
        let (mut server, mut client) = std::os::unix::net::UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || {
            use std::io::Read as _;
            let mut data = [0; 6];
            client.read_exact(&mut data).unwrap();
            assert_eq!(&data, b"ready\n");
        });
        assert!(
            super::super::ai_dns_service::transaction(
                &mut server,
                |_| Ok(()),
                || s.enable(|| Ok(()), None),
                || s.disable()
            )
            .is_err()
        );
        worker.join().unwrap();
        assert!(s.load().unwrap().is_none());
        assert!(domains().iter().all(|d| !s.root.join(d).exists()));
        fs::remove_dir_all(b).unwrap();
    }
    #[test]
    fn directory_replacement_journal_symlink_and_concurrent_transaction_rejected() {
        let (s, b) = store();
        assert!(Store::open(s.root.clone(), s.state.clone(), s.uid).is_err());
        fs::write(b.join("foreign"), b"{}").unwrap();
        std::os::unix::fs::symlink(b.join("foreign"), s.state.join("lease.json")).unwrap();
        assert!(s.load().is_err());
        fs::remove_file(s.state.join("lease.json")).unwrap();
        fs::rename(&s.root, b.join("old-root")).unwrap();
        fs::create_dir(&s.root).unwrap();
        assert!(s.enable(|| Ok(()), None).is_err());
        assert!(s.disable().is_err());
        fs::remove_dir_all(b).unwrap();
    }
    #[test]
    fn apply_restore_exact_absence_and_permissions() {
        let (s, b) = store();
        s.enable(|| Ok(()), None).unwrap();
        for d in domains() {
            assert_eq!(read(&s.root.join(d)).unwrap().unwrap().mode, 0o644);
        }
        assert!(s.enable(|| Ok(()), None).is_err());
        s.disable().unwrap();
        assert!(domains().iter().all(|d| !s.root.join(d).exists()));
        fs::remove_dir_all(b).unwrap();
    }
    #[test]
    fn existing_file_never_overwritten() {
        let (s, b) = store();
        let p = s.root.join("claude.ai");
        fs::write(&p, "nameserver 192.0.2.1\n").unwrap();
        let before = read(&p).unwrap().unwrap();
        assert!(s.enable(|| Ok(()), None).is_err());
        assert_eq!(read(&p).unwrap().unwrap().hash, before.hash);
        assert!(s.load().unwrap().is_none());
        fs::remove_dir_all(b).unwrap();
    }
    #[test]
    fn partial_failure_rolls_back() {
        for n in 0..domains().len() {
            let (s, b) = store();
            assert!(s.enable(|| Ok(()), Some(n)).is_err());
            assert!(s.load().unwrap().is_none());
            assert!(domains().iter().all(|d| !s.root.join(d).exists()));
            fs::remove_dir_all(b).unwrap();
        }
    }
    #[test]
    fn external_content_and_permissions_are_retained() {
        let (s, b) = store();
        s.enable(|| Ok(()), None).unwrap();
        let p = s.root.join("claude.ai");
        fs::write(&p, "external").unwrap();
        let q = s.root.join("anthropic.com");
        fs::set_permissions(&q, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(s.disable().is_err());
        assert_eq!(fs::read_to_string(p).unwrap(), "external");
        assert_eq!(read(&q).unwrap().unwrap().mode, 0o600);
        assert_eq!(s.load().unwrap().unwrap().phase, "conflict");
        fs::remove_dir_all(b).unwrap();
    }
    #[test]
    fn interrupted_apply_is_recoverable_without_reapplying() {
        let (s, b) = store();
        let l = Lease {
            version: 1,
            token: "0123456789abcdef0123456789abcdef".into(),
            domains: domains(),
            phase: "applying".into(),
            original: vec![None; domains().len()],
        };
        s.save(&l).unwrap();
        s.create("claude.ai", &l.token).unwrap();
        assert!(s.enable(|| Ok(()), None).is_err());
        s.disable().unwrap();
        assert!(!s.root.join("claude.ai").exists());
        fs::remove_dir_all(b).unwrap();
    }
    #[test]
    fn old_claude_and_combined_journals_remain_readable_after_scope_expansion() {
        for scope in LEGACY_SCOPES {
            let (s, b) = store();
            let lease = Lease {
                version: 1,
                token: "0123456789abcdef0123456789abcdef".into(),
                domains: scope.iter().map(|name| (*name).to_owned()).collect(),
                phase: "applying".into(),
                original: vec![None; scope.len()],
            };
            s.save(&lease).unwrap();
            assert_eq!(s.load().unwrap().unwrap().domains, lease.domains);
            s.disable().unwrap();
            fs::remove_dir_all(b).unwrap();
        }
    }
    #[test]
    fn legacy_openai_lease_remains_visible_and_only_owned_files_are_removed() {
        assert!(!domains().iter().any(|name| name == "openai.com"));
        for modified in [false, true] {
            let (s, b) = store();
            let lease = Lease {
                version: 1,
                token: "0123456789abcdef0123456789abcdef".into(),
                domains: ENROLLED_DOMAINS.map(String::from).to_vec(),
                phase: "applying".into(),
                original: vec![None; ENROLLED_DOMAINS.len()],
            };
            s.save(&lease).unwrap();
            s.create("openai.com", &lease.token).unwrap();
            let path = s.root.join("openai.com");
            if modified {
                fs::write(&path, "external").unwrap();
            }
            assert_eq!(s.load().unwrap().unwrap().domains, lease.domains);
            assert_ne!(inspect(&s.root), "inactive");
            assert!(s.enable(|| Ok(()), None).is_err());
            if modified {
                assert!(s.disable().is_err());
                assert_eq!(fs::read_to_string(path).unwrap(), "external");
                assert_eq!(s.load().unwrap().unwrap().phase, "conflict");
            } else {
                s.disable().unwrap();
                assert!(!path.exists());
                assert!(s.load().unwrap().is_none());
            }
            fs::remove_dir_all(b).unwrap();
        }
    }
    #[test]
    fn failed_health_and_symlink_never_write() {
        let (s, b) = store();
        assert!(s.enable(|| bail!("not ready"), None).is_err());
        std::os::unix::fs::symlink("/dev/null", s.root.join("claude.ai")).unwrap();
        assert!(s.enable(|| Ok(()), None).is_err());
        assert!(s.load().unwrap().is_none());
        fs::remove_dir_all(b).unwrap();
    }
    #[test]
    fn interrupted_removal_retains_recovery_and_never_reports_success() {
        let (s, b) = store();
        s.enable(|| Ok(()), None).unwrap();
        let recovery = s.state.join("recovery-claude.ai");
        fs::rename(s.root.join("claude.ai"), &recovery).unwrap();
        assert!(s.disable().is_err());
        assert!(recovery.exists());
        assert_eq!(s.load().unwrap().unwrap().phase, "conflict");
        fs::remove_dir_all(b).unwrap();
    }
    #[test]
    fn concurrent_administrator_transactions_are_rejected() {
        let (s, b) = store();
        assert!(Store::open(s.root.clone(), s.state.clone(), s.uid).is_err());
        fs::remove_dir_all(b).unwrap();
    }
    #[test]
    fn system_proof_requires_lookup_failure_and_exact_gateway_observation() {
        let cancelled = std::sync::atomic::AtomicBool::new(false);
        assert!(verify_domains(|_| true, |_| true, &cancelled).is_err());
        assert!(verify_domains(|_| false, |_| false, &cancelled).is_err());
        let names = verify_domains(|_| false, |_| true, &cancelled).unwrap();
        assert_eq!(names.len(), domains().len());
        assert!(names.iter().all(
            |n| n.starts_with("guard-system-check-") && clash_verge_ai_guard::dns_guard::protected(n) == Some(true)
        ));
        cancelled.store(true, std::sync::atomic::Ordering::SeqCst);
        assert!(verify_domains(|_| panic!("cancelled lookup must not run"), |_| true, &cancelled).is_err());
    }
    #[test]
    fn scopes_are_minimal_suffixes() {
        let d = domains();
        assert_eq!(d.len(), 5);
        assert!(d.contains(&"claude.ai".into()));
        assert!(d.contains(&"claude.com".into()));
        assert!(d.contains(&"claudemcpcontent.com".into()));
        assert!(!d.contains(&"downloads.claude.ai".into()));
        assert!(!d.contains(&"openai.com".into()));
    }
}

struct Proof {
    verified_at_ms: u64,
    files: String,
    names: Vec<String>,
}
impl Proof {
    fn matches(&self, files: Option<&str>, observed: impl Fn(&str) -> bool) -> bool {
        files == Some(self.files.as_str()) && !self.names.is_empty() && self.names.iter().all(|name| observed(name))
    }
}
pub fn last_verified_at_ms() -> Option<u64> {
    VERIFIED.lock().ok().and_then(|p| p.as_ref().map(|p| p.verified_at_ms))
}
#[cfg(test)]
mod proof_event_tests {
    use super::Proof;
    #[test]
    fn elapsed_time_does_not_expire_but_file_or_gateway_change_does() {
        let proof = Proof {
            verified_at_ms: 1,
            files: "original".into(),
            names: vec!["observed".into()],
        };
        assert!(proof.matches(Some("original"), |_| true));
        assert!(!proof.matches(Some("changed"), |_| true));
        assert!(!proof.matches(None, |_| true));
        assert!(!proof.matches(Some("original"), |_| false));
    }
}
static VERIFIED: std::sync::Mutex<Option<Proof>> = std::sync::Mutex::new(None);
static VERIFY_BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
fn fingerprint(root: &Path) -> Result<String> {
    let mut bytes = Vec::new();
    for d in domains() {
        let s = read(&root.join(d))?.ok_or_else(|| anyhow::anyhow!("Missing resolver"))?;
        bytes.extend(serde_json::to_vec(&s)?);
    }
    Ok(hash(&bytes))
}
fn verify_domains(
    mut lookup: impl FnMut(&str) -> bool,
    mut observed: impl FnMut(&str) -> bool,
    cancelled: &std::sync::atomic::AtomicBool,
) -> Result<Vec<String>> {
    use std::io::Read as _;
    let mut random = [0u8; 16];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    let token: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let mut names = Vec::new();
    for domain in domains() {
        ensure!(
            !cancelled.load(std::sync::atomic::Ordering::SeqCst),
            "DNS verification cancelled"
        );
        let name = format!("guard-system-check-{token}.{domain}");
        ensure!(!lookup(&name) && observed(&name), "System resolver path not confirmed");
        names.push(name);
    }
    Ok(names)
}
/// Explicit user test; a unique system getaddrinfo query must be observed by this gateway.
pub fn verify_system() -> Result<()> {
    ensure!(super::ai_isolation::ENABLED, "Only isolated Guard supports this action");
    use std::sync::atomic::Ordering;
    ensure!(!VERIFY_BUSY.swap(true, Ordering::SeqCst), "DNS verification busy");
    let (sender, receiver) = std::sync::mpsc::channel();
    let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let worker_cancel = std::sync::Arc::clone(&cancel);
    std::thread::spawn(move || {
        struct Busy;
        impl Drop for Busy {
            fn drop(&mut self) {
                VERIFY_BUSY.store(false, Ordering::SeqCst);
            }
        }
        let _busy = Busy;
        let result = (|| -> Result<()> {
            *VERIFIED.lock().map_err(|_| anyhow::anyhow!("DNS proof unavailable"))? = None;
            ensure!(
                inspect(Path::new(ROOT)) == "configured_unverified",
                "System resolver files not confirmed"
            );
            let files = fingerprint(Path::new(ROOT))?;
            use std::net::ToSocketAddrs as _;
            let names = verify_domains(
                |name| (name, 443).to_socket_addrs().is_ok(),
                super::ai_dns::saw_system_probe,
                &worker_cancel,
            )?;
            ensure!(
                !worker_cancel.load(Ordering::SeqCst) && fingerprint(Path::new(ROOT))? == files,
                "DNS configuration changed"
            );
            *VERIFIED.lock().map_err(|_| anyhow::anyhow!("DNS proof unavailable"))? = Some(Proof {
                verified_at_ms: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64,
                files,
                names,
            });
            Ok(())
        })();
        let _ = sender.send(result);
    });
    match receiver.recv_timeout(std::time::Duration::from_secs(12)) {
        Ok(r) => r,
        Err(_) => {
            cancel.store(true, Ordering::SeqCst);
            bail!("System DNS verification timed out; no success recorded")
        }
    }
}
