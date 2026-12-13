//! Fixed-capability DNS service. No shell, client paths, or network destinations enter the protocol.
use anyhow::{Context as _, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    ffi::c_void,
    fs::{self, OpenOptions},
    io::{Read, Write as _},
    os::fd::AsRawFd as _,
    os::unix::{
        fs::{FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
        net::{UnixListener, UnixStream},
    },
    path::Path,
    process::Command,
    time::Duration,
};
const BASE: &str = "/Library/PrivilegedHelperTools";
const BUNDLE: &str = "/Library/PrivilegedHelperTools/local.ai-residential.dns-service.app";
const BINARY: &str = "/Library/PrivilegedHelperTools/local.ai-residential.dns-service.app/Contents/MacOS/clash-verge";
const POLICY: &str = "/Library/PrivilegedHelperTools/local.ai-residential.dns-service.json";
const PLIST: &str = "/Library/LaunchDaemons/local.ai-residential.dns-service.plist";
const SOCKET: &str = "/var/run/local.ai-residential.dns-service.sock";
const LOCK: &str = "/var/db/ai-residential-guard-resolvers/service.lock";
const LABEL: &str = "local.ai-residential.dns-service";
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    version: u8,
    uid: u32,
    cdhash: String,
}
impl Policy {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.version == 1
                && self.uid >= 501
                && self.cdhash.len() == 40
                && self.cdhash.bytes().all(|c| c.is_ascii_hexdigit()),
            "Invalid enrolled identity"
        );
        Ok(())
    }
    fn accepts(&self, uid: u32, cdhash: &str) -> Result<()> {
        self.validate()?;
        ensure!(
            uid == self.uid && cdhash == self.cdhash,
            "Caller is not the enrolled Guard build"
        );
        Ok(())
    }
}
// Audit tokens bind the guest to a process incarnation, unlike a reusable PID or process name.
mod identity {
    use super::{Result, UnixStream, c_void, ensure};
    use std::os::fd::AsRawFd as _;
    type Ref = *const c_void;
    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        static kSecGuestAttributeAudit: Ref;
        static kSecCodeInfoUnique: Ref;
        static kSecCodeInfoFlags: Ref;
        static kSecCodeInfoEntitlementsDict: Ref;
        fn SecCodeCopySelf(flags: u32, out: *mut Ref) -> i32;
        fn SecCodeCopyGuestWithAttributes(host: Ref, attributes: Ref, flags: u32, out: *mut Ref) -> i32;
        fn SecCodeCheckValidity(code: Ref, flags: u32, requirement: Ref) -> i32;
        fn SecCodeCopySigningInformation(code: Ref, flags: u32, out: *mut Ref) -> i32;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRelease(value: Ref);
        fn CFDataCreate(allocator: Ref, bytes: *const u8, length: isize) -> Ref;
        fn CFDictionaryCreate(
            allocator: Ref,
            keys: *const Ref,
            values: *const Ref,
            count: isize,
            key_callbacks: Ref,
            value_callbacks: Ref,
        ) -> Ref;
        fn CFDictionaryGetValue(dictionary: Ref, key: Ref) -> Ref;
        fn CFDataGetLength(data: Ref) -> isize;
        fn CFDataGetBytePtr(data: Ref) -> *const u8;
        fn CFGetTypeID(value: Ref) -> usize;
        fn CFDataGetTypeID() -> usize;
        fn CFNumberGetTypeID() -> usize;
        fn CFNumberGetValue(number: Ref, kind: i32, value: *mut u32) -> bool;
        fn CFDictionaryGetCount(dictionary: Ref) -> isize;
    }
    struct Owned(Ref);
    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CFRelease(self.0) };
            }
        }
    }
    fn hash(code: Ref, hardened: bool) -> Result<String> {
        ensure!(
            !code.is_null() && unsafe { SecCodeCheckValidity(code, 0, std::ptr::null()) } == 0,
            "Invalid live code signature"
        );
        let mut info = std::ptr::null();
        ensure!(
            unsafe { SecCodeCopySigningInformation(code, 10, &mut info) } == 0 && !info.is_null(),
            "Missing signing identity"
        );
        let info = Owned(info);
        if hardened {
            let flags = unsafe { CFDictionaryGetValue(info.0, kSecCodeInfoFlags) };
            let mut status = 0u32;
            ensure!(
                !flags.is_null()
                    && unsafe { CFGetTypeID(flags) == CFNumberGetTypeID() && CFNumberGetValue(flags, 3, &mut status) },
                "Missing live code protections"
            );
            ensure!(
                status & 0x12000 == 0x12000,
                "Caller requires hardened runtime and library validation"
            );
            let entitlements = unsafe { CFDictionaryGetValue(info.0, kSecCodeInfoEntitlementsDict) };
            ensure!(
                entitlements.is_null() || unsafe { CFDictionaryGetCount(entitlements) } == 0,
                "Relaxed code entitlements are not enrolled"
            );
        }
        let data = unsafe { CFDictionaryGetValue(info.0, kSecCodeInfoUnique) };
        ensure!(
            !data.is_null() && unsafe { CFGetTypeID(data) == CFDataGetTypeID() && CFDataGetLength(data) == 20 },
            "Invalid code hash"
        );
        Ok(unsafe { std::slice::from_raw_parts(CFDataGetBytePtr(data), 20) }
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect())
    }
    pub fn current() -> Result<String> {
        let mut code = std::ptr::null();
        ensure!(
            unsafe { SecCodeCopySelf(0, &mut code) } == 0,
            "Cannot identify installer"
        );
        let code = Owned(code);
        hash(code.0, true)
    }
    pub fn peer(stream: &UnixStream) -> Result<(u32, String)> {
        let mut token = [0u32; 8];
        let mut len = std::mem::size_of_val(&token) as libc::socklen_t;
        ensure!(
            unsafe { libc::getsockopt(stream.as_raw_fd(), 0, 0x006, token.as_mut_ptr().cast(), &mut len) } == 0
                && len as usize == std::mem::size_of_val(&token),
            "Peer audit token unavailable"
        );
        let data = Owned(unsafe { CFDataCreate(std::ptr::null(), token.as_ptr().cast(), len as isize) });
        ensure!(!data.0.is_null(), "Audit token allocation failed");
        let key = unsafe { kSecGuestAttributeAudit };
        let attrs = Owned(unsafe {
            CFDictionaryCreate(std::ptr::null(), &key, &data.0, 1, std::ptr::null(), std::ptr::null())
        });
        ensure!(!attrs.0.is_null(), "Audit attributes unavailable");
        let mut code = std::ptr::null();
        ensure!(
            unsafe { SecCodeCopyGuestWithAttributes(std::ptr::null(), attrs.0, 0, &mut code) } == 0,
            "Live peer identity unavailable"
        );
        let code = Owned(code);
        Ok((token[1], hash(code.0, true)?))
    }
}
fn directory(path: &Path, uid: u32) -> Result<()> {
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_dir() && !m.file_type().is_symlink() && m.uid() == uid && m.mode() & 0o022 == 0,
        "Unsafe service directory"
    );
    Ok(())
}
fn protected_read(path: &Path, uid: u32) -> Result<Vec<u8>> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = f.metadata()?;
    ensure!(
        m.is_file() && m.nlink() == 1 && m.uid() == uid && m.mode() & 0o022 == 0 && m.len() <= 4096,
        "Unsafe service policy"
    );
    let mut bytes = Vec::new();
    Read::by_ref(&mut f).take(4097).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 4096, "Policy too large");
    Ok(bytes)
}
fn policy() -> Result<Policy> {
    directory(Path::new(BASE), 0)?;
    let p: Policy = serde_json::from_slice(&protected_read(Path::new(POLICY), 0)?)?;
    p.validate()?;
    Ok(p)
}
fn line(stream: &mut UnixStream) -> Result<String> {
    let mut bytes = Vec::new();
    loop {
        let mut b = [0];
        stream.read_exact(&mut b)?;
        if b[0] == b'\n' {
            break;
        }
        ensure!(bytes.len() < 32, "Oversized service request");
        bytes.push(b[0]);
    }
    Ok(String::from_utf8(bytes)?)
}
fn bounded(stream: &UnixStream) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(20)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    Ok(())
}
fn authenticate(stream: &UnixStream, p: &Policy) -> Result<()> {
    let (uid, hash) = identity::peer(stream)?;
    p.accepts(uid, &hash)
}
fn command(text: &str) -> Result<bool> {
    match text {
        "enable" => Ok(true),
        "disable" => Ok(false),
        _ => bail!("Unsupported DNS service command"),
    }
}
pub(super) fn transaction(
    stream: &mut UnixStream,
    check: impl Fn(&UnixStream) -> Result<()>,
    apply: impl FnOnce() -> Result<()>,
    restore: impl FnOnce() -> Result<()>,
) -> Result<()> {
    check(stream)?;
    apply()?;
    let result = (|| -> Result<()> {
        stream.write_all(b"ready\n")?;
        ensure!(line(stream)? == "commit", "Client did not accept system path");
        check(stream)?;
        stream.write_all(b"committed\n")?;
        Ok(())
    })();
    if let Err(error) = result {
        restore().context("DNS rollback incomplete; inspect ownership conflict")?;
        return Err(error);
    }
    Ok(())
}
fn handle(mut stream: UnixStream, p: &Policy) -> Result<()> {
    bounded(&stream)?;
    authenticate(&stream, p)?;
    let enabled = command(&line(&mut stream)?)?;
    authenticate(&stream, p)?;
    super::ai_resolver::service_request(enabled, &mut stream, |s| authenticate(s, p))
}
pub fn change(enabled: bool) -> Result<Option<()>> {
    match fs::symlink_metadata(POLICY) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
        Ok(_) => {}
    }
    let p = policy()?;
    p.accepts(unsafe { libc::geteuid() }, &identity::current()?)?;
    let meta = fs::symlink_metadata(SOCKET)?;
    ensure!(
        meta.file_type().is_socket() && meta.uid() == 0,
        "Invalid DNS service endpoint"
    );
    let mut stream = UnixStream::connect(SOCKET)?;
    bounded(&stream)?;
    let (uid, hash) = identity::peer(&stream)?;
    ensure!(uid == 0 && hash == p.cdhash, "DNS service identity mismatch");
    if enabled {
        ensure!(
            super::ai_dns::is_running() && super::ai_dns::probe_public_blocked(),
            "Guard DNS blocking not ready"
        );
    }
    stream.write_all(if enabled { b"enable\n" } else { b"disable\n" })?;
    if !enabled {
        ensure!(
            line(&mut stream)? == "disabled" && super::ai_resolver::status() == "inactive",
            "DNS removal incomplete"
        );
        return Ok(Some(()));
    }
    ensure!(line(&mut stream)? == "ready", "DNS service enable failed");
    let verified = super::ai_resolver::verify_system();
    stream.write_all(if verified.is_ok() { b"commit\n" } else { b"rollback\n" })?;
    verified?;
    ensure!(
        line(&mut stream)? == "committed" && super::ai_resolver::status() == "verified",
        "DNS service completion unconfirmed"
    );
    Ok(Some(()))
}
fn serve() -> Result<()> {
    let p = policy()?;
    ensure!(
        identity::current()? == p.cdhash,
        "Service build differs from enrollment"
    );
    directory(Path::new("/var/db/ai-residential-guard-resolvers"), 0)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(LOCK)?;
    ensure!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        "Service already running"
    );
    if let Ok(m) = fs::symlink_metadata(SOCKET) {
        ensure!(
            m.file_type().is_socket() && m.uid() == 0,
            "Foreign service endpoint retained"
        );
        fs::remove_file(SOCKET)?;
    }
    let listener = UnixListener::bind(SOCKET)?;
    fs::set_permissions(SOCKET, fs::Permissions::from_mode(0o666))?;
    for stream in listener.incoming() {
        let s = stream?;
        if handle(s, &p).is_err() {
            eprintln!("DNS service request failed; no success acknowledged");
        }
    }
    Ok(())
}
fn write_new(path: &str, bytes: &[u8], mode: u32) -> Result<()> {
    let mut f = OpenOptions::new().write(true).create_new(true).mode(mode).open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}
fn launch_plist() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>Label</key><string>{LABEL}</string><key>ProgramArguments</key><array><string>{BINARY}</string><string>--guard-dns-service</string><string>serve</string></array><key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>ThrottleInterval</key><integer>10</integer><key>ProcessType</key><string>Background</string><key>Umask</key><integer>18</integer></dict></plist>"#
    )
}
fn static_identity(path: &Path, expected: &str) -> Result<()> {
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_file() && !m.file_type().is_symlink() && m.uid() == 0 && m.mode() & 0o022 == 0,
        "Unsafe service executable"
    );
    ensure!(
        Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict"])
            .arg(path)
            .status()?
            .success(),
        "Invalid service signature"
    );
    let display = Command::new("/usr/bin/codesign")
        .args(["-dv", "--verbose=4"])
        .arg(path)
        .output()?;
    ensure!(
        display.status.success()
            && String::from_utf8_lossy(&display.stderr)
                .lines()
                .any(|l| l == format!("CDHash={expected}")),
        "Service code hash mismatch"
    );
    Ok(())
}
#[derive(Default)]
struct Created(Vec<(std::path::PathBuf, u64, u64, Vec<u8>)>);
impl Created {
    fn remember(&mut self, path: &Path) -> Result<()> {
        use sha2::{Digest as _, Sha256};
        let m = fs::symlink_metadata(path)?;
        self.0.push((
            path.to_path_buf(),
            m.dev(),
            m.ino(),
            Sha256::digest(fs::read(path)?).to_vec(),
        ));
        Ok(())
    }
    fn rollback(&mut self) -> Result<()> {
        use sha2::{Digest as _, Sha256};
        for (path, dev, ino, hash) in self.0.iter().rev() {
            let m = fs::symlink_metadata(path)?;
            ensure!(
                m.is_file()
                    && !m.file_type().is_symlink()
                    && (m.dev(), m.ino()) == (*dev, *ino)
                    && Sha256::digest(fs::read(path)?).as_slice() == hash.as_slice(),
                "Modified installation artifact retained"
            );
            fs::remove_file(path)?;
        }
        self.0.clear();
        Ok(())
    }
}
fn copy_bundle(source: &Path, target: &Path, budget: &mut (usize, u64)) -> Result<()> {
    ensure!(
        fs::symlink_metadata(source)?.is_dir() && !fs::symlink_metadata(source)?.file_type().is_symlink(),
        "Source bundle directory changed"
    );
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let meta = fs::symlink_metadata(entry.path())?;
        let destination = target.join(entry.file_name());
        ensure!(!meta.file_type().is_symlink(), "Bundle symlinks are not supported");
        budget.0 += 1;
        ensure!(budget.0 <= 64, "Oversized bundle tree");
        if meta.is_dir() {
            fs::create_dir(&destination)?;
            fs::set_permissions(&destination, fs::Permissions::from_mode(0o700))?;
            copy_bundle(&entry.path(), &destination, budget)?;
            fs::set_permissions(&destination, fs::Permissions::from_mode(0o755))?;
        } else {
            ensure!(meta.is_file(), "Special bundle file rejected");
            let input = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(entry.path())?;
            let current = input.metadata()?;
            ensure!(
                current.is_file() && current.len() <= 512 * 1024 * 1024 && current.nlink() == 1,
                "Unsafe bundle file"
            );
            let mode = if current.mode() & 0o111 != 0 { 0o755 } else { 0o644 };
            let mut out = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&destination)?;
            let n = std::io::copy(&mut input.take(512 * 1024 * 1024 + 1), &mut out)?;
            budget.1 += n;
            ensure!(budget.1 <= 512 * 1024 * 1024, "Bundle size exceeded");
            out.sync_all()?;
            out.set_permissions(fs::Permissions::from_mode(mode))?;
        }
    }
    Ok(())
}
fn install(uid: u32) -> Result<()> {
    let p = Policy {
        version: 1,
        uid,
        cdhash: identity::current()?,
    };
    p.validate()?;
    directory(Path::new(BASE), 0)?;
    directory(Path::new("/Library/LaunchDaemons"), 0)?;
    directory(Path::new("/var/db/ai-residential-guard-resolvers"), 0)?;
    // The same lock also excludes enrollment/uninstall from a running daemon.
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(LOCK)?;
    ensure!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        "Service must be explicitly unloaded before enrollment"
    );
    for path in [BUNDLE, POLICY, PLIST] {
        ensure!(
            fs::symlink_metadata(path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
            "Existing service retained; explicit uninstall required before enrolling an upgrade"
        );
    }
    let mut created = Created::default();
    let install = (|| -> Result<()> {
        let source = std::env::current_exe()?;
        ensure!(
            source.file_name().is_some_and(|s| s == "clash-verge"),
            "Installer must run from approved Guard build"
        );
        let source_bundle = source
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .ok_or_else(|| anyhow::anyhow!("Invalid source bundle"))?;
        ensure!(
            source_bundle
                .file_name()
                .is_some_and(|n| n == "AI Residential Guard.app" || n == "TS clash.app"),
            "Use approved Guard application bundle"
        );
        fs::create_dir(BUNDLE)?;
        fs::set_permissions(BUNDLE, fs::Permissions::from_mode(0o700))?;
        let mut budget = (0usize, 0u64);
        let copied = copy_bundle(source_bundle, Path::new(BUNDLE), &mut budget);
        if let Err(error) = copied {
            fs::remove_dir_all(BUNDLE)?;
            return Err(error);
        }
        let valid = static_identity(Path::new(BINARY), &p.cdhash);
        if let Err(error) = valid {
            fs::remove_dir_all(BUNDLE)?;
            return Err(error);
        }
        // Only a complete, signature-verified tree becomes readable outside the administrator.
        fs::set_permissions(BUNDLE, fs::Permissions::from_mode(0o755))?;
        write_new(POLICY, &serde_json::to_vec(&p)?, 0o644)?;
        created.remember(Path::new(POLICY))?;
        write_new(PLIST, launch_plist().as_bytes(), 0o644)?;
        created.remember(Path::new(PLIST))?;
        Ok(())
    })();
    if let Err(error) = install {
        created
            .rollback()
            .context("Installation incomplete; artifacts require inspection")?;
        return Err(error);
    }
    // Deployment is explicit; installation does not bootstrap launchd or alter DNS.
    Ok(())
}
fn uninstall() -> Result<()> {
    let p = policy()?;
    ensure!(identity::current()? == p.cdhash, "Use the enrolled build to uninstall");
    static_identity(Path::new(BINARY), &p.cdhash)?;
    ensure!(
        protected_read(Path::new(PLIST), 0)? == launch_plist().as_bytes(),
        "Modified launch configuration retained"
    );
    super::ai_resolver::service_uninstall(|| {
        let job = format!("system/{LABEL}");
        let status = Command::new("/bin/launchctl").args(["print", &job]).output()?;
        if status.status.success() {
            ensure!(
                Command::new("/bin/launchctl")
                    .args(["bootout", &job])
                    .status()?
                    .success(),
                "Service unload unconfirmed; files retained"
            );
        } else {
            ensure!(
                status.status.code() == Some(113)
                    && String::from_utf8_lossy(&status.stderr).contains(&format!("Could not find service \"{LABEL}\"")),
                "Service state unknown; files retained"
            );
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(LOCK)?;
        ensure!(
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
            "Service remains running; files retained"
        );
        if let Ok(m) = fs::symlink_metadata(SOCKET) {
            ensure!(m.uid() == 0 && m.file_type().is_socket(), "Foreign endpoint retained");
            fs::remove_file(SOCKET)?;
        }
        static_identity(Path::new(BINARY), &p.cdhash)?;
        ensure!(
            policy()? == p && protected_read(Path::new(PLIST), 0)? == launch_plist().as_bytes(),
            "Service files changed during removal"
        );
        for path in [PLIST, POLICY] {
            fs::remove_file(path)?;
        }
        fs::remove_dir_all(BUNDLE)?;
        Ok(())
    })
}
pub fn cli(action: &str) -> Result<()> {
    ensure!(
        super::ai_isolation::ENABLED && unsafe { libc::geteuid() } == 0,
        "Administrator execution required"
    );
    match action {
        "serve" => serve(),
        "uninstall" => uninstall(),
        _ => {
            let uid = action
                .strip_prefix("install:")
                .ok_or_else(|| anyhow::anyhow!("Unsupported service action"))?
                .parse()?;
            install(uid)
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn commit_succeeds_but_missing_or_invalid_identity_never_applies() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || {
            assert_eq!(line(&mut b).unwrap(), "ready");
            b.write_all(b"commit\n").unwrap();
            assert_eq!(line(&mut b).unwrap(), "committed");
        });
        transaction(
            &mut a,
            |_| Ok(()),
            || Ok(()),
            || bail!("Must not roll back accepted commit"),
        )
        .unwrap();
        worker.join().unwrap();
        let count = AtomicUsize::new(0);
        assert!(
            transaction(
                &mut a,
                |_| bail!("Not enrolled"),
                || {
                    count.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                },
                || Ok(())
            )
            .is_err()
        );
        assert_eq!(count.load(Ordering::SeqCst), 0);
    }
    #[test]
    fn protocol_size_and_failed_rollback_are_explicit() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        b.write_all(&[b'x'; 34]).unwrap();
        assert!(line(&mut a).is_err());
        let (mut a, mut b) = UnixStream::pair().unwrap();
        let worker = std::thread::spawn(move || {
            assert_eq!(line(&mut b).unwrap(), "ready");
            b.write_all(b"rollback\n").unwrap();
        });
        let result = transaction(&mut a, |_| Ok(()), || Ok(()), || bail!("ownership conflict"));
        assert!(result.unwrap_err().to_string().contains("rollback incomplete"));
        worker.join().unwrap();
    }
    #[test]
    fn complete_signed_bundle_copy_retains_signature() {
        let Some(source) = std::env::var_os("GUARD_SIGNED_BUNDLE_TEST") else {
            return;
        };
        let base = std::env::temp_dir().join(format!("guard-service-signed-copy-{}", nanoid::nanoid!()));
        let target = base.join("local.ai-residential.dns-service.app");
        fs::create_dir_all(&target).unwrap();
        copy_bundle(Path::new(&source), &target, &mut (0, 0)).unwrap();
        assert!(
            Command::new("/usr/bin/codesign")
                .args(["--verify", "--deep", "--strict"])
                .arg(&target)
                .status()
                .unwrap()
                .success()
        );
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn bundle_copy_rejects_symlinks_and_strips_special_modes() {
        let base = std::env::temp_dir().join(format!("guard-service-copy-test-{}", nanoid::nanoid!()));
        let source = base.join("src");
        let dest = base.join("dst");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir(&dest).unwrap();
        fs::write(source.join("bin"), b"test").unwrap();
        fs::set_permissions(source.join("bin"), fs::Permissions::from_mode(0o4755)).unwrap();
        copy_bundle(&source, &dest, &mut (0, 0)).unwrap();
        assert_eq!(fs::metadata(dest.join("bin")).unwrap().mode() & 0o7777, 0o755);
        let bad = base.join("bad");
        fs::create_dir(&bad).unwrap();
        std::os::unix::fs::symlink(base.join("foreign"), source.join("link")).unwrap();
        assert!(copy_bundle(&source, &bad, &mut (0, 0)).is_err());
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn setup_rollback_removes_only_unchanged_created_files() {
        let base = std::env::temp_dir().join(format!("guard-service-install-test-{}", nanoid::nanoid!()));
        fs::create_dir(&base).unwrap();
        let p = base.join("own");
        fs::write(&p, b"own").unwrap();
        let mut c = Created::default();
        c.remember(&p).unwrap();
        c.rollback().unwrap();
        assert!(!p.exists());
        fs::write(&p, b"own").unwrap();
        c.remember(&p).unwrap();
        fs::write(&p, b"external").unwrap();
        assert!(c.rollback().is_err());
        assert_eq!(fs::read(&p).unwrap(), b"external");
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn closed_protocol_rejects_arbitrary_paths_and_commands() {
        for s in [
            "enable:/tmp/x",
            "disable /etc/passwd",
            "status",
            "install:501",
            "uninstall",
            "enable\nshutdown",
            "",
        ] {
            assert!(command(s).is_err());
        }
        assert!(command("enable").unwrap());
        assert!(!command("disable").unwrap());
    }
    #[test]
    fn enrollment_requires_exact_uid_and_hash() {
        let p = Policy {
            version: 1,
            uid: 501,
            cdhash: "a".repeat(40),
        };
        assert!(p.accepts(501, &"a".repeat(40)).is_ok());
        assert!(p.accepts(502, &p.cdhash).is_err());
        assert!(p.accepts(501, &"b".repeat(40)).is_err());
        assert!(serde_json::from_str::<Policy>(r#"{"version":1,"uid":501,"cdhash":"a","command":"sh"}"#).is_err());
    }
    #[test]
    fn native_audit_peer_matches_current_signed_process() {
        let (a, _b) = UnixStream::pair().unwrap();
        let peer = identity::peer(&a);
        if std::env::var_os("GUARD_HARDENED_TEST").is_none() {
            assert!(peer.is_err());
            return;
        }
        let (uid, h) = peer.unwrap();
        assert_eq!(uid, unsafe { libc::geteuid() });
        assert_eq!(h, identity::current().unwrap());
        let valid = Policy {
            version: 1,
            uid,
            cdhash: h,
        };
        assert!(authenticate(&a, &valid).is_ok());
        let p = Policy {
            version: 1,
            uid,
            cdhash: "0".repeat(40),
        };
        assert!(authenticate(&a, &p).is_err());
    }
    #[test]
    fn foreign_live_process_is_rejected_even_for_the_same_user() {
        if std::env::var_os("GUARD_HARDENED_TEST").is_none() {
            return;
        }
        let base = std::env::temp_dir().join(format!("guard-service-peer-test-{}", nanoid::nanoid!()));
        fs::create_dir(&base).unwrap();
        let path = base.join("s");
        let listener = UnixListener::bind(&path).unwrap();
        let mut child = Command::new("/usr/bin/nc")
            .arg("-U")
            .arg(&path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let (stream, _) = listener.accept().unwrap();
        let p = Policy {
            version: 1,
            uid: unsafe { libc::geteuid() },
            cdhash: identity::current().unwrap(),
        };
        assert!(authenticate(&stream, &p).is_err());
        drop(stream);
        child.wait().unwrap();
        fs::remove_dir_all(base).unwrap();
    }
    #[test]
    fn policy_symlink_and_writable_file_rejected() {
        let b = std::env::temp_dir().join(format!("guard-helper-test-{}", nanoid::nanoid!()));
        fs::create_dir(&b).unwrap();
        let p = b.join("policy");
        fs::write(&p, b"{}").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(protected_read(&p, unsafe { libc::geteuid() }).is_err());
        std::os::unix::fs::symlink(&p, b.join("link")).unwrap();
        assert!(protected_read(&b.join("link"), unsafe { libc::geteuid() }).is_err());
        fs::remove_dir_all(b).unwrap();
    }
    #[test]
    fn transaction_disconnect_and_identity_change_roll_back() {
        for change in [false, true] {
            let (mut a, mut b) = UnixStream::pair().unwrap();
            a.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
            let worker = std::thread::spawn(move || {
                assert_eq!(line(&mut b).unwrap(), "ready");
                if change {
                    b.write_all(b"commit\n").unwrap();
                }
            });
            let checks = std::cell::Cell::new(0);
            let restored = std::cell::Cell::new(false);
            let r = transaction(
                &mut a,
                |_| {
                    checks.set(checks.get() + 1);
                    ensure!(!change || checks.get() == 1, "identity changed");
                    Ok(())
                },
                || Ok(()),
                || {
                    restored.set(true);
                    Ok(())
                },
            );
            assert!(r.is_err());
            assert!(restored.get());
            worker.join().unwrap();
        }
    }
}
