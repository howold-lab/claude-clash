//! Fixed-scope one-shot authorization. The frontend supplies only the desired boolean.
use anyhow::{Context as _, Result, bail, ensure};
use std::{
    io::{Read as _, Write as _},
    os::unix::{
        fs::PermissionsExt as _,
        net::{UnixListener, UnixStream},
    },
    path::Path,
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
static BUSY: AtomicBool = AtomicBool::new(false);
const SCRIPT: &str = r#"on run argv
set executablePath to item 1 of argv
set argumentText to item 2 of argv
do shell script (quoted form of executablePath & " --guard-dns-resolvers " & quoted form of argumentText) with administrator privileges
end run"#;
fn executable() -> Result<std::path::PathBuf> {
    let path = std::env::current_exe()?.canonicalize()?;
    ensure!(
        path.file_name().is_some_and(|n| n == "clash-verge")
            && path.parent().and_then(Path::file_name).is_some_and(|n| n == "MacOS")
            && path
                .parent()
                .and_then(Path::parent)
                .and_then(Path::parent)
                .and_then(Path::file_name)
                .is_some_and(|n| n == "AI Residential Guard.app" || n == "TS clash.app"),
        "Use the installed Guard bundle"
    );
    ensure!(
        Command::new("/usr/bin/codesign")
            .args(["--verify", "--strict"])
            .arg(&path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?
            .success(),
        "Application signature not verified"
    );
    Ok(path)
}
fn authorize(argument: String) -> Result<()> {
    let output = Command::new("/usr/bin/osascript")
        .args(["-e", SCRIPT, "--"])
        .arg(executable()?)
        .arg(argument)
        .output()?;
    if output.status.success() {
        return Ok(());
    }
    if String::from_utf8_lossy(&output.stderr).contains("-128") {
        bail!("Authorization cancelled");
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    let code = stderr
        .rsplit_once("(")
        .and_then(|(_, tail)| tail.strip_suffix(")\n"))
        .filter(|s| s.len() < 12 && s.bytes().all(|c| c == b'-' || c.is_ascii_digit()))
        .unwrap_or("unknown");
    let reason = [
        "Existing DNS lease must be restored first",
        "Unexpected transaction peer",
        "Invalid session owner or path",
        "Invalid session endpoint",
        "Guard DNS blocking not confirmed",
        "Unsafe resolver directory",
        "Resolver transaction busy",
        "Permission denied",
        "Operation not permitted",
        "Invalid journal",
        "Invalid token",
        "No such file or directory",
    ]
    .into_iter()
    .find(|reason| stderr.contains(reason))
    .unwrap_or("No classified native detail");
    bail!("DNS_AUTH_FAILED:{code}: {reason}")
}
fn line(stream: &mut UnixStream) -> Result<String> {
    let mut out = Vec::new();
    loop {
        let mut b = [0];
        stream.read_exact(&mut b)?;
        if b[0] == b'\n' {
            break;
        }
        ensure!(out.len() < 32, "Invalid transaction message");
        out.push(b[0]);
    }
    Ok(String::from_utf8(out)?)
}
fn peer(stream: &UnixStream, uid: u32) -> Result<()> {
    use std::os::fd::AsRawFd as _;
    let (mut user, mut group) = (0, 0);
    ensure!(
        unsafe { libc::getpeereid(stream.as_raw_fd(), &mut user, &mut group) } == 0 && user == uid,
        "Unexpected transaction peer"
    );
    Ok(())
}
struct SocketDir(std::path::PathBuf);
impl Drop for SocketDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0.join("s"));
        let _ = std::fs::remove_dir(&self.0);
    }
}
fn enable() -> Result<()> {
    ensure!(
        matches!(super::ai_resolver::status(), "inactive"),
        "DNS configuration already exists or is unconfirmed"
    );
    ensure!(
        super::ai_dns::is_running() && super::ai_dns::probe_public_blocked(),
        "DNS blocking is not ready"
    );
    let directory = SocketDir(std::env::temp_dir().join(format!("guard-dns-{}", nanoid::nanoid!())));
    std::fs::create_dir(&directory.0)?;
    std::fs::set_permissions(&directory.0, std::fs::Permissions::from_mode(0o700))?;
    let path = directory.0.join("s");
    let listener = UnixListener::bind(&path)?;
    listener.set_nonblocking(true)?;
    let argument = format!(
        "session:{}:{}",
        unsafe { libc::geteuid() },
        path.to_str()
            .ok_or_else(|| anyhow::anyhow!("Invalid transaction path"))?
    );
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = sender.send(authorize(argument));
    });
    let deadline = Instant::now() + Duration::from_secs(150);
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e.into()),
        }
        if let Ok(result) = receiver.try_recv() {
            result?;
            bail!("Administrator session missing");
        }
        ensure!(
            Instant::now() < deadline,
            "Authorization timed out; no session was accepted"
        );
        std::thread::sleep(Duration::from_millis(30));
    };
    // macOS accept inherits O_NONBLOCK from the listener. The bounded handshake uses blocking reads.
    stream.set_nonblocking(false)?;
    peer(&stream, 0)?;
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    ensure!(line(&mut stream)? == "hello", "Invalid administrator session");
    stream.write_all(b"start\n")?;
    ensure!(line(&mut stream)? == "ready", "DNS enable failed; rollback is required");
    let verification = super::ai_resolver::verify_system();
    let verified = verification.is_ok() && super::ai_resolver::status() == "verified";
    stream.write_all(if verified { b"commit\n" } else { b"rollback\n" })?;
    let outcome = line(&mut stream)?;
    let authorized = receiver
        .recv_timeout(Duration::from_secs(5))
        .map_err(|_| anyhow::anyhow!("Administrator completion unconfirmed"))?;
    authorized?;
    verification.context("DNS_SYSTEM_VERIFY_FAILED")?;
    ensure!(
        verified && outcome == "committed" && super::ai_resolver::status() == "verified",
        "DNS verification failed; inspect rollback result"
    );
    Ok(())
}
pub fn change(enabled: bool) -> Result<()> {
    ensure!(super::ai_isolation::ENABLED, "Only isolated Guard supports this action");
    ensure!(!BUSY.swap(true, Ordering::SeqCst), "DNS operation busy");
    struct Busy;
    impl Drop for Busy {
        fn drop(&mut self) {
            BUSY.store(false, Ordering::SeqCst);
        }
    }
    let _busy = Busy;
    if enabled {
        if super::ai_resolver::status() == "verified" {
            return Ok(());
        }
        if super::ai_dns_service::change(true)
            .context("DNS_SERVICE_FAILED")?
            .is_some()
        {
            return Ok(());
        }
        enable().context("DNS_ENABLE_FAILED")
    } else {
        if super::ai_resolver::status() == "inactive" {
            return Ok(());
        }
        if super::ai_dns_service::change(false)
            .context("DNS_SERVICE_FAILED")?
            .is_some()
        {
            return Ok(());
        }
        authorize("disable".into())?;
        ensure!(
            super::ai_resolver::status() == "inactive",
            "DNS removal is incomplete or externally modified"
        );
        Ok(())
    }
}
pub fn busy() -> bool {
    BUSY.load(Ordering::SeqCst)
}
/// Runs only in the short-lived administrator process. EOF/timeout before commit restores its lease.
pub fn session(spec: &str, apply: impl FnOnce() -> Result<()>, restore: impl FnOnce() -> Result<()>) -> Result<()> {
    let (user, path) = spec.split_once(':').ok_or_else(|| anyhow::anyhow!("Invalid session"))?;
    let user: u32 = user.parse()?;
    ensure!(user != 0 && path.len() < 104, "Invalid session owner or path");
    let path = Path::new(path);
    ensure!(
        path.file_name().is_some_and(|n| n == "s")
            && path
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|n| n.to_string_lossy().starts_with("guard-dns-")),
        "Invalid session endpoint"
    );
    let mut stream = UnixStream::connect(path)?;
    peer(&stream, user)?;
    stream.set_read_timeout(Some(Duration::from_secs(25)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    transact(&mut stream, apply, restore)
}
fn transact(
    stream: &mut UnixStream,
    apply: impl FnOnce() -> Result<()>,
    restore: impl FnOnce() -> Result<()>,
) -> Result<()> {
    stream.write_all(b"hello\n")?;
    ensure!(line(stream)? == "start", "No session authorization");
    if let Err(error) = apply() {
        restore()?;
        return Err(error);
    }
    let commit = (|| -> Result<bool> {
        stream.write_all(b"ready\n")?;
        Ok(line(stream)? == "commit")
    })();
    if !(matches!(commit, Ok(true)) && stream.write_all(b"committed\n").is_ok()) {
        restore()?;
        let _ = stream.write_all(b"rolled_back\n");
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepted_nonblocking_listener_uses_bounded_blocking_handshake() {
        let directory = SocketDir(std::env::temp_dir().join(format!("guard-dns-{}", nanoid::nanoid!())));
        std::fs::create_dir(&directory.0).unwrap();
        let path = directory.0.join("s");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut client = UnixStream::connect(&path).unwrap();
        let (mut accepted, _) = listener.accept().unwrap();
        accepted.set_nonblocking(false).unwrap();
        accepted.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(30));
            client.write_all(b"hello\n").unwrap();
        });
        assert_eq!(line(&mut accepted).unwrap(), "hello");
        writer.join().unwrap();
    }
    fn rehearsal(choice: &str, apply_fails: bool, restore_fails: bool) -> (bool, usize, usize) {
        use std::sync::{Arc, atomic::AtomicUsize};
        let (mut server, mut client) = UnixStream::pair().unwrap();
        server.set_read_timeout(Some(Duration::from_millis(70))).unwrap();
        let applied = Arc::new(AtomicUsize::new(0));
        let restored = Arc::new(AtomicUsize::new(0));
        let a = Arc::clone(&applied);
        let r = Arc::clone(&restored);
        let worker = std::thread::spawn(move || {
            transact(
                &mut server,
                || {
                    a.fetch_add(1, Ordering::SeqCst);
                    if apply_fails {
                        bail!("apply failed");
                    }
                    Ok(())
                },
                || {
                    r.fetch_add(1, Ordering::SeqCst);
                    if restore_fails {
                        bail!("restore failed");
                    }
                    Ok(())
                },
            )
        });
        assert_eq!(line(&mut client).unwrap(), "hello");
        if choice == "cancel-before" {
            drop(client);
        } else {
            client.write_all(b"start\n").unwrap();
            if !apply_fails {
                assert_eq!(line(&mut client).unwrap(), "ready");
                if choice == "disconnect" {
                    drop(client);
                } else if choice == "timeout" {
                    std::thread::sleep(Duration::from_millis(120));
                    drop(client);
                } else {
                    client.write_all(format!("{choice}\n").as_bytes()).unwrap();
                    let _ = line(&mut client);
                }
            }
        }
        (
            worker.join().unwrap().is_ok(),
            applied.load(Ordering::SeqCst),
            restored.load(Ordering::SeqCst),
        )
    }
    #[test]
    fn handshake_commits_only_after_explicit_verification() {
        assert_eq!(rehearsal("commit", false, false), (true, 1, 0));
    }
    #[test]
    fn failed_verification_disconnect_and_timeout_restore() {
        for c in ["rollback", "disconnect", "timeout"] {
            assert_eq!(rehearsal(c, false, false), (true, 1, 1));
        }
    }
    #[test]
    fn cancelled_authorization_never_applies() {
        assert_eq!(rehearsal("cancel-before", false, false), (false, 0, 0));
    }
    #[test]
    fn apply_and_restore_errors_are_not_success() {
        assert_eq!(rehearsal("rollback", true, false), (false, 1, 1));
        assert_eq!(rehearsal("rollback", false, true), (false, 1, 1));
    }
    #[test]
    fn authorization_has_no_frontend_shell_or_password_input() {
        assert!(SCRIPT.contains("quoted form of executablePath"));
        assert!(SCRIPT.contains("quoted form of argumentText"));
        assert!(SCRIPT.contains("with administrator privileges"));
        assert!(!SCRIPT.contains("password"));
    }
    #[test]
    fn partial_lines_and_unbounded_messages_fail() {
        let (mut a, mut b) = UnixStream::pair().unwrap();
        b.write_all(b"ready\n").unwrap();
        assert_eq!(line(&mut a).unwrap(), "ready");
        b.write_all(&[b'x'; 34]).unwrap();
        assert!(line(&mut a).is_err());
    }
}
