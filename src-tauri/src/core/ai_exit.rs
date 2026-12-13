//! Normal quit/restart coordination. Uses only the already-enrolled DNS helper.
//! Never authorizes, acquires a proxy, or resumes residential authentication.
use anyhow::{Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{Read as _, Write as _},
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    path::PathBuf,
};

pub fn dns_owned(state: &str) -> Result<bool> {
    match state {
        "inactive" => Ok(false),
        "verified" | "configured_unverified" => Ok(true),
        _ => Err(anyhow!("DNS ownership is uncertain; exit cancelled")),
    }
}
pub fn dns_change(enabled: bool) -> Result<()> {
    ensure!(
        super::ai_dns_service::change(enabled)?.is_some(),
        "Enrolled DNS service unavailable; exit cancelled"
    );
    Ok(())
}
/// Ordered preparation with injectable operations for isolated failure tests.
pub(crate) fn prepare(
    restart: bool,
    mut operation: impl FnMut(&str) -> Result<()>,
    state: impl FnOnce() -> &'static str,
) -> Result<bool> {
    operation("manual")?;
    let owned = dns_owned(state())?;
    operation("stopping")?;
    if owned {
        if restart {
            operation("arm")?;
        }
        operation("disable")?;
    }
    Ok(owned)
}

#[derive(Serialize, Deserialize)]
struct RestartIntent {
    version: u8,
    pid: u32,
    expires: u64,
    binary: String,
}
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn path() -> Result<PathBuf> {
    Ok(crate::utils::dirs::app_home_dir()?.join("guard-dns-restart.json"))
}
fn binary() -> Result<String> {
    let mut f = fs::File::open(std::env::current_exe()?)?;
    let mut hash = Sha256::new();
    let mut bytes = [0u8; 8192];
    loop {
        let n = f.read(&mut bytes)?;
        if n == 0 {
            break;
        }
        hash.update(&bytes[..n]);
    }
    Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}
impl RestartIntent {
    fn valid(&self, pid: u32, at: u64, hash: &str) -> bool {
        self.version == 1
            && self.pid != pid
            && self.expires >= at
            && self.expires <= at.saturating_add(120)
            && self.binary == hash
    }
}
/// Only an explicit restart creates this single-use, same-build, short-lived intent.
pub fn arm_restart() -> Result<()> {
    let p = path()?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(p)?;
    let intent = RestartIntent {
        version: 1,
        pid: std::process::id(),
        expires: now() + 120,
        binary: binary()?,
    };
    file.write_all(&serde_json::to_vec(&intent)?)?;
    file.sync_all()?;
    Ok(())
}
pub fn cancel_restart() -> Result<()> {
    let p = path()?;
    match fs::symlink_metadata(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
        Ok(m) => ensure!(
            m.is_file() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o777 == 0o600,
            "Unsafe DNS restart intent retained"
        ),
    }
    fs::remove_file(p)?;
    Ok(())
}
pub fn restore_after_restart() -> Result<()> {
    let p = path()?;
    let meta = match fs::symlink_metadata(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        other => other?,
    };
    ensure!(
        meta.is_file() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o777 == 0o600 && meta.len() < 4096,
        "Unsafe DNS restart intent retained"
    );
    let mut bytes = Vec::new();
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&p)?
        .take(4096)
        .read_to_end(&mut bytes)?;
    let intent: RestartIntent = serde_json::from_slice(&bytes)?;
    // Consume before any side effect: a failed attempt is never retried at the next launch.
    cancel_restart()?;
    ensure!(
        intent.valid(std::process::id(), now(), &binary()?),
        "Expired or different-build DNS restart intent"
    );
    ensure!(
        super::ai_resolver::status() == "inactive",
        "DNS changed during restart; retained external settings"
    );
    ensure!(
        !super::ai_dns::is_allowed() && super::ai_dns::probe_public_blocked(),
        "Restart DNS blocking is unconfirmed"
    );
    dns_change(true)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preparation_stops_at_each_failure_without_later_side_effects() {
        for (failure, expected) in [
            ("manual", vec!["manual"]),
            ("stopping", vec!["manual", "stopping"]),
            ("arm", vec!["manual", "stopping", "arm"]),
            ("disable", vec!["manual", "stopping", "arm", "disable"]),
        ] {
            let mut calls = Vec::new();
            assert!(
                prepare(
                    true,
                    |op| {
                        calls.push(op.to_owned());
                        ensure!(op != failure, "injected failure");
                        Ok(())
                    },
                    || "verified"
                )
                .is_err()
            );
            assert_eq!(calls, expected);
        }
    }
    #[test]
    fn external_changes_and_inactive_dns_are_not_removed_or_reenabled() {
        for (state, expected, success) in [
            ("partial", vec!["manual"], false),
            ("unknown", vec!["manual"], false),
            ("inactive", vec!["manual", "stopping"], true),
        ] {
            let mut calls = Vec::new();
            assert_eq!(
                prepare(
                    true,
                    |op| {
                        calls.push(op.to_owned());
                        Ok(())
                    },
                    || state
                )
                .is_ok(),
                success
            );
            assert_eq!(calls, expected);
        }
        let mut calls = Vec::new();
        assert!(
            prepare(
                false,
                |op| {
                    calls.push(op.to_owned());
                    Ok(())
                },
                || "verified"
            )
            .unwrap()
        );
        assert_eq!(calls, ["manual", "stopping", "disable"]);
    }
    #[test]
    fn only_known_owned_dns_can_be_removed() {
        assert!(!dns_owned("inactive").unwrap());
        for s in ["verified", "configured_unverified"] {
            assert!(dns_owned(s).unwrap());
        }
        for s in ["partial", "unknown", "external", ""] {
            assert!(dns_owned(s).is_err());
        }
    }
    #[test]
    fn restart_intent_is_same_build_new_process_and_bounded() {
        let i = RestartIntent {
            version: 1,
            pid: 20,
            expires: 200,
            binary: "build-a".into(),
        };
        assert!(i.valid(21, 100, "build-a"));
        assert!(!i.valid(20, 100, "build-a"));
        assert!(!i.valid(21, 201, "build-a"));
        assert!(!i.valid(21, 50, "build-a"));
        assert!(!i.valid(21, 100, "build-b"));
    }
}
