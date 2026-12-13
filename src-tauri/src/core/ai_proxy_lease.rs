//! Session-owned proxy recovery; privileged writes belong to the installed service.
use super::ai_proxy_native::{self as native, Locked};
use anyhow::{Result, anyhow, ensure};
use clash_verge_service_ipc::{GuardProxyTransaction, GuardProxyUpdate};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, OpenOptions},
    io::Write as _,
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    sync::LazyLock,
};
static LEASE_SESSION: LazyLock<Mutex<bool>> = LazyLock::new(|| Mutex::new(false));
#[derive(Clone, Serialize, Deserialize)]
struct Lease {
    service: String,
    original: Vec<u8>,
    applied: Vec<u8>,
    revision: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
struct Registry {
    #[serde(flatten)]
    current: Lease,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    additional: Vec<Lease>,
}

struct OwnershipProof {
    revision: Vec<u8>,
    services: Vec<String>,
}

struct Observation {
    revision: Vec<u8>,
    snapshots: Vec<Option<Vec<u8>>>,
}

impl Observation {
    fn matches(&self, leases: &[Lease]) -> Vec<Option<bool>> {
        leases
            .iter()
            .zip(&self.snapshots)
            .map(|(lease, snapshot)| snapshot.as_ref().map(|snapshot| native::same(snapshot, &lease.applied)))
            .collect()
    }

    fn states(&self, leases: &[Lease]) -> Vec<&'static str> {
        leases
            .iter()
            .zip(&self.snapshots)
            .map(|(lease, snapshot)| {
                ownership_state(
                    lease,
                    &self.revision,
                    snapshot
                        .as_ref()
                        .map(|snapshot| native::equivalent(snapshot, &lease.applied)),
                )
            })
            .collect()
    }
}
#[derive(Serialize)]
pub struct Status {
    pub state: &'static str,
}
fn path() -> Result<std::path::PathBuf> {
    Ok(crate::utils::dirs::app_home_dir()?.join("guard-proxy-lease.json"))
}
fn read() -> Result<Vec<Lease>> {
    let p = path()?;
    match fs::symlink_metadata(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => return Err(anyhow!("Proxy recovery snapshot unavailable")),
        Ok(m) => ensure!(
            m.is_file() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o777 == 0o600 && m.len() < 1024 * 1024,
            "Unsafe proxy recovery snapshot"
        ),
    }
    use std::io::Read as _;
    let mut bytes = Vec::new();
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(p)?
        .take(1024 * 1024)
        .read_to_end(&mut bytes)?;
    let registry: Registry = serde_json::from_slice(&bytes).map_err(|_| anyhow!("Invalid proxy recovery snapshot"))?;
    let leases: Vec<_> = std::iter::once(registry.current).chain(registry.additional).collect();
    let mut services = std::collections::HashSet::new();
    ensure!(
        leases.iter().all(|lease| services.insert(&lease.service)),
        "Invalid proxy recovery snapshot"
    );
    Ok(leases)
}
fn save(leases: &[Lease]) -> Result<()> {
    let p = path()?;
    let Some((current, additional)) = leases.split_first() else {
        fs::remove_file(p)?;
        return Ok(());
    };
    let registry = Registry {
        current: current.clone(),
        additional: additional.to_vec(),
    };
    let bytes = serde_json::to_vec(&registry)?;
    ensure!(bytes.len() < 1024 * 1024, "Proxy recovery snapshot is too large");
    let temp = p.with_extension(format!("{}.tmp", std::process::id()));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temp)?;
    f.write_all(&bytes)?;
    f.sync_all()?;
    fs::rename(temp, p)?;
    Ok(())
}
fn owns(lease: &Lease, revision: &[u8], applied_matches: bool) -> bool {
    !lease.revision.is_empty() && lease.revision == revision && applied_matches
}
fn ownership_state(lease: &Lease, revision: &[u8], applied_matches: Option<bool>) -> &'static str {
    if owns(lease, revision, applied_matches == Some(true)) {
        "owned"
    } else if !lease.revision.is_empty() && applied_matches == Some(false) {
        "external"
    } else {
        // A timed-out Acquire can still commit after its original snapshot was read back.
        "changed"
    }
}
fn observe_with(p: &Locked, leases: &[Lease], revision: Vec<u8>) -> Result<Observation> {
    let snapshots = leases.iter().map(|lease| p.snapshot(&lease.service).ok()).collect();
    ensure!(revision == p.signature()?, "Network settings changed during read");
    Ok(Observation { revision, snapshots })
}
fn observe(leases: &[Lease]) -> Result<Observation> {
    let p = Locked::read_only();
    observe_with(&p, leases, p.signature()?)
}
fn ownership_proof(leases: &[Lease], revision: &[u8], matches: &[Option<bool>]) -> OwnershipProof {
    OwnershipProof {
        revision: revision.to_vec(),
        services: leases
            .iter()
            .zip(matches)
            .filter(|(lease, matches)| owns(lease, revision, **matches == Some(true)))
            .map(|(lease, _)| lease.service.clone())
            .collect(),
    }
}
fn advance_owned(
    leases: &mut [Lease],
    proof: &OwnershipProof,
    commit_revision: &[u8],
    revision: &[u8],
    matches: &[Option<bool>],
) -> Result<()> {
    ensure!(commit_revision == revision, "Proxy commit revision changed");
    // A global revision advances only the other services proven unchanged across our commit.
    for (lease, matches) in leases.iter_mut().zip(matches) {
        if proof.services.contains(&lease.service) && owns(lease, &proof.revision, *matches == Some(true)) {
            lease.revision = revision.to_vec();
        }
    }
    Ok(())
}
fn select_lease(leases: &mut Vec<Lease>, lease: Lease) {
    leases.retain(|previous| previous.service != lease.service);
    leases.insert(0, lease);
}
fn rollback_not_dispatched(
    error: anyhow::Error,
    acquired: &mut bool,
    previously_acquired: bool,
    previous_leases: &[Lease],
    persist: impl FnOnce(&[Lease]) -> Result<()>,
) -> anyhow::Error {
    match persist(previous_leases) {
        Ok(()) => {
            *acquired = previously_acquired;
            error
        }
        Err(cleanup) => {
            let message = format!("{error}; proxy recovery snapshot rollback failed: {cleanup}");
            error.context(message)
        }
    }
}
// true: already owned; false: explicit ON may snapshot the changed current settings.
fn existing_takeover(lease: &Lease, service: &str, revision: &[u8], applied_matches: bool) -> Result<bool> {
    ensure!(
        lease.service == service,
        "Network service changed; ownership unconfirmed"
    );
    ensure!(!lease.revision.is_empty(), "Prior proxy transaction unconfirmed");
    if owns(lease, revision, applied_matches) {
        return Ok(true);
    }
    ensure!(!applied_matches, "Proxy revision changed; ownership unconfirmed");
    Ok(false)
}
fn reacquire_original(lease: &Lease, revision: &[u8], current: &[u8], port: u16) -> Result<Option<Vec<u8>>> {
    if lease.revision.is_empty() || owns(lease, revision, native::same(current, &lease.applied)) {
        return Ok(None);
    }
    native::reacquire_original(&lease.original, &lease.applied, current, port)
}
pub fn status() -> Result<Status> {
    let _lock = LEASE_SESSION.lock();
    status_locked()
}
fn status_locked() -> Result<Status> {
    let leases = read()?;
    if leases.is_empty() {
        return Ok(Status { state: "inactive" });
    }
    let p = Locked::read_only();
    let revision = p.signature()?;
    let service = native::active_service()?;
    let current = p.snapshot(&service)?;
    let observation = observe_with(&p, &leases, revision)?;
    let matches = observation.matches(&leases);
    let owned = leases
        .iter()
        .zip(&matches)
        .any(|(lease, matches)| lease.service == service && owns(lease, &observation.revision, *matches == Some(true)));
    if owned {
        return Ok(Status { state: "owned" });
    }
    if observation.states(&leases).into_iter().any(|state| state != "external") {
        return Ok(Status { state: "changed" });
    }
    let port = super::ai_residential::verified_mixed_port().ok();
    let mut external = !native::uses_guard_or_unknown(&current, port)?;
    for snapshot in &observation.snapshots {
        external &= match snapshot {
            Some(snapshot) => !native::uses_guard_or_unknown(snapshot, port)?,
            None => false,
        };
    }
    Ok(Status {
        state: if external { "external" } else { "changed" },
    })
}
static PORT_UPDATE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub(crate) struct PortUpdate;
impl Drop for PortUpdate {
    fn drop(&mut self) {
        PORT_UPDATE.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}
pub(crate) fn begin_port_update() -> Result<PortUpdate> {
    let _lock = LEASE_SESSION.lock();
    ensure!(
        !PORT_UPDATE.load(std::sync::atomic::Ordering::SeqCst),
        "configuration update is already running"
    );
    ensure!(
        port_update_allowed(status_locked()?.state),
        "修改端口前请先关闭本应用的系统代理；所有权不明时不修改"
    );
    PORT_UPDATE.store(true, std::sync::atomic::Ordering::SeqCst);
    Ok(PortUpdate)
}
fn port_update_allowed(state: &str) -> bool {
    matches!(state, "inactive" | "external")
}
pub(crate) fn preflight() -> Result<()> {
    let identity = super::ai_residential::managed_core_identity()
        .ok_or_else(|| anyhow!("Managed core identity is unavailable"))?;
    let pid = Some(identity.0);
    let port = super::ai_residential::verified_mixed_port()?;
    for udp in [false, true] {
        ensure!(
            super::ai_evidence::listener_transport_state(pid, Some(super::ai_dns::CORE_PORT), udp) == "listening",
            "Guard internal DNS TCP/UDP is not ready"
        );
    }
    ensure!(super::ai_dns::is_running(), "Guard DNS protection is unconfirmed");
    ensure!(
        super::ai_residential::managed_core_identity() == Some(identity)
            && super::ai_residential::verified_mixed_port()? == port,
        "Guard changed during preflight"
    );
    Ok(())
}
fn finish_commit(verified: Result<()>, applied: bool) -> Result<()> {
    match verified {
        Err(error) if applied => Err(anyhow!(
            "Takeover not confirmed; no automatic proxy fallback; inspect protection state: {error}"
        )),
        other => other,
    }
}

#[allow(
    clippy::significant_drop_tightening,
    reason = "Keep lease ownership serialized through transaction readback"
)]
pub fn enable() -> Result<Status> {
    let identity =
        super::ai_residential::managed_core_identity().ok_or_else(|| anyhow!("TS clash core is not running"))?;
    let port = super::ai_residential::verified_mixed_port()?;
    enable_checked(&mut || {
        ensure!(
            super::ai_residential::managed_core_identity() == Some(identity)
                && super::ai_residential::verified_mixed_port()? == port,
            "TS clash proxy listener changed"
        );
        Ok(())
    })
}
pub fn enable_residential(generation: u64, receipt: &str) -> Result<Status> {
    super::ai_residential::with_proxy_ready_bound(Some((generation, receipt)), enable_checked)
}

#[allow(
    clippy::significant_drop_tightening,
    reason = "Serialize ownership through commit and rollback"
)]
fn enable_checked(check: &mut dyn FnMut() -> Result<()>) -> Result<Status> {
    let mut acquired = LEASE_SESSION.lock();
    ensure!(
        !PORT_UPDATE.load(std::sync::atomic::Ordering::SeqCst),
        "configuration update is already running"
    );
    let mut leases = read()?;
    let port = super::ai_residential::verified_mixed_port()?;
    check()?;
    let p = Locked::read_only();
    let service = native::active_service()?;
    let revision = p.signature()?;
    let current = p.snapshot(&service)?;
    let mut original = current.clone();
    let before = observe_with(&p, &leases, revision.clone())?;
    let proof = ownership_proof(&leases, &before.revision, &before.matches(&leases));
    check()?;
    if let Some(index) = leases.iter().position(|lease| lease.service == service) {
        let applied_matches = native::same(&current, &leases[index].applied);
        if let Some(retained) = reacquire_original(&leases[index], &revision, &current, port)? {
            original = retained;
        } else {
            if existing_takeover(&leases[index], &service, &revision, applied_matches)? {
                if index != 0 {
                    let lease = leases.remove(index);
                    leases.insert(0, lease);
                    save(&leases)?;
                }
                *acquired = true;
                return Ok(Status { state: "owned" });
            }
            ensure!(
                !native::uses_guard_or_unknown(&current, Some(port))?,
                "Existing proxy ownership is unconfirmed"
            );
        }
    }
    // The service compares this preimage again while holding the preferences write lock.
    let mut entropy = [0u8; 32];
    getrandom::fill(&mut entropy).map_err(|_| anyhow!("Ownership token unavailable"))?;
    let token: String = entropy.iter().map(|b| format!("{b:02x}")).collect();
    let applied = native::target(&current, &token, port)?;
    let lease = Lease {
        service,
        original,
        applied,
        revision: Vec::new(),
    };
    check()?;
    ensure!(
        super::ai_residential::verified_mixed_port()? == port,
        "Guard entry changed"
    );
    let transaction = GuardProxyTransaction {
        service: lease.service.clone(),
        revision,
        expected: current,
        update: GuardProxyUpdate::Acquire { port, token },
    };
    let previous_leases = leases.clone();
    let previously_acquired = *acquired;
    select_lease(&mut leases, lease);
    save(&leases)?;
    *acquired = true;
    let write_result = match tauri::async_runtime::block_on(super::service::commit_guard_proxy_by_service(&transaction))
    {
        Err(error) if error.is::<super::service::GuardProxyNotDispatched>() => {
            return Err(rollback_not_dispatched(
                error,
                &mut acquired,
                previously_acquired,
                &previous_leases,
                save,
            ));
        }
        result => result,
    };
    let after = observe(&leases)?;
    let matches = after.matches(&leases);
    let applied_matches = matches[0] == Some(true);
    let verified = write_result.and_then(|commit| {
        ensure!(commit.revision == after.revision, "Proxy commit revision changed");
        ensure!(applied_matches, "Proxy write readback failed; no success claimed");
        advance_owned(&mut leases, &proof, &commit.revision, &after.revision, &matches)?;
        leases[0].revision = after.revision;
        save(&leases)?;
        ensure!(
            super::ai_residential::verified_mixed_port()? == port,
            "Guard entry changed"
        );
        check()
    });
    // A failed residential capability must not route AI traffic back to an ordinary proxy.
    // Keep the recovery lease; only an explicit OFF may restore the original settings.
    finish_commit(verified, applied_matches)?;
    Ok(Status { state: "owned" })
}
#[allow(
    clippy::significant_drop_tightening,
    reason = "Keep lease ownership serialized through service commit and readback"
)]
pub fn restore(explicit: bool) -> Result<Status> {
    let mut acquired = LEASE_SESSION.lock();
    let mut leases = read()?;
    if leases.is_empty() {
        return Ok(Status { state: "inactive" });
    }
    let mut restored = false;
    loop {
        let before = observe(&leases)?;
        let matches = before.matches(&leases);
        let states = before.states(&leases);
        let previous_len = leases.len();
        for index in (0..leases.len()).rev() {
            if states[index] == "external" {
                // Releasing stale bookkeeping never changes an external owner's settings.
                leases.remove(index);
            }
        }
        if leases.len() != previous_len {
            save(&leases)?;
            if !leases.is_empty() {
                continue;
            }
        }
        if leases.is_empty() {
            *acquired = false;
            return Ok(Status {
                state: if restored { "restored" } else { "changed_untouched" },
            });
        }
        // A restarted process needs an explicit action before using prior ownership.
        if !*acquired && !explicit {
            return Ok(Status {
                state: "recovery_pending",
            });
        }
        let Some(index) = leases
            .iter()
            .zip(&matches)
            .position(|(lease, matches)| owns(lease, &before.revision, *matches == Some(true)))
        else {
            return Ok(Status {
                state: "recovery_pending",
            });
        };
        let proof = ownership_proof(&leases, &before.revision, &matches);
        let lease = &leases[index];
        let original = native::recovery_snapshot(&lease.original, &lease.applied)?;
        let commit =
            tauri::async_runtime::block_on(super::service::commit_guard_proxy_by_service(&GuardProxyTransaction {
                service: lease.service.clone(),
                revision: before.revision,
                expected: lease.applied.clone(),
                update: GuardProxyUpdate::Restore {
                    original: original.clone(),
                },
            }))?;
        let after = observe(&leases)?;
        ensure!(
            commit.revision == after.revision
                && after.snapshots[index]
                    .as_ref()
                    .is_some_and(|snapshot| native::same(snapshot, &original)),
            "Proxy restoration unconfirmed; recovery snapshot retained"
        );
        let matches = after.matches(&leases);
        advance_owned(&mut leases, &proof, &commit.revision, &after.revision, &matches)?;
        leases.remove(index);
        save(&leases)?;
        restored = true;
        if leases.is_empty() {
            *acquired = false;
            return Ok(Status { state: "restored" });
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn equivalent_change_requires_a_new_acknowledgement_without_discarding_recovery() -> Result<()> {
        let original = br#"<plist version="1.0"><dict/></plist>"#.to_vec();
        let rewritten =
            br#"<plist version="1.0"><dict><key>ExceptionsList</key><array><string></string></array></dict></plist>"#;
        let mut lease = Lease {
            service: "fixture".into(),
            original: original.clone(),
            applied: native::target(&original, &"ab".repeat(32), 7890)?,
            revision: vec![1, 2],
        };
        assert!(reacquire_original(&lease, &[1, 2], &lease.applied, 7890)?.is_none());
        assert!(reacquire_original(&lease, &[1, 3], &lease.applied, 7890)?.is_some());
        let current = native::target(rewritten, &"ab".repeat(32), 7890)?;
        let observed = Observation {
            revision: vec![1, 3],
            snapshots: vec![Some(current.clone())],
        };
        assert_eq!(observed.matches(std::slice::from_ref(&lease)), [Some(false)]);
        assert_eq!(observed.states(std::slice::from_ref(&lease)), ["changed"]);
        assert!(reacquire_original(&lease, &[1, 3], &current, 7890)?.is_some());
        lease.revision.clear();
        assert!(reacquire_original(&lease, &[1, 3], &current, 7890)?.is_none());
        assert_eq!(observed.states(std::slice::from_ref(&lease)), ["changed"]);
        Ok(())
    }

    fn lease() -> Lease {
        Lease {
            service: "fixture".into(),
            original: vec![],
            applied: vec![],
            revision: vec![1, 2],
        }
    }
    #[test]
    fn registry_preserves_legacy_fields_and_each_services_original() {
        let current = lease();
        let legacy = serde_json::to_vec(&current).unwrap();
        let mut registry: Registry = serde_json::from_slice(&legacy).unwrap();
        assert!(registry.additional.is_empty());
        let mut other = lease();
        other.service = "other".into();
        other.original = vec![8, 9];
        registry.additional.push(other);
        let bytes = serde_json::to_vec(&registry).unwrap();
        let legacy_reader: Lease = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(legacy_reader.service, current.service);
        assert_eq!(legacy_reader.original, current.original);
        let decoded: Registry = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(decoded.additional[0].service, "other");
        assert_eq!(decoded.additional[0].original, vec![8, 9]);
    }
    #[test]
    fn two_services_keep_their_originals_across_acquisition_and_restoration_revisions() {
        let mut old = lease();
        old.original = vec![10];
        let mut leases = vec![old];
        let proof = ownership_proof(&leases, &[1, 2], &[Some(true)]);
        let new = Lease {
            service: "new-primary".into(),
            original: vec![20],
            applied: vec![21],
            revision: Vec::new(),
        };
        select_lease(&mut leases, new);
        advance_owned(&mut leases, &proof, &[1, 3], &[1, 3], &[Some(true), Some(true)]).unwrap();
        assert!(leases[0].revision.is_empty());
        assert!(owns(&leases[1], &[1, 3], true));
        assert_eq!(leases[0].original, vec![20]);
        assert_eq!(leases[1].original, vec![10]);
        leases[0].revision = vec![1, 3];
        assert!(existing_takeover(&leases[1], "fixture", &[1, 3], true).unwrap());
        let proof = ownership_proof(&leases, &[1, 3], &[Some(true), Some(true)]);
        advance_owned(&mut leases, &proof, &[1, 4], &[1, 4], &[Some(false), Some(true)]).unwrap();
        leases.remove(0);
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].original, vec![10]);
        assert!(owns(&leases[0], &[1, 4], true));
        assert!(!owns(&leases[0], &[1, 3], true));
    }
    #[test]
    fn only_acknowledged_unchanged_owned_services_advance_global_revision() {
        for (prior_revision, before, after, acknowledgement) in [
            (vec![1, 2], Some(true), Some(true), vec![1, 3]),
            (vec![1, 1], Some(true), Some(true), vec![1, 3]),
            (Vec::new(), Some(true), Some(true), vec![1, 3]),
            (vec![1, 2], Some(false), Some(true), vec![1, 3]),
            (vec![1, 2], None, Some(true), vec![1, 3]),
            (vec![1, 2], Some(true), Some(false), vec![1, 3]),
            (vec![1, 2], Some(true), None, vec![1, 3]),
            (vec![1, 2], Some(true), Some(true), vec![1, 4]),
        ] {
            let mut leases = vec![lease()];
            leases[0].revision = prior_revision.clone();
            let proof = ownership_proof(&leases, &[1, 2], &[before]);
            let result = advance_owned(&mut leases, &proof, &acknowledgement, &[1, 3], &[after]);
            assert_eq!(result.is_ok(), acknowledgement == [1, 3]);
            let confirmed =
                prior_revision == [1, 2] && before == Some(true) && after == Some(true) && acknowledgement == [1, 3];
            assert_eq!(leases[0].revision, if confirmed { vec![1, 3] } else { prior_revision });
        }
    }
    #[test]
    fn timed_out_acquisition_stays_pending_before_and_after_late_application() {
        let mut pending = lease();
        pending.revision.clear();
        for applied_matches in [Some(false), Some(true), None] {
            let state = ownership_state(&pending, &[1, 2], applied_matches);
            assert_eq!(state, "changed");
            assert!(!port_update_allowed(state));
        }
        assert_eq!(ownership_state(&lease(), &[1, 3], Some(false)), "external");
    }
    #[tokio::test(start_paused = true)]
    async fn only_preflight_failures_allow_staged_lease_rollback() {
        for preflight_failure in [true, false] {
            for timeout in [true, false] {
                let commit_called = std::cell::Cell::new(false);
                let error = super::super::service::dispatch_guard_proxy(
                    async {
                        if preflight_failure {
                            if timeout {
                                std::future::pending::<()>().await;
                            }
                            anyhow::bail!("protocol unavailable");
                        }
                        Ok(())
                    },
                    |()| {
                        commit_called.set(true);
                        async {
                            if timeout {
                                std::future::pending::<()>().await;
                            }
                            anyhow::bail!("commit unavailable")
                        }
                    },
                )
                .await
                .unwrap_err();
                assert_eq!(commit_called.get(), !preflight_failure);
                assert_eq!(
                    error.is::<super::super::service::GuardProxyNotDispatched>(),
                    preflight_failure
                );
                assert_eq!(
                    error.to_string(),
                    if timeout {
                        "Background service proxy transaction timed out"
                    } else if preflight_failure {
                        "protocol unavailable"
                    } else {
                        "commit unavailable"
                    }
                );
            }
        }
    }
    #[test]
    fn preflight_rollback_restores_prior_registry_and_session_only_after_persistence() {
        let mut pending = lease();
        pending.service = "new-primary".into();
        pending.revision.clear();
        for (previous_leases, previously_acquired) in
            [(Vec::new(), false), (vec![lease()], false), (vec![lease()], true)]
        {
            for cleanup_failure in [false, true] {
                let mut stored = previous_leases.clone();
                select_lease(&mut stored, pending.clone());
                let pending_bytes = serde_json::to_vec(&stored).unwrap();
                let mut acquired = true;
                let error = rollback_not_dispatched(
                    anyhow!("protocol unavailable"),
                    &mut acquired,
                    previously_acquired,
                    &previous_leases,
                    |previous| {
                        if cleanup_failure {
                            anyhow::bail!("snapshot unavailable");
                        }
                        stored = previous.to_vec();
                        Ok(())
                    },
                );
                assert_eq!(acquired, cleanup_failure || previously_acquired);
                assert_eq!(
                    serde_json::to_vec(&stored).unwrap(),
                    if cleanup_failure {
                        pending_bytes
                    } else {
                        serde_json::to_vec(&previous_leases).unwrap()
                    }
                );
                assert!(error.to_string().contains("protocol unavailable"));
                assert_eq!(error.to_string().contains("snapshot unavailable"), cleanup_failure);
                assert!(error.chain().any(|source| source.to_string() == "protocol unavailable"));
            }
        }
    }
    #[test]
    fn failed_postcommit_proof_never_reports_success_or_ordinary_proxy_fallback() {
        for failure in [
            "epoch changed",
            "DNS changed",
            "socket changed",
            "policy changed",
            "write refused",
        ] {
            let message = finish_commit(Err(anyhow!(failure)), true).unwrap_err().to_string();
            assert!(message.contains("no automatic proxy fallback"));
            assert!(!message.contains("previous proxy restored"));
        }
    }
    #[test]
    fn uncommitted_failure_and_verified_commit_preserve_their_outcomes() {
        assert_eq!(
            finish_commit(Err(anyhow!("write refused")), false)
                .unwrap_err()
                .to_string(),
            "write refused"
        );
        assert!(finish_commit(Ok(()), true).is_ok());
    }
    #[test]
    fn explicit_on_rebases_only_proven_external_change() {
        let l = lease();
        assert!(existing_takeover(&l, "fixture", &[1, 2], true).unwrap());
        assert!(!existing_takeover(&l, "fixture", &[1, 3], false).unwrap());
        assert!(existing_takeover(&l, "fixture", &[1, 3], true).is_err());
        assert!(existing_takeover(&l, "different-service", &[1, 3], false).is_err());
        let mut uncertain = lease();
        uncertain.revision.clear();
        assert!(existing_takeover(&uncertain, "fixture", &[1, 3], false).is_err());
    }
    #[test]
    fn only_exact_revision_and_snapshot_authorize_restore() {
        let l = lease();
        assert!(owns(&l, &[1, 2], true));
        assert!(!owns(&l, &[1, 3], true));
        assert!(!owns(&l, &[1, 2], false));
    }
    #[test]
    fn uncertain_commit_never_authorizes_restore() {
        let mut l = lease();
        l.revision.clear();
        assert!(!owns(&l, &[], true));
    }
}

/// A deferred recovery is not a successful shutdown cleanup.
pub(crate) fn restore_for_exit() -> Result<()> {
    let result = restore(false)?;
    ensure!(
        restored_or_external(result.state),
        "System proxy recovery needs explicit recovery; exit cancelled"
    );
    *LEASE_SESSION.lock() = false;
    Ok(())
}
fn restored_or_external(state: &str) -> bool {
    matches!(state, "inactive" | "restored" | "changed_untouched")
}
#[cfg(test)]
mod exit_result_tests {
    #[test]
    fn pending_recovery_never_counts_as_restored() {
        for state in ["inactive", "restored", "changed_untouched"] {
            assert!(super::restored_or_external(state));
        }
        for state in ["recovery_pending", "owned", "unknown", "error"] {
            assert!(!super::restored_or_external(state));
        }
    }
}

#[cfg(test)]
mod port_change_tests {
    use super::*;
    #[test]
    fn owned_or_uncertain_proxy_cannot_be_orphaned_by_port_save() {
        for state in ["owned", "changed", "recovery_pending", "unknown"] {
            assert!(!port_update_allowed(state));
        }
        for state in ["inactive", "external"] {
            assert!(port_update_allowed(state));
        }
    }
}
