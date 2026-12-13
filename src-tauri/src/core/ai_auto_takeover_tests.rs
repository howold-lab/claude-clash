use super::*;

#[test]
fn retry_budget_survives_observers_and_requires_an_explicit_reset() {
    let mut owner = State::default();
    owner.reset("waiting");
    let revision = owner.revision;
    for attempt in 1..=3 {
        owner.failed();
        let observer = owner.snapshot.clone();
        assert_eq!(observer.failures, attempt);
        assert_eq!(observer.phase, if attempt == 3 { "stopped" } else { "retrying" });
        assert_eq!(observer.next_retry_at_ms.is_some(), attempt < 3);
        drop(observer);
        assert_eq!(owner.revision, revision);
    }
    owner.reset("waiting");
    assert_ne!(owner.revision, revision);
    assert_eq!(owner.snapshot.failures, 0);
    assert!(owner.snapshot.next_retry_at_ms.is_none());
}

#[test]
fn routing_reload_preserves_the_retry_budget_and_retires_old_results() {
    let mut owner = State::default();
    owner.reset("waiting");
    owner.failed();
    owner.failed();
    let revision = owner.revision;
    owner.before_reload(ReloadCause::Routing, true);
    assert_ne!(owner.revision, revision);
    assert_eq!(owner.snapshot.phase, "waiting");
    assert_eq!(owner.snapshot.waiting_for, Some("configuration"));
    assert!(owner.snapshot.next_retry_at_ms.is_none());
    assert_eq!(owner.snapshot.failures, 2);
    for result in [Ok(()), Err("probe_failed")] {
        assert_eq!(owner.settle(revision, true, result), Settlement::Stop("cancelled"));
        assert_eq!(owner.snapshot.failures, 2);
    }
    assert_eq!(
        owner.settle(owner.revision, true, Err("probe_failed")),
        Settlement::Stop("probe_failed")
    );
    let detail = owner.snapshot.detail;
    owner.before_reload(ReloadCause::Routing, true);
    assert_eq!(owner.snapshot.phase, "stopped");
    assert_eq!(owner.snapshot.failures, 3);
    assert_eq!(owner.snapshot.detail, detail);
    assert!(!owner.accepts(owner.revision));
}

#[test]
fn routing_reload_never_grants_consent_or_revives_manual_cancellation() {
    let mut owner = State::default();
    owner.before_reload(ReloadCause::Routing, false);
    assert_eq!(owner.snapshot.phase, "idle");
    owner.reset("running");
    let revision = owner.revision;
    owner.before_reload(ReloadCause::Routing, true);
    owner.reset("idle");
    owner.before_reload(ReloadCause::Routing, false);
    assert_eq!(owner.snapshot.phase, "idle");
    assert_eq!(owner.settle(revision, true, Ok(())), Settlement::Stop("cancelled"));
    assert!(owner.snapshot.report.is_none());
}

#[test]
fn configuration_reload_revokes_consent_without_claiming_retry_exhaustion() {
    let mut owner = State::default();
    owner.reset("running");
    let revision = owner.revision;
    owner.before_reload(ReloadCause::Configuration, true);
    assert_ne!(owner.revision, revision);
    assert_eq!(owner.snapshot.phase, "revoked");
    assert_eq!(owner.snapshot.failures, 0);
    assert!(!owner.accepts(owner.revision));
    owner.before_reload(ReloadCause::Routing, false);
    assert_eq!(owner.snapshot.phase, "revoked");
}

#[test]
fn cancellation_retires_the_running_revision_and_its_report() {
    let mut owner = State::default();
    owner.reset("running");
    let revision = owner.revision;
    owner.reset("idle");
    assert_ne!(owner.revision, revision);
    assert_eq!(owner.snapshot.phase, "idle");
    assert!(owner.snapshot.report.is_none());
    assert_eq!(
        configure(
            "relay",
            Some("ippure"),
            None,
            super::revision().wrapping_add(1),
            None,
        )
        .err(),
        Some("Automatic takeover request superseded")
    );
}

#[test]
fn persisted_exit_policies_roundtrip_without_credentials() {
    for policy in [
        ExitPolicy::Fixed("203.0.113.7".parse().unwrap()),
        ExitPolicy::IpPureResidential,
    ] {
        let bytes = serde_json::to_vec(&policy).unwrap();
        assert_eq!(serde_json::from_slice::<ExitPolicy>(&bytes).unwrap(), policy);
        assert!(!String::from_utf8(bytes).unwrap().contains("password"));
    }
}

#[test]
fn suspended_polls_and_stale_results_preserve_the_remaining_failure_budget() {
    let power = PowerGate::new();
    let mut owner = State::default();
    owner.reset("waiting");
    let revision = owner.revision;
    let started = power.generation();
    for _ in 0..2 {
        assert_eq!(
            owner.settle(revision, power.current(started), Err("probe_failed")),
            Settlement::Retry("probe_failed")
        );
    }
    power.suspend();
    for _ in 0..5 {
        assert_eq!(
            owner.settle(revision, power.current(started), Err("probe_failed")),
            Settlement::Waiting
        );
        assert_eq!(owner.snapshot.failures, 2);
        assert_eq!(owner.revision, revision);
    }
    let wake = power.suspend();
    assert!(power.resume(wake));
    for result in [Ok(()), Err("probe_failed")] {
        assert_eq!(
            owner.settle(revision, power.current(started), result),
            Settlement::Waiting
        );
        assert_eq!(owner.snapshot.failures, 2);
    }
    assert_eq!(
        owner.settle(revision, power.current(power.generation()), Err("probe_failed")),
        Settlement::Stop("probe_failed")
    );
    assert_eq!(owner.snapshot.failures, 3);
    power.suspend();
    let wake = power.suspend();
    assert!(power.resume(wake));
    for result in [Ok(()), Err("probe_failed")] {
        assert_eq!(
            owner.settle(revision, power.current(power.generation()), result),
            Settlement::Stop("cancelled")
        );
        assert_eq!(owner.snapshot.failures, 3);
        assert_eq!(owner.snapshot.phase, "stopped");
    }
}

#[test]
fn stale_wake_cannot_release_later_sleep_or_revive_cancelled_work() {
    let power = PowerGate::new();
    let mut owner = State::default();
    owner.reset("running");
    let revision = owner.revision;
    power.suspend();
    let old_wake = power.suspend();
    let newer_sleep = power.suspend();
    assert!(!power.resume(old_wake));
    assert_eq!(power.generation(), newer_sleep);
    assert!(!power.current(newer_sleep));
    owner.reset("idle");
    assert_eq!(
        owner.settle(revision, false, Err("probe_failed")),
        Settlement::Stop("cancelled")
    );
    assert_eq!(owner.snapshot.phase, "idle");
    let wake = power.suspend();
    assert!(power.resume(wake));
    assert_eq!(
        owner.settle(revision, power.current(power.generation()), Ok(())),
        Settlement::Stop("cancelled")
    );
    assert_eq!(owner.snapshot.phase, "idle");
    assert!(owner.snapshot.report.is_none());
}
