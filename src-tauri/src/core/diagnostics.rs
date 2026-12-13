use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, SyncSender},
    },
    time::{Duration, Instant},
};

#[path = "diagnostics_connectivity.rs"]
mod connectivity;
#[path = "diagnostics_core.rs"]
mod core_log;
#[path = "diagnostics_mcp.rs"]
pub(crate) mod mcp;
#[path = "diagnostics_store.rs"]
mod store;

const MEMORY_LIMIT: usize = 512;
pub(crate) const EVENT_LIMIT: usize = 200;
pub(crate) const MAX_REPORT_BYTES: usize = 512 * 1024;

// Only fixed labels enter the journal. In particular, an error's Display output
// and the residential report's receipt, addresses and response bodies never do.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub(crate) struct Code(String);
impl Code {
    pub fn new(value: &str) -> Self {
        let value = if LABELS.contains(&value) {
            value
        } else {
            super::ai_attempt::safe_code(value)
        };
        Self(value.into())
    }
}
impl From<Code> for String {
    fn from(code: Code) -> Self {
        code.0
    }
}
impl TryFrom<String> for Code {
    type Error = &'static str;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        LABELS
            .contains(&value.as_str())
            .then_some(Self(value))
            .ok_or("unknown diagnostic label")
    }
}
const LABELS: &[&str] = &[
    "ok",
    "pending",
    "healthy",
    "unclassified_failure",
    "started",
    "completed",
    "failed",
    "cancelled",
    "idle",
    "waiting",
    "running",
    "retrying",
    "stopped",
    "revoked",
    "configured",
    "manual_retry",
    "consent_revoked",
    "load",
    "probe",
    "verify",
    "enable",
    "takeover",
    "automatic_takeover",
    "renewal",
    "controller",
    "block",
    "gstatic",
    "ipify",
    "ippure",
    "claude",
    "chatgpt",
    "domestic",
    "unknown",
    "Blocked",
    "Testing",
    "Ready",
    "Tripped",
    "Unconfirmed",
    "Service",
    "Sidecar",
    "NotRunning",
    "application_started",
    "quit_requested",
    "quit_cancelled",
    "application_exited",
    "cleanup_started",
    "cleanup_completed",
    "cleanup_failed",
    "restart_requested",
    "session_ending",
    "sleep",
    "wake",
    "block_requested",
    "configuration_reload",
    "core_started",
    "core_stopped",
    "core_start_failed",
    "service_core_stopped",
    "core_unreachable",
    "service_attestation_failed",
    "service_attestation_unconfirmed",
    "service_attestation_timeout",
    "socket_peer_mismatch",
    "socket_access_failed",
    "core_identity_changed",
    "group_write_failed",
    "group_readback_failed",
    "connection_read_failed",
    "connection_close_failed",
    "ordinary_selection_unconfirmed",
    "exit_evidence_invalid",
    "selection_mismatch",
    "selection_changed",
    "selection_unconfirmed",
    "policy_changed",
    "policy_unconfirmed",
    "probe_failed",
    "verification_restore_failed",
    "verification_block_failed",
    "verification_policy_failed",
    "verification_listener_failed",
    "saved_version_changed",
    "load_unconfirmed",
    "block_unconfirmed",
    "echo_or_identity_failed",
    "identity_changed",
    "policy_rejected",
    "ippure_http_or_transport_failed",
    "ippure_route_unconfirmed",
    "ippure_response_invalid",
    "ippure_ip_missing",
    "exit_ip_mismatch",
    "ippure_not_residential",
    "ippure_classification_missing",
    "worker_aborted",
    "invalid_node",
    "invalid_plan",
    "no_runtime",
    "storage_unavailable",
    "transaction_failed",
    "worker_failed",
    "enable_probe_failed",
    "exit_evidence_missing",
    "dns_unconfirmed",
    "socket_validation",
    "request_setup",
    "core_http_error",
    "transport_error",
    "timeout",
    "invalid_response",
    "listener_unconfirmed",
    "cancelled_or_controller",
    "client_setup",
    "cancelled_or_dns",
    "http_error",
    "response_invalid",
    "route_unconfirmed",
    "proxy_takeover_unconfirmed",
    "proxy_service_required",
    "proxy_service_update_required",
    "proxy_service_timeout",
    "proxy_network_changed",
    "proxy_settings_changed",
    "proxy_ownership_unconfirmed",
    "proxy_recovery_unconfirmed",
    "renewal_failed",
    "monitor_connected",
    "monitor_unavailable",
    "tcp_timeout",
    "connection_refused",
    "network_unreachable",
    "permission_denied",
    "dns_failure",
    "tls_failure",
    "authentication_failed",
    "dial_failed",
    "remote_listener_rejected",
    "protected",
    "private_network",
    "ordinary",
    "direct",
    "proxy",
    "unconfirmed",
    "controller_timeout",
    "controller_transport",
    "zero_delay",
    "request_timeout",
    "proxy_authentication",
    "tls_certificate",
    "dns_resolution",
    "connection_reset",
    "proxy_tunnel",
    "tls_handshake",
    "connect_failed",
    "transport_failed",
    "response_too_large",
    "response_read",
    "controller_validation",
    "echo_unverified",
    "validate",
    "apply",
    "policy",
    "verify_prepare",
    "verify_echo",
    "verify_claude",
    "verify_chatgpt",
    "verify_restore",
    "verify_cleanup",
    "/configs",
    "/proxies",
    "/proxies/{group}",
    "/rules",
    "/version",
    "/connections",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Event {
    schema_version: u8,
    app_version: String,
    build_revision: Option<String>,
    session: String,
    sequence: u64,
    at_ms: u64,
    uptime_ms: u64,
    pid: u32,
    #[serde(flatten)]
    detail: Detail,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(crate) enum Detail {
    Lifecycle {
        code: Code,
        previous_shutdown_confirmed: Option<bool>,
    },
    Protection {
        state: Code,
        generation: u64,
        epoch: u64,
        exit_verified: bool,
        reason: Code,
    },
    Attempt {
        id: u64,
        stage: Code,
        outcome: Code,
        reason: Code,
        duration_ms: Option<u64>,
    },
    Probe {
        pending_attempt_id: Option<u64>,
        target: Code,
        reason: Code,
        http_status: Option<u16>,
        route_confirmed: Option<bool>,
        residential: Option<bool>,
        timeout_ms: Option<u32>,
        elapsed_ms: Option<u64>,
    },
    Automatic {
        revision: u64,
        phase: Code,
        failures: u8,
        reason: Code,
        next_retry_ms: Option<u64>,
    },
    Core {
        mode: Code,
        reason: Code,
    },
    Watchdog {
        reason: Code,
        epoch: u64,
    },
    Controller {
        endpoint: Code,
        reason: Code,
        http_status: Option<u16>,
        elapsed_ms: u64,
        recovered: bool,
    },
    CoreWarning {
        scope: Code,
        route: Code,
        reason: Code,
        #[serde(default = "single_occurrence")]
        occurrences: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        last_seen_at_ms: Option<u64>,
    },
}

const fn single_occurrence() -> u64 {
    1
}

pub(super) fn merge_warning(previous: &mut Event, event: &Event) -> bool {
    if previous.session == event.session
        && let (
            Detail::CoreWarning {
                scope: previous_scope,
                route: previous_route,
                reason: previous_reason,
                occurrences: previous_count,
                last_seen_at_ms: previous_last,
            },
            Detail::CoreWarning {
                scope,
                route,
                reason,
                occurrences,
                last_seen_at_ms,
            },
        ) = (&mut previous.detail, &event.detail)
        && previous_scope == scope
        && previous_route == route
        && previous_reason == reason
        && previous.sequence.saturating_add(*previous_count) == event.sequence
    {
        *previous_count = previous_count.saturating_add(*occurrences);
        *previous_last = Some(last_seen_at_ms.unwrap_or(event.at_ms));
        return true;
    }
    false
}
pub(super) fn push_history(events: &mut VecDeque<Event>, event: Event) {
    if events
        .back_mut()
        .is_some_and(|previous| merge_warning(previous, &event))
    {
        return;
    }
    if events.len() >= MEMORY_LIMIT {
        events.pop_front();
    }
    events.push_back(event);
}

enum Write {
    Event(Event),
    Flush(SyncSender<()>),
    Tick,
}
struct Memory {
    next: u64,
    events: VecDeque<Event>,
    last_protection: Option<Detail>,
    sender: SyncSender<Write>,
}
struct Recorder {
    session: String,
    build_revision: Option<String>,
    started: Instant,
    memory: parking_lot::Mutex<Memory>,
    dropped: AtomicU64,
    write_errors: AtomicU64,
    disk_writable: AtomicBool,
    last_persisted_at_ms: AtomicU64,
    malformed_records: u64,
    history_readable: bool,
}
static RECORDER: OnceLock<Arc<Recorder>> = OnceLock::new();

pub(crate) fn build_revision() -> Option<String> {
    use std::io::Read as _;
    let path = std::env::current_exe()
        .ok()?
        .parent()?
        .parent()?
        .join("Resources/guard-build-revision.txt");
    let mut bytes = Vec::new();
    std::fs::File::open(path).ok()?.take(129).read_to_end(&mut bytes).ok()?;
    let revision = std::str::from_utf8(&bytes).ok()?.trim();
    (!revision.is_empty()
        && revision.len() <= 128
        && revision
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')))
    .then(|| revision.to_owned())
}

pub fn init() {
    let directory = store::directory();
    let history = directory.as_ref().ok().map(|path| store::read(path));
    let previous_shutdown_confirmed =
        history.as_ref().and_then(|history| {
            let session = &history.events.back()?.session;
            Some(history.events.iter().rev().take_while(|event| &event.session == session).any(|event| {
            matches!(&event.detail, Detail::Lifecycle { code, .. } if code.0 == "application_exited")
        }))
        });
    let (sender, receiver) = mpsc::sync_channel(256);
    let recorder = Arc::new(Recorder {
        session: nanoid::nanoid!(16),
        build_revision: build_revision(),
        started: Instant::now(),
        memory: parking_lot::Mutex::new(Memory {
            next: 0,
            events: history.as_ref().map(|h| h.events.clone()).unwrap_or_default(),
            last_protection: None,
            sender,
        }),
        dropped: AtomicU64::new(0),
        write_errors: AtomicU64::new(0),
        disk_writable: AtomicBool::new(false),
        last_persisted_at_ms: AtomicU64::new(0),
        malformed_records: history.as_ref().map_or(0, |h| h.malformed),
        history_readable: history.as_ref().is_some_and(|h| h.readable),
    });
    if RECORDER.set(Arc::clone(&recorder)).is_err() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("disconnect-diagnostics".into())
        .spawn(move || {
            let directory = directory.ok();
            let mut writer = None;
            let mut retry_at = Instant::now();
            loop {
                let message = match receiver.recv_timeout(Duration::from_secs(1)) {
                    Ok(message) => message,
                    Err(mpsc::RecvTimeoutError::Timeout) => Write::Tick,
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        if let Some(writer) = writer.as_mut() {
                            let _ = store::Writer::flush(writer);
                        }
                        break;
                    }
                };
                if writer.is_none() && Instant::now() >= retry_at {
                    writer = directory.as_ref().and_then(|path| store::Writer::open(path).ok());
                    retry_at = Instant::now() + Duration::from_secs(5);
                }
                match message {
                    Write::Event(event) => {
                        if writer.as_mut().is_some_and(|writer| writer.append(&event).is_ok()) {
                            recorder.disk_writable.store(true, Ordering::Relaxed);
                            recorder.last_persisted_at_ms.store(
                                writer.as_ref().map_or(0, store::Writer::last_persisted_at_ms),
                                Ordering::Relaxed,
                            );
                        } else {
                            recorder.disk_writable.store(false, Ordering::Relaxed);
                            recorder.write_errors.fetch_add(1, Ordering::Relaxed);
                            writer = None;
                        }
                    }
                    Write::Flush(sender) => {
                        if writer.as_mut().is_some_and(|writer| writer.flush().is_ok()) {
                            recorder.last_persisted_at_ms.store(
                                writer.as_ref().map_or(0, store::Writer::last_persisted_at_ms),
                                Ordering::Relaxed,
                            );
                            let _ = sender.try_send(());
                        } else {
                            recorder.disk_writable.store(false, Ordering::Relaxed);
                            recorder.write_errors.fetch_add(1, Ordering::Relaxed);
                            writer = None;
                        }
                    }
                    Write::Tick => {
                        if let Some(current) = writer.as_mut() {
                            if current.flush_pending().is_ok() {
                                recorder
                                    .last_persisted_at_ms
                                    .store(current.last_persisted_at_ms(), Ordering::Relaxed);
                            } else {
                                recorder.disk_writable.store(false, Ordering::Relaxed);
                                recorder.write_errors.fetch_add(1, Ordering::Relaxed);
                                writer = None;
                            }
                        }
                    }
                }
            }
        });
    record(Detail::Lifecycle {
        code: Code::new("application_started"),
        previous_shutdown_confirmed,
    });
}

pub fn record(detail: Detail) {
    let Some(recorder) = RECORDER.get() else { return };
    let mut memory = recorder.memory.lock();
    if let Detail::Protection {
        state,
        generation,
        epoch,
        exit_verified,
        reason,
    } = &detail
    {
        if let Some(Detail::Protection {
            state: previous,
            generation: previous_generation,
            epoch: previous_epoch,
            exit_verified: previous_verified,
            reason: previous_reason,
        }) = &memory.last_protection
            && state == previous
            && epoch == previous_epoch
            && exit_verified == previous_verified
            && reason == previous_reason
            && (state.0 != "Ready" || generation == previous_generation)
        {
            return;
        }
        memory.last_protection = Some(detail.clone());
    }
    memory.next = memory.next.saturating_add(1);
    let event = Event {
        schema_version: 1,
        app_version: env!("CARGO_PKG_VERSION").into(),
        build_revision: recorder.build_revision.clone(),
        session: recorder.session.clone(),
        sequence: memory.next,
        at_ms: super::ai_evidence::now_ms(),
        uptime_ms: u64::try_from(recorder.started.elapsed().as_millis()).unwrap_or(u64::MAX),
        pid: std::process::id(),
        detail,
    };
    push_history(&mut memory.events, event.clone());
    // Safety paths never wait for disk or a full diagnostics queue.
    let queued = memory.sender.try_send(Write::Event(event));
    drop(memory);
    if queued.is_err() {
        recorder.dropped.fetch_add(1, Ordering::Relaxed);
    }
}
pub fn lifecycle(code: &str) {
    record(Detail::Lifecycle {
        code: Code::new(code),
        previous_shutdown_confirmed: None,
    });
}
pub fn watchdog(reason: &str) {
    record(Detail::Watchdog {
        reason: Code::new(reason),
        epoch: super::ai_residential::operation_epoch(),
    });
}
pub fn automatic(revision: u64, phase: &str, failures: u8, reason: &str) {
    record(Detail::Automatic {
        revision,
        phase: Code::new(phase),
        failures,
        reason: Code::new(reason),
        next_retry_ms: (phase == "retrying").then_some(30_000),
    });
}
pub fn flush() {
    if let Some(recorder) = RECORDER.get() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let queued = recorder.memory.lock().sender.try_send(Write::Flush(sender)).is_ok();
        if queued {
            let _ = receiver.recv_timeout(Duration::from_secs(1));
        }
    }
}
pub fn start_monitor() {
    core_log::start();
}
pub async fn check_connectivity() -> Value {
    connectivity::check().await
}

fn history_report(limit: usize, before_ms: Option<u64>) -> Value {
    if let Some(recorder) = RECORDER.get() {
        let (mut events, oldest_available_at_ms) = {
            let memory = recorder.memory.lock();
            let events: Vec<_> = memory
                .events
                .iter()
                .rev()
                .filter(|event| before_ms.is_none_or(|before| event.at_ms < before))
                .take(limit.min(EVENT_LIMIT))
                .cloned()
                .collect();
            (events, memory.events.front().map(|event| event.at_ms))
        };
        events.reverse();
        json!({
            "events": events,
            "order": "oldest_first", "memory_capacity": MEMORY_LIMIT,
            "oldest_available_at_ms": oldest_available_at_ms,
            "recording": {
                "initialized": true, "history_readable": recorder.history_readable,
                "dropped_events": recorder.dropped.load(Ordering::Relaxed),
                "write_errors": recorder.write_errors.load(Ordering::Relaxed),
                "disk_writable": recorder.disk_writable.load(Ordering::Relaxed),
                "malformed_records": recorder.malformed_records,
                "last_persisted_at_ms": recorder.last_persisted_at_ms.load(Ordering::Relaxed),
                "disk_limit_bytes": store::DISK_LIMIT_BYTES,
            }
        })
    } else {
        let history = store::directory().ok().map(|path| store::read(&path));
        let events: Vec<_> = history
            .as_ref()
            .map(|h| {
                h.events
                    .iter()
                    .rev()
                    .filter(|event| before_ms.is_none_or(|before| event.at_ms < before))
                    .take(limit.min(EVENT_LIMIT))
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        json!({
            "events": events.into_iter().rev().collect::<Vec<_>>(), "order": "oldest_first",
            "recording": { "initialized": false, "history_readable": history.as_ref().is_some_and(|h| h.readable),
                "malformed_records": history.as_ref().map(|h| h.malformed), "disk_limit_bytes": store::DISK_LIMIT_BYTES }
        })
    }
}

// The permit lives with the sampling task, including after a caller times out.
static STATUS_READER: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
pub fn events(limit: usize, before_ms: Option<u64>) -> Value {
    json!({ "schema_version": 1, "app_reachable": true, "sampled_at_ms": super::ai_evidence::now_ms(),
        "history": history_report(limit, before_ms) })
}
pub async fn report(limit: usize, before_ms: Option<u64>) -> Value {
    let sampled_at_ms = super::ai_evidence::now_ms();
    if crate::APP_HANDLE.get().is_none() {
        let mut report = events(limit, before_ms);
        report["status"] = json!({ "fresh": false, "reason": "app_starting", "protection_state": "Unconfirmed" });
        return report;
    }
    let status = if let Ok(permit) = STATUS_READER.try_acquire() {
        let task = tauri::async_runtime::spawn(async move {
            let _permit = permit;
            let status = crate::cmd::ai_residential::ai_residential_status().await;
            status_view(status)
        });
        match tokio::time::timeout(Duration::from_secs(5), task).await {
            Ok(Ok(status)) => status,
            _ => json!({ "fresh": false, "reason": "status_timeout", "protection_state": "Unconfirmed" }),
        }
    } else {
        json!({ "fresh": false, "reason": "status_busy", "protection_state": "Unconfirmed" })
    };
    let automatic = super::ai_auto_takeover::snapshot();
    json!({
        "schema_version": 1, "app_reachable": true, "sampled_at_ms": sampled_at_ms,
        "app": { "version": env!("CARGO_PKG_VERSION"), "pid": std::process::id(),
            "build_revision": RECORDER.get().and_then(|r| r.build_revision.as_deref()),
            "session": RECORDER.get().map(|r| &r.session), "stopping": super::ai_residential::is_stopping() },
        "core": { "mode": *super::CoreManager::global().get_running_mode(),
            "warning_monitor": core_log::status(),
            "identity": super::ai_residential::managed_core_identity().map(|(pid, generation)| json!({ "pid": pid, "generation": generation })) },
        "status": status,
        "automatic_recovery": { "phase": automatic.phase, "failures": automatic.failures,
            "authorized": automatic.authorized, "last_success_at_ms": automatic.last_success_at_ms,
            "next_retry_at_ms": automatic.next_retry_at_ms, "waiting_for": automatic.waiting_for,
            "revision": super::ai_auto_takeover::revision() },
        "history": history_report(limit, before_ms),
    })
}

fn status_view(status: super::ai_residential::DisplayStatus) -> Value {
    let protection = status.protection;
    json!({
        "fresh": status.evidence.is_some(), "protection_state": protection.state,
        "generation": protection.generation, "epoch": super::ai_residential::operation_epoch(),
        "configured": protection.configured, "restored": protection.restored,
        "exit_verified": protection.exit_verified, "test_passed": protection.test_passed,
        "reason": status.issue.map(Code::new), "operation_stage": Code::new(status.operation_stage),
        "control_diagnostic": status.control_diagnostic,
        "mixed_port": status.mixed_port, "system_proxy": status.system_proxy,
        "saved": { "present": status.saved.saved, "version": status.saved.version, "resume": status.saved.resume,
            "error": status.saved.error.map(Code::new) },
        "listeners": { "mixed": status.evidence.as_ref().map(|e| e.listener),
            "dns_tcp": status.dns.as_ref().map(|d| d.tcp), "dns_udp": status.dns.as_ref().map(|d| d.udp) },
        "dns": status.dns.as_ref().map(|d| json!({ "enabled": d.enabled, "blocking": d.blocking,
            "system_routing": d.system_routing, "verified_at_ms": d.system_verified_at_ms, "busy": d.system_busy })),
        "connections": status.evidence.as_ref().map(|e| json!({ "read": e.connections_read,
            "claude_observed": e.claude.observed, "claude_residential": e.claude.residential,
            "claude_rejected": e.claude.rejected, "claude_unexpected": e.claude.unexpected })),
    })
}

pub(super) fn offline_report(limit: usize, before_ms: Option<u64>) -> Value {
    json!({ "schema_version": 1, "app_reachable": false, "sampled_at_ms": super::ai_evidence::now_ms(),
        "status": { "fresh": false, "reason": "app_unreachable", "protection_state": "Unconfirmed" },
        "history": history_report(limit, before_ms) })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn repeated_warnings_preserve_critical_history_and_their_observed_count() {
        let mut events = VecDeque::new();
        let event = |sequence, detail| Event {
            schema_version: 1,
            app_version: "test".into(),
            build_revision: None,
            session: "test-session".into(),
            sequence,
            at_ms: sequence,
            uptime_ms: sequence,
            pid: 1,
            detail,
        };
        push_history(
            &mut events,
            event(
                1,
                Detail::Lifecycle {
                    code: Code::new("application_started"),
                    previous_shutdown_confirmed: Some(true),
                },
            ),
        );
        let warning = || Detail::CoreWarning {
            scope: Code::new("private_network"),
            route: Code::new("direct"),
            reason: Code::new("tcp_timeout"),
            occurrences: 1,
            last_seen_at_ms: None,
        };
        for sequence in 2..=602 {
            push_history(&mut events, event(sequence, warning()));
        }
        assert_eq!(events.len(), 2);
        assert!(matches!(events[0].detail, Detail::Lifecycle { .. }));
        let summary = serde_json::to_value(&events[1]).unwrap();
        assert_eq!(summary["occurrences"], 601);
        assert_eq!(summary["at_ms"], 2);
        assert_eq!(summary["last_seen_at_ms"], 602);
        push_history(&mut events, event(604, warning()));
        assert_eq!(events.len(), 3);
        let mut restarted = event(1, warning());
        restarted.session = "new-session".into();
        push_history(&mut events, restarted);
        assert_eq!(events.len(), 4);
        let legacy: Detail = serde_json::from_value(json!({
            "kind": "core_warning", "scope": "private_network", "route": "direct", "reason": "tcp_timeout"
        }))
        .unwrap();
        assert_eq!(serde_json::to_value(legacy).unwrap()["occurrences"], 1);
    }

    #[test]
    fn unknown_errors_and_private_status_fields_are_not_exported() {
        assert_eq!(
            serde_json::to_value(Code::new("password=secret")).unwrap(),
            "unclassified_failure"
        );
        assert!(serde_json::from_value::<Code>(json!("password=secret")).is_err());
        let mut status = super::super::ai_residential::display_status(7890);
        let mut evidence = super::super::ai_evidence::Evidence::unknown(5);
        evidence.session_id = Some("private-receipt".into());
        evidence.echo_ip = Some("198.51.100.123".into());
        status.evidence = Some(evidence);
        let report = status_view(status).to_string();
        assert!(!report.contains("private-receipt"));
        assert!(!report.contains("198.51.100.123"));
    }

    #[test]
    fn controller_evidence_survives_journal_round_trips() {
        let detail = Detail::Controller {
            endpoint: Code::new("/proxies/{group}"),
            reason: Code::new("http_error"),
            http_status: Some(503),
            elapsed_ms: 42,
            recovered: false,
        };
        let value = serde_json::to_value(detail).unwrap();
        assert_eq!(value["endpoint"], "/proxies/{group}");
        assert_eq!(value["reason"], "http_error");
        assert_eq!(value["http_status"], 503);
        let restored: Detail = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(restored).unwrap(), value);
    }
}
