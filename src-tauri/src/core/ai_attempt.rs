//! Bounded diagnostic history, independent of authorization and safety state.
//! No credentials, response bodies, capability tokens or arbitrary error strings.
use std::sync::{LazyLock, Mutex};
#[derive(Clone, serde::Serialize)]
pub struct Observation {
    pub target: &'static str,
    pub http_status: Option<u16>,
    pub route: Option<bool>,
    pub residential: Option<bool>,
    pub code: &'static str,
    pub timeout_ms: Option<u32>,
}
#[derive(Clone, serde::Serialize)]
pub struct ResultRecord {
    pub id: u64,
    pub stage: &'static str,
    pub outcome: &'static str,
    pub code: &'static str,
    pub started_at_ms: u64,
    pub finished_at_ms: Option<u64>,
    pub observations: Vec<Observation>,
}
#[derive(Default)]
struct Journal {
    next: u64,
    last: Option<ResultRecord>,
}
impl Journal {
    fn begin(&mut self, stage: &'static str) -> u64 {
        self.next = self.next.saturating_add(1);
        self.last = Some(ResultRecord {
            id: self.next,
            stage,
            outcome: "pending",
            code: "pending",
            started_at_ms: super::ai_evidence::now_ms(),
            finished_at_ms: None,
            observations: vec![],
        });
        self.next
    }
    fn finish(&mut self, id: u64, error: Option<&str>) {
        if let Some(last) = self.last.as_mut().filter(|r| r.id == id && r.outcome == "pending") {
            last.outcome = if error.is_some() { "failed" } else { "completed" };
            last.code = error.map_or("ok", safe_code);
            last.finished_at_ms = Some(super::ai_evidence::now_ms());
        }
    }
    fn observe(&mut self, observation: Observation) {
        if let Some(last) = self.last.as_mut().filter(|r| r.outcome == "pending") {
            if last.observations.len() < 8 {
                last.observations.push(observation);
            }
        }
    }
}
static JOURNAL: LazyLock<Mutex<Journal>> = LazyLock::new(|| Mutex::new(Journal::default()));
pub fn snapshot() -> Option<ResultRecord> {
    JOURNAL.lock().ok()?.last.clone()
}
pub fn observe_with_elapsed(observation: Observation, elapsed_ms: Option<u64>) {
    let mut attempt_id = None;
    if let Ok(mut j) = JOURNAL.lock() {
        attempt_id = j.last.as_ref().filter(|r| r.outcome == "pending").map(|r| r.id);
        j.observe(observation.clone());
    }
    super::diagnostics::record(super::diagnostics::Detail::Probe {
        pending_attempt_id: attempt_id,
        target: super::diagnostics::Code::new(observation.target),
        reason: super::diagnostics::Code::new(observation.code),
        http_status: observation.http_status,
        route_confirmed: observation.route,
        residential: observation.residential,
        timeout_ms: observation.timeout_ms,
        elapsed_ms,
    });
}
pub trait DiagnosticError {
    fn diagnostic_code(&self) -> &str;
}
impl DiagnosticError for &'static str {
    fn diagnostic_code(&self) -> &str {
        self
    }
}
impl DiagnosticError for String {
    fn diagnostic_code(&self) -> &str {
        self
    }
}
struct Ticket {
    id: u64,
    stage: &'static str,
    started: std::time::Instant,
    finished: bool,
}
impl Ticket {
    fn record(&self, outcome: &str, code: &str) {
        super::diagnostics::record(super::diagnostics::Detail::Attempt {
            id: self.id,
            stage: super::diagnostics::Code::new(self.stage),
            outcome: super::diagnostics::Code::new(outcome),
            reason: super::diagnostics::Code::new(code),
            duration_ms: self.finished.then(|| u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)),
        });
    }
}
impl Drop for Ticket {
    fn drop(&mut self) {
        if !self.finished {
            self.finished = true;
            if let Ok(mut j) = JOURNAL.lock() {
                j.finish(self.id, Some("worker_aborted"));
            }
            self.record("failed", "worker_aborted");
        }
    }
}
pub async fn track<T, E: DiagnosticError>(
    stage: &'static str,
    task: impl std::future::Future<Output = Result<T, E>>,
) -> Result<T, E> {
    let mut ticket = Ticket {
        id: JOURNAL.lock().map_or(0, |mut j| j.begin(stage)),
        stage, started: std::time::Instant::now(), finished: false,
    };
    ticket.record("started", "pending");
    let result = task.await;
    if let Ok(mut j) = JOURNAL.lock() {
        j.finish(ticket.id, result.as_ref().err().map(DiagnosticError::diagnostic_code));
    }
    ticket.finished = true;
    ticket.record(if result.is_ok() { "completed" } else { "failed" },
        result.as_ref().err().map_or("ok", |e| safe_code(e.diagnostic_code())));
    result
}
pub fn safe_code(error: &str) -> &'static str {
    let error = error.strip_prefix("Takeover not confirmed; no automatic proxy fallback; inspect protection state: ")
        .unwrap_or(error);
    match error {
        "Service identity attestation failed" => "service_attestation_failed",
        "Service identity attestation unconfirmed" => "service_attestation_unconfirmed",
        "Service identity attestation timed out" => "service_attestation_timeout",
        "Controller socket peer PID mismatch" => "socket_peer_mismatch",
        "Controller socket access validation failed" => "socket_access_failed",
        "Managed generation or socket identity changed" => "core_identity_changed",
        "Protection group write failed" => "group_write_failed",
        "Protection group readback failed" | "Protection group response omitted selection" => "group_readback_failed",
        "Connection snapshot request or decoding failed" | "Connection snapshot HTTP status rejected" => "connection_read_failed",
        "Protected connection close failed" => "connection_close_failed",
        "Ordinary selection snapshot request failed" | "Ordinary selection snapshot unavailable; reload refused"
        | "Ordinary selection snapshot invalid; reload refused" | "Ordinary group type changed; reload refused"
        | "Ordinary group selection unavailable; reload refused" | "Ordinary selection restore read failed"
        | "Selected ordinary node missing after reload; protection remains blocked"
        | "Ordinary selection restore readback mismatch" => "ordinary_selection_unconfirmed",
        "Local core is unreachable or returned an invalid API response" => "core_unreachable",
        "Residential renewal failed; blocked" => "renewal_failed",
        "Automatic takeover worker failed" => "worker_failed",
        "Automatic takeover request superseded" | "cancelled" => "cancelled",
        "No running configuration" => "no_runtime",
        "Power transition invalidated this operation; manual recovery required" => "identity_changed",
        "Protection shutdown in progress" => "cancelled",
        "Managed listener is unconfirmed" | "Managed listeners are unconfirmed"
        | "Managed status snapshot identity unconfirmed" => "listener_unconfirmed",
        "Residential policy rejected" => "policy_rejected",
        "Loaded session identity changed" | "Residential enable unconfirmed" | "Residential takeover changed"
        | "Residential takeover receipt changed; verify the current entry" => "identity_changed",
        "Residential saved configuration changed" => "saved_version_changed",
        "service owner session is not active" => "proxy_service_required",
        "Update the background service to enable system proxy without repeated authorization" => "proxy_service_update_required",
        "Background service proxy transaction timed out" => "proxy_service_timeout",
        "Proxy takeover unconfirmed" | "Proxy takeover readback unconfirmed"
        | "Proxy takeover failed; residential allowance revoked"
        | "Proxy write readback failed; no success claimed" => "proxy_takeover_unconfirmed",
        "Network service changed; ownership unconfirmed"
        | "Active network service changed; no proxy change applied" => "proxy_network_changed",
        "Proxy revision changed; ownership unconfirmed" | "Network settings changed during read"
        | "Network settings changed during readback" | "Network settings changed; no proxy change applied"
        | "Proxy commit revision changed" => "proxy_settings_changed",
        "Existing proxy ownership is unconfirmed" => "proxy_ownership_unconfirmed",
        "Prior proxy transaction unconfirmed" | "Proxy recovery snapshot unavailable"
        | "Unsafe proxy recovery snapshot" | "Invalid proxy recovery snapshot"
        | "Proxy recovery snapshot is too large"
        | "Proxy restoration unconfirmed; recovery snapshot retained" => "proxy_recovery_unconfirmed",
        "probe_failed" => "probe_failed",
        "Verification configuration restore failed" => "verification_restore_failed",
        "Verification blocking readback or connection cleanup failed" => "verification_block_failed",
        "Verification restored policy readback failed" => "verification_policy_failed",
        "Verification temporary listener cleanup failed" => "verification_listener_failed",
        "Verification cancelled; results discarded" => "cancelled",
        "Operation superseded" => "cancelled",
        "Saved configuration changed; refresh before loading" | "Saved configuration changed; reload its status" => {
            "saved_version_changed"
        }
        "Memory configuration load failed or timed out; application outcome unconfirmed" => "load_unconfirmed",
        "Configuration loaded but blocking readback or connection cleanup failed"
        | "Blocking could not be confirmed; configuration was not applied"
        | "Residential blocking reconfirmation failed" | "Residential blocking is unconfirmed" => "block_unconfirmed",
        "Residential control identity or policy changed" => "identity_changed",
        "Loaded protection policy could not be verified" => "policy_unconfirmed",
        "Egress echo failed or chain changed" => "echo_or_identity_failed",
        "Renewal cancelled or changed configuration" => "identity_changed",
        "Residential policy or renewal identity rejected" => "policy_rejected",
        "ippure_http_or_transport_failed" => "ippure_http_or_transport_failed",
        "ippure_route_unconfirmed" => "ippure_route_unconfirmed",
        "ippure_response_invalid" => "ippure_response_invalid",
        "ippure_ip_missing" => "ippure_ip_missing",
        "exit_ip_mismatch" => "exit_ip_mismatch",
        "ippure_not_residential" => "ippure_not_residential",
        "ippure_classification_missing" => "ippure_classification_missing",
        "worker_aborted" => "worker_aborted",
        "invalid_node" => "invalid_node",
        "invalid_plan" => "invalid_plan",
        "no_runtime" => "no_runtime",
        "storage_unavailable" => "storage_unavailable",
        "transaction_failed" => "transaction_failed",
        "worker_failed" => "worker_failed",
        "A current successful test and manual confirmation are required" => "enable_probe_failed",
        "Residential exit evidence missing, stale or mismatched; blocked" => "exit_evidence_missing",
        "Residential exit evidence changed during verification; blocked" => "identity_changed",
        "DNS guard is unconfirmed" | "DNS guard is unconfirmed; residential allowance refused" => "dns_unconfirmed",
        _ => "unclassified_failure",
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_stage_results_survive_cleanup_and_readback() {
        for stage in ["load", "probe", "verify", "enable", "takeover"] {
            let mut j = Journal::default();
            let id = j.begin(stage);
            j.observe(Observation {
                target: "gstatic",
                http_status: Some(504),
                route: None,
                residential: None,
                code: "core_http_error",
                timeout_ms: Some(10000),
            });
            j.finish(id, Some("probe_failed"));
            // A block/restore/status read never begins another attempt or clears it.
            let copy = j.last.clone().unwrap();
            j.finish(id, None);
            let record = j.last.as_ref().unwrap();
            assert_eq!(record.code, copy.code);
            assert_eq!(record.outcome, "failed");
            assert_eq!(record.observations[0].http_status, Some(504));
        }
    }
    #[test]
    fn stale_completion_cannot_overwrite_new_attempt() {
        let mut j = Journal::default();
        let old = j.begin("load");
        let new = j.begin("verify");
        j.finish(old, Some("probe_failed"));
        assert_eq!(j.last.as_ref().unwrap().outcome, "pending");
        j.finish(new, None);
        assert_eq!(j.last.unwrap().code, "ok");
    }
    #[test]
    fn arbitrary_errors_never_enter_record() {
        assert_eq!(
            safe_code("https://private.example/?password=secret"),
            "unclassified_failure"
        );
    }

    #[test]
    fn takeover_ownership_failures_keep_specific_codes_without_forwarding_error_text() {
        for (error, code) in [
            ("service owner session is not active", "proxy_service_required"),
            ("Update the background service to enable system proxy without repeated authorization", "proxy_service_update_required"),
            ("Background service proxy transaction timed out", "proxy_service_timeout"),
            ("Network service changed; ownership unconfirmed", "proxy_network_changed"),
            ("Active network service changed; no proxy change applied", "proxy_network_changed"),
            ("Proxy revision changed; ownership unconfirmed", "proxy_settings_changed"),
            ("Proxy commit revision changed", "proxy_settings_changed"),
            ("Existing proxy ownership is unconfirmed", "proxy_ownership_unconfirmed"),
            ("Prior proxy transaction unconfirmed", "proxy_recovery_unconfirmed"),
        ] {
            assert_eq!(safe_code(error), code);
            assert_eq!(safe_code(&format!("Takeover not confirmed; no automatic proxy fallback; inspect protection state: {error}")), code);
        }
        assert_eq!(safe_code("Takeover not confirmed; no automatic proxy fallback; inspect protection state: password=secret"), "unclassified_failure");
    }
}
