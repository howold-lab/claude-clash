//! Residential credentials are applied through the local socket in memory only.
use crate::config::IClashTemp;
use clash_verge_ai_guard::{
    adapter::{Connection, Controller},
    guard::{ControlError, Probe},
};
use std::time::Duration;
use tauri_plugin_mihomo::{Mihomo, MihomoContext, models::Protocol};

#[derive(Clone, Copy, PartialEq, Eq)]
enum ControlRecovery {
    Pending,
    Terminal,
}

pub struct LocalController {
    pub(super) api: Mihomo,
    pub(super) runtime: tokio::runtime::Runtime,
    socket_path: std::path::PathBuf,
    socket_identity: SocketIdentity,
    probe_diagnostic: Option<ProbeDiagnostic>,
    managed_identity: Option<ManagedIdentity>,
    control_failure: std::cell::Cell<Option<&'static str>>,
    control_diagnostic: std::cell::Cell<Option<ControlDiagnostic>>,
    failed_read_path: std::cell::RefCell<Option<String>>,
    // A failed sample remains recoverable across watchdog ticks; confirmed changes take precedence.
    control_recovery: std::cell::Cell<Option<ControlRecovery>>,
    load_receipt: Option<(u64, String, String)>,
    load_revision: u64,
    loaded_policy_rules: Option<Vec<clash_verge_ai_guard::transaction::Rule>>,
    loaded_overseas_policy: bool,
    loaded_routing_policy: Option<clash_verge_ai_guard::overseas::Policy>,
}

impl LocalController {
    pub fn new() -> Result<Self, ControlError> {
        let controller = Self::from_socket(IClashTemp::guard_external_controller_ipc())?;
        let _: tauri_plugin_mihomo::models::MihomoVersion =
            controller.read_json("/version", "/version", "Controller version read failed")?;
        Ok(controller)
    }

    pub(super) fn for_dns_check(identity: (u32, u64)) -> Result<Self, ControlError> {
        let mut controller = Self::new()?;
        let managed = managed_identity().ok_or(ControlError)?;
        if (managed.pid, managed.generation) != identity
            || !super::ai_evidence::owns_unix_socket(managed.pid, &controller.socket_path)
        {
            return Err(ControlError);
        }
        controller.managed_identity = Some(managed);
        controller.verify_socket()?;
        Ok(controller)
    }

    pub(crate) fn evidence(
        &mut self,
        generation: u64,
        listeners: &super::ai_evidence::StatusListeners,
    ) -> super::ai_evidence::Evidence {
        let mut result = super::ai_evidence::Evidence::unknown(generation);
        if self.verify_socket().is_err() {
            return result;
        }
        result.core_mixed_port = self.read_mixed_port().ok();
        result.listener = listeners.state(result.core_mixed_port, false);
        if let Ok(connections) = self.connections() {
            result.connections_read = true;
            result.claude = super::ai_evidence::claude_observation(&connections);
            result.session_id = self.evidence_session_id().ok();
            if result.session_id.is_some() {
                result.business_routes = super::ai_evidence::business_routes(&connections);
            }
        }
        result
    }

    pub(crate) fn evidence_session_id(&self) -> Result<String, ControlError> {
        self.verify_socket()?;
        let identity = self.managed_identity.ok_or(ControlError)?;
        Ok(format!("{}:{}", identity.pid, identity.generation))
    }

    pub(crate) fn require_tun(&self) -> Result<(), ControlError> {
        #[derive(serde::Deserialize)]
        struct Tun {
            enable: bool,
        }
        #[derive(serde::Deserialize)]
        struct Config {
            tun: Tun,
        }
        self.verify_socket()?;
        let config: Config = self.read_json("/configs", "/configs", "Controller TUN read failed")?;
        self.verify_socket()?;
        if config.tun.enable { Ok(()) } else { Err(ControlError) }
    }

    fn read_mixed_port(&self) -> Result<u16, ControlError> {
        #[derive(serde::Deserialize)]
        struct Port {
            #[serde(rename = "mixed-port")]
            mixed: u16,
        }
        self.verify_socket()?;
        let port: Port = self.read_json("/configs", "/configs", "Controller port read failed")?;
        self.verify_socket()?;
        Ok(port.mixed)
    }

    fn from_socket(socket: std::string::String) -> Result<Self, ControlError> {
        let original = std::path::Path::new(&socket);
        let socket_identity = validate_socket_access(original)?;
        let socket_path = original
            .parent()
            .ok_or(ControlError)?
            .canonicalize()
            .map_err(|_| ControlError)?
            .join(original.file_name().ok_or(ControlError)?);
        let socket = socket_path.to_string_lossy().into_owned();
        let protocol = Protocol::LocalSocket;
        let client = MihomoContext::build_client(&protocol, Some(&socket)).map_err(|_| ControlError)?;
        let context = MihomoContext::new(protocol, None, None, None, Some(socket), Duration::from_secs(3), client);
        Ok(Self {
            socket_path,
            socket_identity,
            probe_diagnostic: None,
            managed_identity: None,
            control_failure: std::cell::Cell::new(None),
            control_diagnostic: std::cell::Cell::new(None),
            failed_read_path: std::cell::RefCell::new(None),
            control_recovery: std::cell::Cell::new(None),
            load_receipt: None,
            load_revision: 0,
            loaded_policy_rules: None,
            loaded_overseas_policy: false,
            loaded_routing_policy: None,
            api: Mihomo::new(context),
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| ControlError)?,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SocketIdentity {
    socket_device: u64,
    socket_inode: u64,
    parent_device: u64,
    parent_inode: u64,
}
const fn trusted_socket_owners(socket_uid: u32, parent_uid: u32, current_uid: u32, parent_mode: u32) -> bool {
    (socket_uid == current_uid || socket_uid == 0) && parent_uid == current_uid && parent_mode & 0o077 == 0
}
#[cfg(unix)]
fn validate_socket_access(path: &std::path::Path) -> Result<SocketIdentity, ControlError> {
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
    let metadata = std::fs::symlink_metadata(path).map_err(|_| ControlError)?;
    let parent = std::fs::symlink_metadata(path.parent().ok_or(ControlError)?).map_err(|_| ControlError)?;
    let uid = unsafe { libc::geteuid() };
    // Both lstat checks reject symlinks. Mihomo uses 0666 on the socket; access is
    // authenticated by the current user's private directory, never by chmod here.
    if !metadata.file_type().is_socket()
        || !parent.is_dir()
        || !trusted_socket_owners(metadata.uid(), parent.uid(), uid, parent.permissions().mode())
    {
        return Err(ControlError);
    }
    Ok(SocketIdentity {
        socket_device: metadata.dev(),
        socket_inode: metadata.ino(),
        parent_device: parent.dev(),
        parent_inode: parent.ino(),
    })
}
#[cfg(not(unix))]
fn validate_socket_access(_: &std::path::Path) -> Result<SocketIdentity, ControlError> {
    Err(ControlError)
}
impl LocalController {
    fn failed(&self, stage: &'static str) -> ControlError {
        self.control_recovery.set(Some(ControlRecovery::Terminal));
        self.report_failure(stage)
    }
    fn report_failure(&self, stage: &'static str) -> ControlError {
        if self.control_failure.get().is_none() {
            self.control_failure.set(Some(stage));
            super::diagnostics::watchdog(stage);
            log::warn!(target: "app", "[Guard control] {stage}");
        }
        ControlError
    }
    // Protection still blocks; only the saved record stays recoverable without manual intervention.
    fn unconfirmed(&self, stage: &'static str) -> ControlError {
        if self.control_recovery.get() != Some(ControlRecovery::Terminal) {
            self.control_recovery.set(Some(ControlRecovery::Pending));
        }
        self.report_failure(stage)
    }
    fn request_failure(&self, _error: tauri_plugin_mihomo::Error, stage: &'static str) -> ControlError {
        self.unconfirmed(stage)
    }
    fn read_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        endpoint: &'static str,
        stage: &'static str,
    ) -> Result<T, ControlError> {
        let started = std::time::Instant::now();
        let result = self.runtime.block_on(async {
            let request = self
                .api
                .load_ctx()
                .build_request(reqwest::Method::GET, path)
                .map_err(|_| ("request_setup", None))?;
            let response = request
                .send()
                .await
                .map_err(|error| (request_error_code(&error), error.status().map(|s| s.as_u16())))?;
            let status = Some(response.status().as_u16());
            if !response.status().is_success() {
                return Err(("http_error", status));
            }
            response
                .json()
                .await
                .map(|value| (value, status))
                .map_err(|error| (request_error_code(&error), status))
        });
        match result {
            Ok((value, status)) => {
                if self.failed_read_path.borrow().as_deref() == Some(path) {
                    self.record_control(endpoint, "ok", status, started.elapsed(), true);
                    self.failed_read_path.replace(None);
                }
                Ok(value)
            }
            Err((reason, status)) => {
                self.failed_read_path.replace(Some(path.to_owned()));
                self.record_control(endpoint, reason, status, started.elapsed(), false);
                Err(self.unconfirmed(stage))
            }
        }
    }
    fn read_proxy<T: serde::de::DeserializeOwned>(&self, name: &str, stage: &'static str) -> Result<T, ControlError> {
        let encoded = percent_encoding::utf8_percent_encode(name, percent_encoding::NON_ALPHANUMERIC);
        self.read_json(&format!("/proxies/{encoded}"), "/proxies/{group}", stage)
    }
    fn record_control(
        &self,
        endpoint: &'static str,
        reason: &'static str,
        http_status: Option<u16>,
        elapsed: Duration,
        recovered: bool,
    ) {
        let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        self.control_diagnostic.set(Some(ControlDiagnostic {
            endpoint,
            reason,
            http_status,
            elapsed_ms,
            recovered,
            observed_at_ms: super::ai_evidence::now_ms(),
        }));
        super::diagnostics::record(super::diagnostics::Detail::Controller {
            endpoint: super::diagnostics::Code::new(endpoint),
            reason: super::diagnostics::Code::new(reason),
            http_status,
            elapsed_ms,
            recovered,
        });
        let level = if recovered { log::Level::Info } else { log::Level::Warn };
        log::log!(target: "app", level, "[Guard control] endpoint={endpoint} reason={reason} status={http_status:?} elapsed_ms={elapsed_ms} recovered={recovered}");
    }
    pub(super) fn verify_socket(&self) -> Result<(), ControlError> {
        self.runtime.block_on(self.verify_socket_async())
    }
    #[allow(
        clippy::future_not_send,
        reason = "Only awaited inside the controller's owning current-thread runtime"
    )]
    pub(super) async fn verify_socket_async(&self) -> Result<(), ControlError> {
        if *super::CoreManager::global().get_running_mode() == super::manager::RunningMode::Service {
            let attested = std::time::Instant::now();
            // Observed service round trips reach seconds; a tight bound turns load into false faults.
            const ATTESTATION_LIMIT: Duration = Duration::from_secs(10);
            let identity = match tokio::time::timeout(ATTESTATION_LIMIT, super::service::verify_guard_service()).await {
                Ok(Ok(identity)) => identity,
                Ok(Err(error)) if super::service::is_terminal_attestation(&error) => {
                    return Err(self.failed("Service identity attestation failed"));
                }
                Ok(Err(_)) => return Err(self.unconfirmed("Service identity attestation unconfirmed")),
                Err(_) => return Err(self.unconfirmed("Service identity attestation timed out")),
            };
            if attested.elapsed() > Duration::from_secs(1) {
                log::info!(target: "app", "[Guard control] service attestation took {}ms", attested.elapsed().as_millis());
            }
            if !super::ai_evidence::owns_unix_socket(identity.pid, &self.socket_path) {
                return Err(self.failed("Controller socket peer PID mismatch"));
            }
        }
        if self
            .managed_identity
            .is_some_and(|expected| !same_managed_identity(expected, managed_identity()))
            || validate_socket_access(&self.socket_path)
                .map_err(|_| self.failed("Controller socket access validation failed"))?
                != self.socket_identity
        {
            return Err(self.failed("Managed generation or socket identity changed"));
        }
        Ok(())
    }
}

fn request_error_code(error: &reqwest::Error) -> &'static str {
    if error.is_timeout() {
        "timeout"
    } else if error.is_decode() {
        "invalid_response"
    } else {
        "transport_error"
    }
}

#[derive(Clone, Copy, serde::Serialize)]
pub struct ControlDiagnostic {
    pub endpoint: &'static str,
    pub reason: &'static str,
    pub http_status: Option<u16>,
    pub elapsed_ms: u64,
    pub observed_at_ms: u64,
    pub recovered: bool,
}

fn guarded_group_select(
    group: &str,
    node: &str,
    current: impl Fn() -> bool,
    mut verify: impl FnMut() -> Result<(), ControlError>,
    write: impl FnOnce() -> Result<(), ControlError>,
) -> Result<(), ControlError> {
    let guarded = clash_verge_ai_guard::guard::GROUPS.contains(&group) && node == clash_verge_ai_guard::guard::RESIDENTIAL;
    let check = || if guarded && !current() { Err(ControlError) } else { Ok(()) };
    check()?;
    verify()?;
    check()?;
    write()?;
    check()?;
    verify()?;
    check()
}

impl Controller for LocalController {
    fn phase(&mut self, phase: &'static str) {
        // A fresh manual stage has revoked automatic consent and confirmed its blocking barrier.
        if phase == "validate" && super::ai_saved::automatic_recipe().is_none() {
            self.control_recovery.set(None);
            self.control_failure.set(None);
        }
        if let Ok(mut state) = DISPLAY.lock() {
            state.operation_stage = phase;
            if phase == "block" {
                state.protection = unavailable_status();
            }
        }
    }

    fn select(&mut self, group: &str, node: &str) -> Result<(), ControlError> {
        let epoch = OBSERVED_EPOCH.load(Ordering::SeqCst);
        guarded_group_select(
            group,
            node,
            || !STOPPING.load(Ordering::SeqCst) && EPOCH.load(Ordering::SeqCst) == epoch
                && OBSERVED_EPOCH.load(Ordering::SeqCst) == epoch && super::ai_auto_takeover::power_available(),
            || self.verify_socket(),
            || self.runtime.block_on(self.api.select_node_for_group(group, node))
                .map_err(|error| self.request_failure(error, "Protection group write failed")),
        )
    }

    fn selected(&mut self, group: &str) -> Result<std::string::String, ControlError> {
        self.verify_socket()?;
        #[derive(serde::Deserialize)]
        struct Selection {
            now: String,
        }
        let response: Selection = self.read_proxy(group, "Protection group readback failed")?;
        self.verify_socket()?;
        Ok(response.now)
    }

    fn connections(&mut self) -> Result<Vec<Connection>, ControlError> {
        self.verify_socket()?;
        let snapshot: ConnectionSnapshot = self.read_json(
            "/connections",
            "/connections",
            "Connection snapshot request or decoding failed",
        )?;
        self.verify_socket()?;
        Ok(snapshot.connections)
    }

    fn close(&mut self, id: &str) -> Result<(), ControlError> {
        self.verify_socket()?;
        self.runtime
            .block_on(self.api.close_connection(id))
            .map_err(|error| self.request_failure(error, "Protected connection close failed"))?;
        self.verify_socket()
    }

    fn probe_node(&mut self, node: &str) -> Probe {
        self.probe_with_timeout(node, 2000)
    }
    fn probe_node_for_setup(&mut self, node: &str) -> Probe {
        self.probe_with_timeout(node, 10000)
    }
}
impl LocalController {
    fn probe_with_timeout(&mut self, node: &str, timeout_ms: u32) -> Probe {
        let started = std::time::Instant::now();
        let result = self.probe_checked(node, timeout_ms);
        let (code, api_status) = match result {
            Ok(()) => ("healthy", Some(200)),
            Err(reason) => reason,
        };
        self.probe_diagnostic = Some(ProbeDiagnostic {
            code,
            api_status,
            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            observed_at_ms: super::ai_evidence::now_ms(),
            target: "https://www.gstatic.com/generate_204",
            timeout_ms,
        });
        super::ai_attempt::observe_with_elapsed(super::ai_attempt::Observation {
            target: "gstatic",
            http_status: api_status,
            route: None,
            residential: None,
            code,
            timeout_ms: Some(timeout_ms),
        }, Some(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)));
        log::info!(target:"app", "[Residential probe] code={} controller_http={:?} timeout_ms={} elapsed_ms={}",code,api_status,timeout_ms,started.elapsed().as_millis());
        if result.is_ok() { Probe::Healthy } else { Probe::Unknown }
    }
}

#[derive(Clone, serde::Serialize)]
pub struct ProbeDiagnostic {
    code: &'static str,
    api_status: Option<u16>,
    elapsed_ms: u64,
    observed_at_ms: u64,
    target: &'static str,
    timeout_ms: u32,
}
impl LocalController {
    fn probe_checked(&self, node: &str, timeout_ms: u32) -> Result<(), (&'static str, Option<u16>)> {
        self.verify_socket().map_err(|_| ("socket_validation", None))?;
        let encoded = percent_encoding::utf8_percent_encode(node, percent_encoding::NON_ALPHANUMERIC);
        let context = self.api.load_ctx();
        let request = context
            .build_request(reqwest::Method::GET, &format!("/proxies/{encoded}/delay"))
            .map_err(|_| ("request_setup", None))?
            .query(&[
                ("url", "https://www.gstatic.com/generate_204"),
                ("timeout", timeout_ms.to_string().as_str()),
            ])
            .timeout(Duration::from_millis(u64::from(timeout_ms) + 3000));
        self.runtime.block_on(async {
            let response = request.send().await.map_err(|e| {
                (
                    if e.is_timeout() {
                        "controller_timeout"
                    } else {
                        "controller_transport"
                    },
                    None,
                )
            })?;
            let status = response.status().as_u16();
            // Never log/return the core's error body: it may contain proxy credentials.
            if !response.status().is_success() {
                return Err(("core_http_error", Some(status)));
            }
            #[derive(serde::Deserialize)]
            struct Delay {
                delay: u32,
            }
            let delay = response
                .json::<Delay>()
                .await
                .map_err(|_| ("invalid_response", Some(status)))?;
            self.verify_socket_async()
                .await
                .map_err(|_| ("socket_validation", Some(status)))?;
            if delay.delay == 0 {
                return Err(("zero_delay", Some(status)));
            }
            Ok(())
        })
    }
}

// Mihomo v1.19.33 serializes an empty tracker slice as null. A missing field
// must remain invalid, unlike the plugin's defaulted Option<Vec<Connection>>.
#[derive(serde::Deserialize)]
struct ConnectionSnapshot {
    #[serde(deserialize_with = "deserialize_connections")]
    connections: Vec<Connection>,
}
// Mihomo reports an empty destinationIP for domain targets it has not resolved locally; that must not fail the whole snapshot.
fn deserialize_destination_ip<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<std::net::IpAddr>, D::Error> {
    match <Option<String> as serde::Deserialize>::deserialize(deserializer)?.as_deref() {
        None | Some("") => Ok(None),
        Some(ip) => ip.parse().map(Some).map_err(serde::de::Error::custom),
    }
}
fn deserialize_connections<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<Connection>, D::Error> {
    #[derive(serde::Deserialize)]
    struct WireConnection {
        id: String,
        #[serde(default)]
        rule: String,
        metadata: WireMetadata,
        chains: Vec<String>,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct WireMetadata {
        host: String,
        #[serde(default)]
        sniff_host: String,
        #[serde(default)]
        process: String,
        #[serde(default, rename = "destinationIP", deserialize_with = "deserialize_destination_ip")]
        destination_ip: Option<std::net::IpAddr>,
        #[serde(default)]
        destination_port: serde_json::Value,
    }
    let items = <Option<Vec<WireConnection>> as serde::Deserialize>::deserialize(deserializer)?;
    Ok(items
        .unwrap_or_default()
        .into_iter()
        .map(|c| Connection {
            id: c.id,
            rule: c.rule,
            host: c.metadata.host,
            sniff_host: c.metadata.sniff_host,
            destination_ip: c.metadata.destination_ip,
            destination_port: c.metadata.destination_port.as_str().and_then(|port| port.parse().ok())
                .or_else(|| c.metadata.destination_port.as_u64().and_then(|port| u16::try_from(port).ok())),
            process: c.metadata.process,
            chains: c.chains,
        })
        .collect())
}

#[cfg(all(test, unix))]
#[allow(clippy::expect_used, reason = "Tests assert fake controller behavior")]
mod tests {
    use super::*;
    use std::{
        io::{Read as _, Write as _},
        os::unix::{fs::PermissionsExt as _, net::UnixListener},
        sync::mpsc,
        thread,
        time::Instant,
    };

    #[test]
    fn a_control_failure_that_could_not_be_sampled_keeps_the_saved_record_resumable() {
        use clash_verge_ai_guard::guard::State;
        assert!(latches_fault(State::Tripped, false));
        assert!(latches_fault(State::Tripped, true));
        assert!(latches_fault(State::Unconfirmed, false));
        assert!(!latches_fault(State::Blocked, false));
        assert!(!latches_fault(State::Ready, false));
        // An attestation timeout leaves the guard unconfirmed but must not demand manual recovery.
        assert!(!latches_fault(State::Unconfirmed, true));
    }

    #[test]
    fn transient_control_provenance_survives_blocking_and_terminal_failure_wins() {
        fake_api(200, r#"{"now":"REJECT"}"#, |api| {
            api.request_failure(std::io::Error::from(std::io::ErrorKind::TimedOut).into(), "policy_unconfirmed");
            api.phase("block");
            api.control_failure.set(None);
            assert!(api.selected("AI Residential Claude").is_ok());
            assert!(api.control_recovery.get() == Some(ControlRecovery::Pending));
            assert!(!latches_fault(clash_verge_ai_guard::guard::State::Unconfirmed,
                api.control_recovery.get() == Some(ControlRecovery::Pending)));
            api.failed("Controller socket peer PID mismatch");
            api.unconfirmed("Service identity attestation timed out");
            api.phase("block");
            assert!(api.control_recovery.get() == Some(ControlRecovery::Terminal));
        });
    }

    #[test]
    fn controller_read_errors_remain_recoverable_and_report_only_safe_metadata() {
        use clash_verge_ai_guard::transaction::TransactionController as _;
        for (status, body, reason) in [
            (429, "private-body-secret", "http_error"),
            (503, "private-body-secret", "http_error"),
            (200, "invalid JSON private-body-secret", "invalid_response"),
            (200, r#"{"mode":null}"#, "invalid_response"),
        ] {
            fake_api(status, body, |api| {
                assert!(api.policy_intact().is_err());
                assert!(api.control_recovery.get() == Some(ControlRecovery::Pending));
                let diagnostic = api.control_diagnostic.get().expect("read diagnostic");
                assert_eq!(diagnostic.endpoint, "/configs");
                assert_eq!(diagnostic.http_status, Some(status));
                assert_eq!(diagnostic.reason, reason);
                assert!(!diagnostic.recovered);
                assert!(
                    !serde_json::to_string(&diagnostic)
                        .expect("serialize")
                        .contains("private-body-secret")
                );
            });
        }
        fake_api(200, r#"{"mode":"global"}"#, |api| {
            assert!(!api.policy_intact().expect("read mode"));
            assert!(api.control_recovery.get() == Some(ControlRecovery::Terminal));
        });
    }

    #[test]
    fn successful_read_records_recovery_without_granting_policy_authorization() {
        fake_api_sequence(&[(503, "private-body-secret"), (200, r#"{"now":"REJECT"}"#)], |api| {
            assert!(api.selected("AI Residential Claude").is_err());
            assert!(api.selected("AI Residential Claude").is_ok());
            let diagnostic = api.control_diagnostic.get().expect("recovery diagnostic");
            assert!(diagnostic.recovered);
            assert_eq!(diagnostic.http_status, Some(200));
            assert!(api.control_recovery.get() == Some(ControlRecovery::Pending));
        });
    }

    #[test]
    fn live_rule_comparison_preserves_order_targets_disabled_flags_and_policy_length() {
        use clash_verge_ai_guard::transaction::{TransactionController as _, expected_rules};
        let expected = expected_rules();
        let rules: Vec<_> = expected.iter().map(|rule| serde_json::json!({
            "type": rule.kind, "payload": rule.payload.replace("(Network,UDP)", "(Network,udp)"),
            "proxy": rule.target, "extra": {"disabled": rule.disabled, "hitCount": 5, "missCount": 9},
        })).collect();
        for (change, strict, intact) in [("none", true, true), ("disabled", true, false), ("target", true, false), ("order", true, false),
            ("missing", true, false), ("extra", true, false), ("extra", false, true)] {
            let mut actual = rules.clone();
            match change {
                "disabled" => actual[0]["extra"]["disabled"] = true.into(),
                "target" => actual[0]["proxy"] = "DIRECT".into(),
                "order" => actual.swap(0, 1),
                "missing" => { actual.remove(0); },
                "extra" => actual.push(serde_json::json!({"type": "Match", "payload": "", "proxy": "DIRECT"})),
                _ => {},
            }
            let body = serde_json::json!({"rules": actual}).to_string();
            fake_api_sequence(&[
                (200, r#"{"mode":"rule"}"#),
                (200, r#"{"type":"Selector","all":["REJECT","AI Residential Egress"],"now":"REJECT"}"#),
                (200, r#"{"type":"Socks5","udp":false}"#),
                (200, &body),
            ], |api| {
                api.loaded_policy_rules = Some(expected.clone());
                api.loaded_overseas_policy = strict;
                assert_eq!(api.policy_intact().expect("read live rules"), intact, "{change}, strict={strict}");
            });
        }
    }

    #[test]
    fn explicit_reload_confirms_blocking_without_reviving_a_terminal_session() {
        fake_api_sequence(&[
            (204, ""),
            (200, r#"{"now":"REJECT"}"#),
            (200, r#"{"connections":[]}"#),
            (200, r#"{"connections":[]}"#),
            (200, r#"{"now":"REJECT"}"#),
        ], |api| {
            let controller = LocalController::from_socket(api.socket_path.to_string_lossy().into_owned())
                .expect("reload controller");
            let mut session = Session::new(controller);
            session.kernel.0.failed("policy_changed");
            let (status, confirmed) = block_for_reload(&mut session);
            assert!(confirmed);
            assert_eq!(status.state, clash_verge_ai_guard::guard::State::Blocked);
            assert!(!status.exit_verified);
            assert!(!status.configured);
            assert!(reconfirm_automatic_block(&mut session).is_err());
            assert!(session.kernel.0.control_recovery.get() == Some(ControlRecovery::Terminal));
        });
    }

    #[test]
    fn domain_targets_with_empty_destination_ip_still_decode() {
        let snapshot: ConnectionSnapshot = serde_json::from_str(
            r#"{"connections":[{"id":"a","rule":"","metadata":{"host":"example.com","destinationIP":""},"chains":["DIRECT"]},{"id":"b","rule":"","metadata":{"host":"","destinationIP":"1.2.3.4"},"chains":[]}]}"#,
        )
        .expect("empty destinationIP must not fail the snapshot");
        assert!(snapshot.connections[0].destination_ip.is_none());
        assert!(snapshot.connections[1].destination_ip.is_some());
    }

    fn fake_api(status: u16, body: &'static str, operation: impl FnOnce(&mut LocalController)) -> std::string::String {
        fake_api_sequence(&[(status, body)], operation).remove(0)
    }

    fn fake_api_sequence(
        responses: &[(u16, &str)],
        operation: impl FnOnce(&mut LocalController),
    ) -> Vec<String> {
        let responses: Vec<_> = responses.iter().map(|(status, body)| (*status, (*body).to_owned())).collect();
        let count = responses.len();
        let path = std::env::temp_dir().join(format!("ai-guard-{}.sock", nanoid::nanoid!()));
        let listener = UnixListener::bind(&path).expect("bind fake controller");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("private socket");
        listener.set_nonblocking(true).expect("nonblocking accept");
        let (sender, receiver) = mpsc::channel();
        let worker = thread::spawn(move || {
            for (status, body) in responses {
                let deadline = Instant::now() + Duration::from_secs(5);
                while Instant::now() < deadline {
                    if let Ok((mut stream, _)) = listener.accept() {
                        stream.set_nonblocking(false).expect("blocking accepted socket");
                        stream
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .expect("bounded read");
                        let mut buffer = [0; 8192];
                        let len = stream.read(&mut buffer).expect("read request");
                        sender
                            .send(std::string::String::from_utf8_lossy(&buffer[..len]).into_owned())
                            .expect("record request");
                        write!(stream, "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).expect("send response");
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            }
        });
        let mut api = LocalController::from_socket(path.to_string_lossy().into_owned()).expect("fake controller");
        operation(&mut api);
        worker.join().expect("server thread");
        std::fs::remove_file(path).expect("remove fake socket");
        (0..count)
            .map(|_| receiver.recv_timeout(Duration::from_secs(1)).expect("request received"))
            .collect()
    }

    #[test]
    fn reload_preserves_ordinary_selection_without_restoring_protection() {
        let payload = serde_yaml_ng::from_str(
            "proxy-groups:\n- {name: Proxies, type: select}\n- {name: AI Residential Claude, type: select}\n",
        )
        .expect("payload");
        let requests = fake_api_sequence(
            &[
                (
                    200,
                    r#"{"proxies":{"Proxies":{"type":"Selector","now":"Seattle 07"},"AI Residential Claude":{"type":"Selector","now":"AI Residential Egress"}}}"#,
                ),
                (
                    200,
                    r#"{"proxies":{"Proxies":{"type":"Selector","now":"metadata","all":["metadata","Seattle 07"]}}}"#,
                ),
                (204, ""),
                (200, r#"{"proxies":{"Proxies":{"type":"Selector","now":"Seattle 07"}}}"#),
            ],
            |api| {
                let selections = api.ordinary_selections(&payload).expect("snapshot");
                assert_eq!(selections, vec![("Proxies".to_owned(), "Seattle 07".to_owned())]);
                api.restore_ordinary_selections(&selections).expect("restore");
            },
        );
        assert!(requests[2].starts_with("PUT /proxies/Proxies "));
        assert!(requests[2].contains("Seattle 07"));
        assert!(requests.iter().all(|request| !request.contains("/proxies/AI")));
        fake_api(
            200,
            r#"{"proxies":{"Proxies":{"type":"Selector","now":"metadata","all":["metadata"]}}}"#,
            |api| {
                assert!(
                    api.restore_ordinary_selections(&[("Proxies".to_owned(), "Seattle 07".to_owned())])
                        .is_err()
                );
            },
        );
    }

    #[test]
    fn evidence_requires_an_explicit_valid_live_port() {
        fake_api(200, r#"{"mixed-port":7890}"#, |api| {
            assert_eq!(api.read_mixed_port().expect("port"), 7890)
        });
        fake_api(200, r#"{"mixed-port":0}"#, |api| {
            assert_eq!(api.read_mixed_port().expect("disabled"), 0)
        });
        for body in ["{}", "null", r#"{"mixed-port":"7890"}"#] {
            fake_api(200, body, |api| assert!(api.read_mixed_port().is_err()));
        }
        fake_api(500, r#"{"mixed-port":7890}"#, |api| {
            assert!(api.read_mixed_port().is_err())
        });
    }

    #[test]
    fn adapter_uses_existing_api_shapes_over_private_socket() {
        let request = fake_api(204, "", |api| {
            assert!(api.select("AI Residential Claude", "REJECT").is_ok())
        });
        assert!(request.starts_with("PUT /proxies/AI%20Residential%20Claude "));
        let request = fake_api(200, r#"{"now":"REJECT"}"#, |api| {
            assert_eq!(api.selected("AI Residential Claude").expect("read back"), "REJECT")
        });
        assert!(request.starts_with("GET /proxies/AI%20Residential%20Claude "));
        let request = fake_api(200, r#"{"delay":42}"#, |api| {
            assert_eq!(api.probe_node("AI Residential Egress"), Probe::Healthy)
        });
        assert!(request.starts_with("GET /proxies/AI%20Residential%20Egress/delay?"));
        let request = fake_api(204, "", |api| assert!(api.close("test-connection").is_ok()));
        assert!(request.starts_with("DELETE /connections/test-connection "));
    }

    #[test]
    fn setup_and_watchdog_use_distinct_core_deadlines() {
        let setup = fake_api(200, r#"{"delay":2500}"#, |api| {
            assert_eq!(api.probe_node_for_setup("AI Residential Egress"), Probe::Healthy);
            assert_eq!(api.probe_diagnostic.as_ref().expect("diagnostic").timeout_ms, 10000);
        });
        assert!(setup.contains("timeout=10000"));
        let runtime = fake_api(200, r#"{"delay":42}"#, |api| {
            assert_eq!(api.probe_node("AI Residential Egress"), Probe::Healthy);
            assert_eq!(api.probe_diagnostic.as_ref().expect("diagnostic").timeout_ms, 2000);
        });
        assert!(runtime.contains("timeout=2000"));
        fake_api(504, r#"{"message":"fixture timeout"}"#, |api| {
            assert_eq!(api.probe_node_for_setup("AI Residential Egress"), Probe::Unknown);
            assert_eq!(api.probe_diagnostic.as_ref().expect("diagnostic").api_status, Some(504));
        });
    }
    #[test]
    fn adapter_does_not_invent_link_failure_from_http_status() {
        for status in [429, 503] {
            fake_api(status, r#"{"message":"target unavailable"}"#, |api| {
                assert_eq!(api.probe_node("AI Residential Egress"), Probe::Unknown);
                let diagnostic = api.probe_diagnostic.as_ref().expect("sanitized diagnostic");
                assert_eq!(diagnostic.code, "core_http_error");
                assert_eq!(diagnostic.api_status, Some(status));
                assert!(
                    !serde_json::to_string(diagnostic)
                        .expect("serialize")
                        .contains("target unavailable")
                );
            });
        }
    }

    #[test]
    fn probe_reports_invalid_and_zero_delay_without_inventing_auth_failure() {
        for (body, code) in [
            ("{}", "invalid_response"),
            (r#"{"delay":0}"#, "zero_delay"),
            ("invalid", "invalid_response"),
        ] {
            fake_api(200, body, |api| {
                assert_eq!(api.probe_node("AI Residential Egress"), Probe::Unknown);
                assert_eq!(api.probe_diagnostic.as_ref().expect("diagnostic").code, code);
            });
        }
    }

    #[test]
    fn connections_accepts_explicit_empty_but_rejects_invalid_responses() {
        for body in [
            include_str!("fixtures/mihomo-1.19.33-empty-connections.json"),
            r#"{"connections":[]}"#,
        ] {
            fake_api(200, body, |api| {
                assert!(api.connections().expect("empty snapshot").is_empty())
            });
        }
        for body in [
            "{}",
            "null",
            "invalid JSON",
            r#"{"connections":{}}"#,
            r#"{"connections":"null"}"#,
            r#"{"connections":[{}]}"#,
        ] {
            fake_api(200, body, |api| assert!(api.connections().is_err()));
        }
        fake_api(
            200,
            r#"{"connections":[{"id":"fixture-id","metadata":{"host":"claude.ai","process":"Claude"},"chains":["AI Residential Claude"]}]}"#,
            |api| {
                let connections = api.connections().expect("nonempty snapshot");
                assert_eq!(connections.len(), 1);
                assert_eq!(connections[0].id, "fixture-id");
                assert!(connections[0].protected());
            },
        );
        for status in [302, 401, 429, 500] {
            fake_api(status, r#"{"connections":null}"#, |api| {
                assert!(api.connections().is_err())
            });
        }
    }

    #[test]
    fn production_session_rejects_manual_enable_without_exit_evidence() {
        use clash_verge_ai_guard::{
            config::{import_node, parse_yaml},
            guard::{GROUPS, State},
            transaction::{Session, expected_rules},
        };
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let path = std::env::temp_dir().join(format!("ai-transaction-{}.sock", nanoid::nanoid!()));
        let listener = UnixListener::bind(&path).expect("fake socket");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).expect("private socket");
        listener.set_nonblocking(true).expect("nonblocking");
        let done = Arc::new(AtomicBool::new(false));
        let end = Arc::clone(&done);
        let worker = thread::spawn(move || {
            let mut selected = "REJECT".to_owned();
            let mut loads = 0;
            let mut policy_rules = expected_rules();
            while !end.load(Ordering::SeqCst) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                stream.set_nonblocking(false).expect("blocking accepted socket");
                stream.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
                let mut bytes = vec![];
                loop {
                    let mut buffer = [0; 4096];
                    let n = stream.read(&mut buffer).expect("read");
                    if n == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&buffer[..n]);
                    let text = std::string::String::from_utf8_lossy(&bytes);
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let size = head
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if body.len() >= size {
                            break;
                        }
                    }
                }
                let text = std::string::String::from_utf8_lossy(&bytes);
                let (head, body) = text.split_once("\r\n\r\n").expect("HTTP");
                let first = head.lines().next().expect("request");
                let response = if first.starts_with("PUT /configs?") {
                    let payload: serde_json::Value = serde_json::from_str(body).expect("payload JSON");
                    let config =
                        parse_yaml(payload["payload"].as_str().expect("memory payload")).expect("configuration");
                    assert_eq!(config["profile"]["store-selected"].as_bool(), Some(false));
                    assert_eq!(config["proxy-groups"][0]["proxies"][0].as_str(), Some("REJECT"));
                    policy_rules = clash_verge_ai_guard::overseas::expected_rules(&config).expect("loaded rules");
                    selected = "REJECT".into();
                    loads += 1;
                    serde_json::json!({})
                } else if first.starts_with("PUT /proxies/") {
                    let value: serde_json::Value = serde_json::from_str(body).expect("selection");
                    selected = value["name"].as_str().expect("node").into();
                    serde_json::json!({})
                } else if first.starts_with("GET /configs ") {
                    serde_json::json!({"mode":"rule"})
                } else if first.starts_with("GET /proxies ") {
                    serde_json::json!({"proxies":{"AI Residential Front 0":{"type":"Socks5","id":"fixture-relay"},"AI Residential Egress":{"type":"Socks5","id":"fixture-residential","udp":false}}})
                } else if first.starts_with("GET /rules ") {
                    serde_json::json!({"rules":policy_rules.iter().map(|r|serde_json::json!({"type":r.kind,"payload":r.payload,"proxy":r.target})).collect::<Vec<_>>()})
                } else if first.starts_with("GET /connections ") {
                    serde_json::from_str::<serde_json::Value>(include_str!(
                        "fixtures/mihomo-1.19.33-empty-connections.json"
                    ))
                    .expect("real response shape")
                } else if first.contains("/delay?") {
                    serde_json::json!({"delay":12})
                } else if first.contains("/AI%20Residential%20Egress ") {
                    serde_json::json!({"type":"Socks5","udp":false})
                } else {
                    serde_json::json!({"type":"Selector","all":["REJECT","AI Residential Egress"],"now":selected})
                };
                let body = response.to_string();
                write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).expect("response");
            }
            loads
        });
        let mut session =
            Session::new(LocalController::from_socket(path.to_string_lossy().into_owned()).expect("controller"));
        let staged = session.stage(
            parse_yaml("proxies: [{name: fixture-relay, type: socks5, server: relay.invalid, port: 1080}]\nrules: ['MATCH,DIRECT']").expect("base"),
            import_node(
                "proxies: [{name: fake, type: socks5, server: fake.invalid, port: 1080}]",
                0,
            )
            .expect("node"),
            Some("fixture-relay"),
        );
        assert!(staged.is_ok());
        assert!(session.kernel.0.control_recovery.get().is_none(), "staged: {:?}", session.kernel.0.control_failure.get());
        let result = staged.and_then(|s| session.enable(s.generation));
        assert!(session.kernel.0.control_recovery.get().is_none(), "enable: {:?}", session.kernel.0.control_failure.get());
        session.kernel.0.unconfirmed("Service identity attestation timed out");
        session.guard.state = State::Unconfirmed;
        session.kernel.0.control_failure.set(None);
        session.tick();
        assert!(session.kernel.0.control_recovery.get() == Some(ControlRecovery::Pending));
        assert!(!latches_fault(session.guard.state, true));
        let generation = session.guard.generation;
        reconfirm_automatic_block(&mut session).expect("reconfirm the local blocking barrier");
        assert_eq!(session.guard.state, State::Blocked);
        assert!(session.guard.generation > generation);
        assert!(!session.status().exit_verified);
        assert!(!session.status().test_passed);
        assert!(session.enable(generation).is_err());
        assert!(session.kernel.0.control_recovery.get().is_none());
        session.kernel.0.failed("policy_changed");
        assert!(reconfirm_automatic_block(&mut session).is_err());
        let old_generation = session.status().generation;
        // A newly admitted controller must retain its fresh barrier status, not the old payload.
        let mut replacement = Session::new(
            LocalController::from_socket(path.to_string_lossy().into_owned()).expect("replacement controller"),
        );
        replacement.guard.generation = old_generation + 1;
        let rebound = replacement.invalidate();
        assert_eq!(rebound.state, State::Blocked);
        assert!(!rebound.configured);
        assert!(replacement.enable(old_generation).is_err());
        assert_eq!(replacement.status().state, State::Blocked);
        done.store(true, Ordering::SeqCst);
        assert_eq!(worker.join().expect("fake server"), 1);
        std::fs::remove_file(path).expect("remove socket");
        assert!(result.is_err());
        assert_ne!(session.status().state, State::Ready);
        assert!(!session.status().exit_verified);
        assert_eq!(GROUPS.len(), 1);
    }

    #[test]
    fn response_from_replaced_socket_is_not_accepted() {
        let directory = std::env::temp_dir().join(format!("as-{}", nanoid::nanoid!(8)));
        std::fs::create_dir(&directory).expect("directory");
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).expect("private");
        let path = directory.join("core.sock");
        let listener = UnixListener::bind(&path).expect("socket");
        let mut controller = LocalController::from_socket(path.to_string_lossy().into_owned()).expect("controller");
        let remote_path = path.clone();
        let worker = thread::spawn(move || {
            listener.set_nonblocking(true).expect("nonblocking");
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            let (mut stream, _) = loop {
                if let Ok(peer) = listener.accept() {
                    break peer;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "fake controller request was not received"
                );
                thread::sleep(Duration::from_millis(5));
            };
            stream.set_nonblocking(false).expect("blocking");
            stream.set_read_timeout(Some(Duration::from_secs(3))).expect("timeout");
            let mut bytes = [0; 4096];
            let _ = stream.read(&mut bytes).expect("request");
            std::fs::remove_file(&remote_path).expect("unlink");
            let replacement = UnixListener::bind(&remote_path).expect("new socket");
            let body = r#"{"type":"Selector","now":"REJECT"}"#;
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).expect("response");
            replacement
        });
        assert!(controller.selected("AI Residential Claude").is_err());
        drop(worker.join().expect("server"));
        std::fs::remove_file(path).expect("remove socket");
        std::fs::remove_dir(directory).expect("remove directory");
    }

    #[test]
    fn adapter_refuses_missing_or_shared_controller_socket() {
        assert!(LocalController::from_socket("/nonexistent/ai-guard.sock".into()).is_err());
        let public_dir = std::env::temp_dir().join(format!("ai-public-{}", nanoid::nanoid!()));
        std::fs::create_dir(&public_dir).expect("public directory");
        std::fs::set_permissions(&public_dir, std::fs::Permissions::from_mode(0o755)).expect("mode");
        let path = public_dir.join("core.sock");
        let _listener = UnixListener::bind(&path).expect("bind fake controller");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).expect("shared fake socket");
        assert!(LocalController::from_socket(path.to_string_lossy().into_owned()).is_err());
        std::fs::remove_file(path).expect("remove fake socket");
        std::fs::remove_dir(public_dir).expect("remove public directory");
    }

    #[test]
    fn foreign_owner_is_not_a_trusted_directory_boundary() {
        assert!(!trusted_socket_owners(501, 502, 501, 0o700));
        assert!(!trusted_socket_owners(502, 501, 501, 0o700));
        assert!(!trusted_socket_owners(501, 501, 501, 0o755));
        assert!(trusted_socket_owners(501, 501, 501, 0o700));
    }

    #[test]
    fn mihomo_world_mode_socket_is_authenticated_by_private_parent() {
        let directory = std::env::temp_dir().join(format!("ai-private-{}", nanoid::nanoid!()));
        std::fs::create_dir(&directory).expect("directory");
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).expect("mode");
        let path = directory.join("core.sock");
        let listener = UnixListener::bind(&path).expect("socket");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).expect("Mihomo mode");
        let controller = LocalController::from_socket(path.to_string_lossy().into_owned()).expect("private boundary");
        let alias = directory.join("alias.sock");
        std::os::unix::fs::symlink(&path, &alias).expect("symlink");
        assert!(LocalController::from_socket(alias.to_string_lossy().into_owned()).is_err());
        std::fs::remove_file(alias).expect("remove alias");
        let parent_alias = directory.with_extension("alias");
        std::os::unix::fs::symlink(&directory, &parent_alias).expect("parent alias");
        assert!(LocalController::from_socket(parent_alias.join("core.sock").to_string_lossy().into_owned()).is_err());
        std::fs::remove_file(parent_alias).expect("remove parent alias");
        std::fs::remove_file(&path).expect("unlink original socket");
        let replacement = UnixListener::bind(&path).expect("replacement");
        assert!(controller.verify_socket().is_err());
        drop(replacement);
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755)).expect("untrusted parent");
        assert!(LocalController::from_socket(path.to_string_lossy().into_owned()).is_err());
        drop(listener);
        std::fs::remove_file(path).expect("remove socket");
        std::fs::remove_dir(directory).expect("remove directory");
    }
}

fn payload_digest(payload: &serde_yaml_ng::Mapping) -> Result<String, ControlError> {
    use sha2::{Digest as _, Sha256};
    let yaml = serde_yaml_ng::to_string(payload).map_err(|_| ControlError)?;
    Ok(Sha256::digest(yaml.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}
impl LocalController {
    fn proxy_snapshot(&self) -> Result<serde_json::Map<String, serde_json::Value>, ControlError> {
        self.verify_socket()?;
        let snapshot: ProxySnapshot = self.read_json(
            "/proxies",
            "/proxies",
            "Ordinary selection snapshot unavailable; reload refused",
        )?;
        self.verify_socket()?;
        Ok(snapshot.proxies)
    }

    fn ordinary_selections(&self, payload: &serde_yaml_ng::Mapping) -> Result<Vec<(String, String)>, ControlError> {
        let live = self.proxy_snapshot()?;
        let mut selections = Vec::new();
        for group in payload
            .get("proxy-groups")
            .and_then(serde_yaml_ng::Value::as_sequence)
            .into_iter()
            .flatten()
        {
            let Some(name) = group.get("name").and_then(serde_yaml_ng::Value::as_str) else {
                continue;
            };
            if clash_verge_ai_guard::config::is_owned(name)
                || group.get("type").and_then(serde_yaml_ng::Value::as_str) != Some("select")
            {
                continue;
            }
            let Some(existing) = live.get(name) else { continue };
            if existing.get("type").and_then(serde_json::Value::as_str) != Some("Selector") {
                return Err(self.failed("Ordinary group type changed; reload refused"));
            }
            let node = existing
                .get("now")
                .and_then(serde_json::Value::as_str)
                .filter(|name| !clash_verge_ai_guard::config::is_owned(name))
                .ok_or_else(|| self.failed("Ordinary group selection unavailable; reload refused"))?;
            selections.push((name.to_owned(), node.to_owned()));
        }
        Ok(selections)
    }

    fn restore_ordinary_selections(&mut self, selections: &[(String, String)]) -> Result<(), ControlError> {
        let snapshot = self.proxy_snapshot()?;
        for (group, node) in selections {
            let current = snapshot.get(group)
                .ok_or_else(|| self.failed("Ordinary selection restore read failed"))?;
            if !current.get("all").and_then(serde_json::Value::as_array)
                .is_some_and(|choices| choices.iter().any(|v| v.as_str() == Some(node.as_str()))) {
                return Err(self.failed("Selected ordinary node missing after reload; protection remains blocked"));
            }
            if current.get("now").and_then(serde_json::Value::as_str) != Some(node.as_str()) {
                self.select(group, node)?;
            }
        }
        let restored = self.proxy_snapshot()?;
        if selections.iter().any(|(group,node)| restored.get(group).and_then(|v| v.get("now")).and_then(serde_json::Value::as_str) != Some(node.as_str())) {
            return Err(self.failed("Ordinary selection restore readback mismatch"));
        }
        Ok(())
    }

    fn chain_identity(&self, payload: &serde_yaml_ng::Mapping) -> Result<String, ControlError> {
        let chain = clash_verge_ai_guard::config::residential_chain(payload).map_err(|_| self.failed("policy_changed"))?;
        self.verify_socket()?;
        let snapshot: ProxySnapshot = self.read_json("/proxies", "/proxies", "policy_unconfirmed")?;
        self.verify_socket()?;
        chain_identity_from_snapshot(payload, &chain, &serde_json::json!({ "proxies": snapshot.proxies }))
            .map_err(|_| self.failed("identity_changed"))
    }
}

#[derive(serde::Deserialize)]
struct ProxySnapshot {
    proxies: serde_json::Map<String, serde_json::Value>,
}

fn chain_identity_from_snapshot(
    payload: &serde_yaml_ng::Mapping,
    chain: &[String],
    snapshot: &serde_json::Value,
) -> Result<String, ControlError> {
    let mut identity = Vec::new();
    if let Some(bindings) = payload.get(clash_verge_ai_guard::config::FRONT_BINDING) {
        for (name, choice) in bindings.as_mapping().ok_or(ControlError)? {
            let name = name.as_str().ok_or(ControlError)?;
            let expected = choice.as_str().ok_or(ControlError)?;
            let live = snapshot.get("proxies").and_then(|p| p.get(name)).ok_or(ControlError)?;
            if live.get("type").and_then(serde_json::Value::as_str) != Some("Selector")
                || live.get("now").and_then(serde_json::Value::as_str) != Some(expected)
            {
                return Err(ControlError);
            }
            identity.push(serde_json::json!(["follow", name, expected]));
        }
    }
    for name in chain {
        let live = snapshot.get("proxies").and_then(|p| p.get(name)).ok_or(ControlError)?;
        let group = payload
            .get("proxy-groups")
            .and_then(serde_yaml_ng::Value::as_sequence)
            .and_then(|groups| {
                groups
                    .iter()
                    .find(|g| g.get("name").and_then(serde_yaml_ng::Value::as_str) == Some(name))
            });
        if let Some(group) = group {
            let choices = group
                .get("proxies")
                .and_then(serde_yaml_ng::Value::as_sequence)
                .ok_or(ControlError)?;
            let expected = choices
                .first()
                .and_then(serde_yaml_ng::Value::as_str)
                .ok_or(ControlError)?;
            if choices.len() != 1
                || live.get("type").and_then(serde_json::Value::as_str) != Some("Selector")
                || live.get("now").and_then(serde_json::Value::as_str) != Some(expected)
                || live.get("all") != Some(&serde_json::json!([expected]))
            {
                return Err(ControlError);
            }
            identity.push(serde_json::json!([name, "Selector", expected]));
        } else {
            let id = live
                .get("id")
                .and_then(serde_json::Value::as_str)
                .filter(|v| !v.is_empty())
                .ok_or(ControlError)?;
            identity.push(serde_json::json!([name, id]));
        }
    }
    serde_json::to_string(&identity).map_err(|_| ControlError)
}
impl clash_verge_ai_guard::transaction::TransactionController for LocalController {
    fn observe_invalidation(&self, reason: &'static str) {
        if matches!(reason, "selection_changed" | "policy_changed") {
            self.failed(reason);
        }
        super::diagnostics::watchdog(reason);
    }
    fn probe_listener_absent(&mut self, port: u16) -> bool {
        super::ai_verification::listener_absent(port)
    }
    fn authorization_session_id(&self, payload: &serde_yaml_ng::Mapping) -> Option<String> {
        self.verify_socket().ok()?;
        let (revision, digest, chain) = self.load_receipt.as_ref()?;
        if &payload_digest(payload).ok()? != digest {
            self.failed("identity_changed");
            return None;
        }
        if &self.chain_identity(payload).ok()? != chain {
            self.failed("identity_changed");
            return None;
        }
        Some(format!("{}:load:{revision}:{digest}", self.evidence_session_id().ok()?))
    }
    fn load_memory(&mut self, yaml: &str) -> Result<(), ControlError> {
        let mapping: serde_yaml_ng::Mapping = serde_yaml_ng::from_str(yaml).map_err(|_| ControlError)?;
        let selections = self.ordinary_selections(&mapping)?;
        self.load_receipt = None;
        self.loaded_policy_rules = None;
        self.loaded_overseas_policy = false;
        self.loaded_routing_policy = None;
        self.load_revision = self.load_revision.checked_add(1).ok_or(ControlError)?;
        self.verify_socket()?;
        let context = self.api.load_ctx();
        let request = context
            .build_request(reqwest::Method::PUT, "/configs?force=false")
            .map_err(|_| ControlError)?
            .json(&serde_json::json!({"payload": yaml}));
        let response = self
            .runtime
            .block_on(async { request.send().await })
            .map_err(|_| ControlError)?;
        self.verify_socket()?;
        if response.status().is_success() {
            self.restore_ordinary_selections(&selections)?;
            self.loaded_routing_policy =
                clash_verge_ai_guard::overseas::policy(&mapping).map_err(|_| ControlError)?;
            self.loaded_overseas_policy = self.loaded_routing_policy.is_some();
            self.loaded_policy_rules =
                Some(clash_verge_ai_guard::overseas::expected_rules(&mapping).map_err(|_| ControlError)?);
            self.load_receipt = self
                .chain_identity(&mapping)
                .ok()
                .map(|chain| payload_digest(&mapping).map(|digest| (self.load_revision, digest, chain)))
                .transpose()?;
            Ok(())
        } else {
            Err(ControlError)
        }
    }

    fn policy_intact(&mut self) -> Result<bool, ControlError> {
        self.verify_socket()?;
        use clash_verge_ai_guard::{
            guard::{GROUPS, RESIDENTIAL},
            transaction::expected_rules,
        };
        #[derive(serde::Deserialize)]
        struct Mode {
            mode: String,
        }
        #[derive(serde::Deserialize)]
        struct Group {
            #[serde(rename = "type")]
            kind: String,
            all: Vec<String>,
            now: String,
        }
        #[derive(serde::Deserialize)]
        struct Node {
            #[serde(rename = "type")]
            kind: String,
            udp: bool,
        }
        #[derive(serde::Deserialize)]
        struct Rules {
            rules: Vec<LiveRule>,
        }
        #[derive(serde::Deserialize)]
        struct LiveRule {
            #[serde(rename = "type")]
            kind: String,
            payload: String,
            proxy: String,
            #[serde(default)]
            extra: LiveRuleExtra,
        }
        #[derive(Default, serde::Deserialize)]
        struct LiveRuleExtra {
            #[serde(default)]
            disabled: bool,
        }
        let base: Mode = self.read_json("/configs", "/configs", "policy_unconfirmed")?;
        if base.mode != "rule" {
            self.failed("policy_changed");
            return Ok(false);
        }
        for name in GROUPS {
            let group: Group = self.read_proxy(name, "policy_unconfirmed")?;
            if group.kind != "Selector"
                || group.all != ["REJECT", RESIDENTIAL]
                || !matches!(group.now.as_str(), "REJECT" | RESIDENTIAL)
            {
                self.failed("policy_changed");
                return Ok(false);
            }
        }
        let node: Node = self.read_proxy(RESIDENTIAL, "policy_unconfirmed")?;
        if node.udp || !matches!(node.kind.as_str(), "Socks5" | "Http") {
            self.failed("policy_changed");
            return Ok(false);
        }
        let rules: Rules = self.read_json("/rules", "/rules", "policy_unconfirmed")?;
        let fallback;
        let expected = match self.loaded_policy_rules.as_ref() {
            Some(expected) => expected,
            None => {
                fallback = expected_rules();
                &fallback
            }
        };
        let intact = rules.rules.len() >= expected.len()
            && (!self.loaded_overseas_policy || rules.rules.len() == expected.len())
            && rules.rules.iter().zip(expected).all(|(actual, expected)| {
                (actual.kind.as_str(), actual.proxy.as_str(), actual.extra.disabled)
                    == (expected.kind.as_str(), expected.target.as_str(), expected.disabled)
                    && (actual.payload == expected.payload
                        || actual.payload.replace("(Network,udp)", "(Network,UDP)") == expected.payload)
            });
        self.verify_socket()?;
        if !intact { self.failed("policy_changed"); }
        Ok(intact)
    }
}

use clash_verge_ai_guard::transaction::{Session, Status};
use std::sync::{
    LazyLock, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
static EPOCH: AtomicU64 = AtomicU64::new(0);
static OBSERVED_EPOCH: AtomicU64 = AtomicU64::new(0);
pub static BOOT_FINISHED: AtomicBool = AtomicBool::new(false);
static STOPPING: AtomicBool = AtomicBool::new(false);
static RELOADING: AtomicBool = AtomicBool::new(false);
static ACTIVE_SAVED_VERSION: AtomicU64 = AtomicU64::new(0);
static MONITOR_STARTED: AtomicBool = AtomicBool::new(false);
#[derive(Clone, serde::Serialize)]
pub struct DisplayStatus {
    #[serde(flatten)]
    pub protection: Status,
    pub operation_stage: &'static str,
    pub issue: Option<&'static str>,
    pub mixed_port: u16,
    pub saved: super::ai_saved::SavedStatus,
    pub evidence: Option<super::ai_evidence::Evidence>,
    pub dns: Option<super::ai_dns::Evidence>,
    pub system_proxy: &'static str,
    pub probe_diagnostic: Option<ProbeDiagnostic>,
    pub control_diagnostic: Option<ControlDiagnostic>,
    pub attempt_result: Option<super::ai_attempt::ResultRecord>,
    pub exit_verification: Option<super::ai_verification::ExitStatus>,
}
impl DisplayStatus {
    pub fn retain_current_exit(&mut self) {
        if self.protection.restored || !self.protection.exit_verified
            || !self.exit_verification.as_ref().is_some_and(|exit| {
                exit.generation == self.protection.generation
                    && exit.session_id.is_some()
                    && exit.session_id.as_deref() == self.evidence.as_ref().and_then(|e| e.session_id.as_deref())
            })
        {
            self.exit_verification = None;
        }
    }
}
static DISPLAY: LazyLock<Mutex<DisplayStatus>> = LazyLock::new(|| {
    Mutex::new(DisplayStatus {
        protection: unavailable_status(),
        operation_stage: "controller",
        issue: None,
        probe_diagnostic: None,
        control_diagnostic: None,
        attempt_result: None,
        exit_verification: None,
        mixed_port: crate::constants::network::ports::DEFAULT_MIXED,
        system_proxy: "unknown",
        saved: super::ai_saved::status(),
        evidence: None,
        dns: None,
    })
});
pub fn display_status(mixed_port: u16) -> DisplayStatus {
    let mut state = DISPLAY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    state.attempt_result = super::ai_attempt::snapshot();
    state.mixed_port = mixed_port;
    state.saved = super::ai_saved::status();
    if let Some(issue) = super::ai_saved::runtime_issue() {
        state.issue = Some(issue);
        state.protection.exit_verified = false;
        state.protection.test_passed = false;
        state.exit_verification = None;
    }
    state
}
/// Status reads must not create a controller or run the mutating session recovery path.
pub(crate) fn read_session_snapshot(
    generation: u64,
    pid: Option<u32>,
    listeners: &super::ai_evidence::StatusListeners,
) -> Option<(Status, super::ai_evidence::Evidence)> {
    let epoch = operation_epoch();
    if STOPPING.load(Ordering::SeqCst) || OBSERVED_EPOCH.load(Ordering::SeqCst) != epoch {
        return None;
    }
    let mut owner = SESSION.lock().ok()?;
    let session = owner.as_mut()?;
    if session.guard.generation != generation || managed_identity()?.pid != pid? {
        return None;
    }
    let mut evidence = session.kernel.0.evidence(generation, listeners);
    // The receipt also checks the live node/selector identity and exact loaded payload.
    let (status, session_id) = session.status_with_session();
    evidence.session_id = session_id;
    if evidence.session_id.is_none() {
        evidence.business_routes.clear();
    }
    if STOPPING.load(Ordering::SeqCst) || operation_epoch() != epoch || session.kernel.0.evidence_session_id().is_err()
    {
        return None;
    }
    let snapshot = (status, evidence);
    drop(owner);
    Some(snapshot)
}

pub fn current_operation_stage() -> &'static str {
    DISPLAY.lock().map_or("controller", |s| s.operation_stage)
}
pub fn routing_policy() -> Option<clash_verge_ai_guard::overseas::Policy> {
    let epoch = operation_epoch();
    if STOPPING.load(Ordering::SeqCst) || OBSERVED_EPOCH.load(Ordering::SeqCst) != epoch {
        return None;
    }
    let owner = SESSION.lock().ok()?;
    let session = owner.as_ref()?;
    if session.status().restored
        || session.status().state == clash_verge_ai_guard::guard::State::Unconfirmed
        || session.kernel.0.managed_identity != managed_identity()
        || operation_epoch() != epoch
    {
        return None;
    }
    let policy = session.kernel.0.loaded_routing_policy.clone();
    drop(owner);
    policy
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct DnsCheckSession {
    pub identity: (u32, u64),
    pub epoch: u64,
    pub generation: u64,
    pub session_id: String,
    pub policy: clash_verge_ai_guard::overseas::Policy,
}

pub(super) fn dns_check_session() -> Option<DnsCheckSession> {
    let epoch = operation_epoch();
    if is_stopping() || OBSERVED_EPOCH.load(Ordering::SeqCst) != epoch {
        return None;
    }
    let owner = SESSION.lock().ok()?;
    let session = owner.as_ref()?;
    let status = session.status();
    let identity = managed_identity()?;
    if status.restored
        || status.state != clash_verge_ai_guard::guard::State::Ready
        || !status.exit_verified
        || session.kernel.0.managed_identity != Some(identity)
    {
        return None;
    }
    let result = DnsCheckSession {
        identity: (identity.pid, identity.generation),
        epoch,
        generation: status.generation,
        session_id: session.loaded_session_id()?,
        policy: session.kernel.0.loaded_routing_policy.clone()?,
    };
    drop(owner);
    (!is_stopping() && operation_epoch() == epoch).then_some(result)
}
pub fn record_exit_verification(exit: super::ai_verification::ExitStatus) {
    if let Ok(mut state) = DISPLAY.lock() {
        state.exit_verification = Some(exit);
    }
}
fn record_status(status: Status, issue: Option<&'static str>) {
    if status.state == clash_verge_ai_guard::guard::State::Ready && status.exit_verified && issue.is_none() {
        super::ai_saved::confirm_runtime();
    }
    super::ai_dns::sync(status.restored || status.state == clash_verge_ai_guard::guard::State::Ready);
    if let Ok(mut state) = DISPLAY.lock() {
        let issue = issue.or_else(|| {
            (status.state == clash_verge_ai_guard::guard::State::Unconfirmed
                && state.protection.generation == status.generation)
                .then_some(state.issue)
                .flatten()
        });
        super::diagnostics::record(super::diagnostics::Detail::Protection {
            state: super::diagnostics::Code::new(match status.state {
                clash_verge_ai_guard::guard::State::Blocked => "Blocked",
                clash_verge_ai_guard::guard::State::Testing => "Testing",
                clash_verge_ai_guard::guard::State::Ready => "Ready",
                clash_verge_ai_guard::guard::State::Tripped => "Tripped",
                clash_verge_ai_guard::guard::State::Unconfirmed => "Unconfirmed",
            }),
            generation: status.generation,
            epoch: operation_epoch(),
            exit_verified: status.exit_verified,
            reason: super::diagnostics::Code::new(issue.unwrap_or("ok")),
        });
        if !status.exit_verified
            || state.exit_verification.as_ref().is_some_and(|exit| exit.generation != status.generation)
        {
            state.exit_verification = None;
        }
        state.protection = status;
        state.issue = issue;
    }
}
static SESSION: LazyLock<Mutex<Option<Session<LocalController>>>> = LazyLock::new(|| Mutex::new(None));
#[derive(Clone, Copy, PartialEq, Eq)]
struct ManagedIdentity {
    pid: u32,
    generation: u64,
}
#[derive(Clone, Copy)]
struct ManagedEntry {
    identity: ManagedIdentity,
    port: u16,
}
static MANAGED_ENTRY: LazyLock<Mutex<Option<ManagedEntry>>> = LazyLock::new(|| Mutex::new(None));
fn entry_matches(entry: ManagedEntry, current: Option<ManagedIdentity>, listening: bool) -> bool {
    entry.port != 0 && same_managed_identity(entry.identity, current) && listening
}
/// No desired-port fallback: authority belongs to a verified listener and core generation.
pub(crate) fn verified_mixed_port() -> anyhow::Result<u16> {
    let entry = MANAGED_ENTRY
        .lock()
        .map_err(|_| anyhow::anyhow!("Guard listener state unavailable"))?
        .ok_or_else(|| anyhow::anyhow!("Guard listener is not confirmed"))?;
    let listening = super::ai_evidence::listener_state(Some(entry.identity.pid), Some(entry.port)) == "listening";
    anyhow::ensure!(
        entry_matches(entry, managed_identity(), listening),
        "Guard listener generation is not confirmed"
    );
    Ok(entry.port)
}
static SESSION_GENERATION: AtomicU64 = AtomicU64::new(0);
fn same_managed_identity(expected: ManagedIdentity, current: Option<ManagedIdentity>) -> bool {
    current == Some(expected)
}
pub(crate) fn managed_core_identity() -> Option<(u32, u64)> {
    managed_identity().map(|identity| (identity.pid, identity.generation))
}

fn managed_identity() -> Option<ManagedIdentity> {
    let core = super::CoreManager::global();
    Some(ManagedIdentity {
        pid: match *core.get_running_mode() {
            super::manager::RunningMode::Sidecar => core.get_running_sidecar_pid()?,
            super::manager::RunningMode::Service => super::service::guard_service_pid()?,
            super::manager::RunningMode::NotRunning => return None,
        },
        generation: core.current_core_readiness_generation()?,
    })
}
/// Binds protection after a managed configuration is applied, never from a UI status refresh.
pub async fn managed_core_started(pid: u32) {
    managed_core_started_with_config(pid, None).await;
}
pub(crate) async fn managed_core_started_with_config(pid: u32, startup_config: Option<serde_yaml_ng::Mapping>) {
    if !super::ai_isolation::ENABLED {
        return;
    }
    let desired_port = crate::config::MixedPort::desired().await;
    let runtime_config = match startup_config {
        Some(config) => Some(config),
        None => crate::config::Config::runtime().await.data_arc().config.clone(),
    };
    super::ai_saved::record_applied_runtime(runtime_config.as_ref());
    let startup_rules = runtime_config
        .as_ref()
        .and_then(|c| clash_verge_ai_guard::overseas::expected_rules(c).ok());
    let startup_policy = runtime_config
        .as_ref()
        .and_then(|c| clash_verge_ai_guard::overseas::policy(c).ok().flatten());
    let startup_overseas = startup_policy.is_some();
    if let Ok(mut entry) = MANAGED_ENTRY.lock() {
        *entry = None;
    }
    request_block(); // invalidates tickets even when controller admission fails
    let _ = tauri::async_runtime::spawn_blocking(move || {
        let result = (|| -> Result<(), &'static str> {
            let expected = managed_identity()
                .filter(|i| i.pid == pid)
                .ok_or("Managed core generation unavailable")?;
            let mut owner = SESSION.lock().map_err(|_| "Protection state unconfirmed")?;
            if STOPPING.load(Ordering::SeqCst) {
                return Err("Protection shutdown in progress");
            }
            let admitted_epoch = EPOCH.load(Ordering::SeqCst);
            let previous_generation = owner.as_ref().map_or(0, |s| s.status().generation);
            SESSION_GENERATION.fetch_max(previous_generation, Ordering::SeqCst);
            let next_generation = SESSION_GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
            *owner = None; // retire stale credentials, tickets and socket; never reuse them
            record_status(
                unavailable_status(),
                Some("Managed core protection initialization pending"),
            );
            if super::ai_evidence::listener_state(Some(pid), Some(desired_port)) != "listening"
                || !super::ai_dns::is_running()
            {
                return Err("Managed core listeners are not confirmed");
            }
            for udp in [false, true] {
                if super::ai_evidence::listener_transport_state(Some(pid), Some(super::ai_dns::CORE_PORT), udp)
                    != "listening"
                {
                    return Err("Managed DNS listener ownership unconfirmed");
                }
            }
            let mut controller = LocalController::new().map_err(|_| "Managed controller unavailable")?;
            use clash_verge_ai_guard::transaction::TransactionController as _;
            if !super::ai_evidence::owns_unix_socket(pid, &controller.socket_path)
                || !same_managed_identity(expected, managed_identity())
                || controller.verify_socket().is_err()
            {
                return Err("Managed controller identity changed");
            }
            controller.managed_identity = Some(expected);
            if desired_port == 0 || controller.read_mixed_port().ok() != Some(desired_port) {
                return Err("Managed mixed port readback mismatch");
            }
            controller.loaded_policy_rules = Some(startup_rules.ok_or("Managed startup policy unavailable")?);
            controller.loaded_overseas_policy = startup_overseas;
            controller.loaded_routing_policy = startup_policy.clone();
            if !controller.policy_intact().unwrap_or(false) {
                return Err("Managed protection policy unconfirmed");
            }
            let mut session = Session::new(controller);
            session.kernel.1 = startup_policy.into_iter().collect();
            session.guard.generation = next_generation;
            session.invalidate(); // existing barrier: REJECT/readback and scoped cleanup, no authentication
            if !same_managed_identity(expected, managed_identity()) {
                return Err("Managed controller identity changed");
            }
            // The startup barrier already handled this epoch; a status read must not repeat cleanup.
            OBSERVED_EPOCH.store(admitted_epoch, Ordering::SeqCst);
            let barrier_issue = if session.status().state == clash_verge_ai_guard::guard::State::Unconfirmed {
                Some(
                    session
                        .kernel
                        .0
                        .control_failure
                        .get()
                        .unwrap_or("Startup barrier readback or empty-connection postcondition failed"),
                )
            } else {
                None
            };
            record_status(session.status(), barrier_issue);
            *MANAGED_ENTRY.lock().map_err(|_| "Managed entry unavailable")? = Some(ManagedEntry {
                identity: expected,
                port: desired_port,
            });
            *owner = Some(session);
            drop(owner);
            Ok(())
        })();
        if let Err(error) = result {
            record_status(unavailable_status(), Some(error));
        }
    })
    .await;
}

pub async fn managed_configuration_reloaded(yaml: &str) -> anyhow::Result<()> {
    if !super::ai_isolation::ENABLED {
        return Ok(());
    }
    let identity = managed_identity()
        .ok_or_else(|| anyhow::anyhow!("Managed core identity is unavailable after reload"))?;
    let config = serde_yaml_ng::from_str(yaml)?;
    managed_core_started_with_config(identity.pid, Some(config)).await;
    anyhow::ensure!(
        tauri::async_runtime::spawn_blocking(routing_policy).await?.is_some(),
        "Reloaded routing protection could not be confirmed"
    );
    Ok(())
}

const fn ready_for_proxy(status: &Status, generation: u64, epoch: u64, current_epoch: u64, dns_allowed: bool) -> bool {
    use clash_verge_ai_guard::guard::State;
    !status.restored
        && status.generation == generation
        && generation != 0
        && epoch == current_epoch
        && match status.state {
            State::Ready => status.configured && dns_allowed,
            State::Blocked | State::Tripped => !dns_allowed,
            State::Testing | State::Unconfirmed => false,
        }
}
fn residential_takeover_matches(status: &Status, actual: Option<&str>, generation: u64, receipt: &str) -> bool {
    status.state == clash_verge_ai_guard::guard::State::Ready
        && status.configured
        && !status.restored
        && status.exit_verified
        && status.generation == generation
        && generation != 0
        && !receipt.is_empty()
        && actual == Some(receipt)
}

fn takeover_mode_matches(status: &Status, actual: Option<&str>, expected: Option<(u64, &str)>) -> bool {
    match expected {
        Some((generation, receipt)) => residential_takeover_matches(status, actual, generation, receipt),
        None => {
            status.state != clash_verge_ai_guard::guard::State::Ready
                || actual
                    .is_some_and(|receipt| residential_takeover_matches(status, actual, status.generation, receipt))
        }
    }
}

#[cfg(test)]
mod residential_takeover_tests {
    use super::*;
    #[test]
    fn displayed_exit_requires_current_verified_load_receipt() {
        let mut protection = unavailable_status();
        protection.generation = 5;
        protection.exit_verified = true;
        let mut evidence = super::super::ai_evidence::Evidence::unknown(5);
        evidence.session_id = Some("load:2".into());
        let display = DisplayStatus {
            protection, operation_stage: "verify", issue: None, mixed_port: 7890,
            saved: super::super::ai_saved::SavedStatus { saved: true, version: 1, resume: super::super::ai_saved::Resume::Manual, error: None, profiles: super::super::ai_profiles::Profiles::default().snapshot() },
            evidence: Some(evidence), dns: None, system_proxy: "unknown", probe_diagnostic: None, control_diagnostic: None, attempt_result: None,
            exit_verification: Some(super::super::ai_verification::ExitStatus {
                generation: 5, session_id: Some("load:2".into()), observed_at_ms: 1000, policy: "fixed",
                expected_ip: Some("203.0.113.7".into()), echo_ip: Some("203.0.113.7".into()), is_residential: None, renewal_enabled: true,
            }),
        };
        for changed in 0..5 {
            let mut sample = display.clone();
            match changed {
                1 => sample.protection.generation += 1,
                2 => sample.evidence.as_mut().unwrap().session_id = Some("load:3".into()),
                3 => sample.protection.exit_verified = false,
                4 => sample.protection.restored = true,
                _ => {},
            }
            sample.retain_current_exit();
            assert_eq!(sample.exit_verification.is_some(), changed == 0);
        }
    }
    #[test]
    fn outer_takeover_modes_preserve_blocked_ordinary_access_without_authorizing_ai() {
        let mut status = unavailable_status();
        status.state = clash_verge_ai_guard::guard::State::Blocked;
        status.generation = 5;
        assert!(takeover_mode_matches(&status, None, None));
        assert!(ready_for_proxy(&status, 5, 1, 1, false));
        assert!(!takeover_mode_matches(&status, None, Some((5, "receipt"))));
        status.state = clash_verge_ai_guard::guard::State::Ready;
        status.configured = true;
        status.exit_verified = true;
        assert!(!takeover_mode_matches(&status, None, None));
        assert!(takeover_mode_matches(&status, Some("receipt"), None));
        assert!(takeover_mode_matches(&status, Some("receipt"), Some((5, "receipt"))));
        assert!(!takeover_mode_matches(&status, Some("receipt"), Some((6, "receipt"))));
    }
    #[test]
    fn only_ready_current_verified_receipt_may_finish_takeover() {
        let mut status = unavailable_status();
        status.state = clash_verge_ai_guard::guard::State::Ready;
        status.configured = true;
        status.exit_verified = true;
        status.generation = 5;
        assert!(residential_takeover_matches(&status, Some("load:2"), 5, "load:2"));
        for actual in [None, Some("load:3")] {
            assert!(!residential_takeover_matches(&status, actual, 5, "load:2"));
        }
        assert!(!residential_takeover_matches(&status, Some("load:2"), 6, "load:2"));
        status.exit_verified = false;
        assert!(!residential_takeover_matches(&status, Some("load:2"), 5, "load:2"));
        status.exit_verified = true;
        status.state = clash_verge_ai_guard::guard::State::Blocked;
        assert!(!residential_takeover_matches(&status, Some("load:2"), 5, "load:2"));
    }
}

/// Serialize explicit takeover with verification, blocking and managed core rebinding.
/// The callback rechecks the same capability immediately before and after the OS commit.
pub(super) fn with_proxy_ready<T>(
    operation: impl FnOnce(&mut dyn FnMut() -> anyhow::Result<()>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    with_proxy_ready_bound(None, operation)
}

pub(super) fn with_proxy_ready_bound<T>(
    expected: Option<(u64, &str)>,
    operation: impl FnOnce(&mut dyn FnMut() -> anyhow::Result<()>) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    use anyhow::{anyhow, ensure};
    use clash_verge_ai_guard::{
        guard::{GROUPS, RESIDENTIAL},
        transaction::TransactionController as _,
    };
    let mut owner = SESSION.lock().map_err(|_| anyhow!("Residential session unavailable"))?;
    let session = owner
        .as_mut()
        .ok_or_else(|| anyhow!("Residential session unavailable"))?;
    let generation = session.status().generation;
    let epoch = EPOCH.load(Ordering::SeqCst);
    let identity = session
        .kernel
        .0
        .managed_identity
        .ok_or_else(|| anyhow!("Residential core identity unconfirmed"))?;
    let mut check = || {
        let result = (|| {
            ensure!(
                takeover_mode_matches(&session.status(), session.loaded_session_id().as_deref(), expected),
                "Residential takeover receipt changed; verify the current entry"
            );
            ensure!(
                BOOT_FINISHED.load(Ordering::SeqCst) && !STOPPING.load(Ordering::SeqCst)
                    && super::ai_auto_takeover::power_available(),
                "Residential session not ready"
            );
            ensure!(
                ready_for_proxy(
                    &session.status(),
                    generation,
                    epoch,
                    EPOCH.load(Ordering::SeqCst),
                    super::ai_dns::is_allowed()
                ),
                "AI protection and DNS must be confirmed before proxy takeover"
            );
            ensure!(
                same_managed_identity(identity, managed_identity()) && session.kernel.0.verify_socket().is_ok(),
                "Residential core identity changed"
            );
            let saved_version = ACTIVE_SAVED_VERSION.load(Ordering::SeqCst);
            if saved_version != 0 && session.status().state == clash_verge_ai_guard::guard::State::Ready {
                super::ai_saved::verify_running(saved_version)
                    .map_err(|_| anyhow!("Residential saved configuration changed"))?;
            }
            ensure!(
                session.kernel.0.policy_intact().unwrap_or(false),
                "Guard policy is not confirmed"
            );
            let expected_selection = if session.status().state == clash_verge_ai_guard::guard::State::Ready {
                RESIDENTIAL
            } else {
                "REJECT"
            };
            ensure!(
                GROUPS
                    .iter()
                    .all(|g| session.kernel.0.selected(g).is_ok_and(|v| v == expected_selection)),
                "Residential route selection changed"
            );
            ensure!(
                EPOCH.load(Ordering::SeqCst) == epoch
                    && same_managed_identity(identity, managed_identity())
                    && ready_for_proxy(
                        &session.status(),
                        generation,
                        epoch,
                        EPOCH.load(Ordering::SeqCst),
                        super::ai_dns::is_allowed()
                    ),
                "Residential session changed during takeover"
            );
            Ok(())
        })();
        if result.is_err() && session.status().state == clash_verge_ai_guard::guard::State::Ready {
            super::ai_dns::sync(false);
            session.invalidate();
            record_status(session.status(), Some("Residential session changed during takeover"));
        }
        result
    };
    check()?;
    let result = operation(&mut check);
    if result.is_err() && session.status().state == clash_verge_ai_guard::guard::State::Ready {
        super::ai_dns::sync(false);
        session.invalidate();
        record_status(
            session.status(),
            Some("Proxy takeover failed; residential allowance revoked"),
        );
    }
    drop(owner);
    result
}

fn latches_fault(state: clash_verge_ai_guard::guard::State, transient: bool) -> bool {
    state == clash_verge_ai_guard::guard::State::Tripped
        || (!transient && state == clash_verge_ai_guard::guard::State::Unconfirmed)
}

pub(super) fn automatic_recovery_pending() -> bool {
    SESSION.try_lock().ok().is_some_and(|owner| owner.as_ref().is_some_and(|session| {
        session.guard.state == clash_verge_ai_guard::guard::State::Unconfirmed
            && session.kernel.0.control_recovery.get() == Some(ControlRecovery::Pending)
    }))
}

pub(super) fn reconfirm_automatic_block(session: &mut Session<LocalController>) -> Result<(), &'static str> {
    use clash_verge_ai_guard::{guard::State, transaction::TransactionController as _};
    if session.kernel.0.control_recovery.get() == Some(ControlRecovery::Terminal) {
        return Err("Residential control identity or policy changed");
    }
    if session.kernel.0.control_recovery.get() == Some(ControlRecovery::Pending) {
        let blocked = session.invalidate();
        if blocked.state != State::Blocked || !session.kernel.0.policy_intact().unwrap_or(false) {
            return Err("Residential blocking reconfirmation failed");
        }
        if session.kernel.0.control_recovery.get() == Some(ControlRecovery::Terminal) {
            return Err("Residential control identity or policy changed");
        }
        session.kernel.0.control_recovery.set(None);
    }
    if session.guard.state != State::Blocked {
        return Err("Residential blocking is unconfirmed");
    }
    Ok(())
}

pub(crate) fn portable_config(source: &serde_yaml_ng::Mapping) -> Result<Option<serde_yaml_ng::Mapping>, &'static str> {
    if STOPPING.load(Ordering::SeqCst) {
        return Err("Protection shutdown in progress");
    }
    let owner = SESSION.lock().map_err(|_| "Protection state unavailable")?;
    let Some(session) = owner.as_ref() else {
        return Ok(None);
    };
    if !session.has_loaded_config() {
        return Ok(None);
    }
    if !session.source_matches(source) {
        return Err("Loaded residential settings do not match this subscription; load them again before exporting");
    }
    let result = session.portable_config().map(Some);
    drop(owner);
    result
}

pub fn with_session<T>(
    operation: impl FnOnce(&mut Session<LocalController>) -> Result<T, &'static str>,
) -> Result<T, &'static str> {
    if STOPPING.load(Ordering::SeqCst) {
        return Err("Protection shutdown in progress");
    }
    if RELOADING.load(Ordering::SeqCst) {
        return Err("Residential configuration reload in progress");
    }
    let mut owner = SESSION.lock().map_err(|_| "Protection state unconfirmed")?;
    if STOPPING.load(Ordering::SeqCst) {
        return Err("Protection shutdown in progress");
    }
    if RELOADING.load(Ordering::SeqCst) {
        return Err("Residential configuration reload in progress");
    }
    if owner.is_none() {
        if super::ai_isolation::ENABLED {
            return Err("Managed core protection has not initialized");
        }
        let path = IClashTemp::guard_external_controller_ipc();
        let error = if !std::path::Path::new(&path).exists() {
            "Local controller socket is missing"
        } else if validate_socket_access(std::path::Path::new(&path)).is_err() {
            "Local controller permissions are unsafe"
        } else {
            "Local core is unreachable or returned an invalid API response"
        };
        let controller = LocalController::new().map_err(|_| {
            record_status(unavailable_status(), Some(error));
            error
        })?;
        let mut session = Session::new(controller);
        session.invalidate();
        *owner = Some(session);
    }
    let session = owner.as_mut().ok_or("Protection state unavailable")?;
    let epoch = EPOCH.load(Ordering::SeqCst);
    if OBSERVED_EPOCH.swap(epoch, Ordering::SeqCst) != epoch {
        session.invalidate();
    }
    session.kernel.0.control_failure.set(None);
    let mut result = operation(session);
    if session.status().state == clash_verge_ai_guard::guard::State::Ready && !super::ai_dns::is_running() {
        session.invalidate();
        result = Err("DNS guard is unconfirmed; residential allowance refused");
    }
    if session.guard.state == clash_verge_ai_guard::guard::State::Ready
        && session.kernel.0.control_recovery.get() == Some(ControlRecovery::Pending)
    {
        session.invalidate();
        result = Err("Residential blocking is unconfirmed");
    }
    if session.kernel.0.control_recovery.get() == Some(ControlRecovery::Terminal) {
        session.invalidate();
        result = Err("Residential control identity or policy changed");
        if let Err(error) = super::ai_auto_takeover::revoke() {
            result = Err(error);
        }
    }
    // An attestation that could not be sampled is not a tripped chain: keep blocking, keep the
    // saved record resumable, and let the next operation re-confirm instead of demanding manual recovery.
    if BOOT_FINISHED.load(Ordering::SeqCst)
        && latches_fault(session.status().state, session.kernel.0.control_recovery.get() == Some(ControlRecovery::Pending))
        && let Err(error) = super::ai_saved::latch(super::ai_saved::Resume::Fault)
    {
        session.invalidate();
        result = Err(error);
    }
    if EPOCH.load(Ordering::SeqCst) != epoch {
        session.invalidate();
        let error = "Power transition invalidated this operation; manual recovery required";
        record_status(session.status(), Some(error));
        return Err(error);
    }
    record_status(
        session.status(),
        result
            .as_ref()
            .err()
            .copied()
            .or_else(|| session.kernel.0.control_failure.get()),
    );
    if let Ok(mut state) = DISPLAY.lock() {
        state.probe_diagnostic = session.kernel.0.probe_diagnostic.clone();
        state.control_diagnostic = session.kernel.0.control_diagnostic.get();
    }
    drop(owner);
    result
}

pub fn request_block() {
    super::ai_dns::sync(false);
    EPOCH.fetch_add(1, Ordering::SeqCst);
    super::diagnostics::watchdog("block_requested");
}

pub async fn invalidate() {
    if BOOT_FINISHED.load(Ordering::SeqCst) && !STOPPING.load(Ordering::SeqCst) {
        let _ = super::ai_saved::latch(super::ai_saved::Resume::Invalidated);
        ACTIVE_SAVED_VERSION.store(0, Ordering::SeqCst);
    }
    let _ = tauri::async_runtime::spawn_blocking(|| {
        if let Ok(mut owner) = SESSION.lock()
            && let Some(session) = owner.as_mut()
        {
            session.invalidate();
            record_status(session.status(), None);
        }
    })
    .await;
}

pub fn start_monitor() {
    if MONITOR_STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    super::diagnostics::start_monitor();
    #[cfg(target_os = "macos")]
    register_power_notifications();
    #[cfg(target_os = "macos")]
    super::ai_auto_takeover::start();
    tauri::async_runtime::spawn(async {
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            if !BOOT_FINISHED.load(Ordering::SeqCst) || STOPPING.load(Ordering::SeqCst) {
                continue;
            }
            // Local watchdog checks must not queue behind unrelated configuration writes.
            let result = tauri::async_runtime::spawn_blocking(|| {
                with_session(|s| {
                    if s.kernel.0.verify_socket().is_err()
                        || s.kernel
                            .0
                            .read_json::<tauri_plugin_mihomo::models::MihomoVersion>(
                                "/version",
                                "/version",
                                "core_unreachable",
                            )
                            .is_err()
                    {
                        super::diagnostics::watchdog("core_unreachable");
                        s.invalidate();
                        return Err("Local core is unreachable or returned an invalid API response");
                    }
                    s.tick();
                    let version = ACTIVE_SAVED_VERSION.load(Ordering::SeqCst);
                    if version != 0
                        && s.status().state == clash_verge_ai_guard::guard::State::Ready
                        && let Err(error) = super::ai_saved::verify_running(version)
                    {
                        super::diagnostics::watchdog(error);
                        s.invalidate();
                        return Err(error);
                    }
                    Ok(())
                })
            })
            .await;
            if !matches!(result, Ok(Ok(()))) {
                super::ai_dns::sync(false);
            }
        }
    });
}

pub const fn unavailable_status() -> Status {
    Status {
        state: clash_verge_ai_guard::guard::State::Unconfirmed,
        generation: 0,
        configured: false,
        restored: false,
        last_probe: None,
        exit_verified: false,
        test_passed: false,
    }
}

// NSWorkspace delivers sleep/wake notifications even while all app windows are closed.
#[cfg(target_os = "macos")]
fn register_power_notifications() {
    use objc2_app_kit::{NSWorkspace, NSWorkspaceDidWakeNotification, NSWorkspaceWillSleepNotification};
    let center = NSWorkspace::sharedWorkspace().notificationCenter();
    for (name, code) in unsafe { [(NSWorkspaceWillSleepNotification, "sleep"), (NSWorkspaceDidWakeNotification, "wake")] } {
        let callback = block2::RcBlock::new(move |_: std::ptr::NonNull<objc2_foundation::NSNotification>| {
            let power = super::ai_auto_takeover::suspend_for_power(code);
            EPOCH.fetch_add(1, Ordering::SeqCst);
            super::diagnostics::lifecycle(code);
            tauri::async_runtime::spawn(async move {
                let _write = crate::config::Config::lock_config_write().await;
                let _life = super::CoreManager::global().lifecycle_lock.lock().await;
                if super::ai_auto_takeover::power_generation() != power { return; }
                invalidate().await;
                if code == "wake" {
                    super::ai_auto_takeover::finish_power_wake(power);
                }
            });
        });
        // Intentionally retained for process lifetime: the observer must outlive windows.
        let observer = unsafe { center.addObserverForName_object_queue_usingBlock(Some(name), None, None, &callback) };
        std::mem::forget(observer);
    }
}

pub(crate) struct ReloadGuard;
impl ReloadGuard {
    fn new() -> Self {
        RELOADING.store(true, Ordering::SeqCst);
        Self
    }
}
impl Drop for ReloadGuard {
    fn drop(&mut self) {
        RELOADING.store(false, Ordering::SeqCst);
    }
}

pub(crate) async fn before_reload(cause: super::ai_auto_takeover::ReloadCause) -> anyhow::Result<ReloadGuard> {
    if BOOT_FINISHED.load(Ordering::SeqCst) && !STOPPING.load(Ordering::SeqCst) {
        super::diagnostics::watchdog("configuration_reload");
        request_block();
        super::ai_auto_takeover::before_reload(cause).map_err(anyhow::Error::msg)?;
        let saved = super::ai_saved::latch(super::ai_saved::Resume::Invalidated);
        ACTIVE_SAVED_VERSION.store(0, Ordering::SeqCst);
        if let Err(error) = saved {
            invalidate().await;
            return Err(anyhow::anyhow!(error));
        }
    }
    // No running socket means there is no active residential session to revoke.
    if !std::path::Path::new(&IClashTemp::guard_external_controller_ipc()).exists() {
        return Ok(ReloadGuard::new());
    }
    let result = tauri::async_runtime::spawn_blocking(|| {
        let mut owner = SESSION
            .lock()
            .map_err(|_| "Protection state unavailable; reload refused")?;
        let session = owner.as_mut().ok_or("Protection session unavailable; reload refused")?;
        let epoch = EPOCH.load(Ordering::SeqCst);
        let (blocked, confirmed) = block_for_reload(session);
        let confirmed = confirmed && !STOPPING.load(Ordering::SeqCst) && EPOCH.load(Ordering::SeqCst) == epoch;
        record_status(blocked, (!confirmed).then_some("Blocking unconfirmed; reload refused"));
        if confirmed {
            OBSERVED_EPOCH.store(epoch, Ordering::SeqCst);
            // The confirmed barrier must stay closed until the manager binds the applied core.
            Ok(ReloadGuard::new())
        } else {
            Err("Blocking unconfirmed; reload refused")
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("Protection worker failed; reload refused"))?;
    result.map_err(anyhow::Error::msg)
}

fn block_for_reload(session: &mut Session<LocalController>) -> (Status, bool) {
    let restored = session.status().restored;
    let blocked = session.invalidate();
    let confirmed = (restored || blocked.state == clash_verge_ai_guard::guard::State::Blocked)
        && session.kernel.0.verify_socket().is_ok();
    (blocked, confirmed)
}

// Read only effective macOS proxy settings; never read PAC contents or credentials.
pub fn read_system_proxy(port: u16) -> &'static str {
    let port = if super::ai_isolation::ENABLED {
        let Ok(port) = verified_mixed_port() else {
            return "unknown";
        };
        port
    } else {
        port
    };
    #[cfg(target_os = "macos")]
    {
        let Ok(output) = std::process::Command::new("/usr/sbin/scutil").arg("--proxy").output() else {
            return "unknown";
        };
        if !output.status.success() {
            return "unknown";
        }
        classify_system_proxy(&String::from_utf8_lossy(&output.stdout), port)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = port;
        "unknown"
    }
}
fn classify_system_proxy(text: &str, port: u16) -> &'static str {
    if !text.trim_start().starts_with("<dictionary> {") {
        return "unknown";
    }
    let fields: std::collections::HashMap<_, _> = text.lines().filter_map(|l| l.trim().split_once(" : ")).collect();
    if fields.get("ProxyAutoConfigEnable") == Some(&"1") || fields.get("ProxyAutoDiscoveryEnable") == Some(&"1") {
        return "pac";
    }
    let mut enabled = 0;
    let mut matching = 0;
    for protocol in ["HTTP", "HTTPS", "SOCKS"] {
        if fields.get(format!("{protocol}Enable").as_str()) != Some(&"1") {
            continue;
        }
        enabled += 1;
        let host = fields.get(format!("{protocol}Proxy").as_str()).copied().unwrap_or("");
        let actual_port = fields
            .get(format!("{protocol}Port").as_str())
            .and_then(|v| v.parse::<u16>().ok());
        if matches!(host, "127.0.0.1" | "localhost" | "::1") && actual_port == Some(port) {
            matching += 1;
        }
    }
    match (enabled, matching) {
        (0, _) => "disabled",
        (n, m) if n == m => "points_to_guard",
        (_, 0) => "other",
        _ => "partial",
    }
}
pub fn operation_epoch() -> u64 {
    EPOCH.load(Ordering::SeqCst)
}
pub fn set_saved_version(version: u64) {
    ACTIVE_SAVED_VERSION.store(version, Ordering::SeqCst);
}
pub fn arm_saved() -> Result<(), &'static str> {
    let version = ACTIVE_SAVED_VERSION.load(Ordering::SeqCst);
    if version != 0 {
        super::ai_saved::arm(version)?;
    }
    Ok(())
}
pub async fn recover_boot(candidate: Option<(u64, super::ai_saved::Recipe)>, epoch: u64) {
    // Main-proxy startup is independent of residential credentials and never authenticates automatically.
    let candidate = if super::ai_isolation::ENABLED { None } else { candidate };
    if let Some((version, mut recipe)) = candidate {
        let _write = crate::config::Config::lock_config_write().await;
        let _life = crate::core::CoreManager::global().lifecycle_lock.lock().await;
        let base = crate::config::Config::runtime().await.data_arc().config.clone();
        let _ = tauri::async_runtime::spawn_blocking(move || {
            let result = (|| {
                if epoch != operation_epoch() || !super::ai_saved::boot_valid(version) {
                    return Err("Saved recovery cancelled");
                }
                let base = base.ok_or("No running configuration")?;
                super::ai_saved::refresh_routing(&mut recipe, &base, None)?;
                set_saved_version(version);
                with_session(|s| {
                    super::ai_saved::recover_session(
                        s,
                        base,
                        recipe,
                        || epoch == operation_epoch() && super::ai_saved::recovery_current(version),
                        arm_saved,
                    )
                })
                .map(|_| ())
            })();
            if let Err(error) = result {
                let _ = super::ai_saved::latch(super::ai_saved::Resume::Fault);
                let _ = with_session(|s| {
                    s.invalidate();
                    Err::<(), _>(error)
                });
            }
        })
        .await;
    }
    BOOT_FINISHED.store(true, Ordering::SeqCst);
}
pub fn is_stopping() -> bool {
    STOPPING.load(Ordering::SeqCst)
}

pub fn recovery_allowed() -> bool {
    BOOT_FINISHED.load(Ordering::SeqCst)
        && !is_stopping()
        && !RELOADING.load(Ordering::SeqCst)
        && super::ai_auto_takeover::power_available()
}
pub fn prepare_clean_exit() -> Option<(u64, u64)> {
    super::ai_dns::sync(false);
    STOPPING.store(true, Ordering::SeqCst);
    if super::ai_isolation::ENABLED {
        return None;
    }
    let version = ACTIVE_SAVED_VERSION.load(Ordering::SeqCst);
    let owner = SESSION.lock().ok()?;
    let ready = owner.as_ref()?.status().state == clash_verge_ai_guard::guard::State::Ready;
    drop(owner);
    if ready && version != 0 && super::ai_saved::status().resume == super::ai_saved::Resume::Running {
        Some((version, operation_epoch()))
    } else {
        None
    }
}
pub fn finish_clean_exit(token: Option<(u64, u64)>) {
    super::ai_dns::stop();
    if let Some((version, epoch)) = token
        && epoch == operation_epoch()
    {
        let _ = super::ai_saved::clean(version);
    }
}

pub async fn cancel_clean_exit() {
    let recovered = tauri::async_runtime::spawn_blocking(|| {
        STOPPING.store(false, Ordering::SeqCst);
        let _ = super::ai_saved::latch(super::ai_saved::Resume::Fault);
        with_session(|s| {
            s.invalidate();
            Ok(())
        })
    })
    .await;
    if !matches!(recovered, Ok(Ok(()))) {
        record_status(
            unavailable_status(),
            Some("Exit cancellation recovery failed; protection unconfirmed"),
        );
    }
}

#[cfg(test)]
mod system_proxy_tests {
    #[test]
    fn ai_system_proxy_classifies_effective_settings_without_claiming_traffic_coverage() {
        use super::classify_system_proxy as classify;
        assert_eq!(classify("<dictionary> {\n HTTPEnable : 0\n}", 17997), "disabled");
        let matched = "<dictionary> {\n HTTPEnable : 1\n HTTPProxy : 127.0.0.1\n HTTPPort : 17997\n}";
        assert_eq!(classify(matched, 17997), "points_to_guard");
        assert_eq!(classify(matched, 7897), "other");
        assert_eq!(classify("<dictionary> {\n ProxyAutoConfigEnable : 1\n}", 17997), "pac");
        assert_eq!(classify("read failed", 17997), "unknown");
        assert_eq!(
            classify(
                &(matched.to_owned() + "\n HTTPSEnable : 1\n HTTPSProxy : localhost\n HTTPSPort : 7897"),
                17997
            ),
            "partial"
        );
    }
}

#[cfg(test)]
mod managed_identity_tests {
    use super::*;

    #[test]
    fn cancelled_allowance_never_sends_after_socket_verification() {
        use clash_verge_ai_guard::guard::{GROUPS, RESIDENTIAL};
        use std::cell::Cell;

        let current = Cell::new(true);
        let writes = Cell::new(0);
        let result = guarded_group_select(
            GROUPS[0], RESIDENTIAL,
            || current.get(),
            || { current.set(false); Ok(()) },
            || { writes.set(writes.get() + 1); Ok(()) },
        );
        assert!(result.is_err());
        assert_eq!(writes.get(), 0);

        // Cancellation never prevents a blocking write or an ordinary group selection.
        for (group, node) in [(GROUPS[0], "REJECT"), ("ordinary", RESIDENTIAL)] {
            assert!(guarded_group_select(group, node, || false, || Ok(()), || {
                writes.set(writes.get() + 1);
                Ok(())
            }).is_ok());
        }
        assert_eq!(writes.get(), 2);
    }

    #[test]
    fn cancellation_during_allowance_forces_protected_groups_back_to_reject() {
        use clash_verge_ai_guard::guard::{Guard, Kernel, Probe, State, GROUPS, RESIDENTIAL};
        use std::{cell::Cell, collections::HashMap};

        struct RacingKernel {
            current: Cell<bool>,
            selected: HashMap<String, String>,
            writes: Vec<(String, String)>,
        }
        impl Kernel for RacingKernel {
            fn select(&mut self, group: &str, node: &str) -> Result<(), ControlError> {
                let current = &self.current;
                let selected = &mut self.selected;
                let writes = &mut self.writes;
                guarded_group_select(group, node, || current.get(), || Ok(()), || {
                    writes.push((group.to_owned(), node.to_owned()));
                    selected.insert(group.to_owned(), node.to_owned());
                    if node == RESIDENTIAL { current.set(false); }
                    Ok(())
                })
            }
            fn selected(&mut self, group: &str) -> Result<String, ControlError> {
                self.selected.get(group).cloned().ok_or(ControlError)
            }
            fn close_protected_connections(&mut self) -> Result<(), ControlError> { Ok(()) }
            fn protected_connections_empty(&mut self) -> Result<bool, ControlError> { Ok(true) }
        }

        let mut kernel = RacingKernel { current: Cell::new(true), selected: HashMap::new(), writes: vec![] };
        let mut guard = Guard::default();
        guard.barrier(&mut kernel, false);
        let ticket = guard.begin_test().expect("blocked test ticket");
        guard.finish_test(&mut kernel, ticket, Probe::Healthy);
        assert!(!guard.enable(&mut kernel, guard.generation, true));
        assert_eq!(guard.state, State::Tripped);
        assert!(GROUPS.iter().all(|group| kernel.selected[*group] == "REJECT"));
        assert_eq!(kernel.writes.iter().filter(|(_, node)| node == RESIDENTIAL).count(), 1);
        assert_eq!(kernel.writes.iter().filter(|(_, node)| node == "REJECT").count(), GROUPS.len() * 2);
    }

    #[test]
    fn proxy_accepts_confirmed_blocking_without_residential_credentials() {
        use clash_verge_ai_guard::guard::State;
        let mut status = unavailable_status();
        status.generation = 7;
        status.configured = true;
        status.test_passed = true;
        for state in [State::Blocked, State::Testing, State::Tripped, State::Unconfirmed] {
            status.state = state;
            assert!(!ready_for_proxy(&status, 7, 4, 4, true));
        }
        status.state = State::Blocked;
        status.configured = false;
        assert!(ready_for_proxy(&status, 7, 4, 4, false));
        assert!(!ready_for_proxy(&status, 7, 4, 4, true));
        status.state = State::Tripped;
        assert!(ready_for_proxy(&status, 7, 4, 4, false));
        status.configured = true;
        status.state = State::Ready;
        assert!(ready_for_proxy(&status, 7, 4, 4, true));
        assert!(!ready_for_proxy(&status, 6, 4, 4, true));
        assert!(!ready_for_proxy(&status, 7, 4, 5, true));
        assert!(!ready_for_proxy(&status, 7, 4, 4, false));
        status.restored = true;
        assert!(!ready_for_proxy(&status, 7, 4, 4, true));
        status.restored = false;
        status.configured = false;
        assert!(!ready_for_proxy(&status, 7, 4, 4, true));
    }
    #[test]
    fn requires_same_process_and_start_generation() {
        let expected = ManagedIdentity { pid: 42, generation: 3 };
        assert!(same_managed_identity(expected, Some(expected)));
        for current in [
            None,
            Some(ManagedIdentity { pid: 43, generation: 3 }),
            Some(ManagedIdentity { pid: 42, generation: 4 }),
        ] {
            assert!(!same_managed_identity(expected, current));
        }
    }
    #[test]
    fn concurrent_generations_never_reuse_a_ticket_generation() {
        let counter = std::sync::Arc::new(AtomicU64::new(5));
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let counter = counter.clone();
                std::thread::spawn(move || counter.fetch_add(1, Ordering::SeqCst) + 1)
            })
            .collect();
        let ids: std::collections::HashSet<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
        assert_eq!(ids.len(), 8);
        assert!(ids.iter().all(|n| *n > 5));
    }
}

#[cfg(test)]
mod managed_entry_tests {
    use super::*;
    #[test]
    fn entry_requires_current_pid_generation_and_listener() {
        let identity = ManagedIdentity {
            pid: 123,
            generation: 4,
        };
        for port in [17890, 7890] {
            let entry = ManagedEntry { identity, port };
            assert!(entry_matches(entry, Some(identity), true));
            assert!(!entry_matches(entry, None, true));
            assert!(!entry_matches(
                entry,
                Some(ManagedIdentity {
                    pid: 123,
                    generation: 5
                }),
                true
            ));
            assert!(!entry_matches(
                entry,
                Some(ManagedIdentity {
                    pid: 124,
                    generation: 4
                }),
                true
            ));
            assert!(!entry_matches(entry, Some(identity), false));
        }
        assert!(!entry_matches(ManagedEntry { identity, port: 0 }, Some(identity), true));
    }
}

#[cfg(test)]
mod chain_receipt_tests {
    use super::*;
    #[test]
    fn chain_receipt_requires_exact_selection_and_real_node_ids() {
        let payload = clash_verge_ai_guard::config::parse_yaml("proxies: [{name: relay, type: socks5}, {name: AI Residential Egress, type: socks5, dialer-proxy: front}]\nproxy-groups: [{name: front, type: select, proxies: [relay]}]").unwrap();
        let chain = clash_verge_ai_guard::config::residential_chain(&payload).unwrap();
        let mut live = serde_json::json!({"proxies":{"relay":{"id":"node-one"},"AI Residential Egress":{"id":"node-two"},"front":{"type":"Selector","now":"relay","all":["relay"]}}});
        let first = chain_identity_from_snapshot(&payload, &chain, &live).unwrap();
        live["proxies"]["relay"]["id"] = "replacement".into();
        assert_ne!(first, chain_identity_from_snapshot(&payload, &chain, &live).unwrap());
        live["proxies"]["front"]["now"] = "DIRECT".into();
        assert!(chain_identity_from_snapshot(&payload, &chain, &live).is_err());
        live["proxies"]["front"]["now"] = "relay".into();
        live["proxies"]["relay"].as_object_mut().unwrap().remove("id");
        assert!(chain_identity_from_snapshot(&payload, &chain, &live).is_err());
    }
}
