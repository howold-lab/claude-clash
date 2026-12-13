//! Read-only snapshots. Neither connection routing nor an IP echo proves all traffic coverage.
use clash_verge_ai_guard::{
    adapter::Connection,
    config::{CLAUDE_LOG_HOST, CODEX_DOMAINS, CODEX_PROCESSES, SCOPES, residential_domain_keyword},
    guard::{GROUPS, RESIDENTIAL},
    overseas::RELAY_GROUP,
};
use serde::Serialize;
use std::{
    collections::HashSet,
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct RouteObservation {
    pub target_scope: &'static str,
    pub route: &'static str,
}
#[derive(Clone, Serialize, Default)]
pub struct ClaudeObservation {
    pub observed: usize,
    pub residential: usize,
    pub rejected: usize,
    pub unexpected: usize,
    pub samples: Vec<RouteObservation>,
}
#[derive(Clone, Serialize)]
pub struct Evidence {
    pub generation: u64,
    pub observed_at_ms: u64,
    pub core_mixed_port: Option<u16>,
    pub listener: &'static str,
    pub connections_read: bool,
    pub claude: ClaudeObservation,
    pub business_routes: Vec<BusinessRoute>,
    pub session_id: Option<String>,
    pub echo_ip: Option<String>,
    pub claude_seen_ip: Option<String>,
}
impl Evidence {
    pub fn unknown(generation: u64) -> Self {
        Self {
            generation,
            observed_at_ms: now_ms(),
            core_mixed_port: None,
            listener: "unknown",
            connections_read: false,
            claude: ClaudeObservation::default(),
            business_routes: vec![],
            session_id: None,
            echo_ip: None,
            claude_seen_ip: None,
        }
    }
}
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}
pub fn claude_observation(connections: &[Connection]) -> ClaudeObservation {
    let mut result = ClaudeObservation::default();
    for c in connections {
        let (_, domains, processes) = SCOPES[0];
        let matches = processes.contains(&c.process.as_str())
            || [&c.host, &c.sniff_host].iter().any(|host| {
                let host = host.trim_end_matches('.').to_ascii_lowercase();
                residential_domain_keyword(&host).is_some() || clash_verge_ai_guard::config::is_claude_alias(&host) || host == CLAUDE_LOG_HOST || domains
                    .iter()
                    .any(|d| host == *d || host.strip_suffix(d).is_some_and(|p| p.ends_with('.')))
            });
        if !matches {
            continue;
        }
        result.observed += 1;
        let route = if c.chains.iter().any(|s| s == "REJECT") {
            result.rejected += 1;
            "reject"
        } else if c.chains.iter().any(|s| s == RESIDENTIAL)
            && c.chains.iter().any(|s| s == GROUPS[0])
            && !c.chains.iter().any(|s| s == "DIRECT")
        {
            result.residential += 1;
            "residential_chain"
        } else {
            result.unexpected += 1;
            "unexpected"
        };
        let scope = domains
            .iter()
            .find(|d| {
                [&c.host, &c.sniff_host].iter().any(|h| {
                    let h = h.trim_end_matches('.').to_ascii_lowercase();
                    h == **d || h.strip_suffix(**d).is_some_and(|p| p.ends_with('.'))
                })
            })
            .copied()
            .or_else(|| [&c.host, &c.sniff_host].iter().find_map(|host| residential_domain_keyword(host)))
            .or_else(|| [&c.host, &c.sniff_host].iter().any(|host| host.trim_end_matches('.').eq_ignore_ascii_case(CLAUDE_LOG_HOST)).then_some(CLAUDE_LOG_HOST))
            .unwrap_or("Claude process");
        let sample = RouteObservation {
            target_scope: scope,
            route,
        };
        if result.samples.len() < 8 && !result.samples.contains(&sample) {
            result.samples.push(sample);
        }
    }
    result
}
#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct BusinessRoute {
    pub scope: &'static str,
    pub host: String,
    pub rule: &'static str,
    pub chain: Vec<String>,
    pub application_identified: bool,
    pub residential_route: bool,
    pub ordinary_route: bool,
}
pub fn business_routes(connections: &[Connection]) -> Vec<BusinessRoute> {
    let candidates = connections
        .iter()
        .filter_map(|c| {
            let host = c.host.trim_end_matches('.').to_ascii_lowercase();
            if host.is_empty()
                || host.len() > 253
                || !host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            {
                return None;
            }
            let (scope, _, processes) = SCOPES
                .iter()
                .copied()
                .chain(std::iter::once(("Codex", CODEX_DOMAINS, CODEX_PROCESSES)))
                .find(|(scope, domains, _)| {
                    (*scope == "Claude" && (residential_domain_keyword(&host).is_some() || clash_verge_ai_guard::config::is_claude_alias(&host) || host == CLAUDE_LOG_HOST))
                        || domains
                        .iter()
                        .any(|d| host == *d || host.strip_suffix(d).is_some_and(|p| p.ends_with('.')))
                })?;
            let rule = match c.rule.as_str() {
                "Domain" => "Domain",
                "DomainSuffix" => "DomainSuffix",
                "DomainRegex" => "DomainRegex",
                "ProcessName" => "ProcessName",
                _ => "unconfirmed",
            };
            let residential_route = scope == "Claude"
                && rule != "unconfirmed"
                && c.chains.iter().any(|s| s == RESIDENTIAL)
                && c.chains.iter().any(|s| s == GROUPS[0])
                && c.chains.iter().all(|s| s == RESIDENTIAL || s == GROUPS[0]);
            let ordinary_route = scope == "Codex"
                && rule != "unconfirmed"
                && c.chains.iter().any(|s| s == RELAY_GROUP)
                && c.chains.iter().all(|s| {
                    (!clash_verge_ai_guard::config::is_owned(s) || s == RELAY_GROUP)
                        && !matches!(s.as_str(), "DIRECT" | "REJECT")
                });
            Some(BusinessRoute {
                scope,
                host,
                rule,
                chain: c
                    .chains
                    .iter()
                    .take(8)
                    .map(|s| {
                        if s == RESIDENTIAL
                            || GROUPS.contains(&s.as_str())
                            || s == RELAY_GROUP
                            || matches!(s.as_str(), "DIRECT" | "REJECT")
                        {
                            s.clone()
                        } else {
                            "other".into()
                        }
                    })
                    .collect(),
                application_identified: processes.contains(&c.process.as_str()),
                residential_route,
                ordinary_route,
            })
        })
        .take(16);
    let mut result = Vec::new();
    for sample in candidates {
        if !result.contains(&sample) {
            result.push(sample);
        }
    }
    result
}

fn listener_ports(output: &str, pid: u32) -> HashSet<u16> {
    let mut current = None;
    let mut ports = HashSet::new();
    for line in output.lines() {
        if let Some(p) = line.strip_prefix('p') {
            current = p.parse::<u32>().ok();
        }
        if current == Some(pid)
            && let Some(address) = line.strip_prefix('n')
            && let Some((host, port)) = address.rsplit_once(':')
            && matches!(host, "127.0.0.1" | "[::1]" | "*")
            && let Ok(port) = port.parse()
        {
            ports.insert(port);
        }
    }
    ports
}

// Listener ports are sampled once per display request, never across requests.
const STATUS_LISTENER_MAX_AGE: Duration = Duration::from_secs(5);
pub(crate) struct StatusListeners {
    identity: Option<(u32, u64)>,
    epoch: u64,
    sampled_at: Instant,
    service: bool,
    owner: Option<clash_verge_service_ipc::OwnerSessionProof>,
    proof: Option<clash_verge_service_ipc::GuardCoreIdentity>,
}
impl StatusListeners {
    pub(crate) async fn capture(identity: Option<(u32, u64)>, epoch: u64) -> Self {
        let sampled_at = Instant::now();
        let service = identity.is_some_and(|(pid, _)| super::service::guard_service_pid() == Some(pid));
        let owner = service.then(|| super::service::active_service_session().ok()).flatten();
        let proof = if service && owner.is_some() {
            sample_guard_proof(super::service::verify_guard_service_uncached(), STATUS_LISTENER_MAX_AGE).await
        } else {
            None
        };
        Self { identity, epoch, sampled_at, service, owner, proof }
    }

    pub(crate) fn is_current(&self) -> bool {
        if !status_identity_current(
            self.identity,
            super::ai_residential::managed_core_identity(),
            self.epoch,
            super::ai_residential::operation_epoch(),
            super::ai_residential::is_stopping(),
            self.sampled_at.elapsed(),
        ) {
            return false;
        }
        let Some((pid, _)) = self.identity else { return false };
        if self.service {
            self.owner.is_some()
                && super::service::active_service_session().ok().as_ref() == self.owner.as_ref()
                && super::service::guard_service_pid() == Some(pid)
                && guard_proof_is_current(self.proof.as_ref(), pid)
        } else {
            super::service::guard_service_pid() != Some(pid)
        }
    }

    pub(crate) fn matches_pid(&self, pid: u32) -> bool {
        pid != 0 && self.identity.is_some_and(|(expected, _)| expected == pid) && self.is_current()
    }

    pub(crate) fn state(&self, port: Option<u16>, udp: bool) -> &'static str {
        if !self.is_current() {
            return "unknown";
        }
        let Some((pid, _)) = self.identity else { return "unknown" };
        let state = if self.service {
            guard_listener_state(self.proof.as_ref(), pid, port, udp)
        } else if let Some(port) = port {
            local_listener_transport_state(pid, port, udp)
        } else {
            "unknown"
        };
        if self.is_current() { state } else { "unknown" }
    }
}

async fn sample_guard_proof<F>(request: F, timeout: Duration) -> Option<clash_verge_service_ipc::GuardCoreIdentity>
where
    F: std::future::Future<Output = anyhow::Result<clash_verge_service_ipc::GuardCoreIdentity>>,
{
    tokio::time::timeout(timeout, request).await.ok().and_then(Result::ok)
}

fn guard_proof_is_current(proof: Option<&clash_verge_service_ipc::GuardCoreIdentity>, pid: u32) -> bool {
    proof.is_some_and(|identity| identity.pid == pid)
}

fn status_identity_current(
    expected: Option<(u32, u64)>,
    current: Option<(u32, u64)>,
    epoch: u64,
    current_epoch: u64,
    stopping: bool,
    age: Duration,
) -> bool {
    expected.is_some() && expected == current && epoch == current_epoch && !stopping && age <= STATUS_LISTENER_MAX_AGE
}

fn guard_listener_state(
    proof: Option<&clash_verge_service_ipc::GuardCoreIdentity>,
    pid: u32,
    port: Option<u16>,
    udp: bool,
) -> &'static str {
    if proof.is_some_and(|identity| {
        identity.pid == pid
            && port.is_some_and(|port| {
                if udp { identity.udp_ports.contains(&port) } else { identity.tcp_ports.contains(&port) }
            })
    }) {
        "listening"
    } else {
        "unknown"
    }
}

pub fn listener_state(pid: Option<u32>, port: Option<u16>) -> &'static str {
    listener_transport_state(pid, port, false)
}
pub fn listener_transport_state(pid: Option<u32>, port: Option<u16>, udp: bool) -> &'static str {
    let Some(pid) = pid else {
        return "unknown";
    };
    let Some(port) = port else {
        return "unknown";
    };
    if super::service::guard_service_pid() == Some(pid) {
        let result = std::thread::spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()
                .and_then(|rt| rt.block_on(super::service::verify_guard_service_uncached()).ok())
        })
        .join()
        .ok()
        .flatten();
        return guard_listener_state(result.as_ref(), pid, Some(port), udp);
    }
    local_listener_transport_state(pid, port, udp)
}
fn local_listener_transport_state(pid: u32, port: u16, udp: bool) -> &'static str {
    if port == 0 {
        return "disabled";
    }
    #[cfg(target_os = "macos")]
    {
        use std::sync::atomic::{AtomicBool, Ordering};
        static LSOF_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
        if LSOF_IN_FLIGHT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return "unknown";
        }
        let mut command = Command::new("/usr/sbin/lsof");
        command.args(["-nP", "-a", "-p", &pid.to_string(), "-Fpn"]);
        if udp {
            command.arg("-iUDP");
        } else {
            command.args(["-iTCP", "-sTCP:LISTEN"]);
        }
        let Ok(mut child) = command.stdout(Stdio::piped()).stderr(Stdio::null()).spawn() else {
            LSOF_IN_FLIGHT.store(false, Ordering::Release);
            return "unknown";
        };
        let start = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if start.elapsed() < Duration::from_secs(2) => std::thread::sleep(Duration::from_millis(20)),
                _ => {
                    let _ = child.kill();
                    // Reap off-thread so a TH_UNINT child cannot block the caller; keep
                    // LSOF_IN_FLIGHT=true until the child actually exits.
                    let _ = std::thread::Builder::new()
                        .name("local-lsof-reap".to_string())
                        .spawn(move || {
                            let _ = child.wait();
                            LSOF_IN_FLIGHT.store(false, Ordering::Release);
                        });
                    return "unknown";
                }
            }
        }
        let result = child.wait_with_output();
        LSOF_IN_FLIGHT.store(false, Ordering::Release);
        let Ok(output) = result else {
            return "unknown";
        };
        if !output.status.success() {
            return "unconfirmed";
        }
        if listener_ports(&String::from_utf8_lossy(&output.stdout), pid).contains(&port) {
            "listening"
        } else {
            "not_listening"
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (pid, port, udp);
        "unknown"
    }
}
#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn failed_or_timed_out_guard_proof_cannot_confirm_status() {
        use super::{guard_proof_is_current, sample_guard_proof};
        use std::time::Duration;

        let failed = sample_guard_proof(async { Err(anyhow::anyhow!("service unavailable")) }, Duration::from_millis(1)).await;
        assert!(!guard_proof_is_current(failed.as_ref(), 10));
        let timed_out = sample_guard_proof(std::future::pending(), Duration::from_millis(1)).await;
        assert!(!guard_proof_is_current(timed_out.as_ref(), 10));
    }

    #[test]
    fn status_proof_requires_the_same_core_generation_and_operation_epoch() {
        use super::status_identity_current;

        let current = Some((10, 3));
        let age = std::time::Duration::from_secs(1);
        assert!(status_identity_current(current, current, 7, 7, false, age));
        assert!(!status_identity_current(current, Some((11, 3)), 7, 7, false, age));
        assert!(!status_identity_current(current, Some((10, 4)), 7, 7, false, age));
        assert!(!status_identity_current(current, current, 7, 8, false, age));
        assert!(!status_identity_current(current, current, 7, 7, true, age));
        assert!(!status_identity_current(None, None, 7, 7, false, age));
        assert!(!status_identity_current(current, current, 7, 7, false, std::time::Duration::from_secs(6)));
    }

    #[test]
    fn one_guard_sample_distinguishes_pid_port_and_transport() {
        use super::{guard_listener_state, guard_proof_is_current};
        let proof = clash_verge_service_ipc::GuardCoreIdentity {
            pid: 10,
            executable_sha256: "digest".into(),
            socket: "socket".into(),
            tcp_ports: vec![7890, 17875],
            udp_ports: vec![17875],
        };
        assert!(guard_proof_is_current(Some(&proof), 10));
        assert!(!guard_proof_is_current(Some(&proof), 11));
        assert_eq!(guard_listener_state(Some(&proof), 10, Some(7890), false), "listening");
        assert_eq!(guard_listener_state(Some(&proof), 10, Some(7890), true), "unknown");
        assert_eq!(guard_listener_state(Some(&proof), 10, Some(17875), true), "listening");
        assert_eq!(guard_listener_state(Some(&proof), 11, Some(7890), false), "unknown");
        assert_eq!(guard_listener_state(None, 10, Some(7890), false), "unknown");
    }

    #[test]
    fn listener_requires_the_core_pid_and_exact_port() {
        let ports = super::listener_ports("p10\nn127.0.0.1:7890\np20\nn127.0.0.1:17997\n", 10);
        assert!(ports.contains(&7890));
        assert!(!ports.contains(&17997));
        assert_eq!(super::listener_state(None, Some(7890)), "unknown");
        assert_eq!(super::listener_state(Some(10), Some(0)), "disabled");
    }
    #[test]
    fn route_observation_is_scoped_and_never_invents_an_exit_ip() {
        use clash_verge_ai_guard::{
            adapter::Connection,
            guard::{GROUPS, RESIDENTIAL},
        };
        let connections = vec![
            Connection {
                rule: "DomainSuffix".into(),
                id: "fake".into(),
                host: "claude.ai".into(),
                sniff_host: String::new(),
                destination_ip: None, destination_port: None,
                process: String::new(),
                chains: vec![GROUPS[0].into(), RESIDENTIAL.into()],
            },
            Connection {
                rule: "DomainSuffix".into(),
                id: "other".into(),
                host: "unrelated.invalid".into(),
                sniff_host: String::new(),
                destination_ip: None, destination_port: None,
                process: String::new(),
                chains: vec!["DIRECT".into()],
            },
        ];
        let result = super::claude_observation(&connections);
        assert_eq!(result.observed, 1);
        assert_eq!(result.residential, 1);
        let empty = super::Evidence::unknown(7);
        assert!(empty.echo_ip.is_none());
        assert!(empty.claude_seen_ip.is_none());
    }
}

/// Bounded read-only proof that the managed child owns this exact private IPC path.
#[cfg(target_os = "macos")]
pub fn owns_unix_socket(pid: u32, path: &std::path::Path) -> bool {
    use std::os::fd::AsRawFd as _;
    let Ok(socket) = std::os::unix::net::UnixStream::connect(path) else {
        return false;
    };
    let mut peer: libc::pid_t = 0;
    let mut len = std::mem::size_of_val(&peer) as libc::socklen_t;
    unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            0,
            libc::LOCAL_PEERPID,
            (&mut peer as *mut libc::pid_t).cast(),
            &mut len,
        ) == 0
            && peer > 0
            && peer as u32 == pid
    }
}
#[cfg(not(target_os = "macos"))]
pub fn owns_unix_socket(pid: u32, path: &std::path::Path) -> bool {
    let Ok(mut child) = Command::new("/usr/sbin/lsof")
        .args(["-nP", "-a", "-p", &pid.to_string(), "-U", "-Fpn"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() < Duration::from_secs(2) => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
    let Ok(output) = child.wait_with_output() else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let mut owner = None;
    String::from_utf8_lossy(&output.stdout).lines().any(|line| {
        if let Some(p) = line.strip_prefix('p') {
            owner = p.parse::<u32>().ok();
        }
        owner == Some(pid)
            && line
                .strip_prefix('n')
                .is_some_and(|name| std::path::Path::new(name).canonicalize().ok().as_deref() == Some(path))
    })
}

#[cfg(all(test, target_os = "macos"))]
mod owned_socket_tests {
    use super::*;
    #[test]
    fn private_socket_must_belong_to_the_claimed_process() {
        let path = std::env::temp_dir().join(format!("guard-owned-{}.sock", nanoid::nanoid!()));
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let canonical = path.canonicalize().unwrap();
        assert!(owns_unix_socket(std::process::id(), &canonical));
        assert!(!owns_unix_socket(1, &canonical));
        drop(listener);
        std::fs::remove_file(&path).unwrap();
        assert!(!owns_unix_socket(std::process::id(), &canonical));
    }
}

#[cfg(test)]
mod business_tests {
    use super::*;
    fn fixture(host: &str) -> Connection {
        Connection {
            id: "private-id".into(),
            rule: "DomainSuffix".into(),
            host: host.into(),
            sniff_host: String::new(),
            destination_ip: None, destination_port: None,
            process: "codex".into(),
            chains: vec![RELAY_GROUP.into(), "ordinary-leaf".into()],
        }
    }
    #[test]
    fn sanitized_routes_are_bounded_and_do_not_infer_business_or_ip() {
        let routes = business_routes(&[fixture("CHATGPT.COM.")]);
        assert_eq!(routes.len(), 1);
        assert!(!routes[0].residential_route);
        assert!(routes[0].ordinary_route);
        assert!(routes[0].application_identified);
        let json = serde_json::to_string(&routes).unwrap();
        assert!(!json.contains("private-id"));
        assert!(!json.contains("process"));
        assert!(!json.contains("ordinary-leaf"));
        assert!(
            business_routes(&[
                fixture("chatgpt.com.evil.example"),
                fixture("chatgpt.com/?token=secret")
            ])
            .is_empty()
        );
        assert_eq!(
            business_routes(&(0..30).map(|_| fixture("chatgpt.com")).collect::<Vec<_>>()).len(),
            1
        );
    }
    #[test]
    fn rejects_fallback_and_missing_rule_and_does_not_identify_generic_browser() {
        let mut c = fixture("chatgpt.com");
        c.process = "browser".into();
        c.chains.push("DIRECT".into());
        let routes = business_routes(&[c]);
        assert!(!routes[0].application_identified);
        assert!(!routes[0].residential_route);
        assert!(!routes[0].ordinary_route);
        let mut c = fixture("chatgpt.com");
        c.rule = "secret-unrecognized".into();
        let routes = business_routes(&[c]);
        assert!(!routes[0].residential_route);
        assert!(!routes[0].ordinary_route);
        assert_eq!(routes[0].rule, "unconfirmed");
        for (host, rule) in [("claude.ai", "DomainSuffix"), ("CLAUDE-preview.example.com", "DomainRegex"),
            ("claude.openai.com", "DomainRegex"), ("http-intake.logs.us5.datadoghq.com", "Domain")] {
            let mut c = fixture(host);
            c.rule = rule.into();
            c.chains = vec![RESIDENTIAL.into(), GROUPS[0].into()];
            let observed = super::claude_observation(std::slice::from_ref(&c));
            assert_eq!(observed.residential, 1);
            let routes = business_routes(&[c]);
            assert_eq!(routes[0].scope, "Claude");
            assert!(routes[0].residential_route);
            assert!(!routes[0].ordinary_route);
        }
    }
}
