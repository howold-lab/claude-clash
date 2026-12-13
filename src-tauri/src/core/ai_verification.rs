//! Fixed-target verification; no cookies, redirects, system proxy, or direct fallback.
use super::ai_residential::LocalController;
use clash_verge_ai_guard::{
    guard::RESIDENTIAL,
    verification::{Channel, INBOUND, Observation, Target, VerificationController, failed},
};
use std::time::Duration;

#[derive(Clone, serde::Serialize)]
pub struct ExitStatus {
    pub generation: u64,
    pub session_id: Option<String>,
    pub observed_at_ms: u64,
    pub policy: &'static str,
    pub expected_ip: Option<String>,
    pub echo_ip: Option<String>,
    pub is_residential: Option<bool>,
    pub renewal_enabled: bool,
}

pub fn channel() -> Result<Channel, &'static str> {
    let mut random = [0u8; 64];
    getrandom::fill(&mut random).map_err(|_| "Random capability unavailable")?;
    let encode = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let reservation = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .map_err(|_| "No verification port available")?;
    let port = reservation
        .local_addr()
        .map_err(|_| "No verification port available")?
        .port();
    Ok(Channel {
        port,
        user: encode(&random[..32]),
        password: encode(&random[32..]),
    })
}
fn client(channel: &Channel) -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .no_proxy()
        .proxy(
            reqwest::Proxy::https(format!("http://127.0.0.1:{}", channel.port))?
                .basic_auth(&channel.user, &channel.password),
        )
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .https_only(true)
        .cookie_store(false)
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(12))
        .pool_max_idle_per_host(0)
        .build()
}
fn transport_error_code(error: &reqwest::Error) -> &'static str {
    use std::error::Error as _;
    if error.is_timeout() {
        return "request_timeout";
    }
    let mut source = error.source();
    while let Some(cause) = source {
        let text = cause.to_string().to_lowercase();
        if text.contains("407") {
            return "proxy_authentication";
        }
        if text.contains("certificate") {
            return "tls_certificate";
        }
        if text.contains("dns") || text.contains("resolve") {
            return "dns_resolution";
        }
        if text.contains("connection refused") {
            return "connection_refused";
        }
        if text.contains("connection reset") {
            return "connection_reset";
        }
        if text.contains("tunnel") {
            return "proxy_tunnel";
        }
        if text.contains("tls") {
            return "tls_handshake";
        }
        source = cause.source();
    }
    if error.is_connect() {
        "connect_failed"
    } else {
        "transport_failed"
    }
}
fn route_matches(value: &serde_json::Value, channel: &Channel, target: Target) -> bool {
    value
        .get("connections")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|items| {
            items.iter().any(|v| {
                let m = &v["metadata"];
                m["inboundName"].as_str() == Some(INBOUND)
                    && m["inboundUser"].as_str() == Some(channel.user.as_str())
                    && m["inboundPort"].as_str() == Some(channel.port.to_string().as_str())
                    && m["host"].as_str() == Some(target.host())
                    && m["destinationPort"].as_str() == Some("443")
                    && m["network"].as_str() == Some("tcp")
                    && v["chains"].as_array().is_some_and(|chain| {
                        chain.iter().any(|v| v.as_str() == Some(RESIDENTIAL))
                            && !chain.iter().any(|v| matches!(v.as_str(), Some("DIRECT" | "REJECT")))
                    })
            })
        })
}
async fn limited(mut response: reqwest::Response, limit: usize) -> Result<Vec<u8>, &'static str> {
    if response.content_length().is_some_and(|n| n > limit as u64) {
        return Err("response_too_large");
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| "response_read")? {
        if chunk.len() > limit.saturating_sub(bytes.len()) {
            return Err("response_too_large");
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
fn echo_ip(bytes: &[u8]) -> Option<String> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Echo {
        ip: std::net::IpAddr,
    }
    serde_json::from_slice::<Echo>(bytes).ok().map(|e| e.ip.to_string())
}
fn ippure(bytes: &[u8]) -> Option<(String, bool)> {
    #[derive(serde::Deserialize)]
    struct Answer {
        ip: std::net::IpAddr,
        #[serde(rename = "isResidential")]
        residential: bool,
    }
    serde_json::from_slice::<Answer>(bytes)
        .ok()
        .map(|v| (v.ip.to_string(), v.residential))
}
// If both futures are ready, retain an already completed positive route sample.
// This does not infer a route for connections absent from every snapshot.
async fn response_with_route<T>(
    request: impl std::future::Future<Output = T>,
    observe: impl std::future::Future<Output = bool>,
) -> (T, bool) {
    tokio::pin!(request, observe);
    tokio::select! {
        biased;
        route = &mut observe => (request.await, route),
        response = &mut request => (response, false),
    }
}
impl LocalController {
    fn exchange_unrecorded(&self, channel: &Channel, target: Target, current: &dyn Fn() -> bool) -> Observation {
        if !current() || self.verify_socket().is_err() {
            return failed(target, "cancelled_or_controller");
        }
        let Some(identity) = super::ai_residential::managed_core_identity() else {
            return failed(target, "listener_unconfirmed");
        };
        let pid = Some(identity.0);
        if super::ai_evidence::listener_state(pid, Some(channel.port)) != "listening" {
            return failed(target, "listener_unconfirmed");
        }
        let Ok(client) = client(channel) else {
            return failed(target, "client_setup");
        };
        let context = self.api.load_ctx();
        let observation = self.runtime.block_on(async {
            let operation = async {
                let request = client
                    .get(target.url())
                    .header(
                        reqwest::header::ACCEPT,
                        if matches!(target, Target::Echo | Target::IpPure) {
                            "application/json"
                        } else {
                            "text/html"
                        },
                    )
                    .send();
                tokio::pin!(request);
                let observe = async {
                    let mut tick = tokio::time::interval(Duration::from_millis(100));
                    loop {
                        tick.tick().await;
                        let Ok(request) = context.build_request(reqwest::Method::GET, "/connections") else {
                            return false;
                        };
                        let Ok(response) = request.send().await else {
                            return false;
                        };
                        if !response.status().is_success() {
                            return false;
                        }
                        let Ok(bytes) = limited(response, 1024 * 1024).await else {
                            return false;
                        };
                        let Ok(snapshot) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
                            return false;
                        };
                        if route_matches(&snapshot, channel, target) {
                            return true;
                        }
                    }
                };
                let (response, observed_route) = response_with_route(request, observe).await;
                let response = response.map_err(|error| transport_error_code(&error))?;
                let status = response.status().as_u16();
                self.verify_socket_async().await.map_err(|_| "controller_validation")?;
                let snapshot = context
                    .build_request(reqwest::Method::GET, "/connections")
                    .map_err(|_| "route_unconfirmed")?
                    .send()
                    .await
                    .map_err(|_| "route_unconfirmed")?;
                if !snapshot.status().is_success() {
                    return Err("route_unconfirmed");
                }
                let bytes = limited(snapshot, 1024 * 1024).await?;
                let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| "route_unconfirmed")?;
                let route = observed_route || route_matches(&value, channel, target);
                let (ip, residential) = if matches!(target, Target::Echo | Target::IpPure) && status == 200 && route {
                    let body = limited(response, 16384).await?;
                    if target == Target::IpPure {
                        ippure(&body).map_or((None, None), |(ip, r)| (Some(ip), Some(r)))
                    } else {
                        (echo_ip(&body), None)
                    }
                } else {
                    drop(response);
                    (None, None)
                };
                Ok(Observation {
                    target: target.url(),
                    http_status: Some(status),
                    echo_ip: ip.clone(),
                    is_residential: residential,
                    residential_chain: route,
                    error: if !route {
                        Some("route_unconfirmed")
                    } else if matches!(target, Target::Echo | Target::IpPure) && ip.is_none() {
                        Some("echo_unverified")
                    } else {
                        None
                    },
                })
            };
            tokio::pin!(operation);
            let mut poll = tokio::time::interval(Duration::from_millis(50));
            let deadline = tokio::time::sleep(Duration::from_secs(16));
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    result = &mut operation => return result.unwrap_or_else(|e|failed(target,e)),
                    _ = &mut deadline => return failed(target,"timeout"),
                    _ = poll.tick() => if !current() { return failed(target,"cancelled"); }
                }
            }
        });
        observation
    }
}
fn record_exchange(target: Target, observation: &Observation, elapsed_ms: u64) {
    // Only fixed target and scalar diagnostics; never persist response bodies,
    // proxy credentials, capabilities, headers, or private DNS URLs.
    log::info!(target: "app", "[Residential verification] target={} http={:?} route={} ip_present={} residential={:?} code={}",
            target.url(), observation.http_status, observation.residential_chain,
            observation.echo_ip.is_some(), observation.is_residential, observation.error.unwrap_or("ok"));
    super::ai_attempt::observe_with_elapsed(super::ai_attempt::Observation {
        target: match target {
            Target::Echo => "ipify",
            Target::IpPure => "ippure",
            Target::Claude => "claude",
            Target::Chatgpt => "chatgpt",
        },
        http_status: observation.http_status,
        route: Some(observation.residential_chain),
        residential: observation.is_residential,
        code: observation.error.unwrap_or("ok"),
        timeout_ms: Some(16000),
    }, Some(elapsed_ms));
}
impl VerificationController for LocalController {
    fn exchange(&mut self, channel: &Channel, target: Target, current: &dyn Fn() -> bool) -> Observation {
        let started = std::time::Instant::now();
        let observation = self.exchange_unrecorded(channel, target, current);
        record_exchange(target, &observation, u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
        observation
    }
    fn channel_absent(&mut self, channel: &Channel) -> bool {
        listener_absent(channel.port)
    }
}
// TIME_WAIT can prevent rebinding after the listener is gone. Only an explicit
// connection refusal proves absence; timeout, permission errors and success do not.
pub(crate) fn listener_absent(port: u16) -> bool {
    let address = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
    matches!(std::net::TcpStream::connect_timeout(&address, Duration::from_millis(250)), Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn completed_route_sample_wins_when_short_response_is_also_ready() {
        // The old unbiased select allowed the response arm to discard this
        // independently collected matching snapshot. Both futures are ready.
        let (response, route) = response_with_route(std::future::ready(204), std::future::ready(true)).await;
        assert_eq!(response, 204);
        assert!(route);
    }
    #[tokio::test]
    async fn short_connection_missing_all_snapshots_is_never_inferred() {
        // Synthetic timeline: query at 0ms and 100ms, connection lives 10..20ms.
        let snapshots = [0, 100].map(|at| (10..20).contains(&at));
        assert_eq!(snapshots, [false, false]);
        let (_, route) = response_with_route(std::future::ready(200), std::future::pending::<bool>()).await;
        assert!(!route);
        let (_, route) = response_with_route(std::future::ready(200), std::future::ready(false)).await;
        assert!(!route);
    }
    fn fixture() -> Channel {
        Channel {
            port: 19001,
            user: "a".repeat(64),
            password: "b".repeat(64),
        }
    }
    #[test]
    fn route_evidence_binds_capability_target_port_and_chain() {
        let c = fixture();
        let mut v = serde_json::json!({"connections":[{"metadata":{"inboundName":INBOUND,"inboundUser":c.user,"inboundPort":"19001","host":"claude.ai","destinationPort":"443","network":"tcp"},"chains":[RESIDENTIAL]}]});
        assert!(route_matches(&v, &c, Target::Claude));
        assert!(!route_matches(&v, &c, Target::Echo));
        v["connections"][0]["chains"] = serde_json::json!([RESIDENTIAL, "DIRECT"]);
        assert!(!route_matches(&v, &c, Target::Claude));
        v["connections"][0]["chains"] = serde_json::json!([RESIDENTIAL]);
        v["connections"][0]["metadata"]["inboundUser"] = "other".into();
        assert!(!route_matches(&v, &c, Target::Claude));
        assert!(!route_matches(
            &serde_json::json!({"connections":null}),
            &c,
            Target::Claude
        ));
    }
    #[tokio::test]
    async fn fixed_https_request_uses_authenticated_connect_and_does_not_retry_direct()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let mut capability = fixture();
        capability.port = listener.local_addr()?.port();
        let peer = std::thread::spawn(move || -> std::io::Result<String> {
            let (mut socket, _) = listener.accept()?;
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
            let mut request = Vec::new();
            loop {
                let mut byte = [0];
                socket.read_exact(&mut byte)?;
                request.push(byte[0]);
                assert!(request.len() <= 4096);
                if request.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            socket.write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )?;
            String::from_utf8(request).map_err(std::io::Error::other)
        });
        let result = client(&capability)?.get(Target::Claude.url()).send().await;
        assert!(result.is_err());
        let request = peer
            .join()
            .map_err(|_| std::io::Error::other("Fake proxy thread failed"))??
            .to_ascii_lowercase();
        assert!(request.starts_with("connect claude.ai:443 http/1.1\r\n"));
        assert!(request.contains("\r\nproxy-authorization: basic "));
        assert!(!request.contains("\r\ncookie:"));
        assert!(client(&capability)?.get("http://claude.ai/").send().await.is_err());
        Ok(())
    }
    #[test]
    fn cleanup_distinguishes_live_listener_from_closed_connection() -> Result<(), Box<dyn std::error::Error>> {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
        let port = listener.local_addr()?.port();
        assert!(!listener_absent(port));
        let (accepted, _) = listener.accept()?;
        drop(accepted);
        drop(listener);
        assert!(listener_absent(port));
        Ok(())
    }
    #[test]
    fn echo_accepts_only_strict_ip_json() {
        assert_eq!(echo_ip(br#"{"ip":"203.0.113.8"}"#).as_deref(), Some("203.0.113.8"));
        for bytes in [
            br#"{"ip":"not-an-ip"}"#.as_slice(),
            br#"{"ip":"203.0.113.8","extra":"x"}"#,
            b"<html>redirect</html>",
        ] {
            assert!(echo_ip(bytes).is_none());
        }
    }
}

/// Policy is explicitly supplied per manual verification; never inferred from a saved node.
pub fn parse_policy(
    kind: Option<&str>,
    expected: Option<&str>,
) -> Result<Option<clash_verge_ai_guard::exit_authorization::Policy>, &'static str> {
    use clash_verge_ai_guard::exit_authorization::Policy;
    match kind {
        None | Some("diagnostic") => Ok(None),
        Some("ippure") => Ok(Some(Policy::IpPureResidential)),
        Some("fixed") => {
            let ip: std::net::IpAddr = expected
                .and_then(|s| s.parse().ok())
                .ok_or("Expected exit IP required")?;
            if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
                return Err("Expected public exit IP required");
            }
            Ok(Some(Policy::Fixed(ip)))
        }
        _ => Err("Unknown residential policy"),
    }
}
pub fn collect(
    session: &mut clash_verge_ai_guard::transaction::Session<LocalController>,
    policy: Option<clash_verge_ai_guard::exit_authorization::Policy>,
    epoch: u64,
) -> Result<clash_verge_ai_guard::verification::Report, &'static str> {
    let power = super::ai_auto_takeover::power_generation();
    if !super::ai_auto_takeover::power_current(power) {
        return Err("Verification cancelled; results discarded");
    }
    let exit_policy = policy.clone();
    let started = std::time::Instant::now();
    let identity = session
        .kernel
        .0
        .evidence_session_id()
        .map_err(|_| "Managed session unavailable")?;
    let capability = channel()?;
    let current = || super::ai_auto_takeover::power_current(power)
        && super::ai_residential::operation_epoch() == epoch && started.elapsed() < Duration::from_secs(45);
    let mut report = if let Some(policy) = policy {
        session.collect_stable(policy, &capability, &current, started, false)?
    } else {
        if !session.retire_evidence_entry() {
            return Err("Probe entry cleanup unconfirmed");
        }
        session.verify_exit_with_classification(session.guard.generation, &capability, &current, false)?
    };
    if !current() || session.kernel.0.evidence_session_id().ok().as_ref() != Some(&identity) {
        session.invalidate();
        return Err("Managed session changed; results discarded");
    }
    let Some(loaded_identity) = session.loaded_session_id() else {
        session.invalidate();
        return Err("Loaded session identity unavailable");
    };
    if !current() {
        session.invalidate();
        return Err("Verification cancelled; results discarded");
    }
    report.session_id = Some(loaded_identity);
    report.probe_id = Some(nanoid::nanoid!());
    if let Some(policy) = exit_policy {
        let (policy, expected_ip) = match policy {
            clash_verge_ai_guard::exit_authorization::Policy::Fixed(ip) => ("fixed", Some(ip.to_string())),
            clash_verge_ai_guard::exit_authorization::Policy::IpPureResidential => ("ippure", None),
        };
        super::ai_residential::record_exit_verification(ExitStatus {
            generation: report.generation,
            session_id: report.session_id.clone(),
            observed_at_ms: report.observed_at_ms,
            policy,
            expected_ip,
            echo_ip: report.echo.echo_ip.clone(),
            is_residential: report.ippure.as_ref().and_then(|observation| observation.is_residential),
            renewal_enabled: false,
        });
    }
    Ok(report)
}
#[cfg(test)]
mod collection_tests {
    use super::*;
    #[test]
    fn no_policy_is_inferred_and_fixed_ip_is_required() {
        assert!(parse_policy(None, None).unwrap().is_none());
        assert!(parse_policy(Some("fixed"), None).is_err());
        assert!(parse_policy(Some("fixed"), Some("127.0.0.1")).is_err());
        assert!(parse_policy(Some("fixed"), Some("203.0.113.7")).unwrap().is_some());
        assert!(parse_policy(Some("unknown"), None).is_err());
    }
    #[test]
    fn ippure_requires_typed_ip_and_residential_flag_not_an_asn_guess() {
        assert_eq!(
            ippure(br#"{"ip":"203.0.113.7","isResidential":true,"asn":1}"#),
            Some(("203.0.113.7".into(), true))
        );
        assert!(ippure(br#"{"ip":"203.0.113.7","asn":1}"#).is_none());
        assert!(ippure(br#"{"ip":"bad","isResidential":true}"#).is_none());
        assert!(ippure(br#"{"ip":"203.0.113.7","isResidential":"true"}"#).is_none());
    }
}
