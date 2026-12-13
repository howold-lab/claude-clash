//! Mihomo DNS listener ownership; no application DNS gateway or system DNS writes.
use super::listener::{ListenerProbe, ListenerProbeOutcome, ListenerTransport, probe_listener};
use anyhow::{Result, bail};
use serde_yaml_ng::{Mapping, Value};
pub const ADDRESS: &str = "127.0.0.1:17874";
pub const PORT: u16 = 17874;
pub const CORE_PORT: u16 = 17875;
pub const CORE_ADDRESS: &str = "127.0.0.1:17875";
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
static CORE_PID: AtomicU32 = AtomicU32::new(0);
static ROUTE_ALLOWED: AtomicBool = AtomicBool::new(false);
pub fn stop() {
    CORE_PID.store(0, Ordering::SeqCst);
    ROUTE_ALLOWED.store(false, Ordering::SeqCst);
}
pub fn is_running() -> bool {
    let pid = CORE_PID.load(Ordering::SeqCst);
    pid != 0
        && [false, true]
            .into_iter()
            .all(|udp| super::ai_evidence::listener_transport_state(Some(pid), Some(CORE_PORT), udp) == "listening")
}
pub fn is_allowed() -> bool {
    ROUTE_ALLOWED.load(Ordering::SeqCst) && is_running()
}
pub fn start(pid: u32, enabled: bool) -> Result<()> {
    stop();
    anyhow::ensure!(enabled, "Mihomo DNS is not enabled");
    for udp in [false, true] {
        anyhow::ensure!(
            super::ai_evidence::listener_transport_state(Some(pid), Some(CORE_PORT), udp) == "listening",
            "Mihomo DNS listener unconfirmed"
        );
    }
    CORE_PID.store(pid, Ordering::SeqCst);
    Ok(())
}
pub fn sync(allowed: bool) {
    ROUTE_ALLOWED.store(allowed, Ordering::SeqCst);
}
pub fn isolate(config: &mut Mapping) -> Result<()> {
    let hosts = config.get("hosts").cloned().unwrap_or(Value::Null);
    let dns = config
        .entry(Value::from("dns"))
        .or_insert_with(|| Value::Mapping(Mapping::new()));
    let dns = dns
        .as_mapping_mut()
        .ok_or_else(|| anyhow::anyhow!("DNS configuration must be a mapping"))?;
    migrate_node_dns(dns, &hosts)?;
    for key in ["nameserver", "proxy-server-nameserver", "fallback"] {
        if let Some(values) = dns.get(key).and_then(Value::as_sequence) {
            for value in values {
                if key == "proxy-server-nameserver" && internal_node_dns(value) {
                    continue;
                }
                validate_upstream(value, &hosts, true, key != "proxy-server-nameserver")?;
            }
        }
    }
    dns.insert("listen".into(), CORE_ADDRESS.into());
    dns.entry(Value::from("enhanced-mode"))
        .or_insert_with(|| "fake-ip".into());
    resolve_anytls_host_aliases(config, &hosts)?;
    Ok(())
}

pub(crate) fn subscription_node_dns(config: &Mapping) -> Result<Option<Value>> {
    let Some(mut dns) = config.get("dns").and_then(Value::as_mapping).cloned() else {
        return Ok(None);
    };
    if dns.get("proxy-server-nameserver").is_none_or(|v| v.as_sequence().is_some_and(Vec::is_empty)) {
        return Ok(None);
    }
    let hosts = config.get("hosts").cloned().unwrap_or(Value::Null);
    migrate_node_dns(&mut dns, &hosts)?;
    let upstreams = dns.remove("proxy-server-nameserver")
        .ok_or_else(|| anyhow::anyhow!("Subscription node DNS is missing"))?;
    let values = upstreams.as_sequence()
        .ok_or_else(|| anyhow::anyhow!("Subscription node DNS must be a list"))?;
    for value in values {
        validate_independent_upstream(value, &hosts, true)?;
    }
    Ok(Some(upstreams))
}

fn migrate_node_dns(dns: &mut Mapping, hosts: &Value) -> Result<()> {
    let legacy = dns
        .get("proxy-server-nameserver")
        .and_then(Value::as_sequence)
        .is_some_and(|v| v.iter().any(|v| legacy_bootstrap(v) || internal_node_dns(v)));
    if legacy {
        validate_hosts_alias_cycles(hosts)?;
        for key in ["nameserver-policy", "fallback", "proxy-server-nameserver-policy"] {
            let value = dns.get(key);
            anyhow::ensure!(
                value.is_none_or(|v| v.is_null()
                    || v.as_mapping().is_some_and(|m| m.is_empty())
                    || v.as_sequence().is_some_and(|s| s.is_empty())),
                "Legacy node DNS has conditional upstreams; configure independent node resolvers explicitly"
            );
        }
        let upstreams = dns
            .get("nameserver")
            .and_then(Value::as_sequence)
            .filter(|v| !v.is_empty())
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("Legacy node DNS has no explicit upstreams"))?;
        let bootstrap_safe = dns
            .get("default-nameserver")
            .and_then(Value::as_sequence)
            .is_some_and(|v| {
                !v.is_empty()
                    && v.iter().all(|v| {
                        v.as_str()
                            .and_then(|s| s.parse::<std::net::IpAddr>().ok())
                            .is_some_and(|ip| !ip.to_canonical().is_loopback() && !ip.to_canonical().is_unspecified())
                    })
            });
        for upstream in &upstreams {
            validate_independent_upstream(upstream, hosts, bootstrap_safe)?;
        }
        anyhow::ensure!(
            dns.get("respect-rules").and_then(Value::as_bool) != Some(true),
            "Legacy node DNS respects proxy rules; independent upstream routing must be configured explicitly"
        );
        let nodes = dns
            .get_mut("proxy-server-nameserver")
            .and_then(Value::as_sequence_mut)
            .ok_or_else(|| anyhow::anyhow!("Node DNS resolver list changed during migration"))?;
        let original = std::mem::take(nodes);
        for value in original {
            let replacements = if legacy_bootstrap(&value) || internal_node_dns(&value) {
                upstreams.clone()
            } else {
                vec![value]
            };
            for replacement in replacements {
                if !nodes.contains(&replacement) {
                    nodes.push(replacement);
                }
            }
        }
    }
    Ok(())
}

fn resolve_anytls_host_aliases(config: &mut Mapping, hosts: &Value) -> Result<()> {
    validate_hosts_alias_cycles(hosts)?;
    let Some(hosts) = hosts.as_mapping() else { return Ok(()) };
    let aliases: std::collections::HashMap<_, _> = hosts
        .iter()
        .filter_map(|(key, value)| {
            Some((
                key.as_str()?.trim_end_matches('.').to_lowercase(),
                value.as_str()?.to_owned(),
            ))
        })
        .collect();
    let Some(nodes) = config.get_mut("proxies").and_then(Value::as_sequence_mut) else {
        return Ok(());
    };
    for node in nodes {
        if node.get("type").and_then(Value::as_str) != Some("anytls") {
            continue;
        }
        let Some(server) = node.get("server").and_then(Value::as_str).map(str::to_owned) else {
            continue;
        };
        let mut target = server.clone();
        while let Some(alias) = aliases.get(&target.trim_end_matches('.').to_lowercase()) {
            target = alias.clone();
        }
        if target == server {
            continue;
        }
        let node = node
            .as_mapping_mut()
            .ok_or_else(|| anyhow::anyhow!("Invalid AnyTLS node"))?;
        // Mihomo's proxy resolver skips domain-valued hosts aliases; preserve the TLS identity
        // while resolving the existing alias in the generated copy, never the subscription.
        if node.get("sni").is_none_or(|v| v.as_str() == Some("")) {
            node.insert("sni".into(), server.into());
        }
        node.insert("server".into(), target.into());
    }
    Ok(())
}

fn validate_independent_upstream(value: &Value, hosts: &Value, bootstrap_safe: bool) -> Result<()> {
    validate_upstream(value, hosts, bootstrap_safe, false)
}

fn validate_upstream(value: &Value, hosts: &Value, bootstrap_safe: bool, allow_routing: bool) -> Result<()> {
    let raw = value
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("DNS upstream must be a string"))?;
    let url = tauri::Url::parse(
        if raw.contains("://") {
            raw.to_owned()
        } else {
            format!("udp://{raw}")
        }
        .as_str(),
    )
    .map_err(|_| anyhow::anyhow!("DNS upstream format cannot be safely migrated"))?;
    anyhow::ensure!(
        matches!(url.scheme(), "udp" | "tcp" | "https" | "tls" | "quic")
            && (allow_routing || url.fragment().is_none_or(|route| route == "DIRECT")),
        "DNS upstream routing options require explicit independent configuration"
    );
    let mut host = url
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("DNS upstream host is missing"))?
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_lowercase();
    let mut seen = std::collections::HashSet::new();
    loop {
        anyhow::ensure!(seen.insert(host.clone()), "DNS upstream hosts alias cycle");
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            let ip = ip.to_canonical();
            anyhow::ensure!(
                !ip.is_loopback() && !ip.is_unspecified(),
                "DNS upstream points to a local listener; explicit independent resolver required"
            );
            return Ok(());
        }
        anyhow::ensure!(
            host != "localhost" && !host.ends_with(".localhost"),
            "DNS upstream points to localhost"
        );
        match hosts.get(&host) {
            Some(Value::String(alias)) => host = alias.trim_end_matches('.').to_lowercase(),
            Some(_) => bail!("DNS upstream hosts mapping requires explicit independent configuration"),
            None => {
                anyhow::ensure!(
                    bootstrap_safe,
                    "Named DNS upstream needs explicit independent IP bootstrap resolvers"
                );
                return Ok(());
            }
        }
    }
}

fn validate_hosts_alias_cycles(hosts: &Value) -> Result<()> {
    let Some(map) = hosts.as_mapping() else {
        return Ok(());
    };
    let aliases: std::collections::HashMap<_, _> = map
        .iter()
        .filter_map(|(key, value)| {
            Some((
                key.as_str()?.trim_end_matches('.').to_lowercase(),
                value.as_str()?.trim_end_matches('.').to_lowercase(),
            ))
        })
        .collect();
    for start in aliases.keys() {
        let mut seen = std::collections::HashSet::new();
        let mut current = start;
        while let Some(next) = aliases.get(current) {
            anyhow::ensure!(
                seen.insert(current),
                "DNS hosts alias cycle; node resolver migration cancelled"
            );
            current = next;
        }
    }
    Ok(())
}

// Node DNS must cross the listener middleware to retain domain-valued hosts aliases.
// The listener's upstreams are independently validated above and cannot point back here.
fn internal_node_dns(value: &Value) -> bool {
    value.as_str() == Some("udp://127.0.0.1:17875")
}

fn legacy_bootstrap(v: &Value) -> bool {
    matches!(
        v.as_str(),
        Some("127.0.0.1:7874" | "udp://127.0.0.1:7874" | "tcp://127.0.0.1:7874" | "localhost:7874")
    )
}
pub fn preflight(config: &Mapping) -> Result<()> {
    anyhow::ensure!(
        !config
            .get("dns")
            .and_then(|d| d.get("proxy-server-nameserver"))
            .and_then(Value::as_sequence)
            .is_some_and(|v| v.iter().any(legacy_bootstrap)),
        "Legacy DNS bootstrap remains; explicit IP resolvers required"
    );
    anyhow::ensure!(
        !matches!(
            super::ai_resolver::status(),
            "verified" | "configured_unverified" | "partial" | "unknown"
        ),
        "Legacy TS clash resolver lease requires authorized removal before native DNS startup"
    );
    preflight_with(config, probe_listener)?;
    Ok(())
}
fn preflight_with(config: &Mapping, probe: impl FnOnce(&ListenerProbe) -> ListenerProbeOutcome) -> Result<()> {
    let Some(dns) = config.get("dns").and_then(Value::as_mapping) else {
        return Ok(());
    };
    if dns.get("enable").and_then(Value::as_bool) != Some(true) {
        return Ok(());
    }
    if dns.get("listen").and_then(Value::as_str) != Some(CORE_ADDRESS) {
        bail!("Guard DNS listener must use {CORE_ADDRESS}; startup refused");
    }
    let proxy_conflict = super::listener::proxy_listener_keys().any(|key| {
        config
            .get(key)
            .and_then(Value::as_u64)
            .is_some_and(|p| [u64::from(PORT), u64::from(CORE_PORT)].contains(&p))
    });
    let custom_conflict = config
        .get("listeners")
        .and_then(Value::as_sequence)
        .is_some_and(|listeners| {
            listeners.iter().any(|l| {
                l.get("port")
                    .and_then(Value::as_u64)
                    .is_some_and(|p| [u64::from(PORT), u64::from(CORE_PORT)].contains(&p))
            })
        });
    if proxy_conflict || custom_conflict {
        bail!("Guard DNS {CORE_ADDRESS} conflicts with another configured listener; startup refused");
    }
    match probe(&ListenerProbe {
        address: CORE_ADDRESS.into(),
        transports: vec![ListenerTransport::Tcp, ListenerTransport::Udp],
    }) {
        ListenerProbeOutcome::Available => Ok(()),
        ListenerProbeOutcome::Conflict { transport, .. } => bail!(
            "Guard DNS {CORE_ADDRESS} {transport:?} port is occupied; startup refused; other applications were not changed"
        ),
        ListenerProbeOutcome::Invalid { .. } | ListenerProbeOutcome::Indeterminate { .. } => {
            bail!("Guard DNS {CORE_ADDRESS} availability could not be confirmed; startup refused")
        }
    }
}
#[derive(Clone, serde::Serialize)]
pub struct Evidence {
    pub address: &'static str,
    pub enabled: Option<bool>,
    pub tcp: &'static str,
    pub udp: &'static str,
    pub blocking: &'static str,
    pub upstream_address: &'static str,
    pub system_routing: &'static str,
    pub system_verified_at_ms: Option<u64>,
    pub system_busy: bool,
}
fn blocking_state(tcp: &str, udp: &str, allowed: bool, matches_pid: impl FnOnce() -> bool) -> &'static str {
    if tcp == "listening" && udp == "listening" && allowed && matches_pid() {
        "allowed"
    } else {
        "unconfirmed"
    }
}
pub(crate) fn evidence(listeners: &super::ai_evidence::StatusListeners, enabled: Option<bool>) -> Evidence {
    let state = |udp| {
        if enabled == Some(false) {
            "disabled"
        } else if enabled.is_none() {
            "unknown"
        } else {
            listeners.state(Some(CORE_PORT), udp)
        }
    };
    let tcp = state(false);
    let udp = state(true);
    Evidence {
        address: CORE_ADDRESS,
        enabled,
        tcp,
        udp,
        blocking: blocking_state(tcp, udp, ROUTE_ALLOWED.load(Ordering::SeqCst), || {
            listeners.matches_pid(CORE_PID.load(Ordering::SeqCst))
        }),
        upstream_address: CORE_ADDRESS,
        system_routing: super::ai_resolver::status(),
        system_verified_at_ms: None,
        system_busy: false,
    }
}

#[derive(serde::Serialize)]
pub struct CheckResult {
    pub host: &'static str,
    pub configured_route: &'static str,
    pub answers: Vec<std::net::IpAddr>,
    pub elapsed_ms: u64,
    pub error: Option<&'static str>,
}

#[derive(serde::Serialize)]
pub struct CheckReport {
    pub generation: u64,
    pub session_id: String,
    pub settings: clash_verge_ai_guard::overseas_dns::Settings,
    pub checked_at_ms: u64,
    pub results: Vec<CheckResult>,
}

#[derive(serde::Deserialize)]
struct DnsQuestion {
    name: String,
    r#type: u16,
}

#[derive(serde::Deserialize)]
struct DnsAnswer {
    r#type: u16,
    data: String,
}

#[derive(serde::Deserialize)]
struct DnsResponse {
    #[serde(rename = "Status")]
    status: u16,
    #[serde(rename = "Question")]
    questions: Vec<DnsQuestion>,
    #[serde(default, rename = "Answer")]
    answers: Vec<DnsAnswer>,
}

fn query_answers(response: DnsResponse, host: &str) -> std::result::Result<Vec<std::net::IpAddr>, &'static str> {
    if response.status != 0 {
        return Err("dns_refused");
    }
    if response.questions.len() != 1
        || response.questions[0].r#type != 1
        || !response.questions[0]
            .name
            .trim_end_matches('.')
            .eq_ignore_ascii_case(host)
    {
        return Err("dns_response_mismatch");
    }
    let answers: Vec<_> = response
        .answers
        .into_iter()
        .filter(|answer| answer.r#type == 1)
        .filter_map(|answer| answer.data.parse::<std::net::Ipv4Addr>().ok().map(std::net::IpAddr::V4))
        .collect();
    if answers.is_empty() {
        Err("dns_no_answer")
    } else {
        Ok(answers)
    }
}

fn configured_route(policy: &clash_verge_ai_guard::overseas::Policy, host: &str) -> &'static str {
    if let Some(rule) = policy.matching_domain(host).filter(|r| r.priority) {
        return match rule.target {
            clash_verge_ai_guard::overseas::RouteTarget::Direct => "direct",
            clash_verge_ai_guard::overseas::RouteTarget::Relay => "relay",
            clash_verge_ai_guard::overseas::RouteTarget::Residential => "residential",
        };
    }
    if clash_verge_ai_guard::config::is_codex_domain(host) {
        return "relay";
    }
    if policy.protects(host, "", None) {
        return "residential";
    }
    if let Some(target) = policy.custom_target(host) {
        return match target {
            clash_verge_ai_guard::overseas::RouteTarget::Relay => "relay",
            clash_verge_ai_guard::overseas::RouteTarget::Direct => "direct",
            clash_verge_ai_guard::overseas::RouteTarget::Residential => "residential",
        };
    }
    if host == "local" || host.ends_with(".local") || policy.is_domestic_domain(host) { "direct" } else { "relay" }
}

pub async fn check() -> std::result::Result<CheckReport, &'static str> {
    static CHECK: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let _permit = CHECK.try_acquire().map_err(|_| "DNS check is already running")?;
    tauri::async_runtime::spawn_blocking(check_current)
        .await
        .map_err(|_| "DNS check failed")?
}

fn check_current() -> std::result::Result<CheckReport, &'static str> {
    let session = super::ai_residential::dns_check_session().ok_or("DNS check requires a ready residential session")?;
    let controller = super::ai_residential::LocalController::for_dns_check(session.identity)
        .map_err(|_| "DNS controller ownership is unconfirmed")?;
    let context = controller.api.load_ctx();
    let current = || {
        !super::ai_residential::is_stopping()
            && super::ai_residential::managed_core_identity() == Some(session.identity)
            && super::ai_residential::operation_epoch() == session.epoch
    };
    if !current() {
        return Err("DNS check session changed");
    }
    let results = controller.runtime.block_on(futures::future::join_all(
        ["claude.ai", "chatgpt.com", "github.com", "www.baidu.com"]
            .into_iter()
            .map(|host| {
                let context = &context;
                let current = &current;
                let policy = &session.policy;
                async move {
                    let started = std::time::Instant::now();
                    let query = async {
                        if !current() {
                            return Err("dns_cancelled");
                        }
                        let request = context
                            .build_request(reqwest::Method::GET, "/dns/query")
                            .map_err(|_| "dns_request_failed")?
                            .query(&[("name", host), ("type", "A")])
                            .timeout(std::time::Duration::from_secs(8));
                        let response = request.send().await.map_err(|error| {
                            if error.is_timeout() {
                                "dns_timeout"
                            } else {
                                "dns_query_failed"
                            }
                        })?;
                        if !response.status().is_success() {
                            return Err("dns_query_failed");
                        }
                        let response = response
                            .json::<DnsResponse>()
                            .await
                            .map_err(|_| "dns_response_invalid")?;
                        query_answers(response, host)
                    }
                    .await;
                    let (answers, error) = match query {
                        Ok(answers) => (answers, None),
                        Err(error) => (Vec::new(), Some(error)),
                    };
                    CheckResult {
                        host,
                        configured_route: configured_route(policy, host),
                        answers,
                        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                        error,
                    }
                }
            }),
    ));
    if !current()
        || super::ai_residential::dns_check_session().as_ref() != Some(&session)
        || controller.verify_socket().is_err()
    {
        return Err("DNS check session changed");
    }
    Ok(CheckReport {
        generation: session.generation,
        session_id: session.session_id,
        settings: session.policy.dns,
        checked_at_ms: super::ai_evidence::now_ms(),
        results,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dns_report_keeps_residential_and_direct_routes_distinct_from_the_default_relay() {
        use clash_verge_ai_guard::overseas::{DomainRoute, Policy, RouteTarget};
        let policy = Policy {
            domestic_domains: vec!["baidu.com".into()],
            routes: vec![
                DomainRoute { domain: "company.test".into(), target: RouteTarget::Relay, ..Default::default() },
                DomainRoute { domain: "home.company.test".into(), target: RouteTarget::Residential, ..Default::default() },
                DomainRoute { domain: "direct.company.test".into(), target: RouteTarget::Direct, ..Default::default() },
                DomainRoute { domain: "relay.direct.company.test".into(), target: RouteTarget::Relay, ..Default::default() },
            ],
            ..Default::default()
        };
        for (host, target) in [("claude.ai", "residential"), ("platform.claude.com", "residential"),
            ("api.openai.com", "relay"), ("unknown.test", "relay"), ("www.baidu.com", "direct"),
            ("www.home.company.test", "residential"),
            ("company.test", "relay"), ("direct.company.test", "direct"), ("www.direct.company.test", "direct"),
            ("relay.direct.company.test", "relay"), ("router.local", "direct")] {
            assert_eq!(configured_route(&policy, host), target, "{host}");
        }
    }
    #[test]
    fn manual_dns_check_requires_a_matching_successful_answer() {
        let value = serde_json::json!({"Status": 0, "Question": [{"name": "claude.ai.", "type": 1}],
            "Answer": [{"type": 1, "data": "203.0.113.9"}]});
        assert_eq!(
            query_answers(serde_json::from_value(value.clone()).unwrap(), "claude.ai").unwrap(),
            vec!["203.0.113.9".parse::<std::net::IpAddr>().unwrap()]
        );
        assert!(query_answers(serde_json::from_value(value.clone()).unwrap(), "chatgpt.com").is_err());
        let mut refused = value.clone();
        refused["Status"] = 5.into();
        assert!(query_answers(serde_json::from_value(refused).unwrap(), "claude.ai").is_err());
        let mut no_answer = value;
        no_answer["Answer"] = serde_json::json!([]);
        assert!(query_answers(serde_json::from_value(no_answer).unwrap(), "claude.ai").is_err());
    }
    #[test]
    fn dns_status_requires_an_allowed_route_and_both_owned_listeners() {
        assert_eq!(blocking_state("listening", "listening", true, || true), "allowed");
        assert_eq!(blocking_state("listening", "listening", false, || true), "unconfirmed");
        assert_eq!(blocking_state("listening", "listening", true, || false), "unconfirmed");
        assert_eq!(blocking_state("unknown", "listening", true, || true), "unconfirmed");
        assert_eq!(blocking_state("listening", "unknown", true, || true), "unconfirmed");
        assert_eq!(blocking_state("disabled", "disabled", true, || true), "unconfirmed");
    }

    fn enabled() -> Mapping {
        let mut dns = Mapping::new();
        dns.insert("enable".into(), true.into());
        dns.insert("listen".into(), "0.0.0.0:7874".into());
        dns.insert(
            "nameserver".into(),
            Value::Sequence(vec!["https://example.invalid/dns-query".into()]),
        );
        let mut config = Mapping::new();
        config.insert("dns".into(), Value::Mapping(dns));
        config
    }
    #[test]
    fn routed_business_dns_preserves_proxy_tags_with_independent_node_bootstrap() {
        let mut config: Mapping = serde_yaml_ng::from_str(
            "dns:
  enable: true
  nameserver: ['https://dns.example/dns-query#Proxy&h3=true']
  fallback: ['https://fallback.example/dns-query#Proxy']
  proxy-server-nameserver: ['https://bootstrap.example/dns-query#DIRECT']
  default-nameserver: [1.1.1.1]
  nameserver-policy: {example.test: 'https://dns.example/dns-query#Proxy'}
proxies: [{name: relay, type: socks5, server: relay.example, port: 1080}]
proxy-groups: [{name: Proxy, type: select, proxies: [relay]}]",
        )
        .unwrap();
        let original = config["dns"].clone();
        isolate(&mut config).unwrap();
        for key in ["nameserver", "fallback", "proxy-server-nameserver", "nameserver-policy"] {
            assert_eq!(config["dns"][key], original[key]);
        }
        let once = config.clone();
        isolate(&mut config).unwrap();
        assert_eq!(config, once);
        for route in ["Proxy", "RULES", "DIRECT&h3=true"] {
            config["dns"]["proxy-server-nameserver"] =
                vec![Value::from(format!("https://bootstrap.example/dns-query#{route}"))].into();
            assert!(isolate(&mut config).is_err());
        }

        let mut legacy = enabled();
        legacy["dns"]["nameserver"] = original["nameserver"].clone();
        legacy["dns"]["default-nameserver"] = serde_yaml_ng::from_str("[1.1.1.1]").unwrap();
        legacy["dns"]["proxy-server-nameserver"] = serde_yaml_ng::from_str("['udp://127.0.0.1:7874']").unwrap();
        assert!(isolate(&mut legacy).is_err());
    }
    #[test]
    fn legacy_node_dns_preserves_business_upstreams_and_aliases() {
        let mut config = enabled();
        config["dns"]["default-nameserver"] = serde_yaml_ng::from_str("[119.29.29.29]").unwrap();
        config["dns"]["proxy-server-nameserver"] = serde_yaml_ng::from_str("['udp://127.0.0.1:7874']").unwrap();
        config.insert(
            "hosts".into(),
            serde_yaml_ng::from_str("{node.example: alias.example}").unwrap(),
        );
        config.insert(
            "proxies".into(),
            serde_yaml_ng::from_str(
                "[{name: ordinary, type: anytls, server: node.example, port: 5392, sni: identity.example}]",
            )
            .unwrap(),
        );
        let mut identity = config["proxies"].clone();
        identity[0]["server"] = "alias.example".into();
        let upstreams = config["dns"]["nameserver"].clone();
        let hosts = config["hosts"].clone();
        isolate(&mut config).unwrap();
        assert_eq!(
            config["dns"]["proxy-server-nameserver"],
            upstreams.clone()
        );
        assert_eq!(config["dns"]["nameserver"], upstreams);
        assert_eq!(config["hosts"], hosts);
        assert_eq!(config["proxies"], identity);
        let once = config.clone();
        isolate(&mut config).unwrap();
        assert_eq!(config, once);
    }
    #[test]
    fn anytls_alias_preserves_implicit_tls_identity_and_is_idempotent() {
        let mut config = enabled();
        config.insert("hosts".into(), serde_yaml_ng::from_str("{node.example: middle.example, middle.example: endpoint.example}").unwrap());
        config.insert("proxies".into(), serde_yaml_ng::from_str("[{name: relay, type: anytls, server: node.example, port: 443, password: fixture}]").unwrap());
        isolate(&mut config).unwrap();
        assert_eq!(config["proxies"][0]["server"].as_str(), Some("endpoint.example"));
        assert_eq!(config["proxies"][0]["sni"].as_str(), Some("node.example"));
        assert_eq!(config["proxies"][0]["password"].as_str(), Some("fixture"));
        let once = config.clone();
        isolate(&mut config).unwrap();
        assert_eq!(config, once);
    }
    #[test]
    fn internal_node_dns_retains_bootstrap_and_cycle_checks() {
        let mut config = enabled();
        config["dns"]["proxy-server-nameserver"] = serde_yaml_ng::from_str("[udp://127.0.0.1:17875]").unwrap();
        assert!(isolate(&mut config).is_err());
        config["dns"]["default-nameserver"] = serde_yaml_ng::from_str("[119.29.29.29]").unwrap();
        config.insert(
            "hosts".into(),
            serde_yaml_ng::from_str("{NODE.example: alias.example, alias.example: node.example.}").unwrap(),
        );
        assert!(isolate(&mut config).is_err());
        config.remove("hosts");
        config["dns"]["nameserver"] = serde_yaml_ng::from_str("[udp://127.0.0.1:17875]").unwrap();
        assert!(isolate(&mut config).is_err());
    }
    #[test]
    fn unsafe_node_dns_migration_is_rejected() {
        for upstream in [
            "udp://127.0.0.1:17875",
            "https://localhost/dns-query",
            "https://localhost./dns-query",
            "https://[::ffff:127.0.0.1]/dns-query",
        ] {
            let mut config = enabled();
            config["dns"]["nameserver"] = Value::Sequence(vec![upstream.into()]);
            assert!(isolate(&mut config).is_err());
        }
        let mut config = enabled();
        config["dns"]["proxy-server-nameserver"] = serde_yaml_ng::from_str("['127.0.0.1:7874']").unwrap();
        assert!(isolate(&mut config).is_err());
        config["dns"]["default-nameserver"] = serde_yaml_ng::from_str("[119.29.29.29]").unwrap();
        config["dns"]["nameserver-policy"] = serde_yaml_ng::from_str("{node.example: 9.9.9.9}").unwrap();
        assert!(isolate(&mut config).is_err());
        config["dns"].as_mapping_mut().unwrap().remove("nameserver-policy");
        config["dns"]["nameserver"] = Value::Sequence(vec![]);
        assert!(isolate(&mut config).is_err());
    }
    #[test]
    fn upstream_hosts_cycles_and_loopback_are_rejected() {
        for hosts in [
            "{dns.example: alias.example, alias.example: dns.example}",
            "{dns.example: '127.0.0.1'}",
            "{dns.example: '::ffff:127.0.0.1'}",
        ] {
            let hosts = serde_yaml_ng::from_str(hosts).unwrap();
            assert!(
                validate_independent_upstream(&Value::from("https://dns.example/dns-query"), &hosts, true).is_err()
            );
        }
    }
    #[test]
    fn final_override_preserves_resolvers_and_disabled_dns() {
        let mut config = enabled();
        let resolvers = config["dns"]["nameserver"].clone();
        isolate(&mut config).unwrap();
        assert_eq!(config["dns"]["listen"].as_str(), Some(CORE_ADDRESS));
        assert_eq!(config["dns"]["enhanced-mode"].as_str(), Some("fake-ip"));
        config["dns"]["enhanced-mode"] = "redir-host".into();
        isolate(&mut config).unwrap();
        assert_eq!(config["dns"]["enhanced-mode"].as_str(), Some("redir-host"));
        assert_eq!(config["dns"]["nameserver"], resolvers);
        config["dns"]["enable"] = false.into();
        isolate(&mut config).unwrap();
        let called = std::cell::Cell::new(false);
        assert!(
            preflight_with(&config, |_| {
                called.set(true);
                ListenerProbeOutcome::Available
            })
            .is_ok()
        );
        assert!(!called.get());
    }
    #[test]
    fn preflight_checks_both_transports_and_refuses_conflict_or_unknown() {
        let mut config = enabled();
        isolate(&mut config).unwrap();
        assert!(
            preflight_with(&config, |r| {
                assert_eq!(r.transports, vec![ListenerTransport::Tcp, ListenerTransport::Udp]);
                ListenerProbeOutcome::Available
            })
            .is_ok()
        );
        for transport in [ListenerTransport::Tcp, ListenerTransport::Udp] {
            assert!(preflight_with(&config, |_| ListenerProbeOutcome::Conflict { port: PORT, transport }).is_err());
        }
        assert!(
            preflight_with(&config, |_| ListenerProbeOutcome::Indeterminate {
                message: "query failed".into()
            })
            .is_err()
        );
        config.insert("mixed-port".into(), CORE_PORT.into());
        let called = std::cell::Cell::new(false);
        assert!(
            preflight_with(&config, |_| {
                called.set(true);
                ListenerProbeOutcome::Available
            })
            .is_err()
        );
        assert!(!called.get());
    }
}

// Retired resolver enrollment cannot be enabled by the native-DNS build.
pub const fn probe_public_blocked() -> bool {
    false
}
pub const fn saw_system_probe(_: &str) -> bool {
    false
}
