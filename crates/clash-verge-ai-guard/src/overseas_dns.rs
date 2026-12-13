//! In-memory DNS split from subscription upstreams or an explicit managed DNS choice.
use crate::{config::Result, guard::GROUPS, overseas::Policy};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::{Mapping, Value};
use std::{collections::BTreeSet, net::IpAddr};
const PROVIDER: &str = "ts-clash-whitelist-dns";
const CODEX_PROVIDER: &str = "ts-clash-codex-dns";
const RESIDENTIAL_PROVIDER: &str = "ts-clash-residential-dns";
const ORIGINAL_PROVIDERS: &str = "x-ai-residential-original-dns-providers";
pub const ORIGINAL: &str = "x-ai-residential-original-dns";

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum Settings {
    #[default]
    Subscription,
    CloudflareGoogle,
    Custom {
        nameservers: Vec<String>,
    },
}

impl Settings {
    pub const fn is_subscription(&self) -> bool {
        matches!(self, Self::Subscription)
    }

    pub fn validate(&self) -> Result<()> {
        if let Self::Custom { nameservers } = self {
            if nameservers.is_empty()
                || nameservers.len() > 32
                || nameservers
                    .iter()
                    .any(|value| value.len() > 2048 || !value.starts_with("https://") && !value.starts_with("tls://"))
            {
                return Err("Custom DNS requires HTTPS or TLS upstreams");
            }
            routed(nameservers, GROUPS[0])?;
        }
        Ok(())
    }

    fn upstreams(&self, dns: &Mapping, config: &Mapping) -> Result<Vec<String>> {
        self.validate()?;
        match self {
            Self::Subscription => subscription_upstreams(dns, config),
            Self::CloudflareGoogle => Ok(vec![
                "https://1.1.1.1/dns-query".into(),
                "https://8.8.8.8/dns-query".into(),
            ]),
            Self::Custom { nameservers } => Ok(nameservers.clone()),
        }
    }
}

fn list(dns: &Mapping, key: &str) -> Result<Vec<String>> {
    let values = dns
        .get(key)
        .and_then(Value::as_sequence)
        .ok_or(match key {
            "direct-nameserver" => "Domestic direct-nameserver is not configured",
            "default-nameserver" => "DNS bootstrap default-nameserver is not configured",
            _ => "Residential HTTPS/TLS DNS nameserver is not configured",
        })?;
    if values.is_empty() || values.len() > 32 {
        return Err(match key {
            "direct-nameserver" => "Domestic direct-nameserver is not configured",
            "default-nameserver" => "DNS bootstrap default-nameserver is not configured",
            _ => "Residential HTTPS/TLS DNS nameserver is not configured",
        });
    }
    values
        .iter()
        .map(|v| v.as_str().map(str::to_owned).ok_or("Invalid DNS upstream"))
        .collect()
}
/// Fill missing runtime DNS fields from saved settings without changing either source.
pub fn prepare(config: &mut Mapping, saved: &Mapping) -> Result<()> {
    let mut dns = config.get("dns").and_then(Value::as_mapping).cloned().unwrap_or_default();
    let saved = saved.get("dns").and_then(Value::as_mapping).unwrap_or(saved);
    for key in ["nameserver", "default-nameserver", "direct-nameserver", "proxy-server-nameserver"] {
        let missing = dns.get(key).is_none_or(|v| v.as_sequence().is_some_and(Vec::is_empty));
        if missing && let Some(value) = saved.get(key) {
            dns.insert(key.into(), value.clone());
        }
    }
    if let Some(values) = dns.get("nameserver").and_then(Value::as_sequence) {
        let selected: Vec<_> = values.iter().filter(|v| v.as_str().is_some_and(|s|
            ["https://", "tls://", "tcp://"].iter().any(|prefix| s.starts_with(prefix))
        )).cloned().collect();
        dns.insert("nameserver".into(), selected.into());
    }
    dns.insert("enable".into(), true.into());
    config.insert("dns".into(), dns.into());
    Ok(())
}
pub const INCOMPLETE: &str = "x-ts-clash-dns-incomplete";
pub fn prepare_app(config: &mut Mapping, saved: &Mapping) -> Result<()> {
    prepare(config, saved)?;
    let dns = config
        .get_mut("dns")
        .and_then(Value::as_mapping_mut)
        .ok_or("Invalid application DNS settings")?;
    for (key, defaults) in [
        (
            "nameserver",
            vec!["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
        ),
        (
            "direct-nameserver",
            vec!["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
        ),
        ("default-nameserver", vec!["223.5.5.5", "119.29.29.29"]),
    ] {
        if dns
            .get(key)
            .is_none_or(|value| value.as_sequence().is_some_and(Vec::is_empty))
        {
            dns.insert(
                key.into(),
                defaults.into_iter().map(Value::from).collect::<Vec<_>>().into(),
            );
        }
    }
    Ok(())
}
const INCOMPLETE_DNS: &str = "x-ts-clash-incomplete-original-dns";
const INCOMPLETE_RULES: &str = "x-ts-clash-incomplete-original-rules";
pub fn restore_incomplete(config: &mut Mapping) -> Result<()> {
    if config.remove(INCOMPLETE).is_some() {
        for (saved, key) in [(INCOMPLETE_DNS, "dns"), (INCOMPLETE_RULES, "rules")] {
            let value = config.remove(saved).ok_or("Incomplete DNS recovery snapshot is missing")?;
            if value.is_null() { config.remove(key); } else { config.insert(key.into(), value); }
        }
    }
    Ok(())
}

/// A repairable startup may retain LAN access, but must not expose an overseas fallback.
pub fn unavailable_runtime(mut config: Mapping, policy: &Policy, reason: &'static str) -> Result<Mapping> {
    policy.validate()?;
    config.insert(INCOMPLETE_DNS.into(), config.get("dns").cloned().unwrap_or(Value::Null));
    config.insert(INCOMPLETE_RULES.into(), config.get("rules").cloned().unwrap_or(Value::Null));
    let mut rules: Vec<Value> = policy.lan_cidrs.iter().map(|cidr|
        format!("{},{cidr},DIRECT,no-resolve", if cidr.contains(':') { "IP-CIDR6" } else { "IP-CIDR" }).into()
    ).collect();
    rules.push("MATCH,REJECT".into());
    config.insert("rules".into(), rules.into());
    config.insert("mode".into(), "rule".into());
    config.insert(INCOMPLETE.into(), reason.into());
    let listen = config.get("dns").and_then(|v| v.get("listen")).cloned();
    let mut dns = Mapping::new();
    dns.insert("enable".into(), true.into());
    dns.insert("enhanced-mode".into(), "redir-host".into());
    for key in ["nameserver", "proxy-server-nameserver", "direct-nameserver"] {
        dns.insert(key.into(), vec![Value::from("rcode://refused")].into());
    }
    // Mihomo requires an IP bootstrap even when every resolver is a local rcode responder.
    // No external bootstrap is needed or allowed in this repair-only configuration.
    dns.insert("default-nameserver".into(), vec![Value::from("127.0.0.1:1")].into());
    if let Some(listen) = listen {
        dns.insert("listen".into(), listen);
    }
    config.insert("dns".into(), dns.into());
    Ok(config)
}
fn subscription_upstreams(dns: &Mapping, config: &Mapping) -> Result<Vec<String>> {
    list(dns, "nameserver")?
        .into_iter()
        .map(|value| {
            let Some((upstream, selector)) = value.split_once('#') else {
                return Ok(value);
            };
            // Only declared proxy selectors are replaced; transport and interface options stay explicit.
            let declared = matches!(selector, "DIRECT" | "RULES" | "GLOBAL")
                || ["proxies", "proxy-groups"].iter().any(|key| {
                    config.get(*key).and_then(Value::as_sequence).is_some_and(|entries| {
                        entries.iter().any(|entry| entry.get("name").and_then(Value::as_str) == Some(selector))
                    })
                });
            if !declared || selector.contains(['&', '#', '?', '\n', '\r']) {
                return Err("DNS upstream requires explicit migration");
            }
            Ok(upstream.to_owned())
        })
        .collect()
}
fn routed(values: &[String], route: &str) -> Result<Value> {
    values
        .iter()
        .map(|value| {
            // Existing route/interface/TLS options cannot be silently dropped or overwritten.
            if value.is_empty() || value.contains(['#', '?', '@', '\n', '\r']) || value.chars().any(char::is_whitespace)
            {
                return Err("DNS upstream requires explicit migration");
            }
            let address = value.split_once("://").map_or(value.as_str(), |(_, a)| a);
            if value.contains("://")
                && !["https://", "tls://", "tcp://", "udp://"]
                    .iter()
                    .any(|p| value.starts_with(p))
            {
                return Err("Unsupported DNS transport");
            }
            let authority = address.split('/').next().unwrap_or("");
            if authority.is_empty() || authority == "system" || authority.starts_with("localhost") {
                return Err("Unsafe DNS upstream");
            }
            // Loopback is permitted only in explicitly supplied isolated fixtures / existing configs;
            // production self listeners are rejected below by exact host and port.
            if (authority.starts_with("127.") || authority.starts_with("[::1]"))
                && ([":53", ":7874", ":17874", ":17875"]
                    .iter()
                    .any(|p| authority.ends_with(p))
                    || !authority.contains(':'))
            {
                return Err("DNS self-reference rejected");
            }
            if route != "DIRECT" && (value.starts_with("udp://") || !value.contains("://")) {
                return Err("Residential DNS needs a TCP based upstream");
            }
            Ok(Value::String(format!("{value}#{route}")))
        })
        .collect::<Result<Vec<_>>>()
        .map(Value::Sequence)
}
fn node_resolvers(dns: &Mapping, business: &[String]) -> Result<Value> {
    let configured = dns.get("proxy-server-nameserver").filter(|value| !value.as_sequence().is_some_and(Vec::is_empty));
    let values = if configured.is_some() {
        list(dns, "proxy-server-nameserver")?
    } else {
        list(dns, "nameserver").unwrap_or_else(|_| business.to_vec())
    };
    let mut upstreams = Vec::new();
    for value in values {
        let value = value.strip_suffix("#DIRECT").unwrap_or(&value);
        if matches!(value, "127.0.0.1:17875" | "udp://127.0.0.1:17875"
            | "127.0.0.1:7874" | "udp://127.0.0.1:7874" | "tcp://127.0.0.1:7874" | "localhost:7874") {
            upstreams.extend(list(dns, "nameserver").unwrap_or_else(|_| business.to_vec()));
        } else {
            upstreams.push(value.to_owned());
        }
    }
    routed(&upstreams, "DIRECT")
}
fn codex_provider(providers: &mut Mapping) -> Result<()> {
    if providers.contains_key(CODEX_PROVIDER) {
        return Err("Reserved Codex DNS rule provider already exists");
    }
    let mut provider = Mapping::new();
    provider.insert("type".into(), "inline".into());
    provider.insert("behavior".into(), "classical".into());
    provider.insert("payload".into(), crate::config::CODEX_DOMAINS.iter()
        .map(|domain| Value::from(format!("DOMAIN-SUFFIX,{domain}"))).collect::<Vec<_>>().into());
    providers.insert(CODEX_PROVIDER.into(), provider.into());
    Ok(())
}
fn codex_policy(upstreams: Value) -> Mapping {
    let mut policies = Mapping::new();
    // A first matcher prevents more-specific subscription policies from choosing residential DNS.
    policies.insert(format!("rule-set:{CODEX_PROVIDER}").into(), upstreams);
    policies
}
pub(crate) fn apply_codex(config: &mut Mapping) -> Result<()> {
    let Some(original) = config.get("dns").filter(|dns| dns.get("enable").and_then(Value::as_bool) == Some(true)).cloned() else {
        return Ok(());
    };
    let mut dns = original.as_mapping().cloned().ok_or("Invalid DNS configuration")?;
    let business = subscription_upstreams(&dns, config)?;
    let mut policies = codex_policy(routed(&business, crate::overseas::RELAY_GROUP)?);
    if let Some(existing) = dns.get("nameserver-policy") {
        for (key, value) in existing.as_mapping().ok_or("Invalid existing DNS policy")? {
            if policies.contains_key(key) { return Err("Reserved Codex DNS policy already exists"); }
            policies.insert(key.clone(), value.clone());
        }
    }
    dns.insert("nameserver-policy".into(), policies.into());
    let original_providers = config.get("rule-providers").cloned().unwrap_or(Value::Null);
    let mut providers = if original_providers.is_null() { Mapping::new() } else {
        original_providers.as_mapping().cloned().ok_or("Invalid DNS rule providers")?
    };
    codex_provider(&mut providers)?;
    config.insert(ORIGINAL.into(), original);
    config.insert(ORIGINAL_PROVIDERS.into(), original_providers);
    config.insert("rule-providers".into(), providers.into());
    config.insert("dns".into(), dns.into());
    Ok(())
}
pub(crate) fn validate_codex(config: &Mapping) -> Result<()> {
    let mut expected = config.clone();
    restore(&mut expected);
    apply_codex(&mut expected)?;
    if expected.get("dns") != config.get("dns") || expected.get("rule-providers") != config.get("rule-providers") {
        return Err("Codex DNS contract changed");
    }
    Ok(())
}
fn add_domain_policies(policies: &mut Mapping, policy: &Policy, priority: bool, relay: &Value, direct: &Value, residential: &Value) {
    use crate::overseas::{MatchKind, RouteTarget};
    // Each block becomes a Mihomo trie. A suffix inserts its apex too, so exact policies go last.
    for kind in [MatchKind::Suffix, MatchKind::Exact] {
        for route in policy.routes.iter().filter(|r| r.priority == priority && r.match_kind == kind) {
            let upstream = match route.target { RouteTarget::Direct => direct, RouteTarget::Relay => relay, RouteTarget::Residential => residential };
            let key = if kind == MatchKind::Suffix { format!("+.{}", route.domain) } else { route.domain.clone() };
            policies.insert(key.into(), upstream.clone());
        }
    }
}
/// Protected DNS requires explicit independent direct and bootstrap upstreams.
pub fn apply(config: &mut Mapping, policy: &Policy) -> Result<()> {
    let groups = config
        .get("proxy-groups")
        .and_then(Value::as_sequence)
        .ok_or("DNS protection group is not configured")?;
    if groups
        .iter()
        .filter(|g| g.get("name").and_then(Value::as_str) == Some(GROUPS[0]))
        .count()
        != 1
    {
        return Err("DNS protection group is missing or duplicated");
    }
    let original = config.get("dns").cloned().unwrap_or(Value::Null);
    config.insert(ORIGINAL.into(), original.clone());
    let mut dns = match original.as_mapping() {
        Some(dns) => dns.clone(),
        None if !policy.dns.is_subscription() => Mapping::new(),
        None => return Err("Protected DNS is not configured"),
    };
    if !policy.dns.is_subscription() {
        dns.insert("enable".into(), true.into());
        for (key, defaults) in [
            (
                "direct-nameserver",
                vec!["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
            ),
            ("default-nameserver", vec!["223.5.5.5", "119.29.29.29"]),
        ] {
            if dns
                .get(key)
                .is_none_or(|value| value.as_sequence().is_some_and(Vec::is_empty))
            {
                dns.insert(
                    key.into(),
                    defaults.into_iter().map(Value::from).collect::<Vec<_>>().into(),
                );
            }
        }
    }
    if dns.get("enable").and_then(Value::as_bool) != Some(true) {
        return Err("Protected DNS is not enabled");
    }
    let business = policy.dns.upstreams(&dns, config)?;
    let domestic = list(&dns, "direct-nameserver")?;
    let bootstrap = list(&dns, "default-nameserver")?;
    // Bootstrap is an explicit direct exception; system resolves only resolver/node hostnames.
    for value in &bootstrap {
        if value != "system" && value.parse::<IpAddr>().is_err() {
            return Err("Explicit IP bootstrap required");
        }
    }
    let foreign = routed(&business, crate::overseas::RELAY_GROUP)?;
    let residential = routed(&business, GROUPS[0])?;
    let direct = routed(&domestic, "DIRECT")?;
    let node_upstreams = node_resolvers(&dns, &business)?;
    let mut policies = Mapping::new();
    let original_providers = config.get("rule-providers").cloned().unwrap_or(Value::Null);
    let mut providers = if original_providers.is_null() {
        Mapping::new()
    } else {
        original_providers
            .as_mapping()
            .cloned()
            .ok_or("Invalid DNS rule providers")?
    };
    if providers.contains_key(PROVIDER) {
        return Err("Reserved whitelist DNS rule provider already exists");
    }
    codex_provider(&mut providers)?;
    let rules = policy.rules()?;
    if providers.contains_key(RESIDENTIAL_PROVIDER) {
        return Err("Reserved residential DNS rule provider already exists");
    }
    // Only fixed scopes precede the suffix policies. A custom residential parent can have direct or relay children.
    let payload: Vec<Value> = policy.fixed_residential_rules().iter().filter_map(|rule| {
        let rule = rule.as_str()?;
        if rule.starts_with("DOMAIN-SUFFIX,") || rule.starts_with("DOMAIN,") || rule.starts_with("DOMAIN-REGEX,") {
            rule.strip_suffix(&format!(",{}", GROUPS[0])).map(Value::from)
        } else {
            None
        }
    }).collect();
    let mut provider = Mapping::new();
    provider.insert("type".into(), "inline".into());
    provider.insert("behavior".into(), "classical".into());
    provider.insert("payload".into(), payload.into());
    providers.insert(RESIDENTIAL_PROVIDER.into(), provider.into());
    add_domain_policies(&mut policies, policy, true, &foreign, &direct, &residential);
    policies.insert(format!("rule-set:{RESIDENTIAL_PROVIDER}").into(), residential.clone());
    policies.extend(codex_policy(foreign.clone()));
    let payload: Vec<Value> = rules
        .iter()
        .filter_map(|rule| {
            let rule = rule.as_str()?;
            if rule.starts_with("DOMAIN-SUFFIX,") || rule.starts_with("DOMAIN-REGEX,") {
                rule.strip_suffix(",DIRECT").map(Value::from)
            } else {
                None
            }
        })
        .collect();
    let mut provider = Mapping::new();
    provider.insert("type".into(), "inline".into());
    provider.insert("behavior".into(), "classical".into());
    provider.insert("payload".into(), payload.into());
    providers.insert(PROVIDER.into(), provider.into());
    if policy.builtin_direct {
        crate::default_direct::providers(&mut providers)?;
    }
    config.insert(ORIGINAL_PROVIDERS.into(), original_providers);
    config.insert("rule-providers".into(), providers.into());
    let relay = foreign.clone();
    add_domain_policies(&mut policies, policy, false, &relay, &direct, &residential);
    for domain in policy.builtin_relay_exceptions() {
        policies.insert(format!("+.{domain}").into(), relay.clone());
    }
    policies.insert("+.local".into(), direct.clone());
    // Node and hosts-alias queries must use independent bootstrap, not the protected business path.
    let mut node_domains = BTreeSet::new();
    if let Some(nodes) = config.get("proxies").and_then(Value::as_sequence) {
        for node in nodes {
            if let Some(host) = node.get("server").and_then(Value::as_str)
                && host.parse::<IpAddr>().is_err()
            {
                node_domains.insert(host.to_owned());
            }
        }
    }
    if let Some(hosts) = config.get("hosts").and_then(Value::as_mapping) {
        for _ in 0..=hosts.len() {
            let before = node_domains.len();
            for host in node_domains.clone() {
                if let Some(alias) = hosts.get(&host).and_then(Value::as_str)
                    && alias.parse::<IpAddr>().is_err()
                {
                    node_domains.insert(alias.into());
                }
            }
            if node_domains.len() == before {
                break;
            }
        }
    }
    for host in node_domains {
        if crate::config::SCOPES
            .iter()
            .flat_map(|(_, domains, _)| domains.iter())
            .any(|domain| host == *domain || host.strip_suffix(domain).is_some_and(|prefix| prefix.ends_with('.')))
        {
            return Err("Proxy bootstrap domain overlaps protected AI DNS");
        }
        // Node lookups have dedicated resolvers. A business lookup for the same host must use its residential policy.
        if policy.matching_domain(&host.trim_end_matches('.').to_ascii_lowercase()).is_some_and(|route| route.priority || route.target == crate::overseas::RouteTarget::Residential) {
            continue;
        }
        let upstreams = if let Some(value) = dns.get("proxy-server-nameserver-policy")
            .and_then(Value::as_mapping).and_then(|policies| policies.get(&host))
        {
            let mut node_dns = Mapping::new();
            node_dns.insert("proxy-server-nameserver".into(), if value.is_string() { vec![value.clone()].into() } else { value.clone() });
            node_dns.insert("nameserver".into(), dns["nameserver"].clone());
            node_resolvers(&node_dns, &business)?
        } else { node_upstreams.clone() };
        policies.insert(host.into(), upstreams);
    }
    // A matching provider ends DNS policy lookup before later domain policies are considered.
    policies.insert(format!("rule-set:{PROVIDER}").into(), direct.clone());
    if policy.builtin_direct {
        policies.insert(format!("rule-set:{}", crate::default_direct::DOMAIN_PROVIDER).into(), direct.clone());
    }
    dns.insert("nameserver".into(), foreign);
    dns.insert("nameserver-policy".into(), policies.into());
    dns.insert("direct-nameserver".into(), direct);
    dns.insert("direct-nameserver-follow-policy".into(), false.into());
    dns.insert("fallback".into(), Value::Sequence(vec![]));
    dns.remove("fallback-filter");
    dns.insert("respect-rules".into(), false.into());
    dns.insert("prefer-h3".into(), false.into());
    // Explicit node upstream avoids fallback into business resolution; exact alias policies above
    // preserve original alias domains if the existing internal listener is used by node resolvers.
    if dns.get("proxy-server-nameserver").is_none_or(|v| v.as_sequence().is_some_and(Vec::is_empty)) {
        dns.insert("proxy-server-nameserver".into(), node_upstreams);
    }
    config.insert("dns".into(), dns.into());
    Ok(())
}
pub fn restore(config: &mut Mapping) {
    if let Some(original) = config.remove(ORIGINAL_PROVIDERS) {
        if original.is_null() {
            config.remove("rule-providers");
        } else {
            config.insert("rule-providers".into(), original);
        }
    }
    if let Some(original) = config.remove(ORIGINAL) {
        if original.is_null() {
            config.remove("dns");
        } else {
            config.insert("dns".into(), original);
        }
    }
}
pub fn validate(config: &Mapping, policy: &Policy) -> Result<()> {
    let mut expected = config.clone();
    if !expected.contains_key(ORIGINAL) {
        return Err("Missing original DNS contract");
    }
    restore(&mut expected);
    apply(&mut expected, policy)?;
    if expected.get("dns") != config.get("dns") || expected.get("rule-providers") != config.get("rule-providers") {
        return Err("Business DNS contract changed");
    }
    Ok(())
}
