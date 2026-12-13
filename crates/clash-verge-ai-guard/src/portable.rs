//! Credential-bearing portable copies; never change the managed session.
use crate::{
    config::{self, Result}, guard::{GROUPS, RESIDENTIAL},
    transaction::{Session, TransactionController},
};
use serde_yaml_ng::{Mapping, Value};
use std::{collections::{BTreeMap, BTreeSet, HashSet}, net::IpAddr};

const UNSUPPORTED: &str = "Portable export contains unsupported or local dependencies";
const DEPENDENCY: &str = "Portable export has missing or recursive dependencies";

impl<C: TransactionController> Session<C> {
    pub fn portable_config(&self) -> Result<Mapping> {
        residential(self.verification_payload()?)
    }
}
pub fn residential(payload: &Mapping) -> Result<Mapping> {
    config::validate_final(payload)?;
    config::residential_chain(payload)?;
    let mut source = payload.clone();
    for group in source.get_mut("proxy-groups").and_then(Value::as_sequence_mut).ok_or(DEPENDENCY)? {
        if group.get("name").and_then(Value::as_str).is_some_and(|name| GROUPS.contains(&name)) {
            group.as_mapping_mut().ok_or(DEPENDENCY)?.insert("proxies".into(), vec![Value::from(RESIDENTIAL)].into());
        }
    }
    compile(source, true)
}
pub fn subscription(profile: &Mapping) -> Result<Mapping> {
    compile(profile.clone(), false)
}
fn list<'a>(source: &'a Mapping, key: &str) -> Result<&'a [Value]> {
    match source.get(key) {
        None => Ok(&[]), Some(Value::Sequence(values)) => Ok(values), _ => Err(UNSUPPORTED),
    }
}
fn text(value: &Value) -> Result<&str> {
    value.as_str().filter(|value| !value.is_empty()).ok_or(UNSUPPORTED)
}
fn strings(value: &Value) -> Result<Vec<&str>> {
    value.as_sequence().ok_or(UNSUPPORTED)?.iter().map(text).collect()
}
fn builtin(name: &str) -> bool {
    matches!(name, "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE")
}
fn reject_local_fields(map: &Mapping) -> Result<()> {
    for field in ["interface-name", "routing-mark", "local-address", "ca", "ca-file", "ca-path", "certificate-file",
        "certificate-path", "private-key-file", "private-key-path", "client-cert", "client-key", "client-cert-path",
        "client-key-path", "private-key-passphrase-file"] {
        if map.contains_key(field) { return Err(UNSUPPORTED); }
    }
    for field in ["certificate", "private-key", "ca-str"] {
        if let Some(value) = map.get(field) {
            let value = text(value)?;
            let wireguard = field == "private-key" && value.len() == 44
                && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"+/=".contains(&byte));
            if !wireguard && !value.starts_with("-----BEGIN ") { return Err(UNSUPPORTED); }
        }
    }
    Ok(())
}
fn independent_host(host: &str, hosts: Option<&Mapping>, seen: &mut HashSet<String>) -> Result<()> {
    independent_host_with_bootstrap(host, hosts, seen, true)
}
fn independent_host_with_bootstrap(host: &str, hosts: Option<&Mapping>, seen: &mut HashSet<String>, bootstrap_safe: bool) -> Result<()> {
    let host = host.trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.contains(['/', '\\', '%']) || !seen.insert(host.clone()) { return Err(UNSUPPORTED); }
    if let Ok(ip) = host.parse::<IpAddr>() {
        let ip = match ip { IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4), ip => ip };
        return if ip.is_loopback() || ip.is_unspecified() { Err(UNSUPPORTED) } else { Ok(()) };
    }
    if host == "localhost" || host.ends_with(".localhost") { return Err(UNSUPPORTED); }
    if let Some(alias) = hosts.and_then(|hosts| hosts.get(&host)) {
        match alias {
            Value::String(alias) => independent_host_with_bootstrap(alias, hosts, seen, bootstrap_safe)?,
            Value::Sequence(aliases) => for alias in aliases { independent_host_with_bootstrap(text(alias)?, hosts, &mut seen.clone(), bootstrap_safe)?; },
            _ => return Err(UNSUPPORTED),
        }
    } else if !bootstrap_safe {
        return Err(UNSUPPORTED);
    }
    Ok(())
}
fn address_host(address: &str) -> Result<&str> {
    let authority = address.split(['/', '?', '#']).next().ok_or(UNSUPPORTED)?;
    let authority = authority.rsplit('@').next().ok_or(UNSUPPORTED)?;
    if authority.starts_with('[') {
        return authority.split_once(']').map(|(host, _)| &host[1..]).ok_or(UNSUPPORTED);
    }
    if authority.parse::<IpAddr>().is_ok() { return Ok(authority); }
    authority.split(':').next().ok_or(UNSUPPORTED)
}
fn remote_url(url: &str, hosts: Option<&Mapping>) -> Result<()> {
    let (scheme, address) = url.split_once("://").ok_or(UNSUPPORTED)?;
    if !matches!(scheme, "http" | "https") { return Err(UNSUPPORTED); }
    independent_host(address_host(address)?, hosts, &mut HashSet::new())
}
fn node(source: &Mapping, hosts: Option<&Mapping>) -> Result<Mapping> {
    reject_local_fields(source)?;
    if let Some(server) = source.get("server") { independent_host(text(server)?, hosts, &mut HashSet::new())?; }
    if let Some(peers) = source.get("peers") {
        for peer in peers.as_sequence().ok_or(UNSUPPORTED)? {
            let peer = peer.as_mapping().ok_or(UNSUPPORTED)?;
            reject_local_fields(peer)?;
            if let Some(server) = peer.get("server") { independent_host(text(server)?, hosts, &mut HashSet::new())?; }
        }
    }
    let mut result = source.clone();
    result.remove("icon");
    Ok(result)
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Dependency { Node(String), ProxyProvider(String), RuleProvider(String) }
struct Graph<'a> {
    source: &'a Mapping,
    entries: BTreeMap<String, (bool, Mapping)>,
    emitted: BTreeMap<Dependency, Mapping>,
    visiting: BTreeSet<Dependency>,
}
impl<'a> Graph<'a> {
    fn new(source: &'a Mapping) -> Result<Self> {
        let mut entries = BTreeMap::new();
        for (field, group) in [("proxies", false), ("proxy-groups", true)] {
            for value in list(source, field)? {
                let value = value.as_mapping().ok_or(UNSUPPORTED)?;
                let name = text(value.get("name").ok_or(UNSUPPORTED)?)?;
                if builtin(name) || entries.insert(name.into(), (group, value.clone())).is_some() { return Err(DEPENDENCY); }
            }
        }
        Ok(Self { source, entries, emitted: BTreeMap::new(), visiting: BTreeSet::new() })
    }
    fn visit(&mut self, dependency: Dependency) -> Result<()> {
        if self.emitted.contains_key(&dependency) { return Ok(()); }
        if self.visiting.len() >= 32 || !self.visiting.insert(dependency.clone()) { return Err(DEPENDENCY); }
        let entry = match &dependency {
            Dependency::Node(name) => self.visit_node(name)?,
            Dependency::ProxyProvider(name) => self.visit_provider(name, false)?,
            Dependency::RuleProvider(name) => self.visit_provider(name, true)?,
        };
        self.visiting.remove(&dependency);
        self.emitted.insert(dependency, entry);
        Ok(())
    }
    fn target(&mut self, target: &str) -> Result<()> {
        if builtin(target) { return Ok(()); }
        self.visit(Dependency::Node(target.into()))
    }
    fn visit_node(&mut self, name: &str) -> Result<Mapping> {
        let (group, mut entry) = self.entries.get(name).cloned().ok_or(DEPENDENCY)?;
        let hosts = self.source.get("hosts").and_then(Value::as_mapping);
        if group {
            reject_local_fields(&entry)?;
            entry.remove("icon");
            if let Some(choices) = entry.get("proxies") { for choice in strings(choices)? { self.target(choice)?; } }
            if let Some(providers) = entry.get("use") { for provider in strings(providers)? { self.visit(Dependency::ProxyProvider(provider.into()))?; } }
            if let Some(target) = entry.get("empty-fallback") { self.target(text(target)?)?; }
            let all = entry.get("include-all").and_then(Value::as_bool) == Some(true);
            if all || entry.get("include-all-proxies").and_then(Value::as_bool) == Some(true) {
                let names: Vec<_> = self.entries.iter().filter(|(_, (group, _))| !group).map(|(name, _)| name.clone()).collect();
                for name in names { self.target(&name)?; }
            }
            if all || entry.get("include-all-providers").and_then(Value::as_bool) == Some(true) {
                for provider in provider_names(self.source, "proxy-providers")? { self.visit(Dependency::ProxyProvider(provider))?; }
            }
            if let Some(url) = entry.get("url") { remote_url(text(url)?, hosts)?; }
        } else {
            entry = node(&entry, hosts)?;
            if let Some(target) = entry.get("dialer-proxy") { self.target(text(target)?)?; }
            if let Some(upstreams) = entry.get("dns") { for upstream in strings(upstreams)? { dns_upstream(upstream, self, hosts)?; } }
        }
        Ok(entry)
    }
    fn visit_provider(&mut self, name: &str, rule: bool) -> Result<Mapping> {
        let field = if rule { "rule-providers" } else { "proxy-providers" };
        let providers = self.source.get(field).and_then(Value::as_mapping).ok_or(DEPENDENCY)?;
        let mut entry = providers.get(name).and_then(Value::as_mapping).cloned().ok_or(DEPENDENCY)?;
        reject_local_fields(&entry)?;
        let kind = text(entry.get("type").ok_or(UNSUPPORTED)?)?.to_owned();
        if !matches!(kind.as_str(), "http" | "inline") || kind == "inline" && entry.contains_key("path") { return Err(UNSUPPORTED); }
        entry.remove("path");
        let hosts = self.source.get("hosts").and_then(Value::as_mapping);
        if kind == "http" {
            remote_url(text(entry.get("url").ok_or(UNSUPPORTED)?)?, hosts)?;
            let index = providers.keys().position(|key| key.as_str() == Some(name)).ok_or(DEPENDENCY)?;
            entry.insert("path".into(), format!("./providers/{}-{index}.yaml", if rule { "rules" } else { "proxies" }).into());
        }
        if let Some(proxy) = entry.get("proxy") { self.target(text(proxy)?)?; }
        if let Some(health) = entry.get("health-check") {
            let health = health.as_mapping().ok_or(UNSUPPORTED)?;
            if let Some(url) = health.get("url") { remote_url(text(url)?, hosts)?; }
        }
        if let Some(overrides) = entry.get("override") {
            let overrides = node(overrides.as_mapping().ok_or(UNSUPPORTED)?, hosts)?;
            if let Some(target) = overrides.get("dialer-proxy") { self.target(text(target)?)?; }
            entry.insert("override".into(), overrides.into());
        }
        if kind == "inline" || entry.contains_key("payload") {
            let mut payload: Vec<Value> = Vec::new();
            for value in list(&entry, "payload")? {
                if rule {
                    self.rule_providers(text(value)?)?;
                    payload.push(value.clone());
                } else {
                    let item = node(value.as_mapping().ok_or(UNSUPPORTED)?, hosts)?;
                    if let Some(target) = item.get("dialer-proxy") { self.target(text(target)?)?; }
                    if let Some(upstreams) = item.get("dns") { for upstream in strings(upstreams)? { dns_upstream(upstream, self, hosts)?; } }
                    payload.push(item.into());
                }
            }
            entry.insert("payload".into(), payload.into());
        }
        Ok(entry)
    }
    fn rule_providers(&mut self, raw: &str) -> Result<()> {
        let fields: Vec<_> = raw.split(',').collect();
        for pair in fields.windows(2) {
            if pair[0].trim_start_matches('(') == "RULE-SET" {
                self.visit(Dependency::RuleProvider(pair[1].trim_end_matches(')').into()))?;
            }
        }
        Ok(())
    }
    fn rule(&mut self, raw: &str) -> Result<()> {
        let fields: Vec<_> = raw.split(',').collect();
        if fields.len() < 2 || matches!(fields[0], "SUB-RULE" | "SCRIPT") { return Err(UNSUPPORTED); }
        self.rule_providers(raw)?;
        let mut end = fields.len();
        while end > 3 && matches!(fields[end - 1], "no-resolve" | "src") { end -= 1; }
        self.target(fields.get(end.saturating_sub(1)).ok_or(UNSUPPORTED)?)
    }
}
fn provider_names(source: &Mapping, field: &str) -> Result<Vec<String>> {
    match source.get(field) {
        None => Ok(Vec::new()),
        Some(value) => value.as_mapping().ok_or(UNSUPPORTED)?.keys().map(|key| text(key).map(str::to_owned)).collect(),
    }
}
fn dns(source: &Mapping, graph: &mut Graph<'_>, residential: bool) -> Result<Option<Mapping>> {
    let Some(value) = source.get("dns") else { return Ok(None) };
    let original_dns = value.as_mapping().ok_or(UNSUPPORTED)?;
    let mut dns = original_dns.clone();
    dns.remove("listen");
    dns.insert("use-system-hosts".into(), false.into());
    let hosts = source.get("hosts").and_then(Value::as_mapping);
    for key in ["nameserver", "default-nameserver", "direct-nameserver", "proxy-server-nameserver", "fallback"] {
        if let Some(value) = dns.get(key) {
            let mut upstreams = Vec::new();
            for upstream in strings(value)? {
                if key == "proxy-server-nameserver" && matches!(upstream, "127.0.0.1:17875" | "udp://127.0.0.1:17875"
                    | "127.0.0.1:7874" | "udp://127.0.0.1:7874" | "tcp://127.0.0.1:7874" | "localhost:7874") {
                    let original = if residential {
                        source.get(crate::overseas_dns::ORIGINAL).and_then(Value::as_mapping).ok_or(UNSUPPORTED)?
                    } else { original_dns };
                    if !residential {
                        for key in ["nameserver-policy", "proxy-server-nameserver-policy", "fallback"] {
                            if original.get(key).is_some_and(|value| !value.is_null()
                                && !value.as_mapping().is_some_and(Mapping::is_empty)
                                && !value.as_sequence().is_some_and(Vec::is_empty)) { return Err(UNSUPPORTED); }
                        }
                        if original.get("respect-rules").and_then(Value::as_bool) == Some(true) { return Err(UNSUPPORTED); }
                    }
                    let bootstrap_safe = residential || original.get("default-nameserver").and_then(Value::as_sequence).is_some_and(|values| {
                        !values.is_empty() && values.iter().all(|value| value.as_str().and_then(|value| value.parse::<IpAddr>().ok()).is_some_and(|ip| {
                            let ip = match ip { IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4), ip => ip };
                            !ip.is_loopback() && !ip.is_unspecified()
                        }))
                    });
                    let replacements = strings(original.get("nameserver").ok_or(UNSUPPORTED)?)?;
                    if replacements.is_empty() { return Err(UNSUPPORTED); }
                    for replacement in replacements {
                        if replacement.contains('#') { return Err(UNSUPPORTED); }
                        let (scheme, address) = replacement.split_once("://").unwrap_or(("udp", replacement));
                        if !matches!(scheme, "udp" | "tcp" | "https" | "tls" | "quic") || replacement == "system" { return Err(UNSUPPORTED); }
                        independent_host_with_bootstrap(address_host(address)?, hosts, &mut HashSet::new(), bootstrap_safe)?;
                        upstreams.push(format!("{replacement}#DIRECT").into());
                    }
                } else { upstreams.push(upstream.into()); }
            }
            for upstream in &upstreams { dns_upstream(text(upstream)?, graph, hosts)?; }
            dns.insert(key.into(), upstreams.into());
        }
    }
    for key in ["nameserver-policy", "proxy-server-nameserver-policy"] {
        if let Some(policies) = dns.get(key) {
            for (selector, values) in policies.as_mapping().ok_or(UNSUPPORTED)? {
                dns_selector(text(selector)?, graph)?;
                let values = if values.is_string() { vec![text(values)?] } else { strings(values)? };
                for value in values { dns_upstream(value, graph, hosts)?; }
            }
        }
    }
    if let Some(filters) = dns.get("fake-ip-filter") {
        for selector in strings(filters)? {
            dns_selector(selector, graph)?;
            if dns.get("fake-ip-filter-mode").and_then(Value::as_str) == Some("rule") { graph.rule_providers(selector)?; }
        }
    }
    Ok(Some(dns))
}
fn dns_selector(selector: &str, graph: &mut Graph<'_>) -> Result<()> {
    if let Some(providers) = selector.strip_prefix("rule-set:") {
        for provider in providers.split(',') { graph.visit(Dependency::RuleProvider(provider.into()))?; }
    }
    Ok(())
}
fn dns_upstream(upstream: &str, graph: &mut Graph<'_>, hosts: Option<&Mapping>) -> Result<()> {
    if matches!(upstream, "system" | "system://") { return Ok(()); }
    let (address, options) = upstream.split_once('#').map_or((upstream, None), |(address, options)| (address, Some(options)));
    if let Some(options) = options {
        for option in options.split('&') {
            if option != "RULES" && !option.contains('=') { graph.target(option)?; }
        }
    }
    let (scheme, address) = address.split_once("://").unwrap_or(("udp", address));
    if scheme == "rcode" { return Ok(()); }
    if !matches!(scheme, "udp" | "tcp" | "https" | "tls" | "quic") { return Err(UNSUPPORTED); }
    independent_host(address_host(address)?, hosts, &mut HashSet::new())
}
fn compile(mut source: Mapping, residential: bool) -> Result<Mapping> {
    if list(&source, "rules")?.is_empty() {
        let choices: Vec<_> = list(&source, "proxies")?.iter().map(|node| node.get("name").cloned().ok_or(UNSUPPORTED)).collect::<Result<_>>()?;
        let providers = provider_names(&source, "proxy-providers")?;
        if choices.is_empty() && providers.is_empty() { return Err("Portable export has no usable proxies"); }
        let name = "TS Clash Export";
        if list(&source, "proxy-groups")?.iter().any(|group| group.get("name").and_then(Value::as_str) == Some(name))
            || choices.iter().any(|choice| choice.as_str() == Some(name)) { return Err(DEPENDENCY); }
        let mut group = Mapping::new();
        group.insert("name".into(), name.into());
        group.insert("type".into(), "select".into());
        if !choices.is_empty() { group.insert("proxies".into(), choices.into()); }
        if !providers.is_empty() { group.insert("use".into(), providers.into()); }
        let mut groups = list(&source, "proxy-groups")?.to_vec();
        groups.push(group.into());
        source.insert("proxy-groups".into(), groups.into());
        source.insert("rules".into(), vec![Value::from(format!("MATCH,{name}"))].into());
    }
    let mut graph = Graph::new(&source)?;
    let mut output = Mapping::new();
    for key in ["ipv6", "unified-delay", "tcp-concurrent", "global-client-fingerprint", "find-process-mode", "sniffer",
        "keep-alive-idle", "keep-alive-interval", "disable-keep-alive", "geodata-mode", "geodata-loader", "geosite-matcher"] {
        if let Some(value) = source.get(key) { output.insert(key.into(), value.clone()); }
    }
    if let Some(urls) = source.get("geox-url") {
        for url in urls.as_mapping().ok_or(UNSUPPORTED)?.values() { remote_url(text(url)?, source.get("hosts").and_then(Value::as_mapping))?; }
        output.insert("geox-url".into(), urls.clone());
    }
    if source.contains_key("geodata-file") { return Err(UNSUPPORTED); }
    output.insert("mixed-port".into(), 7890.into());
    output.insert("allow-lan".into(), false.into());
    output.insert("bind-address".into(), "127.0.0.1".into());
    output.insert("mode".into(), "rule".into());
    let mut profile = Mapping::new();
    profile.insert("store-selected".into(), false.into());
    output.insert("profile".into(), profile.into());
    if let Some(value) = source.get("hosts") { value.as_mapping().ok_or(UNSUPPORTED)?; output.insert("hosts".into(), value.clone()); }
    for rule in list(&source, "rules")? { graph.rule(text(rule)?)?; }
    if residential { for group in GROUPS { graph.target(group)?; } }
    if let Some(dns) = dns(&source, &mut graph, residential)? { output.insert("dns".into(), dns.into()); }
    for field in ["proxies", "proxy-groups"] {
        let entries: Vec<_> = list(&source, field)?.iter().filter_map(|value| {
            let name = value.get("name")?.as_str()?;
            graph.emitted.get(&Dependency::Node(name.into())).map(|entry| Value::Mapping(entry.clone()))
        }).collect();
        if !entries.is_empty() { output.insert(field.into(), entries.into()); }
    }
    for (field, rule) in [("proxy-providers", false), ("rule-providers", true)] {
        let mut providers = Mapping::new();
        for name in provider_names(&source, field)? {
            let dependency = if rule { Dependency::RuleProvider(name.clone()) } else { Dependency::ProxyProvider(name.clone()) };
            if let Some(entry) = graph.emitted.get(&dependency) { providers.insert(name.into(), entry.clone().into()); }
        }
        if !providers.is_empty() { output.insert(field.into(), providers.into()); }
    }
    output.insert("rules".into(), list(&source, "rules")?.to_vec().into());
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::{import_node, parse_yaml},
        overseas::{DomainRoute, Policy, RouteTarget},
    };

    fn residential_payload() -> Mapping {
        let mut base = parse_yaml(r"
proxies:
  - {name: relay, type: anytls, server: relay.test, port: 443, password: fictional-relay, client-fingerprint: chrome, idle-session-check-interval: 30}
  - {name: ordinary, type: socks5, server: ordinary.test, port: 1080}
  - {name: unrelated, type: socks5, server: unused.test, port: 1080, password: fictional-unused, ca: /private/unused.pem}
proxy-groups: [{name: Chosen, type: select, proxies: [relay, unrelated]}]
rules: ['MATCH,Chosen']
dns:
  enable: true
  listen: 127.0.0.1:17875
  nameserver: ['https://resolver.test/dns-query']
  direct-nameserver: [1.1.1.1]
  default-nameserver: [9.9.9.9]
  proxy-server-nameserver: ['udp://127.0.0.1:17875']
external-controller-unix: /private/guard.sock
secret: fictional-controller
listeners: [{name: temporary, type: http, port: 30000, users: [{username: fictional, password: fictional-probe}]}]
sub-rules: {temporary: ['MATCH,DIRECT']}
tun: {enable: true, device: sender-device}
        ").unwrap();
        let front = config::pin_front(&mut base, "Chosen", |_| Ok("relay".into())).unwrap();
        let policy = Policy {
            domestic_domains: vec!["domestic.test".into()],
            domestic_cidrs: vec!["1.0.1.0/24".into()],
            lan_cidrs: vec!["192.168.0.0/16".into()],
            routes: vec![DomainRoute {
                domain: "ordinary-route.test".into(),
                target: RouteTarget::Relay,
                ..Default::default()
            }],
            relay: Some("ordinary".into()),
            ..Policy::default()
        };
        let node = import_node(
            "proxies: [{type: socks5, server: residential.test, port: 1080, password: fictional-exit}]",
            0,
        )
        .unwrap();
        config::compile_with_routing(base, node, Some(&front), Some(&policy))
            .unwrap()
            .runtime()
            .clone()
    }
    #[test]
    fn residential_keeps_the_fixed_chain_routes_and_dns_without_unrelated_credentials_or_local_capabilities() {
        let source = residential_payload();
        let before = source.clone();
        let exported = residential(&source).unwrap();
        assert!(!exported.contains_key("sniffer"));
        assert!(!exported.contains_key("tun"));
        assert_eq!(source, before);
        assert_eq!(exported["rules"], source["rules"]);
        assert_eq!(exported["proxies"].as_sequence().unwrap().len(), 3);
        let encoded = serde_yaml_ng::to_string(&exported).unwrap();
        for excluded in [
            "fictional-unused",
            "fictional-controller",
            "fictional-probe",
            "/private/",
            "17875",
            "sender-device",
            "x-ai-",
        ] {
            assert!(!encoded.contains(excluded), "{excluded}");
        }
        assert!(encoded.contains("fictional-relay"));
        assert!(encoded.contains("fictional-exit"));
        assert!(encoded.contains("NETWORK,UDP,REJECT"));
        let front = exported["proxies"].as_sequence().unwrap().iter().find(|node| node["type"].as_str() == Some("anytls")).unwrap();
        assert_eq!(front["client-fingerprint"].as_str(), Some("chrome"));
        assert_eq!(front["idle-session-check-interval"].as_u64(), Some(30));
        for name in GROUPS {
            let group = exported["proxy-groups"]
                .as_sequence()
                .unwrap()
                .iter()
                .find(|group| group["name"].as_str() == Some(name))
                .unwrap();
            assert_eq!(group["proxies"], Value::Sequence(vec![RESIDENTIAL.into()]));
        }
        assert_eq!(exported["dns"]["nameserver"], source["dns"]["nameserver"]);
        assert_eq!(
            exported["dns"]["proxy-server-nameserver"][0].as_str(),
            Some("https://resolver.test/dns-query#DIRECT")
        );
        assert_eq!(
            exported["rule-providers"]["ts-clash-whitelist-dns"],
            source["rule-providers"]["ts-clash-whitelist-dns"]
        );
    }
    #[test]
    fn ordinary_export_preserves_transport_options_and_only_required_http_and_inline_providers() {
        let mut source = parse_yaml(r"
proxies:
  - {name: relay, type: vless, server: relay.test, port: 443, uuid: fictional, tls: true, network: ws, ws-opts: {path: /connect, headers: {Host: relay.test}}}
  - {name: bootstrap, type: socks5, server: bootstrap.test, port: 1080}
  - {name: unused, type: socks5, server: unused.test, port: 1080, password: fictional-unused}
proxy-groups: [{name: Proxy, type: select, proxies: [relay], use: [remote]}, {name: src, type: select, proxies: [Proxy]}]
proxy-providers:
  remote: {type: http, url: 'https://provider.test/nodes', path: /private/cache.yaml, header: {Authorization: [fictional]}, health-check: {enable: true, url: 'https://probe.test/health'}, payload: [{name: fallback, type: socks5, server: fallback.test, port: 1080, dialer-proxy: bootstrap}]}
  unused: {type: file, path: /private/unused.yaml}
rule-providers:
  domains: {type: inline, behavior: domain, payload: ['+.ordinary.test']}
  remote: {type: http, behavior: classical, url: 'https://provider.test/rules', path: /private/rules.yaml}
rules: ['RULE-SET,remote,REJECT', 'IP-CIDR,192.0.2.0/24,Proxy,src,no-resolve', 'MATCH,src']
dns: {enable: true, nameserver: ['https://resolver.test/dns-query#Proxy', 'https://resolver.test/dns-query#RULES&h3=true', 'system://'], default-nameserver: [9.9.9.9], fake-ip-filter: ['rule-set:domains']}
external-controller: 0.0.0.0:9090
        ").unwrap();
        let exported = subscription(&source).unwrap();
        assert_eq!(exported["proxies"].as_sequence().unwrap().len(), 2);
        assert_eq!(exported["proxies"][0]["ws-opts"], source["proxies"][0]["ws-opts"]);
        assert_eq!(exported["proxy-providers"].as_mapping().unwrap().len(), 1);
        assert_eq!(
            exported["proxy-providers"]["remote"]["url"],
            source["proxy-providers"]["remote"]["url"]
        );
        assert!(
            exported["proxy-providers"]["remote"]["path"]
                .as_str()
                .unwrap()
                .starts_with("./providers/proxies-")
        );
        assert_eq!(exported["rule-providers"].as_mapping().unwrap().len(), 2);
        assert_eq!(exported["rules"], source["rules"]);
        assert_eq!(exported["dns"]["nameserver"], source["dns"]["nameserver"]);
        assert_eq!(exported["proxies"][1]["name"].as_str(), Some("bootstrap"));
        assert_eq!(exported["proxy-providers"]["remote"]["payload"], source["proxy-providers"]["remote"]["payload"]);
        assert!(!serde_yaml_ng::to_string(&exported).unwrap().contains("/private/"));
        let dns = source.get_mut("dns").unwrap().as_mapping_mut().unwrap();
        dns.insert("fake-ip-filter-mode".into(), "rule".into());
        dns.insert("fake-ip-filter".into(), vec![Value::from("RULE-SET,domains,real-ip"), Value::from("MATCH,fake-ip")].into());
        let exported = subscription(&source).unwrap();
        assert_eq!(exported["rule-providers"]["domains"], source["rule-providers"]["domains"]);
        assert_eq!(exported["dns"]["fake-ip-filter"], source["dns"]["fake-ip-filter"]);
    }
    #[test]
    fn subscription_node_dns_restores_only_known_listeners_with_independent_unconditional_upstreams() {
        let source = parse_yaml(r"
proxies: [{name: relay, type: socks5, server: relay.test, port: 1080}]
rules: ['MATCH,relay']
dns: {enable: true, nameserver: ['https://resolver.test/dns-query', '1.1.1.1'], default-nameserver: [9.9.9.9], proxy-server-nameserver: ['udp://127.0.0.1:7874']}
        ").unwrap();
        for listener in ["udp://127.0.0.1:7874", "127.0.0.1:7874", "tcp://127.0.0.1:7874", "localhost:7874", "udp://127.0.0.1:17875", "127.0.0.1:17875"] {
            let mut source = source.clone();
            source["dns"]["proxy-server-nameserver"] = vec![Value::from(listener)].into();
            let before = source.clone();
            let exported = subscription(&source).unwrap();
            assert_eq!(source, before);
            assert_eq!(exported["dns"]["nameserver"], source["dns"]["nameserver"]);
            assert_eq!(exported["dns"]["proxy-server-nameserver"], Value::from(vec![Value::from("https://resolver.test/dns-query#DIRECT"), Value::from("1.1.1.1#DIRECT")]));
        }
        for listener in ["udp://127.0.0.1:7875", "udp://127.0.0.1:53", "tcp://127.0.0.1:17875"] {
            let mut source = source.clone();
            source["dns"]["proxy-server-nameserver"] = vec![Value::from(listener)].into();
            assert!(subscription(&source).is_err());
        }
        for replacement in ["https://resolver.test/dns-query#DIRECT", "https://resolver.test/dns-query#DIRECT&h3=true", "udp://127.0.0.1:7874", "system"] {
            let mut source = source.clone();
            source["dns"]["nameserver"] = vec![Value::from(replacement)].into();
            assert!(subscription(&source).is_err());
        }
        for (field, value) in [("nameserver-policy", "{example.test: 1.1.1.1}"), ("proxy-server-nameserver-policy", "{example.test: 1.1.1.1}"), ("fallback", "[8.8.8.8]"), ("respect-rules", "true"), ("nameserver", "[]"), ("default-nameserver", "[]")] {
            let mut source = source.clone();
            source["dns"].as_mapping_mut().unwrap().insert(field.into(), serde_yaml_ng::from_str(value).unwrap());
            assert!(subscription(&source).is_err(), "{field}");
        }
        let mut source = source;
        source["dns"]["default-nameserver"] = Vec::<Value>::new().into();
        source.insert("hosts".into(), parse_yaml("resolver.test: 1.1.1.1").unwrap().into());
        assert!(subscription(&source).is_ok());
    }
    #[test]
    fn node_only_subscriptions_get_a_working_selector_and_unresolved_or_local_dependencies_are_rejected() {
        let mut source = parse_yaml("proxies: [{name: relay, type: socks5, server: relay.test, port: 1080}]").unwrap();
        let exported = subscription(&source).unwrap();
        assert_eq!(exported["proxy-groups"][0]["proxies"][0].as_str(), Some("relay"));
        assert_eq!(exported["rules"][0].as_str(), Some("MATCH,TS Clash Export"));
        for (field, value) in [
            ("ca", "/private/cert.pem"),
            ("certificate", "/private/cert.pem"),
            ("interface-name", "sender-interface"),
            ("dialer-proxy", "missing"),
            ("dialer-proxy", "relay"),
        ] {
            source["proxies"][0]
                .as_mapping_mut()
                .unwrap()
                .insert(field.into(), value.into());
            assert!(subscription(&source).is_err(), "{field}");
            source["proxies"][0].as_mapping_mut().unwrap().remove(field);
        }
        source.insert(
            "proxy-groups".into(),
            serde_yaml_ng::from_str::<Value>("[{name: Proxy, type: select, use: [local]}]").unwrap(),
        );
        source.insert(
            "proxy-providers".into(),
            serde_yaml_ng::from_str::<Value>("{local: {type: file, path: /private/local.yaml}}").unwrap(),
        );
        source.insert("rules".into(), vec![Value::from("MATCH,Proxy")].into());
        assert!(subscription(&source).is_err());
        source["proxy-providers"]["local"] = parse_yaml("type: http\nurl: https://provider.test/nodes\npayload: [{name: fallback, type: socks5, server: fallback.test, port: 1080, ca: /private/cert.pem}]").unwrap().into();
        assert!(subscription(&source).is_err());
    }
    #[test]
    fn local_dns_and_loopback_host_aliases_cannot_escape_in_a_portable_file() {
        let base = parse_yaml(
            "proxies: [{name: relay, type: socks5, server: relay.test, port: 1080}]\nrules: ['MATCH,relay']",
        )
        .unwrap();
        for upstream in [
            "127.0.0.1:17875",
            "udp://[::1]:53",
            "https://localhost/dns-query",
            "dhcp://en0",
            "https://alias.test/dns-query",
        ] {
            let mut source = base.clone();
            source.insert("hosts".into(), parse_yaml("alias.test: 127.0.0.1").unwrap().into());
            let mut dns = Mapping::new();
            dns.insert("nameserver".into(), vec![Value::from(upstream)].into());
            source.insert("dns".into(), dns.into());
            assert!(subscription(&source).is_err(), "{upstream}");
        }
        let mut source = base;
        source.insert("hosts".into(), parse_yaml("relay.test: 127.0.0.1").unwrap().into());
        assert!(subscription(&source).is_err());
    }
}
