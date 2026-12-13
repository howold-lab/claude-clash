//! Explicit compiler policy; no networking or persistent configuration effects.
use crate::{config::Result, transaction::Rule};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::{Mapping, Value};
use std::net::IpAddr;

pub const KEY: &str = "x-ai-residential-overseas-policy";
pub const ORIGINAL_RULES: &str = "x-ai-residential-original-rules";
pub const RELAY_GROUP: &str = "TS Clash Relay";
pub const GOOGLE_LOGIN_HOSTS: &[&str] = &["accounts.google.com", "oauth2.googleapis.com"];
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RoutingMode {
    #[default]
    #[serde(alias = "all_overseas", alias = "economy", alias = "claude_only")]
    Whitelist,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RouteTarget {
    #[default]
    Relay,
    Direct,
    Residential,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum MatchKind {
    #[default]
    Suffix,
    Exact,
    Ip,
}
impl MatchKind {
    fn is_suffix(&self) -> bool { *self == Self::Suffix }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DomainRoute {
    pub domain: String,
    pub target: RouteTarget,
    #[serde(default, skip_serializing_if = "MatchKind::is_suffix")]
    pub match_kind: MatchKind,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub priority: bool,
}

impl DomainRoute {
    fn matches_domain(&self, host: &str) -> bool {
        match self.match_kind {
            MatchKind::Suffix => suffix(host, &self.domain),
            MatchKind::Exact => host == self.domain,
            MatchKind::Ip => false,
        }
    }
    pub fn address(&self) -> Option<crate::route_address::RouteAddress> {
        (self.match_kind == MatchKind::Ip).then(|| crate::route_address::RouteAddress::parse(&self.domain)).flatten()
    }
    fn rules(&self) -> Vec<Value> {
        if let Some(address) = self.address() {
            return address.rules(&self.target).into_iter().map(|(raw, _)| raw.into()).collect();
        }
        let kind = if self.match_kind == MatchKind::Exact { "DOMAIN" } else { "DOMAIN-SUFFIX" };
        let selector = format!("{kind},{}", self.domain);
        let target = match self.target { RouteTarget::Relay => RELAY_GROUP, RouteTarget::Direct => "DIRECT", RouteTarget::Residential => crate::guard::GROUPS[0] };
        let mut rules = Vec::new();
        if self.target != RouteTarget::Direct { rules.push(format!("AND,(({selector}),(NETWORK,UDP)),REJECT").into()); }
        rules.push(format!("{selector},{target}").into());
        rules
    }
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default, skip_serializing)]
    pub mode: RoutingMode,
    pub domestic_domains: Vec<String>,
    pub domestic_cidrs: Vec<String>,
    pub lan_cidrs: Vec<String>,
    #[serde(default)]
    pub exclusions: Vec<String>,
    #[serde(default, skip_serializing_if = "crate::overseas_dns::Settings::is_subscription")]
    pub dns: crate::overseas_dns::Settings,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub google_login_residential: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<DomainRoute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_relay: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub migrated_direct_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub builtin_direct: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub builtin_direct_exclusions: Vec<String>,
    #[serde(default, skip_serializing)]
    pub replace_subscription_direct: bool,
}
fn domain(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|s| {
            !s.is_empty()
                && s.len() <= 63
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}
fn pattern(value: &str) -> bool {
    let value = value.strip_prefix("*.").unwrap_or(value);
    domain(value.strip_suffix(".*").unwrap_or(value))
}
fn cidr(value: &str, local: bool) -> bool {
    let Some((address, prefix)) = value.split_once('/') else {
        return false;
    };
    let Ok(address) = address.parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else { return false };
    match address {
        IpAddr::V4(ip) => {
            prefix > 0
                && prefix <= 32
                && (u32::from(ip) & u32::MAX.checked_shr(u32::from(prefix)).unwrap_or(0)) == 0
                && (!local
                    || (ip.octets()[0] == 0 && prefix >= 8)
                    || (ip.octets()[0] == 198 && (18..=19).contains(&ip.octets()[1]) && prefix >= 15)
                    || (ip.is_loopback() && prefix >= 8)
                    || (ip.octets()[0] == 10 && prefix >= 8)
                    || (ip.octets()[0..2] == [192, 168] && prefix >= 16)
                    || (ip.octets()[0] == 172 && (16..32).contains(&ip.octets()[1]) && prefix >= 12)
                    || (ip.is_link_local() && prefix >= 16))
        }
        IpAddr::V6(ip) => {
            prefix > 0
                && prefix <= 128
                && (u128::from(ip) & u128::MAX.checked_shr(u32::from(prefix)).unwrap_or(0)) == 0
                && (!local
                    || (ip.is_loopback() && prefix == 128)
                    || (ip.is_unique_local() && prefix >= 7)
                    || (ip.is_unicast_link_local() && prefix >= 10))
        }
    }
}
impl Policy {
    pub fn is_domestic_domain(&self, name: &str) -> bool {
        suffix(name, "cn") || self.builtin_direct && crate::default_direct::contains_domain(name)
            || self.domestic_domains.iter().any(|raw| {
            let d = raw.strip_prefix("*.").unwrap_or(raw);
            if let Some(prefix) = d.strip_suffix(".*") {
                name.split('.').enumerate().any(|(i, _)| {
                    let rest = name.split('.').skip(i).collect::<Vec<_>>().join(".");
                    rest.strip_prefix(prefix)
                        .is_some_and(|v| v.starts_with('.') && v.len() > 1)
                })
            } else {
                suffix(name, d)
            }
        })
    }
    pub fn relay_target(&self) -> Option<&str> {
        self.effective_relay.as_deref().or(self.relay.as_deref())
    }
    pub fn matching_domain(&self, host: &str) -> Option<&DomainRoute> {
        self.routes.iter().filter(|route| route.matches_domain(host))
            .max_by_key(|route| (route.priority, route.domain.len(), route.match_kind == MatchKind::Exact))
    }
    pub fn custom_target(&self, host: &str) -> Option<&RouteTarget> {
        self.matching_domain(host).map(|route| &route.target)
    }
    pub(crate) fn builtin_relay_exceptions(&self) -> std::collections::BTreeSet<&str> {
        self.migrated_direct_domains.iter().chain(&self.builtin_direct_exclusions)
            .map(String::as_str)
            .filter(|domain| self.builtin_direct && !self.routes.iter().any(|route| route.matches_domain(domain)))
            .collect()
    }
    pub fn protects_google_login(&self, host: &str, sniff: &str) -> bool {
        self.google_login_residential && [host, sniff].iter().any(|name| {
            GOOGLE_LOGIN_HOSTS.iter().any(|host| name.trim_end_matches('.').eq_ignore_ascii_case(host))
        })
    }
    /// Process routing is enforced separately by the connection adapter.
    pub fn protects(&self, host: &str, sniff: &str, destination: Option<IpAddr>) -> bool {
        if destination.is_some_and(|ip| self.lan_cidrs.iter().any(|c| contains(c, ip))) {
            return false;
        }
        [host, sniff].iter().any(|raw| {
            let name = raw.trim_end_matches('.').to_ascii_lowercase();
            if let Some(route) = self.matching_domain(&name).filter(|r| r.priority) {
                return route.target == RouteTarget::Residential;
            }
            crate::config::routing_scopes().iter().any(|(_, domains, _)| {
                domains.iter().any(|domain| suffix(&name, domain))
            }) || crate::config::residential_domain_keyword(&name).is_some()
                || crate::config::ROUTE_DIAGNOSTIC_EXACT.contains(&name.as_str())
                || self.protects_google_login(&name, "")
                || self.custom_target(&name) == Some(&RouteTarget::Residential)
        })
    }
    /// Only explicit domain suffixes outside fixed service and diagnostic scopes can become whitelist entries.
    pub fn user_direct_allowed(&self, name: &str) -> bool {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        domain(&name)
            && !crate::config::is_claude_alias(&name)
            && name.contains('.')
            && name.parse::<IpAddr>().is_err()
            && crate::config::residential_domain_keyword(&name).is_none()
            && !crate::config::SCOPES
                .iter()
                .flat_map(|(_, domains, _)| domains.iter().copied())
                .chain(crate::config::ROUTE_DIAGNOSTIC_DOMAINS.iter().copied())
                .chain(crate::config::ROUTE_DIAGNOSTIC_EXACT.iter().copied())
                .chain(crate::config::CODEX_DOMAINS.iter().copied())
                .any(|blocked| suffix(&name, blocked) || suffix(blocked, &name))
    }
    pub fn is_lan(&self, ip: IpAddr) -> bool { self.lan_cidrs.iter().any(|cidr| contains(cidr, ip)) }
    fn valid_route(&self, route: &DomainRoute) -> bool {
        if route.match_kind == MatchKind::Ip {
            return route.address().is_some_and(|address| address.to_string() == route.domain);
        }
        let name = route.domain.as_str();
        if !domain(name) || !name.contains('.') || name.bytes().all(|c| c.is_ascii_digit() || c == b'.') { return false; }
        if !route.priority { return self.user_direct_allowed(name); }
        if suffix(name, "local") { return route.target == RouteTarget::Direct; }
        // The admission probe and its DNS must keep using the residential exit.
        route.target == RouteTarget::Residential || !crate::config::ROUTE_DIAGNOSTIC_DOMAINS.iter()
            .chain(crate::config::ROUTE_DIAGNOSTIC_EXACT).any(|d| suffix(name, d) || suffix(d, name))
    }
    fn ordered_routes(&self, priority: bool) -> Vec<&DomainRoute> {
        let mut routes: Vec<_> = self.routes.iter().filter(|r| r.priority == priority).collect();
        routes.sort_by_key(|r| (r.match_kind == MatchKind::Ip, std::cmp::Reverse(r.domain.len()),
            r.match_kind != MatchKind::Exact, &r.domain));
        routes
    }
    fn early_local(&self, route: &DomainRoute) -> bool {
        route.address().is_some_and(|address| address.local() || self.is_lan(address.ip))
    }
    pub fn matching_address(&self, ip: IpAddr, port: Option<u16>) -> Option<&DomainRoute> {
        self.routes.iter().filter_map(|route| route.address().filter(|a| a.matches(ip, port)).map(|a| (route, a)))
            .max_by_key(|(route, address)| (route.priority, address.port.is_some())).map(|(route, _)| route)
    }
    pub fn address_target(&self, ip: IpAddr, port: Option<u16>) -> Option<&RouteTarget> {
        self.matching_address(ip, port).map(|r| &r.target)
    }
    pub fn validate(&self) -> Result<()> {
        self.dns.validate()?;
        for route in self.routes.iter().filter(|r| r.match_kind == MatchKind::Ip) {
            let address = route.address().ok_or("Invalid IP or IP:port rule")?;
            if (address.local() || self.is_lan(address.ip)) && route.target != RouteTarget::Direct {
                return Err("Local IP rules must use direct routing");
            }
            if address.ip == IpAddr::V4(std::net::Ipv4Addr::new(1, 1, 1, 1)) && address.port.is_none_or(|port| port == 443)
                && route.target != RouteTarget::Residential {
                return Err("Rule overlaps the residential exit verification address");
            }
        }
        if self.routes.iter().any(|route| route.target == RouteTarget::Residential && suffix(&route.domain, "local")) {
            return Err("Local domains cannot use residential routing");
        }
        let mut domains = std::collections::HashSet::new();
        if self.routes.len() > 512
            || self.migrated_direct_domains.len() > 512
            || self.builtin_direct_exclusions.len() > 12
            || self.routes.iter().any(|route| {
                !self.valid_route(route) || !domains.insert((route.match_kind, &route.domain))
            })
            || self
                .migrated_direct_domains
                .iter()
                .chain(&self.builtin_direct_exclusions)
                .any(|name| !self.user_direct_allowed(name) || !domain(name))
            || self.relay.iter().chain(&self.effective_relay).any(|name| {
                name.is_empty()
                    || name.len() > 256
                    || name.chars().any(char::is_control)
                    || crate::config::is_owned(name)
                    || matches!(name.as_str(), "DIRECT" | "REJECT" | "PASS")
            })
        {
            return Err("Custom routes cannot overlap protected AI or diagnostic domains");
        }
        if crate::config::SCOPES
            .iter()
            .flat_map(|(_, domains, _)| domains.iter())
            .any(|domain| !self.protects(domain, "", None) && self.matching_domain(domain).is_none_or(|r| !r.priority))
        {
            return Err("AI domains cannot be included in domestic DIRECT routing");
        }
        if self.domestic_domains.len() > 4096
            || self.domestic_cidrs.len() > 20000
            || self.lan_cidrs.len() > 64
            || self.exclusions.len() > 128
            || self.domestic_domains.iter().any(|d| !pattern(d))
            || self.exclusions.iter().any(|d| !domain(d))
            || self
                .domestic_domains
                .iter()
                .chain(&self.domestic_cidrs)
                .chain(&self.lan_cidrs)
                .chain(&self.exclusions)
                .map(String::len)
                .sum::<usize>()
                > 524288
            || self.domestic_cidrs.iter().any(|c| !cidr(c, false))
            || self.lan_cidrs.iter().any(|c| !cidr(c, true))
        {
            return Err("Invalid all-overseas routing policy");
        }
        Ok(())
    }
    /// Stable rule order is also the readback contract. Protected services precede domestic classification.
    pub fn rules_with_existing(&self, existing: &[Value]) -> Result<Vec<Value>> {
        let mut generated = self.rules()?;
        let mut rejected = Vec::new();
        for value in existing {
            if generated.contains(value) {
                continue;
            }
            let raw = value.as_str().ok_or("Invalid existing routing rule")?;
            let fields: Vec<_> = raw.split(',').collect();
            if fields.len() < 2 {
                return Err("Invalid existing routing rule");
            }
            let target = if fields.last() == Some(&"no-resolve") {
                fields[fields.len() - 2]
            } else {
                fields[fields.len() - 1]
            };
            if !matches!(target, "DIRECT" | "REJECT") {
                // Managed routing replaces subscription proxy selections.
                continue;
            }
            if target == "DIRECT"
                && fields[0] == "DOMAIN-SUFFIX"
                && self.migrated_direct_domains.iter().any(|domain| {
                    fields
                        .get(1)
                        .is_some_and(|value| value.trim_end_matches('.').eq_ignore_ascii_case(domain))
                })
            {
                continue;
            }
            let simple = fields.len() == 3 || (fields.len() == 4 && fields[3] == "no-resolve");
            let safe_direct = simple
                && match fields[0] {
                    "DOMAIN" | "DOMAIN-SUFFIX" => self.user_direct_allowed(fields[1])
                        && (suffix(fields[1], "local") || self.is_domestic_domain(fields[1])
                            || self.routes.iter().any(|route| route.matches_domain(fields[1]))),
                    "IP-CIDR" | "IP-CIDR6" => self
                        .lan_cidrs
                        .iter()
                        .chain(&self.domestic_cidrs)
                        .any(|c| c == fields[1]),
                    _ => false,
                };
            let supported_reject = simple
                && matches!(
                    fields[0],
                    "DOMAIN"
                        | "DOMAIN-SUFFIX"
                        | "DOMAIN-KEYWORD"
                        | "DOMAIN-REGEX"
                        | "IP-CIDR"
                        | "IP-CIDR6"
                        | "RULE-SET"
                        | "GEOSITE"
                        | "GEOIP"
                        | "NETWORK"
                );
            if target == "DIRECT"
                && !safe_direct
                && ((simple && (matches!(fields[0], "IP-CIDR" | "IP-CIDR6" | "RULE-SET" | "GEOIP" | "GEOSITE")
                    || matches!(fields[0], "DOMAIN" | "DOMAIN-SUFFIX") && (self.user_direct_allowed(fields[1]) || crate::config::is_claude_alias(fields[1]))))
                    || (fields[0] == "MATCH" && fields.len() == 2))
            {
                // Replaced classifiers fall through to the full policy, never to new direct exceptions.
                continue;
            }
            if (target == "DIRECT" && !safe_direct) || (target == "REJECT" && !supported_reject) {
                return Err("Custom DIRECT or REJECT rule requires explicit residential migration");
            }
            if target == "REJECT" && !rejected.contains(value) {
                rejected.push(value.clone());
            }
        }
        // Subscription DIRECT rules cannot expand the public-network allowlist.
        let offset = self.lan_cidrs.len() + 1 + self.routes.iter().filter(|r| r.priority).map(|r| r.rules().len()).sum::<usize>();
        generated.splice(offset..offset, rejected);
        Ok(generated)
    }
    pub(crate) fn fixed_residential_rules(&self) -> Vec<Value> {
        let mut rules = crate::config::residential_rules();
        if self.google_login_residential {
            for host in GOOGLE_LOGIN_HOSTS {
                rules.push(format!("AND,((DOMAIN,{host}),(NETWORK,UDP)),REJECT").into());
                rules.push(format!("DOMAIN,{host},{}", crate::guard::GROUPS[0]).into());
            }
        }
        rules
    }
    pub fn rules(&self) -> Result<Vec<Value>> {
        self.validate()?;
        let priority = self.ordered_routes(true);
        let mut rules: Vec<_> = priority.iter().filter(|r| self.early_local(r)).flat_map(|r| r.rules()).collect();
        for c in &self.lan_cidrs {
            rules.push(
                format!(
                    "{},{c},DIRECT,no-resolve",
                    if c.contains(':') { "IP-CIDR6" } else { "IP-CIDR" }
                )
                .into(),
            );
        }
        rules.push("DOMAIN-SUFFIX,local,DIRECT".into());
        rules.extend(priority.into_iter().filter(|r| !self.early_local(r)).flat_map(DomainRoute::rules));
        rules.extend(self.fixed_residential_rules());
        rules.extend(crate::cloudflared::rules().map(|(rule, _)| rule.into()));
        rules.extend(crate::config::codex_rules());
        rules.extend(crate::config::application_rules());
        rules.extend(self.ordered_routes(false).into_iter().flat_map(DomainRoute::rules));
        for domain in self.builtin_relay_exceptions() {
            rules.push(format!("AND,((DOMAIN-SUFFIX,{domain}),(NETWORK,UDP)),REJECT").into());
            rules.push(format!("DOMAIN-SUFFIX,{domain},{RELAY_GROUP}").into());
        }
        for raw in std::iter::once("cn").chain(self.domestic_domains.iter().map(String::as_str)) {
            let d = raw.strip_prefix("*.").unwrap_or(raw);
            if let Some(prefix) = d.strip_suffix(".*") {
                let escaped = prefix.replace('.', "\\.");
                rules.push(format!("DOMAIN-REGEX,(^|\\.){escaped}\\..+$,DIRECT").into());
            } else {
                rules.push(format!("DOMAIN-SUFFIX,{d},DIRECT").into());
            }
        }
        if self.builtin_direct {
            rules.extend(crate::default_direct::rules());
        }
        for c in &self.domestic_cidrs {
            rules.push(
                format!(
                    "{},{c},DIRECT",
                    if c.contains(':') { "IP-CIDR6" } else { "IP-CIDR" }
                )
                .into(),
            );
        }
        // Unsupported UDP relay adapters can fall through to DIRECT.
        rules.push("NETWORK,UDP,REJECT".into());
        rules.push(format!("MATCH,{RELAY_GROUP}").into());
        Ok(rules)
    }
}
pub fn policy(mapping: &Mapping) -> Result<Option<Policy>> {
    mapping
        .get(KEY)
        .map(|v| serde_yaml_ng::from_value(v.clone()).map_err(|_| "Invalid all-overseas routing policy"))
        .transpose()
}
pub fn expected_rules(mapping: &Mapping) -> Result<Vec<Rule>> {
    let Some(policy) = policy(mapping)? else {
        return Ok(crate::transaction::expected_rules());
    };
    let existing = mapping
        .get(ORIGINAL_RULES)
        .and_then(Value::as_sequence)
        .ok_or("Missing original routing rules")?;
    let values = policy.rules_with_existing(existing)?;
    let mut result = Vec::new();
    let mut compounds: std::collections::HashMap<_, _> = crate::cloudflared::rules().collect();
    for route in &policy.routes {
        if let Some(address) = route.address() { compounds.extend(address.rules(&route.target)); }
    }
    for value in values {
        let value = value.as_str().ok_or("Invalid generated rule")?;
        if let Some(rule) = compounds.get(value) {
            result.push(rule.clone());
            continue;
        }
        let (kind, payload, target) = if let Some((_, payload, target)) = crate::config::DIAGNOSTIC_HTTPS_RULES
            .iter().find(|(selector, _, target)| value == format!("{selector},{target}"))
        {
            ("AND", (*payload).into(), (*target).into())
        } else if let Some(rest) = value.strip_prefix("AND,((PROCESS-NAME,") {
            let (process, _) = rest.split_once("),(NETWORK,UDP)),REJECT").ok_or("Invalid generated rule")?;
            ("AND", format!("((ProcessName,{process}) && (Network,UDP))"), "REJECT".into())
        } else if let Some(rest) = value.strip_prefix("AND,((DOMAIN,") {
            let (domain, _) = rest.split_once("),(NETWORK,UDP)),REJECT").ok_or("Invalid generated rule")?;
            ("AND", format!("((Domain,{domain}) && (Network,UDP))"), "REJECT".into())
        } else if let Some(rest) = value.strip_prefix("AND,((DOMAIN-REGEX,") {
            let (pattern, _) = rest.split_once("),(NETWORK,UDP)),REJECT").ok_or("Invalid generated rule")?;
            ("AND", format!("((DomainRegex,{pattern}) && (Network,UDP))"), "REJECT".into())
        } else if let Some(rest) = value.strip_prefix("AND,((DOMAIN-SUFFIX,") {
            let (domain, _) = rest
                .split_once("),(NETWORK,UDP)),REJECT")
                .ok_or("Invalid generated rule")?;
            (
                "AND",
                format!("((DomainSuffix,{domain}) && (Network,UDP))"),
                "REJECT".to_owned(),
            )
        } else {
            let p: Vec<_> = value.split(',').collect();
            match p[0] {
                "IP-CIDR" | "IP-CIDR6" => ("IPCIDR", p[1].to_owned(), p[2].to_owned()),
                "DOMAIN" => ("Domain", p[1].to_owned(), p[2].to_owned()),
                "PROCESS-NAME" => ("ProcessName", p[1].to_owned(), p[2].to_owned()),
                "DOMAIN-KEYWORD" => ("DomainKeyword", p[1].to_owned(), p[2].to_owned()),
                "RULE-SET" => ("RuleSet", p[1].to_owned(), p[2].to_owned()),
                "GEOSITE" => ("GeoSite", p[1].to_owned(), p[2].to_owned()),
                "GEOIP" => ("GeoIP", p[1].to_ascii_lowercase(), p[2].to_owned()),
                "IP-ASN" => ("IPASN", p[1].to_owned(), p[2].to_owned()),
                "DOMAIN-SUFFIX" => ("DomainSuffix", p[1].to_owned(), p[2].to_owned()),
                "DOMAIN-REGEX" => ("DomainRegex", p[1].to_owned(), p[2].to_owned()),
                "NETWORK" => ("Network", p[1].to_ascii_lowercase(), p[2].to_owned()),
                "MATCH" => ("Match", String::new(), p[1].to_owned()),
                _ => return Err("Invalid generated rule"),
            }
        };
        result.push(Rule {
            kind: kind.into(),
            payload,
            target,
            disabled: false,
        });
    }
    Ok(result)
}

fn suffix(name: &str, domain: &str) -> bool {
    name == domain || name.strip_suffix(domain).is_some_and(|p| p.ends_with('.'))
}
fn contains(cidr: &str, ip: IpAddr) -> bool {
    let Some((network, bits)) = cidr.split_once('/') else {
        return false;
    };
    let (Ok(network), Ok(bits)) = (network.parse::<IpAddr>(), bits.parse::<u32>()) else {
        return false;
    };
    match (network, ip) {
        (IpAddr::V4(a), IpAddr::V4(b)) if bits > 0 && bits <= 32 => (u32::from(a) ^ u32::from(b)) >> (32 - bits) == 0,
        (IpAddr::V6(a), IpAddr::V6(b)) if bits > 0 && bits <= 128 => {
            (u128::from(a) ^ u128::from(b)) >> (128 - bits) == 0
        }
        _ => false,
    }
}
