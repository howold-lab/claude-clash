use crate::guard::{GROUPS, LEGACY_CODEX_GROUP, RESIDENTIAL};
use serde_yaml_ng::{Mapping, Value};
use std::collections::{HashMap, HashSet};

pub const SCOPES: [(&str, &[&str], &[&str]); 1] = [
    (
        "Claude",
        &[
            "claude.ai",
            "claude.com",
            "anthropic.com",
            "claudeusercontent.com",
            "claudemcpcontent.com",
            "downloads.claude.ai",
        ],
        &["Claude", "Claude Helper", "Claude Helper (Renderer)", "claude"],
    ),
];
pub const CODEX_DOMAINS: &[&str] = &["chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com"];
pub const CODEX_PROCESSES: &[&str] = &["Codex", "Codex Helper", "Codex Helper (Renderer)", "codex"];
pub const APPLICATION_PROCESSES: &[&str] = &["clash-verge", "clash-verge.exe"];
pub const CLAUDE_ALIAS_DOMAINS: &[&str] = &["ant.dev", "antspace.dev", "clau.de"];
pub fn is_claude_alias(host: &str) -> bool {
    let name = host.trim_end_matches('.').to_ascii_lowercase();
    CLAUDE_ALIAS_DOMAINS.iter().any(|domain| name == *domain || name.strip_suffix(domain).is_some_and(|prefix| prefix.ends_with('.')))
}
pub const CLAUDE_LOG_HOST: &str = "http-intake.logs.us5.datadoghq.com";
pub const RESIDENTIAL_DOMAIN_KEYWORDS: &[&str] = &["claude", "anthropic"];
pub fn residential_domain_keyword(value: &str) -> Option<&'static str> {
    let name = value.to_ascii_lowercase();
    RESIDENTIAL_DOMAIN_KEYWORDS.iter().copied().find(|keyword| name.contains(keyword))
}
pub fn is_codex_domain(value: &str) -> bool {
    let name = value.trim_end_matches('.').to_ascii_lowercase();
    CODEX_DOMAINS.iter().any(|domain| name == *domain || name.strip_suffix(domain).is_some_and(|prefix| prefix.ends_with('.')))
}

// Browser acceptance destinations share the AI gate, but do not expand the
// separately owned macOS resolver transaction.
pub const ROUTE_DIAGNOSTIC_DOMAINS: &[&str] = &[
    "ipify.org",
    "ippure.com",
    "ip.net.coffee",
    "ping0.cc",
    "fuck-claude.com",
];
// Shared third-party services must not expand residential routing to their parent domains.
pub const ROUTE_DIAGNOSTIC_EXACT: &[&str] = &[
    "icanhazip.com",
    "ipv4.icanhazip.com",
    "ipv6.icanhazip.com",
    CLAUDE_LOG_HOST,
];
pub(crate) const DIAGNOSTIC_HTTPS_RULES: [(&str, &str, &str); 2] = [
    (
        "AND,((IP-CIDR,1.1.1.1/32,no-resolve),(DST-PORT,443),(NETWORK,UDP))",
        "((IPCIDR,1.1.1.1/32) && (DstPort,443) && (Network,UDP))",
        "REJECT",
    ),
    (
        "AND,((IP-CIDR,1.1.1.1/32,no-resolve),(DST-PORT,443))",
        "((IPCIDR,1.1.1.1/32) && (DstPort,443))",
        GROUPS[0],
    ),
];
pub fn routing_scopes() -> [(&'static str, Vec<&'static str>, &'static [&'static str]); 1] {
    SCOPES.map(|(name, domains, processes)| {
        let mut domains = domains.to_vec();
        if name == "Claude" {
            domains.extend_from_slice(CLAUDE_ALIAS_DOMAINS);
            domains.extend_from_slice(ROUTE_DIAGNOSTIC_DOMAINS);
        }
        (name, domains, processes)
    })
}

pub type Result<T> = std::result::Result<T, &'static str>;

// Never derive Debug/Serialize: this object can contain authentication material.
pub struct Plan {
    original: Mapping,
    compiled: Mapping,
}
impl Plan {
    pub fn runtime(&self) -> &Mapping {
        &self.compiled
    }
    pub fn preview(&self) -> Result<String> {
        let mut redacted = Mapping::new();
        redacted.insert("mode".into(), "rule".into());
        redacted.insert("rules".into(), seq(self.runtime(), "rules")?.into());
        let groups = seq(&self.compiled, "proxy-groups")?
            .into_iter()
            .filter(|g| {
                g.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|n| GROUPS.contains(&n))
            })
            .collect::<Vec<_>>();
        redacted.insert("proxy-groups".into(), groups.into());
        redacted.insert("proxies".into(), "[hidden: endpoints and credentials]".into());
        serde_yaml_ng::to_string(&redacted).map_err(|_| "Preview serialization failed")
    }
    pub fn restore(&self, acknowledges_protection_removed: bool) -> Result<Mapping> {
        if !acknowledges_protection_removed {
            return Err("Restoration removes AI protection; explicit confirmation required");
        }
        Ok(self.original.clone())
    }
}

pub fn parse_yaml(yaml: &str) -> Result<Mapping> {
    if yaml.len() > 256 * 1024 {
        return Err("YAML exceeds 256 KiB limit");
    }
    serde_yaml_ng::from_str(yaml).map_err(|_| "Invalid YAML (details withheld to protect credentials)")
}

pub fn import_node(yaml: &str, index: usize) -> Result<Mapping> {
    let doc = parse_yaml(yaml)?;
    let node = doc
        .get("proxies")
        .and_then(Value::as_sequence)
        .and_then(|s| s.get(index))
        .and_then(Value::as_mapping)
        .ok_or("Select a proxy from proxies[]")?;
    let allowed = [
        "name",
        "type",
        "server",
        "port",
        "username",
        "password",
        "tls",
        "sni",
        "skip-cert-verify",
        "udp",
        "dialer-proxy",
    ];
    if node.keys().any(|k| !k.as_str().is_some_and(|s| allowed.contains(&s))) {
        return Err("Unsupported proxy field; first version accepts HTTP/SOCKS5 only");
    }
    if !matches!(node.get("type").and_then(Value::as_str), Some("http" | "socks5")) {
        return Err("Only HTTP and SOCKS5 residential nodes are supported");
    }
    if !node
        .get("server")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty() && !s.chars().any(char::is_whitespace) && !s.contains(['/', '@']))
    {
        return Err("Invalid residential server");
    }
    if !node
        .get("port")
        .and_then(Value::as_u64)
        .is_some_and(|p| (1..=65535).contains(&p))
    {
        return Err("Invalid residential port");
    }
    for key in ["tls", "skip-cert-verify", "udp"] {
        if node.get(key).is_some_and(|v| v.as_bool().is_none()) {
            return Err("Invalid boolean proxy field");
        }
    }
    if node.get("skip-cert-verify").and_then(Value::as_bool) == Some(true) {
        return Err("TLS certificate verification cannot be disabled");
    }
    for key in ["username", "password", "sni"] {
        if node.get(key).is_some_and(|v| v.as_str().is_none()) {
            return Err("Invalid authentication or TLS field");
        }
    }
    let mut node = node.clone();
    node.insert("name".into(), RESIDENTIAL.into());
    node.insert("udp".into(), false.into());
    if node
        .get("dialer-proxy")
        .is_some_and(|v| v.as_str().is_none_or(str::is_empty))
    {
        return Err("Invalid front dependency");
    }
    Ok(node)
}

fn seq(map: &Mapping, key: &str) -> Result<Vec<Value>> {
    match map.get(key) {
        None => Ok(vec![]),
        Some(Value::Sequence(s)) => Ok(s.clone()),
        _ => Err("Expected a configuration list"),
    }
}

fn chain_index(base: &Mapping) -> Result<HashMap<String, Value>> {
    let mut index = HashMap::new();
    for node in seq(base, "proxies")?.into_iter().chain(seq(base, "proxy-groups")?) {
        let name = node
            .get("name")
            .and_then(Value::as_str)
            .ok_or("Unnamed chain entry")?
            .to_owned();
        if index.insert(name, node).is_some() {
            return Err("Duplicate chain entry");
        }
    }
    Ok(index)
}
fn visit_front(index: &HashMap<String, Value>, name: &str, path: &mut HashSet<String>) -> Result<()> {
    if path.len() >= 32 || name == RESIDENTIAL || name == LEGACY_CODEX_GROUP || GROUPS.contains(&name) || !path.insert(name.into()) {
        return Err("Recursive residential chain");
    }
    let node = index.get(name).ok_or("Unknown front dependency")?;
    match node.get("type").and_then(Value::as_str) {
        Some("select") => {
            if node.get("use").is_some() {
                return Err("Provider-backed front requires an explicit static selection");
            }
            let choices = node
                .get("proxies")
                .and_then(Value::as_sequence)
                .filter(|v| !v.is_empty())
                .ok_or("Empty front selection")?;
            if choices.iter().any(|v| v.as_str().is_none()) {
                return Err("Invalid front selection");
            }
        }
        None | Some("direct" | "reject" | "pass" | "url-test" | "fallback" | "load-balance" | "relay") => {
            return Err("Front must be an explicit proxy transport or selection");
        }
        _ => {
            if let Some(next) = node.get("dialer-proxy") {
                visit_front(index, next.as_str().ok_or("Invalid front dependency")?, path)?;
            }
        }
    }
    path.remove(name);
    Ok(())
}
fn check_front(base: &Mapping, front: &str) -> Result<()> {
    visit_front(&chain_index(base)?, front, &mut HashSet::new())
}
pub fn check_ordinary_relay(base: &Mapping, relay: &str) -> Result<()> {
    fn visit(
        index: &HashMap<String, Value>,
        name: &str,
        path: &mut HashSet<String>,
        checked: &mut HashSet<String>,
    ) -> Result<()> {
        if matches!(name, "DIRECT" | "REJECT") || checked.contains(name) {
            return Ok(());
        }
        if is_owned(name) || path.len() >= 32 || !path.insert(name.into()) {
            return Err("Ordinary relay cannot depend on residential protection");
        }
        let node = index.get(name).ok_or("Unknown ordinary relay dependency")?;
        if node
            .get("type")
            .and_then(Value::as_str)
            .is_none_or(|kind| kind == "pass")
            || node.get("use").is_some()
            || ["include-all", "include-all-proxies", "include-all-providers"]
                .iter()
                .any(|key| node.get(*key).and_then(Value::as_bool) == Some(true))
        {
            return Err("Ordinary relay requires explicit independent dependencies");
        }
        if let Some(choices) = node.get("proxies") {
            let choices = choices
                .as_sequence()
                .filter(|choices| !choices.is_empty())
                .ok_or("Empty ordinary relay group")?;
            for choice in choices {
                visit(
                    index,
                    choice.as_str().ok_or("Invalid ordinary relay choice")?,
                    path,
                    checked,
                )?;
            }
        }
        if let Some(next) = node.get("dialer-proxy") {
            visit(
                index,
                next.as_str().ok_or("Invalid ordinary relay dependency")?,
                path,
                checked,
            )?;
        }
        path.remove(name);
        checked.insert(name.into());
        Ok(())
    }
    visit(&chain_index(base)?, relay, &mut HashSet::new(), &mut HashSet::new())
}
pub const FRONT_BINDING: &str = "x-ai-residential-front-selections";
pub const FRONT_PREFIX: &str = "AI Residential Front ";
/// Snapshot a selected transport path without narrowing or rerouting the ordinary group.
pub fn pin_front(base: &mut Mapping, front: &str, mut selected: impl FnMut(&str) -> Result<String>) -> Result<String> {
    let index = chain_index(base)?;
    let mut seen = HashSet::new();
    let mut choices = Mapping::new();
    let mut transports = Vec::new();
    let mut next = Some(front.to_owned());
    while let Some(name) = next {
        if seen.len() >= 32
            || is_owned(&name)
            || matches!(name.as_str(), "DIRECT" | "REJECT" | "PASS")
            || !seen.insert(name.clone())
        {
            return Err("Invalid or recursive selected relay");
        }
        let node = index
            .get(&name)
            .and_then(Value::as_mapping)
            .ok_or("Unknown selected relay")?;
        match node.get("type").and_then(Value::as_str) {
            Some("select") => {
                if node.contains_key("use") {
                    return Err("Provider-backed relay requires static configuration");
                }
                let choice = selected(&name)?;
                if !node
                    .get("proxies")
                    .and_then(Value::as_sequence)
                    .is_some_and(|v| v.iter().any(|v| v.as_str() == Some(&choice)))
                {
                    return Err("Relay selection is not in the configured group");
                }
                let groups = base
                    .get_mut("proxy-groups")
                    .and_then(Value::as_sequence_mut)
                    .ok_or("Missing relay group")?;
                let group = groups
                    .iter_mut()
                    .find(|g| g.get("name").and_then(Value::as_str) == Some(&name))
                    .and_then(Value::as_mapping_mut)
                    .ok_or("Missing relay group")?;
                let options = group
                    .get_mut("proxies")
                    .and_then(Value::as_sequence_mut)
                    .ok_or("Missing relay choices")?;
                let position = options
                    .iter()
                    .position(|v| v.as_str() == Some(&choice))
                    .ok_or("Missing relay choice")?;
                let selected = options.remove(position);
                options.insert(0, selected);
                choices.insert(name.into(), choice.clone().into());
                next = Some(choice);
            }
            None | Some("direct" | "reject" | "pass" | "url-test" | "fallback" | "load-balance" | "relay") => {
                return Err("Unsupported selected relay");
            }
            _ => {
                next = node.get("dialer-proxy").and_then(Value::as_str).map(str::to_owned);
                if node.get("dialer-proxy").is_some() && next.is_none() {
                    return Err("Invalid relay dependency");
                }
                transports.push(node.clone());
            }
        }
    }
    if transports.is_empty() {
        return Err("No relay transport selected");
    }
    let count = transports.len();
    let mut nodes = seq(base, "proxies")?;
    for (i, mut node) in transports.into_iter().enumerate() {
        let name = format!("{FRONT_PREFIX}{i}");
        if index.contains_key(&name) {
            return Err("Reserved front name collision");
        }
        node.insert("name".into(), name.into());
        if i + 1 < count {
            node.insert("dialer-proxy".into(), format!("{FRONT_PREFIX}{}", i + 1).into());
        } else {
            node.remove("dialer-proxy");
        }
        nodes.push(node.into());
    }
    base.insert("proxies".into(), nodes.into());
    base.insert(FRONT_BINDING.into(), choices.into());
    Ok(format!("{FRONT_PREFIX}0"))
}
/// The full fixed route, in physical connection order: relay(s), then residential egress.
pub fn residential_chain(base: &Mapping) -> Result<Vec<String>> {
    let index = chain_index(base)?;
    let residential = index.get(RESIDENTIAL).ok_or("Missing residential node")?;
    let front = residential
        .get("dialer-proxy")
        .and_then(Value::as_str)
        .ok_or("Select a relay before residential verification")?;
    check_front(base, front)?;
    let mut route = vec![RESIDENTIAL.to_owned()];
    let mut seen = HashSet::new();
    let mut next = Some(front.to_owned());
    while let Some(name) = next {
        if seen.len() >= 32 || !seen.insert(name.clone()) {
            return Err("Recursive front snapshot");
        }
        let node = index.get(&name).ok_or("Missing chain node")?;
        route.push(name);
        next = if node.get("type").and_then(Value::as_str) == Some("select") {
            let choices = node
                .get("proxies")
                .and_then(Value::as_sequence)
                .ok_or("Missing chain selection")?;
            if choices.len() != 1 {
                return Err("Front selection has not been pinned");
            }
            Some(choices[0].as_str().ok_or("Invalid chain selection")?.to_owned())
        } else {
            node.get("dialer-proxy").and_then(Value::as_str).map(str::to_owned)
        };
    }
    route.reverse();
    Ok(route)
}

pub fn rules() -> Vec<Value> {
    let mut rules = residential_rules();
    rules.extend(crate::cloudflared::rules().map(|(rule, _)| rule.into()));
    rules.extend(codex_rules());
    rules.extend(application_rules());
    rules
}
pub(crate) fn residential_rules() -> Vec<Value> {
    let mut rules = Vec::new();
    for (i, (_, domains, processes)) in routing_scopes().iter().enumerate() {
        for selector in domains
            .iter()
            .map(|d| format!("DOMAIN-SUFFIX,{d}"))
            .chain(
                RESIDENTIAL_DOMAIN_KEYWORDS
                    .iter()
                    .filter(|_| i == 0)
                    .map(|keyword| format!("DOMAIN-REGEX,(?i){keyword}")),
            )
            .chain(
                ROUTE_DIAGNOSTIC_EXACT
                    .iter()
                    .filter(|_| i == 0)
                    .map(|d| format!("DOMAIN,{d}")),
            )
            .chain(processes.iter().map(|p| format!("PROCESS-NAME,{p}")))
        {
            rules.push(format!("AND,(({selector}),(NETWORK,UDP)),REJECT").into());
            rules.push(format!("{selector},{}", GROUPS[i]).into());
        }
    }
    rules.extend(DIAGNOSTIC_HTTPS_RULES.iter().map(|(selector, _, target)| format!("{selector},{target}").into()));
    rules
}
fn codex_rules_to(target: &str) -> Vec<Value> {
    let mut rules = Vec::new();
    for selector in CODEX_DOMAINS.iter().map(|d| format!("DOMAIN-SUFFIX,{d}"))
        .chain(CODEX_PROCESSES.iter().map(|p| format!("PROCESS-NAME,{p}")))
    {
        rules.push(format!("AND,(({selector}),(NETWORK,UDP)),REJECT").into());
        rules.push(format!("{selector},{target}").into());
    }
    rules
}
pub(crate) fn codex_rules() -> Vec<Value> {
    codex_rules_to(crate::overseas::RELAY_GROUP)
}
pub(crate) fn application_rules() -> Vec<Value> {
    APPLICATION_PROCESSES.iter().flat_map(|process| [
        format!("AND,((PROCESS-NAME,{process}),(NETWORK,UDP)),REJECT").into(),
        format!("PROCESS-NAME,{process},{}", crate::overseas::RELAY_GROUP).into(),
    ]).collect()
}

pub fn compile(base: Mapping, residential: Mapping, front: Option<&str>) -> Result<Plan> {
    compile_with_routing(base, residential, front, None)
}

const TUN_TLS_TARGET: &str = "x-ts-clash-tls-rule-target";

fn configure_tun_tls(config: &mut Mapping) {
    if let Some(tun) = config.get_mut("tun").and_then(Value::as_mapping_mut) {
        tun.remove(TUN_TLS_TARGET);
        if tun.get("enable").and_then(Value::as_bool) == Some(true) {
            tun.insert(TUN_TLS_TARGET.into(), GROUPS[0].into());
        }
    }
}

pub fn compile_with_routing(
    base: Mapping,
    mut residential: Mapping,
    front: Option<&str>,
    policy: Option<&crate::overseas::Policy>,
) -> Result<Plan> {
    // Revalidate edited fields through the same importer; never execute imported scripts.
    let mut wrapper = Mapping::new();
    wrapper.insert("proxies".into(), Value::Sequence(vec![residential.into()]));
    residential = import_node(&serde_yaml_ng::to_string(&wrapper).map_err(|_| "Invalid node")?, 0)?;
    let declared = residential
        .get("dialer-proxy")
        .and_then(Value::as_str)
        .map(str::to_owned);
    if let Some(front) = front.or(declared.as_deref()) {
        check_front(&base, front)?;
        let index = chain_index(&base)?;
        let mut next = Some(front);
        let mut seen = HashSet::new();
        while let Some(name) = next {
            if !seen.insert(name) {
                return Err("Recursive front transport");
            }
            let entry = index.get(name).ok_or("Missing front transport")?;
            if entry.get("server") == residential.get("server") && entry.get("port") == residential.get("port") {
                return Err("Residential endpoint cannot be its own relay");
            }
            next = entry.get("dialer-proxy").and_then(Value::as_str);
        }
        residential.insert("dialer-proxy".into(), front.into());
    }
    let mut config = base.clone();
    configure_tun_tls(&mut config);
    let mut proxies = seq(&base, "proxies")?;
    let mut groups = seq(&base, "proxy-groups")?;
    let mut names = HashSet::new();
    for item in proxies.iter().chain(groups.iter()) {
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .ok_or("Unnamed proxy or group")?;
        if !names.insert(name) {
            return Err("Ambiguous proxy or group name");
        }
        if item
            .get("name")
            .and_then(Value::as_str)
            .is_some_and(|n| n == RESIDENTIAL || n == LEGACY_CODEX_GROUP || GROUPS.contains(&n) || n == crate::overseas::RELAY_GROUP)
        {
            return Err("Reserved AI protection name collision");
        }
    }
    proxies.push(residential.into());
    for group in GROUPS {
        let mut entry = Mapping::new();
        entry.insert("name".into(), group.into());
        entry.insert("type".into(), "select".into());
        entry.insert(
            "proxies".into(),
            Value::Sequence(vec!["REJECT".into(), RESIDENTIAL.into()]),
        );
        groups.push(entry.into());
    }
    let target = if let Some(preferred) = policy.and_then(crate::overseas::Policy::relay_target) {
        (check_ordinary_relay(&base, preferred).is_ok()).then_some(preferred)
    } else {
        front.filter(|name| !is_owned(name) && check_ordinary_relay(&base, name).is_ok()).or_else(|| {
            proxies.iter().filter(|node| node.get("type").and_then(Value::as_str)
                .is_some_and(|kind| !matches!(kind, "direct" | "reject" | "pass" | "select" | "url-test" | "fallback" | "load-balance" | "relay")))
                .filter_map(|node| node.get("name").and_then(Value::as_str))
                .find(|name| !is_owned(name) && check_ordinary_relay(&base, name).is_ok())
        })
    }.unwrap_or("REJECT");
    let mut relay = Mapping::new();
    relay.insert("name".into(), crate::overseas::RELAY_GROUP.into());
    relay.insert("type".into(), "select".into());
    relay.insert("proxies".into(), vec![Value::from(target)].into());
    relay.insert("empty-fallback".into(), "REJECT".into());
    groups.push(relay.into());
    let protected_rules = if let Some(policy) = policy {
        config.insert(
            crate::overseas::KEY.into(),
            serde_yaml_ng::to_value(policy).map_err(|_| "Invalid routing policy")?,
        );
        config.insert(crate::overseas::ORIGINAL_RULES.into(), seq(&base, "rules")?.into());
        for group in &mut groups {
            if group
                .get("name")
                .and_then(Value::as_str)
                .is_some_and(|n| GROUPS.contains(&n))
            {
                group
                    .as_mapping_mut()
                    .ok_or("Invalid group")?
                    .insert("empty-fallback".into(), "REJECT".into());
            }
        }
        policy.rules_with_existing(&seq(&base, "rules")?)?
    } else {
        let mut rules = rules();
        rules.extend(seq(&base, "rules")?);
        rules
    };
    config.insert("proxies".into(), proxies.into());
    config.insert("proxy-groups".into(), groups.into());
    if let Some(policy) = policy {
        crate::overseas_dns::apply(&mut config, policy)?;
    } else {
        crate::overseas_dns::apply_codex(&mut config)?;
    }
    config.insert("rules".into(), protected_rules.into());
    config.insert("mode".into(), "rule".into());
    config.insert("find-process-mode".into(), "strict".into());
    if config.get("profile").is_some_and(|v| v.as_mapping().is_none()) {
        return Err("Invalid profile settings");
    }
    let mut profile = config
        .get("profile")
        .and_then(Value::as_mapping)
        .cloned()
        .unwrap_or_default();
    profile.insert("store-selected".into(), false.into());
    config.insert("profile".into(), profile.into());
    validate_final(&config)?;
    Ok(Plan {
        original: base,
        compiled: config,
    })
}

pub fn validate_final(config: &Mapping) -> Result<()> {
    let overseas = crate::overseas::policy(config)?;
    if config.get("find-process-mode").and_then(Value::as_str) != Some("strict") {
        return Err("Protection requires rule-driven process lookup");
    }
    if config.get("mode").and_then(Value::as_str) != Some("rule")
        || config
            .get("profile")
            .and_then(|v| v.get("store-selected"))
            .and_then(Value::as_bool)
            != Some(false)
    {
        return Err("Protection requires rule mode and disabled selection cache");
    }
    let groups = seq(config, "proxy-groups")?;
    for name in GROUPS {
        let matching: Vec<_> = groups
            .iter()
            .filter(|g| g.get("name").and_then(Value::as_str) == Some(name))
            .collect();
        if matching.len() != 1 {
            return Err("Missing or duplicated protection group");
        }
        let group = matching[0].as_mapping().ok_or("Invalid protection group")?;
        if group.len() != if overseas.is_some() { 4 } else { 3 }
            || (overseas.is_some() && group.get("empty-fallback").and_then(Value::as_str) != Some("REJECT"))
            || group.get("type").and_then(Value::as_str) != Some("select")
            || group.get("proxies") != Some(&Value::Sequence(vec!["REJECT".into(), RESIDENTIAL.into()]))
        {
            return Err("Protection group was overridden");
        }
    }
    let relays: Vec<_> = groups
        .iter()
        .filter(|group| group.get("name").and_then(Value::as_str) == Some(crate::overseas::RELAY_GROUP))
        .collect();
    if relays.len() != 1 {
        return Err("Ordinary relay group is missing or duplicated");
    }
    let relay = relays[0].as_mapping().ok_or("Invalid ordinary relay group")?;
    let choices = relay.get("proxies").and_then(Value::as_sequence).ok_or("Invalid ordinary relay choices")?;
    if relay.len() != 4
        || relay.get("type").and_then(Value::as_str) != Some("select")
        || relay.get("empty-fallback").and_then(Value::as_str) != Some("REJECT")
        || choices.len() != 1
    {
        return Err("Ordinary relay group was overridden");
    }
    match choices[0].as_str() {
        Some("REJECT") => {}
        Some(name) if !matches!(name, "DIRECT" | "REJECT")
            && overseas.as_ref().and_then(crate::overseas::Policy::relay_target).is_none_or(|target| target == name) => check_ordinary_relay(config, name)?,
        _ => return Err("Ordinary relay cannot use a residential or direct fallback"),
    }
    if let Some(policy) = &overseas {
        crate::overseas_dns::validate(config, policy)?;
        let original = seq(config, crate::overseas::ORIGINAL_RULES)?;
        if seq(config, "rules")? != policy.rules_with_existing(&original)? {
            return Err("All-overseas rules were overridden");
        }
    }
    if overseas.is_none() && !seq(config, "rules")?.starts_with(&rules()) {
        return Err("Protected rules must precede all subscription rules");
    }
    if overseas.is_none() {
        crate::overseas_dns::validate_codex(config)?;
    }
    let proxies = seq(config, "proxies")?;
    let residential: Vec<_> = proxies
        .iter()
        .filter(|p| p.get("name").and_then(Value::as_str) == Some(RESIDENTIAL))
        .collect();
    if residential.len() != 1 || residential[0].get("udp").and_then(Value::as_bool) != Some(false) {
        return Err("Invalid residential node");
    }
    if let Some(front) = residential[0].get("dialer-proxy") {
        check_front(config, front.as_str().ok_or("Invalid front")?)?;
    }
    Ok(())
}

// Final-stage integrity compares with the independently held plan, not a marker
// in subscription YAML that a script could remove or counterfeit.
pub fn validate_against(plan: &Plan, candidate: &Mapping) -> Result<()> {
    validate_final(candidate)?;
    if candidate != plan.runtime() {
        return Err("Configuration changed after AI protection compilation");
    }
    Ok(())
}

pub fn is_owned(name: &str) -> bool {
    name == RESIDENTIAL
        || GROUPS.contains(&name)
        || name == LEGACY_CODEX_GROUP
        || name.starts_with(FRONT_PREFIX)
        || name == crate::overseas::RELAY_GROUP
}

/// Only the reserved namespace and exact owned rules are removed. Source
/// subscriptions are never edited; this operates on generated runtime copies.
pub fn without_owned(mut config: Mapping) -> Result<Mapping> {
    if let Some(tun) = config.get_mut("tun").and_then(Value::as_mapping_mut) {
        tun.remove(TUN_TLS_TARGET);
    }
    crate::overseas_dns::restore_incomplete(&mut config)?;
    if config.remove(crate::overseas::KEY).is_some() {
        let original = config
            .remove(crate::overseas::ORIGINAL_RULES)
            .ok_or("Missing original routing rules")?;
        if !original.is_sequence() {
            return Err("Invalid original routing rules");
        }
        config.insert("rules".into(), original);
    } else {
        config.remove(crate::overseas::ORIGINAL_RULES);
    }
    crate::overseas_dns::restore(&mut config);
    config.remove(FRONT_BINDING);
    for field in ["proxies", "proxy-groups"] {
        let values = seq(&config, field)?
            .into_iter()
            .filter(|v| !v.get("name").and_then(Value::as_str).is_some_and(is_owned))
            .collect::<Vec<_>>();
        config.insert(field.into(), values.into());
    }
    let mut owned = rules();
    owned.extend(codex_rules_to(LEGACY_CODEX_GROUP));
    let remaining = seq(&config, "rules")?
        .into_iter()
        .filter(|r| !owned.contains(r))
        .collect::<Vec<_>>();
    config.insert("rules".into(), remaining.into());
    Ok(config)
}

/// Use the same owned-overlay normalization for preflight and application.
pub fn prepare(base: Mapping, residential: Mapping, front: Option<&str>) -> Result<Plan> {
    let plan = compile(without_owned(base)?, residential, front)?;
    validate_against(&plan, plan.runtime())?;
    Ok(plan)
}

pub fn blocked_runtime(config: Mapping) -> Result<Mapping> {
    let base = without_owned(config)?;
    let placeholder = import_node("proxies: [{type: socks5, server: unavailable.invalid, port: 9}]", 0)?;
    Ok(compile(base, placeholder, None)?.runtime().clone())
}
