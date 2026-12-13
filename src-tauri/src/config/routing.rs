use clash_verge_ai_guard::{
    config::{self, Result},
    overseas::{DomainRoute, Policy, RouteTarget, RoutingMode},
};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::{Mapping, Value};
use std::{
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    sync::Mutex,
};

pub const FILE_NAME: &str = "routing-rules.json";
static STORAGE: Mutex<()> = Mutex::new(());
const DEFAULT_ROUTES: &[(&str, RouteTarget)] = &[
    ("github.com", RouteTarget::Relay),
    ("githubusercontent.com", RouteTarget::Relay),
    ("githubassets.com", RouteTarget::Relay),
    ("deepseek.com", RouteTarget::Direct),
];

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    #[serde(default, skip_serializing)]
    pub mode: RoutingMode,
    pub relay: Option<String>,
    pub rules: Vec<DomainRoute>,
    #[serde(default)]
    pub dns: clash_verge_ai_guard::overseas_dns::Settings,
    #[serde(default)]
    pub google_login_residential: bool,
    #[serde(default, skip_serializing)]
    pub replace_subscription_direct: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    version: u8,
    pub settings: Settings,
    migrated_direct_domains: Vec<String>,
}

#[derive(Serialize)]
pub struct Snapshot {
    pub settings: Settings,
    pub resolved_relay: Option<String>,
    pub relay_available: bool,
    pub applied: bool,
}

impl Record {
    fn migrate(base: &Mapping, policy: &Policy) -> Self {
        let mut rules: Vec<_> = DEFAULT_ROUTES
            .iter()
            .map(|(domain, target)| DomainRoute {
                domain: (*domain).into(),
                target: target.clone(),
                ..Default::default()
            })
            .collect();
        let mut migrated_direct_domains = Vec::new();
        for rule in base.get("rules").and_then(Value::as_sequence).into_iter().flatten() {
            let Some(raw) = rule.as_str() else { continue };
            let fields: Vec<_> = raw.split(',').collect();
            if let ["DOMAIN-SUFFIX", domain, "DIRECT"] = fields.as_slice() {
                let domain = domain.trim_end_matches('.').to_ascii_lowercase();
                if !policy.is_domestic_domain(&domain)
                    && !clash_verge_ai_guard::default_direct::contains_domain(&domain)
                    && policy.user_direct_allowed(&domain)
                    && !migrated_direct_domains.contains(&domain)
                {
                    migrated_direct_domains.push(domain.clone());
                    if !rules.iter().any(|rule| rule.domain == domain) {
                        rules.push(DomainRoute {
                            domain,
                            target: RouteTarget::Relay,
                            ..Default::default()
                        });
                    }
                }
            }
        }
        Self {
            version: 2,
            settings: Settings {
                mode: Default::default(),
                relay: None,
                rules,
                dns: Default::default(),
                google_login_residential: false,
                replace_subscription_direct: false,
            },
            migrated_direct_domains,
        }
    }

    fn validate(&self, policy: &Policy) -> Result<()> {
        if self.version != 2 {
            return Err("Unsupported global routing settings version");
        }
        if let clash_verge_ai_guard::overseas_dns::Settings::Custom { nameservers } = &self.settings.dns {
            for address in nameservers {
                let url = reqwest::Url::parse(address).map_err(|_| "Custom DNS upstream address is invalid")?;
                if url.host_str().is_none() {
                    return Err("Custom DNS upstream address is invalid");
                }
            }
        }
        let mut candidate = policy.clone();
        candidate.routes = self.settings.rules.clone();
        candidate.dns = self.settings.dns.clone();
        candidate.google_login_residential = self.settings.google_login_residential;
        candidate.relay = self.settings.relay.clone();
        candidate.effective_relay = None;
        candidate.migrated_direct_domains = self.migrated_direct_domains.clone();
        candidate.validate()
    }

    pub fn apply(&self, policy: &mut Policy, base: &Mapping, preferred: Option<&str>) {
        policy.routes = self.settings.rules.clone();
        policy.dns = self.settings.dns.clone();
        policy.google_login_residential = self.settings.google_login_residential;
        policy.migrated_direct_domains = self.migrated_direct_domains.clone();
        policy.builtin_direct = true;
        policy.builtin_direct_exclusions = DEFAULT_ROUTES.iter()
            .filter(|(domain, target)| *target == RouteTarget::Direct
                && !self.settings.rules.iter().any(|route| route.domain == *domain))
            .map(|(domain, _)| (*domain).to_owned())
            .collect();
        policy.relay = self.settings.relay.clone();
        policy.effective_relay = self.settings.relay.clone().or_else(|| {
            base.get("proxy-groups")
                .and_then(Value::as_sequence)
                .into_iter()
                .flatten()
                .filter(|group| group.get("type").and_then(Value::as_str) == Some("select"))
                .filter_map(|group| group.get("name").and_then(Value::as_str))
                .find(|name| relay_exists(base, name) && config::check_ordinary_relay(base, name).is_ok())
                .map(str::to_owned)
                .or_else(|| preferred.filter(|name| relay_exists(base, name)).map(str::to_owned))
                .or_else(|| {
                    base.get("proxies")
                        .and_then(Value::as_sequence)?
                        .iter()
                        .filter_map(|node| node.get("name").and_then(Value::as_str))
                        .find(|name| relay_exists(base, name))
                        .map(str::to_owned)
                })
        });
    }

    fn snapshot(
        &self,
        base: &Mapping,
        mut policy: Policy,
        preferred: Option<&str>,
        active: Option<&Policy>,
    ) -> Snapshot {
        self.apply(&mut policy, base, preferred);
        let applied = active.is_some_and(|current| {
            current.routes == policy.routes
                && current.dns == policy.dns
                && current.google_login_residential == policy.google_login_residential
                && current.relay == policy.relay
                && current.migrated_direct_domains == policy.migrated_direct_domains
                && current.builtin_direct == policy.builtin_direct
                && current.builtin_direct_exclusions == policy.builtin_direct_exclusions
        });
        let resolved_relay = if applied {
            active.and_then(Policy::relay_target)
        } else {
            policy.relay_target()
        }
        .map(str::to_owned);
        let relay_available = applied
            && resolved_relay
                .as_deref()
                .is_some_and(|name| config::check_ordinary_relay(base, name).is_ok());
        Snapshot {
            settings: self.settings.clone(),
            resolved_relay,
            relay_available,
            applied,
        }
    }
}

pub fn relay_exists(base: &Mapping, name: &str) -> bool {
    !config::is_owned(name)
        && !matches!(name, "DIRECT" | "REJECT" | "PASS")
        && ["proxies", "proxy-groups"].into_iter().any(|key| {
            base.get(key).and_then(Value::as_sequence).is_some_and(|nodes| {
                nodes.iter().any(|node| {
                    node.get("name").and_then(Value::as_str) == Some(name)
                        && node.get("type").and_then(Value::as_str).is_some_and(|kind| {
                            !matches!(
                                kind,
                                "direct" | "reject" | "pass" | "url-test" | "fallback" | "load-balance" | "relay"
                            )
                        })
                })
            })
        })
}

fn path() -> Result<PathBuf> {
    crate::utils::dirs::app_home_dir()
        .map(|home| home.join(FILE_NAME))
        .map_err(|_| "Global routing storage is unavailable")
}

fn read_at(path: &Path, base: &Mapping, policy: &Policy) -> Result<Record> {
    let mut record: Record = match fs::read(path) {
        Ok(bytes) if bytes.len() <= 524288 => {
            serde_json::from_slice(&bytes).map_err(|_| "Invalid global routing settings")?
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Record::migrate(base, policy),
        _ => return Err("Global routing settings could not be read"),
    };
    if record.version == 1 {
        record.settings.rules.retain(|rule| !clash_verge_ai_guard::config::is_claude_alias(&rule.domain));
        for rule in &mut record.settings.rules {
            let default = DEFAULT_ROUTES.iter().any(|(name, target)| *name == rule.domain && *target == rule.target);
            let imported = rule.target == RouteTarget::Relay && record.migrated_direct_domains.contains(&rule.domain);
            rule.priority = !default && !imported;
        }
        record.version = 2;
    }
    record.settings.rules.retain(|rule| rule.priority || !clash_verge_ai_guard::config::is_claude_alias(&rule.domain));
    record.migrated_direct_domains.retain(|name| !clash_verge_ai_guard::config::is_claude_alias(name));
    record.validate(policy)?;
    Ok(record)
}

fn write_at(path: &Path, record: &Record) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(record).map_err(|_| "Global routing settings could not be encoded")?;
    let temporary = path.with_extension("json.tmp");
    let result = (|| {
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temporary)
            .map_err(|_| "Global routing settings could not be saved")?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|_| "Global routing settings could not be saved")?;
        fs::rename(&temporary, path).map_err(|_| "Global routing settings could not be committed")
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

pub fn read(base: &Mapping, policy: &Policy) -> Result<Record> {
    let _storage = STORAGE.lock().map_err(|_| "Global routing storage is busy")?;
    read_at(&path()?, base, policy)
}

pub fn load(base: &Mapping, policy: &Policy) -> Result<Record> {
    let _storage = STORAGE.lock().map_err(|_| "Global routing storage is busy")?;
    let path = path()?;
    let record = read_at(&path, base, policy)?;
    if !path.exists() {
        write_at(&path, &record)?;
    }
    Ok(record)
}

pub fn save(mut settings: Settings, expected: Option<&Settings>, base: &Mapping, policy: &Policy) -> Result<Record> {
    let _storage = STORAGE.lock().map_err(|_| "Global routing storage is busy")?;
    for rule in &mut settings.rules {
        rule.domain = rule.domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if let Some(address) = rule.address() { rule.domain = address.to_string(); }
    }
    if let clash_verge_ai_guard::overseas_dns::Settings::Custom { nameservers } = &mut settings.dns {
        *nameservers = nameservers
            .iter()
            .map(|value| value.trim())
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .collect();
        nameservers.dedup();
    }
    if settings.relay.as_deref().is_some_and(|name| !relay_exists(base, name)) {
        return Err("The selected ordinary relay is missing from this subscription");
    }
    let path = path()?;
    let mut record = read_at(&path, base, policy)?;
    if expected.is_some_and(|previous| previous.rules != record.settings.rules || previous.dns != record.settings.dns
        || previous.relay != record.settings.relay || previous.google_login_residential != record.settings.google_login_residential) {
        return Err("Routing settings changed while editing");
    }
    record.settings = settings;
    record.validate(policy)?;
    write_at(&path, &record)?;
    Ok(record)
}

pub fn snapshot(runtime: &Mapping, preferred: Option<&str>, active: Option<&Policy>) -> Result<Snapshot> {
    let base = config::without_owned(runtime.clone())?;
    let policy = active.cloned()
        .or_else(|| crate::core::ai_saved::saved_recipe().ok().and_then(|(_, recipe)| recipe.routing))
        .map(Ok)
        .unwrap_or_else(crate::core::ai_saved::default_routing_policy)?;
    let record = load(&base, &policy)?;
    Ok(record.snapshot(&base, policy, preferred, active))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_routing_follows_the_independent_subscription_selector_before_the_residential_front() -> config::Result<()> {
        let base = config::parse_yaml("proxies: [{name: residential-front, type: socks5, server: front.test, port: 1}, {name: ordinary, type: socks5, server: ordinary.test, port: 2}]\nproxy-groups: [{name: Proxies, type: select, proxies: [ordinary]}]\nrules: []")?;
        let mut policy = Policy::default();
        let mut record = Record::migrate(&base, &policy);
        record.apply(&mut policy, &base, Some("residential-front"));
        assert_eq!(policy.relay_target(), Some("Proxies"));
        record.settings.relay = Some("ordinary".into());
        record.apply(&mut policy, &base, Some("residential-front"));
        assert_eq!(policy.relay_target(), Some("ordinary"));
        Ok(())
    }

    #[test]
    fn auto_routing_reports_the_loaded_target_until_a_new_preference_is_applied() {
        let base = config::parse_yaml("proxies: [{name: relay-a, type: socks5, server: a.test, port: 1}, {name: relay-b, type: socks5, server: b.test, port: 2}]\nrules: []").unwrap();
        let policy = Policy::default();
        let mut record = Record::migrate(&base, &policy);
        let mut loaded = policy.clone();
        record.apply(&mut loaded, &base, Some("relay-b"));
        let snapshot = record.snapshot(&base, policy.clone(), Some("relay-a"), Some(&loaded));
        assert!(snapshot.applied && snapshot.relay_available);
        assert_eq!(snapshot.settings.relay, None);
        assert_eq!(snapshot.resolved_relay.as_deref(), Some("relay-b"));

        record.settings.relay = Some("relay-a".into());
        let pending = record.snapshot(&base, policy.clone(), None, Some(&loaded));
        assert!(!pending.applied && !pending.relay_available);
        assert_eq!(pending.resolved_relay.as_deref(), Some("relay-a"));
        record.apply(&mut loaded, &base, None);
        assert!(record.snapshot(&base, policy.clone(), None, Some(&loaded)).applied);
        assert!(!record.snapshot(&base, policy, None, None).applied);
    }

    #[test]
    fn imported_direct_rules_become_relay_whitelist_entries_and_can_be_removed() {
        let first = config::parse_yaml("proxies: [{name: relay-a, type: socks5, server: relay.test, port: 1}]\nrules: ['DOMAIN-SUFFIX,company.test,DIRECT', 'DOMAIN-SUFFIX,company.test,DIRECT', 'DOMAIN-SUFFIX,api.anthropic.com,DIRECT', 'DOMAIN-SUFFIX,cn.test,DIRECT', 'DOMAIN-SUFFIX,githubusercontent.com,DIRECT', 'MATCH,relay-a']").unwrap();
        let policy = Policy {
            domestic_domains: vec!["cn.test".into()],
            ..Default::default()
        };
        let mut record = Record::migrate(&first, &policy);
        assert_eq!(
            record.migrated_direct_domains,
            ["company.test", "githubusercontent.com"]
        );
        assert_eq!(record.settings.rules.len(), 5);
        assert_eq!(record.settings.rules[0].target, RouteTarget::Relay);
        assert_eq!(record.settings.rules[1].target, RouteTarget::Relay);
        assert!(record.settings.rules.iter().any(|rule| rule.domain == "deepseek.com" && rule.target == RouteTarget::Direct));
        record.validate(&policy).unwrap();
        let second = config::parse_yaml(
            "proxies: [{name: relay-b, type: socks5, server: another.test, port: 2}]\nrules: ['MATCH,relay-b']",
        )
        .unwrap();
        let mut effective = policy.clone();
        record.apply(&mut effective, &second, Some("relay-a"));
        assert_eq!(effective.relay_target(), Some("relay-b"));
        assert!(effective.relay.is_none());
        assert!(
            effective
                .rules()
                .unwrap()
                .contains(&"DOMAIN-SUFFIX,company.test,TS Clash Relay".into())
        );
        record.apply(&mut effective, &first, Some("relay-a"));
        let original = first["rules"].as_sequence().unwrap()[..2].to_vec();
        let rules = effective.rules_with_existing(&original).unwrap();
        assert!(rules.contains(&"DOMAIN-SUFFIX,company.test,TS Clash Relay".into()));
        assert!(!rules.contains(&"DOMAIN-SUFFIX,company.test,DIRECT".into()));
        record.settings.rules.retain(|rule| !matches!(rule.domain.as_str(), "company.test" | "deepseek.com"));
        record.settings.dns = clash_verge_ai_guard::overseas_dns::Settings::CloudflareGoogle;
        record.settings.google_login_residential = true;
        record.settings.rules.push(DomainRoute { domain: "home.test".into(), target: RouteTarget::Residential, ..Default::default() });
        let folder = std::env::temp_dir().join(format!(
            "ts-clash-routing-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&folder).unwrap();
        let path = folder.join(FILE_NAME);
        write_at(&path, &record).unwrap();
        let restored = read_at(&path, &second, &policy).unwrap();
        assert_eq!(restored.settings, record.settings);
        assert!(!restored.settings.rules.iter().any(|rule| rule.domain == "deepseek.com"));
        restored.apply(&mut effective, &first, None);
        assert!(effective.builtin_direct);
        assert!(effective.builtin_direct_exclusions.contains(&"deepseek.com".into()));
        assert!(effective.rules().unwrap().contains(&"DOMAIN-SUFFIX,deepseek.com,TS Clash Relay".into()));
        assert!(
            !effective
                .rules_with_existing(&original)
                .unwrap()
                .contains(&"DOMAIN-SUFFIX,company.test,DIRECT".into())
        );
        record.settings.rules.push(DomainRoute {
            domain: "openai.com".into(),
            target: RouteTarget::Relay,
            ..Default::default()
        });
        assert!(record.validate(&policy).is_err());
        fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn v1_routes_promote_user_choices_and_retire_the_new_fixed_aliases() {
        let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!("ts-clash-v1-{}-{nonce}.json", std::process::id()));
        let base = Mapping::new();
        let policy = Policy::default();
        let mut record = Record::migrate(&base, &policy);
        record.version = 1;
        for name in ["unknown.test", "old.antspace.dev"] {
            record.settings.rules.push(DomainRoute { domain: name.into(), target: RouteTarget::Direct, ..Default::default() });
        }
        record.migrated_direct_domains.push("clau.de".into());
        write_at(&path, &record).unwrap();
        let upgraded = read_at(&path, &base, &policy).unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(upgraded.version, 2);
        assert!(!upgraded.settings.rules.iter().any(|r| r.domain == "old.antspace.dev"));
        assert!(upgraded.migrated_direct_domains.is_empty());
        assert!(upgraded.settings.rules.iter().any(|r| r.domain == "unknown.test" && r.priority));
        assert!(upgraded.settings.rules.iter().any(|r| r.domain == "github.com" && !r.priority));
    }

    #[test]
    fn new_builtin_defaults_do_not_rewrite_saved_choices_or_migrate_listed_domains() {
        let base = config::parse_yaml("proxies: [{name: relay, type: socks5, server: relay.test, port: 1}]\nrules: ['DOMAIN-SUFFIX,figma.com,DIRECT', 'MATCH,relay']").unwrap();
        let policy = Policy::default();
        let mut record = Record::migrate(&base, &policy);
        assert!(record.migrated_direct_domains.is_empty());
        assert!(!record.settings.rules.iter().any(|route| route.domain == "figma.com"));
        record.settings.rules.push(DomainRoute { domain: "figma.com".into(), target: RouteTarget::Relay, ..Default::default() });
        record.settings.rules.retain(|route| route.domain != "deepseek.com");
        let before = serde_json::to_value(&record.settings).unwrap();
        let mut active = policy.clone();
        record.apply(&mut active, &base, None);
        assert_eq!(serde_json::to_value(&record.settings).unwrap(), before);
        assert!(active.builtin_direct);
        assert_eq!(active.builtin_direct_exclusions, ["deepseek.com"]);
        assert!(active.rules().unwrap().contains(&"DOMAIN-SUFFIX,figma.com,TS Clash Relay".into()));
        let mut previous = active.clone();
        previous.builtin_direct = false;
        assert!(!record.snapshot(&base, policy.clone(), None, Some(&previous)).applied);
        assert!(record.snapshot(&base, policy, None, Some(&active)).applied);
    }

    #[test]
    fn legacy_routing_uses_the_fixed_scope_and_tracks_pending_dns_changes() {
        let base = config::parse_yaml("proxies: [{name: relay, type: socks5, server: relay.test, port: 1}]\nrules: []")
            .unwrap();
        let policy = Policy::default();
        let mut record = Record::migrate(&base, &policy);
        for json in [
            r#"{"relay":null,"rules":[]}"#,
            r#"{"mode":"all_overseas","relay":null,"rules":[]}"#,
            r#"{"mode":"economy","relay":null,"rules":[]}"#,
            r#"{"mode":"claude_only","relay":null,"rules":[{"domain":"company.test","target":"direct"}]}"#,
        ] {
            record.settings = serde_json::from_str(json).unwrap();
            assert_eq!(record.settings.mode, RoutingMode::Whitelist);
            assert!(!record.settings.google_login_residential);
            assert!(serde_json::to_value(&record.settings).unwrap().get("mode").is_none());
        }
        assert_eq!(record.settings.rules[0].target, RouteTarget::Direct);
        record.validate(&policy).unwrap();
        assert_eq!(serde_json::to_value(&record.settings).unwrap()["rules"][0]["target"], "direct");
        assert!(record.settings.dns.is_subscription());
        assert!(!record.settings.replace_subscription_direct);
        let mut active = policy.clone();
        record.apply(&mut active, &base, None);
        assert!(record.snapshot(&base, policy.clone(), None, Some(&active)).applied);
        record.settings.replace_subscription_direct = true;
        assert!(record.snapshot(&base, policy.clone(), None, Some(&active)).applied);
        record.apply(&mut active, &base, None);
        assert!(record.snapshot(&base, policy.clone(), None, Some(&active)).applied);
        record.settings.dns = clash_verge_ai_guard::overseas_dns::Settings::CloudflareGoogle;
        assert!(!record.snapshot(&base, policy.clone(), None, Some(&active)).applied);
        record.apply(&mut active, &base, None);
        assert!(record.snapshot(&base, policy.clone(), None, Some(&active)).applied);
        record.settings.google_login_residential = true;
        assert!(!record.snapshot(&base, policy.clone(), None, Some(&active)).applied);
        record.apply(&mut active, &base, None);
        assert!(active.google_login_residential);
        assert!(record.snapshot(&base, policy, None, Some(&active)).applied);
    }
}
