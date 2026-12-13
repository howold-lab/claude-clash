use crate::config::Result;
use serde_yaml_ng::{Mapping, Value};
use std::{collections::HashSet, sync::OnceLock};

pub const DOMAIN_PROVIDER: &str = "ts-clash-default-direct-domains";
pub const IP_PROVIDER: &str = "ts-clash-default-direct-ip";
pub const NO_RESOLVE_PROVIDER: &str = "ts-clash-default-direct-ip-no-resolve";
const DOMAINS: &str = include_str!("../resources/default-direct/domains.txt");
const IPS: &str = include_str!("../resources/default-direct/ipcidr.txt");
const NO_RESOLVE_IPS: &str = include_str!("../resources/default-direct/ipcidr-no-resolve.txt");

pub fn contains_domain(name: &str) -> bool {
    static INDEX: OnceLock<(HashSet<&str>, HashSet<&str>)> = OnceLock::new();
    let (suffixes, exact) = INDEX.get_or_init(|| {
        let mut suffixes = HashSet::new();
        let mut exact = HashSet::new();
        for name in DOMAINS.lines() {
            if let Some(name) = name.strip_prefix("+.") {
                suffixes.insert(name);
            } else {
                exact.insert(name);
            }
        }
        (suffixes, exact)
    });
    let mut suffix = name;
    loop {
        if suffixes.contains(suffix) || suffix == name && exact.contains(name) {
            return true;
        }
        let Some((_, rest)) = suffix.split_once('.') else {
            return false;
        };
        suffix = rest;
    }
}

pub(crate) fn providers(providers: &mut Mapping) -> Result<()> {
    for (name, behavior, data) in [
        (DOMAIN_PROVIDER, "domain", DOMAINS),
        (IP_PROVIDER, "ipcidr", IPS),
        (NO_RESOLVE_PROVIDER, "ipcidr", NO_RESOLVE_IPS),
    ] {
        if providers.contains_key(name) {
            return Err("Reserved default DIRECT provider already exists");
        }
        let mut provider = Mapping::new();
        provider.insert("type".into(), "inline".into());
        provider.insert("behavior".into(), behavior.into());
        provider.insert(
            "payload".into(),
            data.lines().map(Value::from).collect::<Vec<_>>().into(),
        );
        providers.insert(name.into(), provider.into());
    }
    Ok(())
}

pub(crate) fn rules() -> impl Iterator<Item = Value> {
    [
        format!("RULE-SET,{DOMAIN_PROVIDER},DIRECT"),
        "IP-ASN,132203,DIRECT,no-resolve".into(),
        format!("RULE-SET,{IP_PROVIDER},DIRECT"),
        format!("RULE-SET,{NO_RESOLVE_PROVIDER},DIRECT,no-resolve"),
        "GEOIP,CN,DIRECT".into(),
    ]
    .into_iter()
    .map(Value::from)
}
