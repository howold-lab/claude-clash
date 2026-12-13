use clash_verge_ai_guard::{
    config::{self, import_node, parse_yaml},
    overseas::Policy,
};
fn policy() -> Policy {
    Policy {
        domestic_domains: vec!["domestic.test".into(), "apple.com".into()],
        domestic_cidrs: vec!["1.0.1.0/24".into()],
        lan_cidrs: vec!["192.168.0.0/16".into()],
        exclusions: vec!["apple.com".into()],
        ..Default::default()
    }
}
#[test]
fn explicit_mode_preserves_nodes_and_original_rules_and_default_is_unchanged() {
    let base =
        parse_yaml("proxies: [{name: relay, type: socks5, server: relay.test, port: 1}]\nhosts: {relay.test: relay-alias.test}\nrules: ['MATCH,relay']\ndns: {enable: true, nameserver: ['https://resolver.test/private-synthetic'], direct-nameserver: ['tcp://127.0.0.1:18531'], default-nameserver: [119.29.29.29], proxy-server-nameserver: ['127.0.0.1:17875']}")
            .unwrap();
    let node = import_node("proxies: [{type: socks5, server: home.test, port: 2}]", 0).unwrap();
    let default = config::compile(base.clone(), node.clone(), Some("relay")).unwrap();
    assert!(!default.runtime().contains_key(clash_verge_ai_guard::overseas::KEY));
    let plan = config::compile_with_routing(base.clone(), node, Some("relay"), Some(&policy())).unwrap();
    assert_eq!(plan.runtime()["proxies"][0], base["proxies"][0]);
    assert_eq!(plan.restore(true).unwrap(), base);
    assert_eq!(
        config::without_owned(plan.runtime().clone()).unwrap()["rules"],
        base["rules"]
    );
    assert!(config::validate_against(&plan, plan.runtime()).is_ok());
    let mut tampered = plan.runtime().clone();
    tampered
        .get_mut("rules")
        .unwrap()
        .as_sequence_mut()
        .unwrap()
        .push("MATCH,DIRECT".into());
    assert!(config::validate_against(&plan, &tampered).is_err());
}
#[test]
fn google_login_is_opt_in_exact_and_shares_verified_rules_dns_and_readback() {
    use clash_verge_ai_guard::{guard::GROUPS, overseas::{DomainRoute, GOOGLE_LOGIN_HOSTS, RouteTarget}};
    let base = parse_yaml("proxies: [{name: relay, type: socks5, server: relay.test, port: 1}]\nrules: ['DOMAIN,blocked.test,REJECT', 'MATCH,relay']\ndns: {enable: true, nameserver: ['https://resolver.test/dns-query'], direct-nameserver: ['https://domestic.test/dns-query'], default-nameserver: [119.29.29.29]}").unwrap();
    let node = import_node("proxies: [{type: socks5, server: home.test, port: 2}]", 0).unwrap();
    let mut routing = policy();
    routing.lan_cidrs.push("172.16.0.0/12".into());
    routing.routes.push(DomainRoute { domain: "google.com".into(), target: RouteTarget::Direct, ..Default::default() });
    let disabled = config::compile_with_routing(base.clone(), node.clone(), Some("relay"), Some(&routing)).unwrap();
    assert!(!routing.google_login_residential);
    assert!(serde_yaml_ng::to_value(&routing).unwrap().get("google_login_residential").is_none());
    for host in GOOGLE_LOGIN_HOSTS {
        assert!(!routing.protects(host, "", None));
    }
    routing.google_login_residential = true;
    let plan = config::compile_with_routing(base.clone(), node.clone(), Some("relay"), Some(&routing)).unwrap();
    let runtime = plan.runtime();
    let rules = runtime["rules"].as_sequence().unwrap();
    let dns_payload = runtime["rule-providers"]["ts-clash-residential-dns"]["payload"].as_sequence().unwrap();
    let readback = clash_verge_ai_guard::overseas::expected_rules(runtime).unwrap();
    for host in GOOGLE_LOGIN_HOSTS {
        let index = rules.iter().position(|rule| rule == &format!("DOMAIN,{host},{}", GROUPS[0])).unwrap();
        assert_eq!(rules[index - 1], format!("AND,((DOMAIN,{host}),(NETWORK,UDP)),REJECT"));
        for later in ["PROCESS-NAME,codex,TS Clash Relay", "PROCESS-NAME,clash-verge,TS Clash Relay", "DOMAIN-SUFFIX,google.com,DIRECT"] {
            assert!(index < rules.iter().position(|rule| rule == later).unwrap());
        }
        assert!(dns_payload.contains(&format!("DOMAIN,{host}").into()));
        assert!(readback.iter().any(|rule| rule.kind == "Domain" && rule.payload == *host && rule.target == GROUPS[0]));
        assert!(routing.protects(&host.to_ascii_uppercase(), "", None));
        assert!(routing.protects("", &format!("{host}."), None));
        assert!(!routing.protects(host, "", Some("172.19.79.15".parse().unwrap())));
        let mut tampered = runtime.clone();
        tampered["rules"].as_sequence_mut().unwrap()[index] = format!("DOMAIN,{host},DIRECT").into();
        assert!(config::validate_against(&plan, &tampered).is_err());
    }
    for host in ["accounts.google.com.evil.test", "child.accounts.google.com", "notaccounts.google.com", "oauth2.googleapis.com.evil.test", "www.google.com", "drive.google.com", "youtube.com", "api.openai.com", "internal.example.test"] {
        assert!(!routing.protects(host, "", None), "{host}");
    }
    assert_eq!(runtime["proxy-groups"], disabled.runtime()["proxy-groups"]);
    assert_eq!(runtime["dns"], disabled.runtime()["dns"]);
    assert_eq!(runtime["dns"]["nameserver-policy"]["rule-set:ts-clash-residential-dns"][0], "https://resolver.test/dns-query#AI Residential Claude");
    assert!(rules.iter().position(|rule| rule == "DOMAIN,blocked.test,REJECT").unwrap()
        < rules.iter().position(|rule| rule == "DOMAIN,accounts.google.com,AI Residential Claude").unwrap());
    assert!(rules.contains(&"IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".into()));
    config::validate_final(runtime).unwrap();
    if let Ok(path) = std::env::var("GOOGLE_LOGIN_SYNTHETIC_OUTPUT") {
        std::fs::write(path, serde_yaml_ng::to_string(runtime).unwrap()).unwrap();
    }
    routing.google_login_residential = false;
    let restored = config::compile_with_routing(base, node, Some("relay"), Some(&routing)).unwrap();
    assert_eq!(restored.runtime(), disabled.runtime());
}
#[test]
fn codex_uses_an_independent_relay_and_dns_in_both_modes_and_legacy_rules_are_retired() {
    use clash_verge_ai_guard::{guard::GROUPS, overseas::RELAY_GROUP};
    assert_eq!(GROUPS.as_slice(), &["AI Residential Claude"]);
    let base = parse_yaml("proxies: [{name: relay, type: socks5, server: relay.test, port: 1}]\nproxy-groups: []\nrules: ['MATCH,relay']\ndns: {enable: true, nameserver: ['https://resolver.test/dns-query'], default-nameserver: [119.29.29.29], direct-nameserver: ['https://domestic.test/dns-query'], proxy-server-nameserver: ['https://node.test/dns-query']}").unwrap();
    let node = import_node("proxies: [{type: socks5, server: home.test, port: 2}]", 0).unwrap();
    for mode in [None, Some(policy())] {
        let plan = config::compile_with_routing(base.clone(), node.clone(), Some("relay"), mode.as_ref()).unwrap();
        let runtime = plan.runtime();
        let group = runtime["proxy-groups"].as_sequence().unwrap().iter().find(|g| g["name"] == RELAY_GROUP).unwrap();
        assert_eq!(group["proxies"], serde_yaml_ng::Value::Sequence(vec!["relay".into()]));
        config::check_ordinary_relay(runtime, "relay").unwrap();
        let rules = runtime["rules"].as_sequence().unwrap();
        for selector in ["DOMAIN-SUFFIX,chatgpt.com", "DOMAIN-SUFFIX,openai.com", "PROCESS-NAME,codex", "PROCESS-NAME,clash-verge", "PROCESS-NAME,clash-verge.exe"] {
            assert!(rules.contains(&format!("{selector},{RELAY_GROUP}").into()));
            assert!(!rules.iter().any(|r| r.as_str().is_some_and(|r| r == format!("{selector},AI Residential Claude"))));
        }
        assert!(rules.iter().position(|rule| rule == "DOMAIN-SUFFIX,claude.ai,AI Residential Claude").unwrap()
            < rules.iter().position(|rule| rule == "PROCESS-NAME,codex,TS Clash Relay").unwrap());
        let application = rules.iter().position(|rule| rule == "PROCESS-NAME,clash-verge,TS Clash Relay").unwrap();
        for domain in ["claude.ai", "ipify.org", "ippure.com"] {
            assert!(rules.iter().position(|rule| rule == &format!("DOMAIN-SUFFIX,{domain},AI Residential Claude")).unwrap() < application);
        }
        let first_dns = runtime["dns"]["nameserver-policy"].as_mapping().unwrap().iter().next().unwrap();
        assert_eq!(first_dns.0.as_str(), Some(if mode.is_some() { "rule-set:ts-clash-residential-dns" } else { "rule-set:ts-clash-codex-dns" }));
        assert_eq!(first_dns.1[0].as_str(), Some(if mode.is_some() { "https://resolver.test/dns-query#AI Residential Claude" } else { "https://resolver.test/dns-query#TS Clash Relay" }));
        let exported = clash_verge_ai_guard::portable::residential(runtime).unwrap();
        let ordinary = exported["proxy-groups"].as_sequence().unwrap().iter().find(|g| g["name"] == RELAY_GROUP).unwrap();
        assert_eq!(ordinary["proxies"], group["proxies"]);
        assert_eq!(plan.restore(true).unwrap(), base);
        assert_eq!(config::without_owned(runtime.clone()).unwrap()["dns"], base["dns"]);
        config::validate_final(runtime).unwrap();
    }
    let mut unavailable = base.clone();
    unavailable.insert("proxies".into(), Vec::<serde_yaml_ng::Value>::new().into());
    let unavailable = config::compile(unavailable, node, None).unwrap();
    let relay = unavailable.runtime()["proxy-groups"].as_sequence().unwrap().iter().find(|group| group["name"] == RELAY_GROUP).unwrap();
    assert_eq!(relay["proxies"], serde_yaml_ng::Value::Sequence(vec!["REJECT".into()]));
    let mut legacy = base.clone();
    legacy["proxy-groups"].as_sequence_mut().unwrap().push(parse_yaml("name: AI Residential Codex\ntype: select\nproxies: [REJECT, AI Residential Egress]").unwrap().into());
    for selector in ["DOMAIN-SUFFIX,chatgpt.com", "DOMAIN-SUFFIX,openai.com", "DOMAIN-SUFFIX,oaistatic.com", "DOMAIN-SUFFIX,oaiusercontent.com", "PROCESS-NAME,Codex", "PROCESS-NAME,Codex Helper", "PROCESS-NAME,Codex Helper (Renderer)", "PROCESS-NAME,codex"] {
        legacy["rules"].as_sequence_mut().unwrap().extend([
            format!("AND,(({selector}),(NETWORK,UDP)),REJECT").into(),
            format!("{selector},AI Residential Codex").into(),
        ]);
    }
    assert_eq!(config::without_owned(legacy).unwrap(), base);
}
#[test]
fn domestic_classification_precedes_udp_rejection_and_ordinary_fallback() {
    let p = policy();
    let r = p.rules().unwrap();
    let r: Vec<_> = r.iter().map(|v| v.as_str().unwrap()).collect();
    assert!(r.contains(&"DOMAIN-SUFFIX,apple.com,DIRECT"));
    let protected = r
        .iter()
        .position(|v| *v == "DOMAIN-SUFFIX,claude.ai,AI Residential Claude")
        .unwrap();
    let cidr = r
        .iter()
        .position(|v| *v == "IP-CIDR,1.0.1.0/24,DIRECT")
        .unwrap();
    assert!(protected < cidr);
    assert!(r.contains(&"DOMAIN-SUFFIX,cn,DIRECT"));
    assert!(p.is_domestic_domain("new.example.cn"));
    assert!(r.iter().position(|v| *v == "DOMAIN-SUFFIX,apple.com,DIRECT").unwrap() < cidr);
    assert!(cidr < r.iter().position(|v| *v == "NETWORK,UDP,REJECT").unwrap());
    assert_eq!(r.last(), Some(&"MATCH,TS Clash Relay"));
    assert!(!r.contains(&"DOMAIN-REGEX,.+,AI Residential Claude"));
}
#[test]
fn imported_defaults_preserve_exact_hosts_overrides_protected_routes_and_dns() {
    use clash_verge_ai_guard::{default_direct, overseas::{DomainRoute, RouteTarget}};
    let base = parse_yaml("proxies: [{name: relay, type: socks5, server: relay.test, port: 1}]\nrules: ['DOMAIN,blocked.test,REJECT', 'MATCH,relay']\nrule-providers: {original: {type: inline, behavior: domain, payload: [original.test]}}\ndns: {enable: true, nameserver: ['https://resolver.test/dns-query'], direct-nameserver: ['https://domestic.test/dns-query'], default-nameserver: [119.29.29.29]}").unwrap();
    let node = import_node("proxies: [{type: socks5, server: home.test, port: 2}]", 0).unwrap();
    let mut routing = policy();
    routing.builtin_direct = true;
    routing.google_login_residential = true;
    routing.lan_cidrs.push("172.16.0.0/12".into());
    routing.routes = vec![
        DomainRoute { domain: "figma.com".into(), target: RouteTarget::Relay, ..Default::default() },
        DomainRoute { domain: "private.figma.com".into(), target: RouteTarget::Direct, ..Default::default() },
    ];
    routing.migrated_direct_domains = vec!["paypal.com".into()];
    routing.builtin_direct_exclusions = vec!["deepseek.com".into()];
    for host in ["figma.com", "cdn.figma.com", "baidu.com", "download.jetbrains.com", "deepseek.com"] {
        assert!(routing.is_domestic_domain(host), "{host}");
    }
    assert!(!routing.is_domestic_domain("child.download.jetbrains.com"));
    assert!(!routing.is_domestic_domain("figma.com.foreign.test"));
    let plan = config::compile_with_routing(base.clone(), node, Some("relay"), Some(&routing)).unwrap();
    let runtime = plan.runtime();
    let providers = &runtime["rule-providers"];
    for (name, behavior, count) in [
        (default_direct::DOMAIN_PROVIDER, "domain", 110343),
        (default_direct::IP_PROVIDER, "ipcidr", 10408),
        (default_direct::NO_RESOLVE_PROVIDER, "ipcidr", 32),
    ] {
        assert_eq!(providers[name]["type"], "inline");
        assert_eq!(providers[name]["behavior"], behavior);
        assert_eq!(providers[name]["payload"].as_sequence().unwrap().len(), count);
    }
    let domains = providers[default_direct::DOMAIN_PROVIDER]["payload"].as_sequence().unwrap();
    assert!(domains.contains(&"+.figma.com".into()));
    assert!(domains.contains(&"download.jetbrains.com".into()));
    assert!(!domains.contains(&"+.download.jetbrains.com".into()));
    let rules = runtime["rules"].as_sequence().unwrap();
    let position = |rule: &str| rules.iter().position(|value| value == rule).unwrap();
    let imported = position(&format!("RULE-SET,{},DIRECT", default_direct::DOMAIN_PROVIDER));
    for rule in [
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "DOMAIN,blocked.test,REJECT",
        "DOMAIN-SUFFIX,claude.ai,AI Residential Claude",
        "DOMAIN,accounts.google.com,AI Residential Claude",
        "PROCESS-NAME,codex,TS Clash Relay",
        "DOMAIN-SUFFIX,private.figma.com,DIRECT",
        "DOMAIN-SUFFIX,figma.com,TS Clash Relay",
        "DOMAIN-SUFFIX,paypal.com,TS Clash Relay",
        "DOMAIN-SUFFIX,deepseek.com,TS Clash Relay",
    ] {
        assert!(position(rule) < imported, "{rule}");
    }
    assert!(position("DOMAIN-SUFFIX,private.figma.com,DIRECT") < position("DOMAIN-SUFFIX,figma.com,TS Clash Relay"));
    assert!(position("IP-ASN,132203,DIRECT,no-resolve") < position(&format!("RULE-SET,{},DIRECT", default_direct::IP_PROVIDER)));
    assert!(rules.contains(&format!("RULE-SET,{},DIRECT,no-resolve", default_direct::NO_RESOLVE_PROVIDER).into()));
    assert!(position("GEOIP,CN,DIRECT") < position("NETWORK,UDP,REJECT"));
    let policies = runtime["dns"]["nameserver-policy"].as_mapping().unwrap();
    let keys: Vec<_> = policies.keys().map(|key| key.as_str().unwrap()).collect();
    assert_eq!(keys[0], "rule-set:ts-clash-residential-dns");
    assert_eq!(keys.last().copied(), Some("rule-set:ts-clash-default-direct-domains"));
    for host in ["figma.com", "paypal.com", "deepseek.com"] {
        assert_eq!(policies[format!("+.{host}")][0], "https://resolver.test/dns-query#TS Clash Relay");
    }
    assert_eq!(policies["+.private.figma.com"][0], "https://domestic.test/dns-query#DIRECT");
    assert_eq!(policies["rule-set:ts-clash-default-direct-domains"][0], "https://domestic.test/dns-query#DIRECT");
    let expected = clash_verge_ai_guard::overseas::expected_rules(runtime).unwrap();
    assert!(expected.iter().any(|rule| rule.kind == "IPASN" && rule.payload == "132203" && rule.target == "DIRECT"));
    assert!(expected.iter().any(|rule| rule.kind == "GeoIP" && rule.payload == "cn" && rule.target == "DIRECT"));
    config::validate_final(runtime).unwrap();
    let mut tampered = runtime.clone();
    tampered["rule-providers"][default_direct::DOMAIN_PROVIDER]["payload"].as_sequence_mut().unwrap().push("+.claude.ai".into());
    assert!(config::validate_against(&plan, &tampered).is_err());
    assert_eq!(plan.restore(true).unwrap(), base);
}
#[test]
fn cloudflared_edges_bypass_udp_rejection_without_bypassing_residential_rules() {
    use clash_verge_ai_guard::cloudflared::EDGE_ADDRESSES;
    let base = parse_yaml("proxies: [{name: relay, type: socks5, server: relay.test, port: 1}]\nrules: ['MATCH,relay']\ndns: {enable: true, nameserver: ['https://resolver.test/dns-query'], direct-nameserver: ['https://domestic.test/dns-query'], default-nameserver: [119.29.29.29]}").unwrap();
    let node = import_node("proxies: [{type: socks5, server: home.test, port: 2}]", 0).unwrap();
    for routing in [None, Some(policy())] {
        let plan = config::compile_with_routing(base.clone(), node.clone(), Some("relay"), routing.as_ref()).unwrap();
        let rules = plan.runtime()["rules"].as_sequence().unwrap();
        let protected = rules.iter().position(|rule| rule == "PROCESS-NAME,claude,AI Residential Claude").unwrap();
        for address in EDGE_ADDRESSES {
            let (kind, prefix) = if address.contains(':') { ("IP-CIDR6", 128) } else { ("IP-CIDR", 32) };
            let rule = format!("AND,(({kind},{address}/{prefix},no-resolve),(DST-PORT,7844)),DIRECT");
            let index = rules.iter().position(|candidate| candidate == &rule).unwrap();
            assert!(protected < index);
            if routing.is_some() {
                assert!(index < rules.iter().position(|rule| rule == "NETWORK,UDP,REJECT").unwrap());
            }
        }
        let expected = clash_verge_ai_guard::overseas::expected_rules(plan.runtime()).unwrap();
        assert_eq!(expected.iter().filter(|rule| rule.target == "DIRECT" && rule.payload.contains("DstPort,7844")).count(), EDGE_ADDRESSES.len());
        assert!(!rules.iter().any(|rule| rule.as_str().unwrap().contains("DST-PORT,443)),DIRECT")));
        assert_eq!(config::without_owned(plan.runtime().clone()).unwrap()["rules"], base["rules"]);
        let mut tampered = plan.runtime().clone();
        let rules = tampered["rules"].as_sequence_mut().unwrap();
        let index = rules.iter().position(|rule| rule.as_str().unwrap().contains("DST-PORT,7844")).unwrap();
        rules[index] = rules[index].as_str().unwrap().replace("DST-PORT,7844", "DST-PORT,443").into();
        assert!(config::validate_against(&plan, &tampered).is_err());
    }
}
#[test]
fn reloading_legacy_runtime_retires_the_residential_catch_all() {
    let base = parse_yaml("proxies: [{name: relay, type: socks5, server: relay.test, port: 1}]\nproxy-groups: []\nrules: ['MATCH,relay']\ndns: {enable: true, nameserver: ['https://resolver.test/dns-query'], direct-nameserver: ['https://domestic.test/dns-query'], default-nameserver: [119.29.29.29]}").unwrap();
    let node = import_node("proxies: [{type: socks5, server: home.test, port: 2}]", 0).unwrap();
    let plan = config::compile_with_routing(base.clone(), node.clone(), Some("relay"), Some(&policy())).unwrap();
    let mut legacy = plan.runtime().clone();
    legacy[clash_verge_ai_guard::overseas::KEY]["mode"] = "all_overseas".into();
    let rules = legacy["rules"].as_sequence_mut().unwrap();
    rules.insert(0, "DOMAIN-REGEX,.+,AI Residential Claude".into());
    *rules.last_mut().unwrap() = "MATCH,AI Residential Claude".into();
    let restored = config::without_owned(legacy).unwrap();
    for field in ["rules", "dns", "proxies", "proxy-groups"] {
        assert_eq!(restored[field], base[field]);
    }
    let reloaded = config::compile_with_routing(restored, node, Some("relay"), Some(&policy())).unwrap();
    let rules = reloaded.runtime()["rules"].as_sequence().unwrap();
    assert_eq!(rules.last().unwrap(), "MATCH,TS Clash Relay");
    assert!(!rules.contains(&"DOMAIN-REGEX,.+,AI Residential Claude".into()));
    assert_eq!(reloaded.runtime()["dns"]["nameserver"][0], "https://resolver.test/dns-query#TS Clash Relay");
    assert!(rules.iter().position(|rule| rule == "IP-CIDR,1.0.1.0/24,DIRECT").unwrap()
        < rules.iter().position(|rule| rule == "NETWORK,UDP,REJECT").unwrap());
}
#[test]
fn ordinary_traffic_and_dns_use_subscription_while_protected_services_stay_residential() {
    use clash_verge_ai_guard::overseas::{DomainRoute, RouteTarget};
    let mut p = policy();
    p.exclusions.push("required-residential.test".into());
    p.routes.push(DomainRoute { domain: "company.test".into(), target: RouteTarget::Relay, ..Default::default() });
    let base = parse_yaml("proxies: [{name: relay, type: socks5, server: relay.test, port: 1}]\nrules: ['DOMAIN-SUFFIX,kept.test,DIRECT', 'DOMAIN-SUFFIX,blocked.test,REJECT', 'MATCH,relay']\ndns: {enable: true, nameserver: ['https://resolver.test/dns-query'], direct-nameserver: ['https://domestic.test/dns-query'], default-nameserver: [119.29.29.29], nameserver-policy: {'+.foreign.test': ['https://resolver.test/dns-query#AI Residential Claude'], '+.claude.com': ['https://resolver.test/dns-query#DIRECT']}}").unwrap();
    let node = import_node("proxies: [{type: socks5, server: home.test, port: 2}]", 0).unwrap();
    let plan = config::compile_with_routing(base.clone(), node.clone(), Some("relay"), Some(&p)).unwrap();
    let runtime = plan.runtime();
    let rules = runtime["rules"].as_sequence().unwrap();
    for domain in ["claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com", "claudemcpcontent.com", "ipify.org"] {
        assert!(rules.contains(&format!("DOMAIN-SUFFIX,{domain},AI Residential Claude").into()));
        assert!(p.protects(&format!("child.{domain}"), "", None));
    }
    assert!(p.protects("platform.claude.com", "", None));
    assert!(p.protects("ordinary.test", "claude.ai", None));
    for host in ["CLAUDE-preview.example.com", "metrics.anthropic-edge.example", "claude.openai.com", "preview.claude.example.cn"] {
        assert!(p.protects(host, "", None), "{host}");
        assert!(!p.user_direct_allowed(host), "{host}");
        assert!(clash_verge_ai_guard::dns_guard::protected(host).unwrap());
    }
    assert!(rules.contains(&"PROCESS-NAME,Claude,AI Residential Claude".into()));
    assert!(rules.contains(&"PROCESS-NAME,claude,AI Residential Claude".into()));
    assert!(rules.contains(&"DOMAIN-SUFFIX,apple.com,DIRECT".into()));
    assert!(rules.contains(&"DOMAIN-SUFFIX,company.test,TS Clash Relay".into()));
    assert!(!rules.contains(&"DOMAIN-SUFFIX,kept.test,DIRECT".into()));
    assert!(!p.protects("kept.test", "", None));
    assert!(!p.protects("company.test", "", None));
    for name in ["com", "claude.com", "claudemcpcontent.com"] {
        assert!(p.rules_with_existing(&[format!("DOMAIN-SUFFIX,{name},DIRECT").into()]).is_err());
    }
    assert!(!rules.contains(&"DOMAIN-SUFFIX,apple.com,AI Residential Claude".into()));
    assert_eq!(rules.last().unwrap(), "MATCH,TS Clash Relay");
    let residential = runtime["proxy-groups"].as_sequence().unwrap().iter()
        .find(|group| group["name"] == "AI Residential Claude").unwrap();
    assert_eq!(residential["proxies"][0], "REJECT");
    assert!(rules.iter().position(|r| r == "DOMAIN-SUFFIX,blocked.test,REJECT").unwrap()
        < rules.iter().position(|r| r == "DOMAIN-SUFFIX,claude.ai,AI Residential Claude").unwrap());
    for domain in ["www.google.com", "main.vscode-cdn.net", "api.telegram.org", "googleapis.com", "discord.gg", "akamaihd.net", "github.com", "required-residential.test", ""] {
        assert!(!p.protects(domain, "", Some("8.8.8.8".parse().unwrap())), "{domain}");
        assert!(!rules.contains(&format!("DOMAIN-SUFFIX,{domain},AI Residential Claude").into()));
    }
    assert!(!p.protects("api.openai.com", "", None));
    let cloudflared: Vec<String> = clash_verge_ai_guard::cloudflared::EDGE_ADDRESSES.iter().map(|address| {
        let (kind, prefix) = if address.contains(':') { ("IP-CIDR6", 128) } else { ("IP-CIDR", 32) };
        format!("AND,(({kind},{address}/{prefix},no-resolve),(DST-PORT,7844)),DIRECT")
    }).collect();
    assert!(rules.iter().all(|rule| !rule.as_str().unwrap().contains(",DIRECT")
        || cloudflared.iter().any(|expected| rule == expected)
        || ["IP-CIDR,192.168.0.0/16,DIRECT,no-resolve", "DOMAIN-SUFFIX,local,DIRECT", "DOMAIN-SUFFIX,cn,DIRECT",
            "DOMAIN-SUFFIX,domestic.test,DIRECT", "DOMAIN-SUFFIX,apple.com,DIRECT",
            "IP-CIDR,1.0.1.0/24,DIRECT"].iter().any(|expected| rule == expected)));
    let dns = &runtime["dns"];
    assert_eq!(dns["nameserver"][0], "https://resolver.test/dns-query#TS Clash Relay");
    assert_eq!(dns["nameserver-policy"]["rule-set:ts-clash-whitelist-dns"][0], "https://domestic.test/dns-query#DIRECT");
    let direct = runtime["rule-providers"]["ts-clash-whitelist-dns"]["payload"].as_sequence().unwrap();
    assert!(direct.contains(&"DOMAIN-SUFFIX,domestic.test".into()));
    assert!(!direct.contains(&"DOMAIN-SUFFIX,company.test".into()));
    assert_eq!(dns["nameserver-policy"]["rule-set:ts-clash-residential-dns"][0], "https://resolver.test/dns-query#AI Residential Claude");
    assert!(!dns["nameserver-policy"].as_mapping().unwrap().contains_key("+.foreign.test"));
    let protected = runtime["rule-providers"]["ts-clash-residential-dns"]["payload"].as_sequence().unwrap();
    assert!(protected.contains(&"DOMAIN-SUFFIX,claude.com".into()));
    assert!(protected.contains(&"DOMAIN,icanhazip.com".into()));
    assert!(protected.contains(&"DOMAIN,http-intake.logs.us5.datadoghq.com".into()));
    assert!(protected.contains(&"DOMAIN-REGEX,(?i)claude".into()));
    assert!(protected.contains(&"DOMAIN-REGEX,(?i)anthropic".into()));
    assert!(!protected.contains(&"DOMAIN-SUFFIX,apple.com".into()));
    assert!(!protected.contains(&"DOMAIN-SUFFIX,required-residential.test".into()));
    for mode in ["all_overseas", "economy", "claude_only"] {
        let mut saved = serde_yaml_ng::to_value(&p).unwrap();
        saved["mode"] = mode.into();
        let legacy: Policy = serde_yaml_ng::from_value(saved).unwrap();
        let reloaded = config::compile_with_routing(base.clone(), node.clone(), Some("relay"), Some(&legacy)).unwrap();
        assert_eq!(reloaded.runtime()["rules"], runtime["rules"]);
        assert_eq!(reloaded.runtime()["dns"], runtime["dns"]);
        assert!(reloaded.runtime()[clash_verge_ai_guard::overseas::KEY].get("mode").is_none());
    }
    config::validate_final(runtime).unwrap();
    let restored = config::without_owned(runtime.clone()).unwrap();
    for key in ["proxies", "rules", "dns", "rule-providers"] {
        assert_eq!(restored.get(key), base.get(key));
    }
    assert_eq!(plan.restore(true).unwrap(), base);
    p.relay = Some("missing".into());
    let blocked = config::compile_with_routing(base, node, Some("relay"), Some(&p)).unwrap();
    let relay = blocked.runtime()["proxy-groups"].as_sequence().unwrap().iter().find(|g| g["name"] == "TS Clash Relay").unwrap();
    assert_eq!(relay["proxies"][0], "REJECT");
}
#[test]
fn subscription_direct_cannot_add_public_bypasses_to_the_whitelist() {
    let p = policy();
    let rule = |r: &str| vec![serde_yaml_ng::Value::from(r)];
    let replaced = p.rules_with_existing(&rule("DOMAIN-SUFFIX,company.test,DIRECT")).unwrap();
    assert!(!replaced.contains(&"DOMAIN-SUFFIX,company.test,DIRECT".into()));
    assert!(!p.protects("company.test", "", None));
    assert_eq!(replaced.last().unwrap(), "MATCH,TS Clash Relay");
    for blocked in [
        "DOMAIN-SUFFIX,claude.ai,DIRECT",
        "DOMAIN-SUFFIX,api.anthropic.com,DIRECT",
        "DOMAIN-SUFFIX,com,DIRECT",
    ] {
        assert!(p.rules_with_existing(&rule(blocked)).is_err(), "{blocked}");
    }
}
#[test]
fn application_routing_replaces_subscription_direct_classifiers_without_expanding_the_whitelist() {
    let base = parse_yaml(r"
proxies: [{name: relay, type: socks5, server: relay.test, port: 1}]
rule-providers:
  source-direct: {type: inline, behavior: classical, payload: ['DOMAIN-SUFFIX,foreign.test']}
  source-reject: {type: inline, behavior: classical, payload: ['DOMAIN-SUFFIX,blocked.test']}
rules:
  - IP-CIDR,203.0.113.0/24,DIRECT,no-resolve
  - IP-CIDR6,2001:db8::/32,DIRECT,no-resolve
  - RULE-SET,source-direct,DIRECT
  - GEOIP,CN,DIRECT,no-resolve
  - GEOSITE,cn,DIRECT
  - DOMAIN,exact.company.test,DIRECT
  - DOMAIN-SUFFIX,company.test,DIRECT
  - RULE-SET,source-reject,REJECT
  - DOMAIN-SUFFIX,blocked.test,REJECT
  - MATCH,DIRECT
dns:
  enable: true
  nameserver: ['https://subscription.test/dns-query#Proxy']
  nameserver-policy: {'+.ordinary.test': 'https://subscription.test/dns-query#Proxy'}
  direct-nameserver: ['https://domestic.test/dns-query']
  default-nameserver: [119.29.29.29]
  proxy-server-nameserver: ['https://node.test/dns-query#DIRECT']
    ").unwrap();
    let node = import_node("proxies: [{type: socks5, server: home.test, port: 2}]", 0).unwrap();
    let mut p = policy();
    p.dns = clash_verge_ai_guard::overseas_dns::Settings::CloudflareGoogle;
    let serialized = serde_yaml_ng::to_value(&p).unwrap();
    assert!(serialized.get("replace_subscription_direct").is_none());
    assert!(!serde_yaml_ng::from_value::<Policy>(serialized).unwrap().replace_subscription_direct);
    let plan = config::compile_with_routing(base.clone(), node.clone(), Some("relay"), Some(&p)).unwrap();
    p.replace_subscription_direct = true;
    let legacy = config::compile_with_routing(base.clone(), node, Some("relay"), Some(&p)).unwrap();
    assert_eq!(legacy.runtime()["rules"], plan.runtime()["rules"]);
    assert_eq!(legacy.runtime()["dns"], plan.runtime()["dns"]);
    let rules = plan.runtime()["rules"].as_sequence().unwrap();
    for raw in base["rules"].as_sequence().unwrap() {
        let value = raw.as_str().unwrap();
        if value.ends_with(",REJECT") {
            assert!(rules.contains(raw));
        } else {
            assert!(!rules.contains(raw));
            assert!(!policy().rules_with_existing(std::slice::from_ref(raw)).unwrap().contains(raw));
        }
    }
    assert!(p.protects("claude.ai", "", None));
    assert!(!rules.contains(&"DOMAIN-REGEX,.+,AI Residential Claude".into()));
    assert!(rules.contains(&"NETWORK,UDP,REJECT".into()));
    assert_eq!(rules.last().unwrap().as_str(), Some("MATCH,TS Clash Relay"));
    assert_eq!(clash_verge_ai_guard::overseas::expected_rules(plan.runtime()).unwrap().len(), rules.len());
    config::validate_against(&plan, plan.runtime()).unwrap();
    assert_eq!(plan.restore(true).unwrap(), base);
    assert_eq!(config::without_owned(plan.runtime().clone()).unwrap()["rules"], base["rules"]);
    for blocked in ["DOMAIN,claude.ai,DIRECT", "DOMAIN-SUFFIX,com,DIRECT", "DOMAIN,api.ipify.org,DIRECT", "DOMAIN-KEYWORD,company,DIRECT", "MATCH,REJECT"] {
        assert!(p.rules_with_existing(&[blocked.into()]).is_err(), "{blocked}");
    }
}
#[test]
fn policy_rejects_rule_injection_and_non_lan_exemptions() {
    let mut p = policy();
    p.domestic_domains.push("example.test,DIRECT".into());
    assert!(p.validate().is_err());
    let mut p = policy();
    p.lan_cidrs.push("0.0.0.0/0".into());
    assert!(p.validate().is_err());
}

#[test]
fn expected_policy_matches_actual_v11933_native_rule_readback() {
    let config = config::parse_yaml(include_str!("fixtures/native-overseas-config.yaml")).unwrap();
    let expected = clash_verge_ai_guard::overseas::expected_rules(&config).unwrap();
    let actual: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(include_str!("fixtures/native-overseas-rules.json")).unwrap();
    let actual = actual.as_sequence().unwrap();
    assert_eq!(actual.len(), expected.len());
    for (a, e) in actual.iter().zip(expected) {
        assert_eq!(a["type"].as_str().unwrap(), e.kind);
        assert_eq!(
            a["payload"].as_str().unwrap().replace("(Network,udp)", "(Network,UDP)"),
            e.payload
        );
        assert_eq!(a["proxy"].as_str().unwrap(), e.target);
    }
}

#[test]
fn bounded_source_patterns_are_supported_without_rule_injection() {
    let mut p = policy();
    p.domestic_domains.push("*.douban.*".into());
    assert!(
        p.rules()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap().starts_with("DOMAIN-REGEX,(^|"))
    );
    for bad in ["*", "*.*", "*.test,DIRECT", "a\\nb.test"] {
        let mut p = policy();
        p.domestic_domains.push(bad.into());
        assert!(p.validate().is_err());
    }
    let mut p = policy();
    p.domestic_cidrs.push("1.0.1.1/24".into());
    assert!(p.validate().is_err());
}

#[test]
fn connection_scope_matches_rule_order_and_keeps_codex_separate_from_claude() {
    let p = policy();
    assert!(!p.protects("DOMESTIC.TEST.", "", None));
    assert!(!p.protects("", "", Some("1.0.1.9".parse().unwrap())));
    assert!(!p.protects("foreign.test", "", Some("192.168.1.1".parse().unwrap())));
    assert!(!p.protects("foreign.test", "", Some("1.0.1.9".parse().unwrap())));
    assert!(!p.protects("", "", None));
    assert!(!p.protects("domestic.test", "foreign.test", None));
    assert!(p.protects("domestic.test", "claude.ai", None));
    assert!(!p.protects("apple.com", "", None));
    let rules = p.rules().unwrap();
    for process in ["Claude", "claude"] {
        assert!(rules.iter().position(|r| r == &format!("PROCESS-NAME,{process},AI Residential Claude")).unwrap()
            < rules.iter().position(|r| r == "DOMAIN-SUFFIX,domestic.test,DIRECT").unwrap());
    }
}
#[test]
fn dns_contract_preserves_original_upstreams_and_is_restorable_without_inventing_domestic_dns() {
    let mut base=config::parse_yaml("proxies: [{name: relay, type: socks5, server: relay.test, port: 9}]\nhosts: {relay.test: relay-alias.test}\nrules: ['MATCH,relay']\ndns: {enable: true, nameserver: ['https://resolver.test/private-synthetic'], direct-nameserver: ['tcp://127.0.0.1:18531'], default-nameserver: [119.29.29.29], proxy-server-nameserver: ['127.0.0.1:17875']}").unwrap();
    let node = import_node("proxies: [{type: socks5, server: 127.0.0.1, port: 8}]", 0).unwrap();
    let plan = config::compile_with_routing(base.clone(), node.clone(), Some("relay"), Some(&policy())).unwrap();
    let dns = plan.runtime()["dns"].as_mapping().unwrap();
    assert_eq!(
        dns["nameserver"][0].as_str(),
        Some("https://resolver.test/private-synthetic#TS Clash Relay")
    );
    assert_eq!(
        dns["nameserver-policy"]["relay-alias.test"][0].as_str(),
        Some("https://resolver.test/private-synthetic#DIRECT")
    );
    assert_eq!(dns["fallback"].as_sequence().unwrap().len(), 0);
    assert_eq!(
        config::without_owned(plan.runtime().clone()).unwrap()["dns"],
        base["dns"]
    );
    let mut bad = plan.runtime().clone();
    bad["dns"]["nameserver"] = serde_yaml_ng::Value::Sequence(vec!["119.29.29.29".into()]);
    assert!(config::validate_final(&bad).is_err());
    base.get_mut("dns")
        .unwrap()
        .as_mapping_mut()
        .unwrap()
        .remove("direct-nameserver");
    assert!(config::compile_with_routing(base, node, Some("relay"), Some(&policy())).is_err());
}

#[test]
fn chosen_dns_upstreams_follow_routes_without_replacing_domestic_or_node_dns() {
    use clash_verge_ai_guard::{overseas::DomainRoute, overseas::RouteTarget, overseas_dns::Settings};
    let base = config::parse_yaml("proxies: [{name: relay, type: socks5, server: relay.test, port: 9}, {name: ordinary, type: socks5, server: ordinary.test, port: 9}]\nrules: ['MATCH,relay']\ndns: {enable: true, nameserver: ['https://subscription.test/dns-query'], direct-nameserver: ['https://company.test/dns-query'], default-nameserver: [119.29.29.29], proxy-server-nameserver: ['https://node.test/dns-query'], proxy-server-nameserver-policy: {ordinary.test: ['https://subscription-node.test/dns-query']}, fake-ip-filter: ['*.company.test']}").unwrap();
    let node = import_node("proxies: [{type: socks5, server: 127.0.0.1, port: 8}]", 0).unwrap();
    for (dns, upstream) in [
        (Settings::CloudflareGoogle, "https://1.1.1.1/dns-query"),
        (
            Settings::Custom {
                nameservers: vec!["https://custom.test/dns-query".into()],
            },
            "https://custom.test/dns-query",
        ),
    ] {
        let mut routing = policy();
        routing.dns = dns;
        routing.relay = Some("ordinary".into());
        routing.routes.push(DomainRoute {
            domain: "github.com".into(),
            target: RouteTarget::Relay,
            ..Default::default()
        });
        let plan = config::compile_with_routing(base.clone(), node.clone(), Some("relay"), Some(&routing)).unwrap();
        let result = &plan.runtime()["dns"];
        assert_eq!(
            result["nameserver"][0].as_str(),
            Some(format!("{upstream}#TS Clash Relay").as_str())
        );
        assert_eq!(
            result["nameserver-policy"]["+.github.com"][0].as_str(),
            Some(format!("{upstream}#TS Clash Relay").as_str())
        );
        assert_eq!(
            result["direct-nameserver"][0].as_str(),
            Some("https://company.test/dns-query#DIRECT")
        );
        for key in ["default-nameserver", "proxy-server-nameserver", "proxy-server-nameserver-policy", "fake-ip-filter"] {
            assert_eq!(result[key], base["dns"][key]);
        }
        assert_eq!(
            result["nameserver-policy"]["relay.test"][0].as_str(),
            Some("https://node.test/dns-query#DIRECT")
        );
        assert_eq!(result["nameserver-policy"]["ordinary.test"][0].as_str(), Some("https://subscription-node.test/dns-query#DIRECT"));
        assert_eq!(
            config::without_owned(plan.runtime().clone()).unwrap()["dns"],
            base["dns"]
        );
        config::validate_final(plan.runtime()).unwrap();
    }
}

#[test]
fn explicit_managed_dns_rebuilds_subscription_policies_with_independent_node_dns_and_restores_them() {
    use clash_verge_ai_guard::overseas_dns::Settings;
    let base = parse_yaml(r"
proxies: [{name: relay, type: socks5, server: relay.test, port: 9}]
proxy-groups: [{name: Proxy, type: select, proxies: [relay]}]
hosts: {relay.test: alias.test}
rules: ['MATCH,Proxy']
dns:
  enable: true
  nameserver: ['https://subscription.test/dns-query#Proxy&h3=true']
  direct-nameserver: ['https://domestic.test/dns-query']
  default-nameserver: [119.29.29.29]
  proxy-server-nameserver: ['https://node.test/dns-query#DIRECT']
  nameserver-policy: {'+.ordinary.test': 'https://subscription.test/dns-query#Proxy', '+.claude.ai': 'https://subscription.test/dns-query#DIRECT'}
    ").unwrap();
    let node = import_node("proxies: [{type: socks5, server: exit.test, port: 8}]", 0).unwrap();
    let before = base.clone();
    let mut routing = policy();
    assert!(config::compile_with_routing(base.clone(), node.clone(), Some("relay"), Some(&routing)).is_err());
    for (choice, upstream) in [
        (Settings::CloudflareGoogle, "https://1.1.1.1/dns-query"),
        (Settings::Custom { nameservers: vec!["https://custom.test/dns-query".into()] }, "https://custom.test/dns-query"),
    ] {
        routing.dns = choice;
        let plan = config::compile_with_routing(base.clone(), node.clone(), Some("relay"), Some(&routing)).unwrap();
        let result = &plan.runtime()["dns"];
        assert_eq!(result["nameserver"][0].as_str(), Some(format!("{upstream}#TS Clash Relay").as_str()));
        assert_eq!(result["proxy-server-nameserver"], base["dns"]["proxy-server-nameserver"]);
        for host in ["relay.test", "alias.test"] {
            assert_eq!(result["nameserver-policy"][host][0].as_str(), Some("https://node.test/dns-query#DIRECT"));
        }
        assert!(!result["nameserver-policy"].as_mapping().unwrap().contains_key("+.ordinary.test"));
        assert!(!result["nameserver-policy"].as_mapping().unwrap().contains_key("+.claude.ai"));
        assert_eq!(plan.restore(true).unwrap()["dns"], base["dns"]);
        assert_eq!(config::without_owned(plan.runtime().clone()).unwrap()["dns"], base["dns"]);
        config::validate_final(plan.runtime()).unwrap();
    }
    assert_eq!(base, before);
    for upstream in ["https://node.test/dns-query#Proxy", "https://node.test/dns-query#DIRECT&h3=true", "127.0.0.1:17875"] {
        let mut invalid = base.clone();
        invalid["dns"]["proxy-server-nameserver"] = vec![serde_yaml_ng::Value::from(upstream)].into();
        assert!(config::compile_with_routing(invalid, node.clone(), Some("relay"), Some(&routing)).is_err());
    }
    let mut subscription = base;
    subscription["dns"]["nameserver"] = vec![serde_yaml_ng::Value::from("https://subscription.test/dns-query")].into();
    routing.dns = Settings::Subscription;
    let rebuilt = config::compile_with_routing(subscription, node, Some("relay"), Some(&routing)).unwrap();
    assert_eq!(rebuilt.runtime()["dns"]["nameserver"][0], "https://subscription.test/dns-query#TS Clash Relay");
    assert!(!rebuilt.runtime()["dns"]["nameserver-policy"].as_mapping().unwrap().contains_key("+.ordinary.test"));
}

#[test]
fn subscription_dns_proxy_selectors_are_migrated_without_changing_the_source() {
    let base = parse_yaml(r"
proxies: [{name: relay, type: socks5, server: relay.test, port: 9}]
proxy-groups: [{name: Proxy, type: select, proxies: [relay]}, {name: 'Proxy Group', type: select, proxies: [relay]}]
rules: ['MATCH,Proxy']
dns:
  enable: true
  nameserver: ['https://1.1.1.1/dns-query#Proxy']
  direct-nameserver: ['https://domestic.test/dns-query']
  default-nameserver: [119.29.29.29]
  proxy-server-nameserver: ['https://node.test/dns-query']
  nameserver-policy: {'+.claude.ai': 'https://1.1.1.1/dns-query#DIRECT'}
    ").unwrap();
    let node = import_node("proxies: [{type: socks5, server: exit.test, port: 8}]", 0).unwrap();
    for selector in ["Proxy", "Proxy Group", "relay", "DIRECT", "RULES", "GLOBAL"] {
        let mut source = base.clone();
        source["dns"]["nameserver"] = vec![serde_yaml_ng::Value::from(format!("https://1.1.1.1/dns-query#{selector}"))].into();
        for routing in [None, Some(policy())] {
            let plan = config::compile_with_routing(source.clone(), node.clone(), Some("relay"), routing.as_ref()).unwrap();
            let dns = &plan.runtime()["dns"];
            assert_eq!(dns["nameserver-policy"]["rule-set:ts-clash-codex-dns"][0], "https://1.1.1.1/dns-query#TS Clash Relay");
            if routing.is_some() {
                assert_eq!(dns["nameserver"][0], "https://1.1.1.1/dns-query#TS Clash Relay");
                assert_eq!(dns["nameserver-policy"]["rule-set:ts-clash-residential-dns"][0], "https://1.1.1.1/dns-query#AI Residential Claude");
                assert_eq!(dns["nameserver-policy"]["relay.test"][0], "https://node.test/dns-query#DIRECT");
                assert!(!dns["nameserver-policy"].as_mapping().unwrap().contains_key("+.claude.ai"));
            }
            config::validate_final(plan.runtime()).unwrap();
            assert_eq!(config::without_owned(plan.runtime().clone()).unwrap()["dns"], source["dns"]);
            assert_eq!(plan.restore(true).unwrap(), source);
        }
    }
    for selector in ["undeclared", "en0", "Proxy&h3=true", "Proxy&skip-cert-verify=true"] {
        let mut source = base.clone();
        source["dns"]["nameserver"] = vec![serde_yaml_ng::Value::from(format!("https://1.1.1.1/dns-query#{selector}"))].into();
        assert!(config::compile_with_routing(source, node.clone(), Some("relay"), Some(&policy())).is_err());
    }
}

#[test]
fn managed_dns_defaults_require_an_explicit_choice_and_reject_route_overrides() {
    use clash_verge_ai_guard::overseas_dns::Settings;
    let base = config::parse_yaml("proxies: [{name: relay, type: socks5, server: relay.test, port: 9}]\nrules: ['MATCH,relay']\ndns: {enable: true, nameserver: ['https://subscription.test/dns-query'], direct-nameserver: []}").unwrap();
    let node = import_node("proxies: [{type: socks5, server: 127.0.0.1, port: 8}]", 0).unwrap();
    let mut routing = policy();
    assert!(config::compile_with_routing(base.clone(), node.clone(), Some("relay"), Some(&routing)).is_err());
    routing.dns = Settings::CloudflareGoogle;
    let plan = config::compile_with_routing(base.clone(), node, Some("relay"), Some(&routing)).unwrap();
    assert_eq!(
        plan.runtime()["dns"]["direct-nameserver"][0].as_str(),
        Some("https://dns.alidns.com/dns-query#DIRECT")
    );
    assert_eq!(
        plan.runtime()["dns"]["default-nameserver"][0].as_str(),
        Some("223.5.5.5")
    );
    assert_eq!(
        config::without_owned(plan.runtime().clone()).unwrap()["dns"],
        base["dns"]
    );
    for address in [
        "1.1.1.1",
        "udp://1.1.1.1",
        "https://dns.test/dns-query#DIRECT",
        "https://user:pass@dns.test/query",
        "https://127.0.0.1:17875/query",
    ] {
        assert!(
            Settings::Custom {
                nameservers: vec![address.into()]
            }
            .validate()
            .is_err()
        );
    }
}

#[test]
fn node_only_subscriptions_use_application_dns_and_preserve_explicit_settings() {
    use clash_verge_ai_guard::overseas_dns::prepare_app;
    let nodes = parse_yaml("proxies: [{name: relay, type: socks5, server: relay.test, port: 9}]").unwrap();
    let mut base = nodes.clone();
    prepare_app(&mut base, &Default::default()).unwrap();
    let node = import_node("proxies: [{type: socks5, server: home.test, port: 8}]", 0).unwrap();
    let plan = config::compile_with_routing(base, node.clone(), Some("relay"), Some(&policy())).unwrap();
    assert_eq!(
        plan.runtime()["dns"]["nameserver"][0],
        "https://1.1.1.1/dns-query#TS Clash Relay"
    );
    assert_eq!(
        plan.runtime()["dns"]["direct-nameserver"][0],
        "https://dns.alidns.com/dns-query#DIRECT"
    );
    config::validate_final(plan.runtime()).unwrap();

    let saved = parse_yaml("dns: {nameserver: ['https://custom.test/query'], direct-nameserver: ['https://domestic.test/query'], default-nameserver: [119.29.29.29]}").unwrap();
    let mut custom = nodes.clone();
    prepare_app(&mut custom, &saved).unwrap();
    for key in ["nameserver", "direct-nameserver", "default-nameserver"] {
        assert_eq!(custom["dns"][key], saved["dns"][key]);
    }
    config::compile_with_routing(custom, node.clone(), Some("relay"), Some(&policy())).unwrap();
    assert!(!nodes.contains_key("dns"));

    let mut invalid = nodes;
    let saved = parse_yaml("dns: {direct-nameserver: invalid}").unwrap();
    prepare_app(&mut invalid, &saved).unwrap();
    assert!(config::compile_with_routing(invalid, node, Some("relay"), Some(&policy())).is_err());
}

#[test]
fn whitelist_routes_keep_their_explicit_targets_and_independent_dns() {
    use clash_verge_ai_guard::{
        guard::GROUPS,
        overseas::{DomainRoute, RELAY_GROUP, RouteTarget},
    };
    let mut p = policy();
    p.relay = Some("ordinary".into());
    p.routes = vec![
        DomainRoute {
            domain: "github.com".into(),
            target: RouteTarget::Relay,
            ..Default::default()
        },
        DomainRoute {
            domain: "company.test".into(),
            target: RouteTarget::Residential,
            ..Default::default()
        },
        DomainRoute {
            domain: "private.company.test".into(),
            target: RouteTarget::Relay,
            ..Default::default()
        },
        DomainRoute {
            domain: "direct.company.test".into(),
            target: RouteTarget::Direct,
            ..Default::default()
        },
        DomainRoute {
            domain: "relay.direct.company.test".into(),
            target: RouteTarget::Relay,
            ..Default::default()
        },
    ];
    let base = parse_yaml("proxies: [{name: relay, type: socks5, server: node.company.test, port: 1}, {name: ordinary, type: socks5, server: ordinary.test, port: 2}]\nrules: ['DOMAIN-SUFFIX,company.test,DIRECT', 'DOMAIN-SUFFIX,blocked.github.com,REJECT', 'MATCH,relay']\ndns: {enable: true, nameserver: ['https://resolver.test/dns-query'], direct-nameserver: ['tcp://127.0.0.1:18531'], default-nameserver: [119.29.29.29]}").unwrap();
    let mut base = base;
    base["dns"]["nameserver-policy"] =
        serde_yaml_ng::from_str("{'+.github.com': ['119.29.29.29'], 'private.company.test': ['223.5.5.5']}").unwrap();
    let node = import_node("proxies: [{type: socks5, server: home.test, port: 3}]", 0).unwrap();
    let plan = config::compile_with_routing(base.clone(), node.clone(), Some("relay"), Some(&p)).unwrap();
    let runtime = plan.runtime();
    let group = runtime["proxy-groups"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|group| group["name"] == RELAY_GROUP)
        .unwrap();
    assert_eq!(
        group["proxies"],
        serde_yaml_ng::Value::Sequence(vec!["ordinary".into()])
    );
    let ordinary = runtime["proxies"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|node| node["name"] == "ordinary")
        .unwrap();
    assert_eq!(ordinary["server"], "ordinary.test");
    assert!(ordinary.get("dialer-proxy").is_none());
    assert!(
        runtime["proxy-groups"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter(|group| GROUPS.contains(&group["name"].as_str().unwrap()))
            .all(|group| group["proxies"][0] == "REJECT")
    );
    assert_eq!(
        runtime["dns"]["nameserver-policy"]["+.github.com"][0],
        "https://resolver.test/dns-query#TS Clash Relay"
    );
    assert_eq!(
        runtime["dns"]["nameserver-policy"]["+.company.test"][0],
        runtime["dns"]["nameserver-policy"]["rule-set:ts-clash-residential-dns"][0]
    );
    assert!(runtime["dns"]["nameserver-policy"].get("node.company.test").is_none());
    assert!(runtime["dns"]["proxy-server-nameserver"][0].as_str().unwrap().ends_with("#DIRECT"));
    let fixed = runtime["rule-providers"]["ts-clash-residential-dns"]["payload"].as_sequence().unwrap();
    assert!(!fixed.contains(&"DOMAIN-SUFFIX,company.test".into()));
    assert_eq!(
        runtime["dns"]["nameserver-policy"]["+.direct.company.test"][0],
        "tcp://127.0.0.1:18531#DIRECT"
    );
    assert_eq!(
        runtime["dns"]["nameserver-policy"]["+.relay.direct.company.test"][0],
        "https://resolver.test/dns-query#TS Clash Relay"
    );
    let mut tampered = runtime.clone();
    tampered["dns"]["nameserver-policy"]["+.direct.company.test"][0] =
        "https://resolver.test/dns-query#TS Clash Relay".into();
    assert!(config::validate_final(&tampered).is_err());
    let dns_keys: Vec<_> = runtime["dns"]["nameserver-policy"]
        .as_mapping()
        .unwrap()
        .keys()
        .map(|key| key.as_str().unwrap())
        .collect();
    assert!(
        dns_keys
            .iter()
            .position(|key| *key == "+.private.company.test")
            .unwrap()
            < dns_keys
                .iter()
                .position(|key| *key == "rule-set:ts-clash-whitelist-dns")
                .unwrap()
    );
    let rules: Vec<_> = runtime["rules"]
        .as_sequence()
        .unwrap()
        .iter()
        .map(|rule| rule.as_str().unwrap())
        .collect();
    assert!(rules.iter().position(|rule| *rule == "AND,((DOMAIN-SUFFIX,github.com),(NETWORK,UDP)),REJECT").unwrap()
        < rules.iter().position(|rule| *rule == "DOMAIN-SUFFIX,github.com,TS Clash Relay").unwrap());
    let direct = rules.iter().position(|rule| *rule == "DOMAIN-SUFFIX,direct.company.test,DIRECT").unwrap();
    for preceding in ["PROCESS-NAME,Claude,AI Residential Claude", "PROCESS-NAME,codex,TS Clash Relay", "DOMAIN-SUFFIX,relay.direct.company.test,TS Clash Relay"] {
        assert!(rules.iter().position(|rule| *rule == preceding).unwrap() < direct);
    }
    let residential = rules.iter().position(|rule| *rule == "DOMAIN-SUFFIX,company.test,AI Residential Claude").unwrap();
    assert_eq!(rules[residential - 1], "AND,((DOMAIN-SUFFIX,company.test),(NETWORK,UDP)),REJECT");
    assert!(direct < residential);
    assert!(
        rules
            .iter()
            .position(|rule| *rule == "DOMAIN-SUFFIX,blocked.github.com,REJECT")
            .unwrap()
            < rules
                .iter()
                .position(|rule| *rule == "DOMAIN-SUFFIX,github.com,TS Clash Relay")
                .unwrap()
    );
    assert!(
        rules
            .iter()
            .position(|rule| *rule == "DOMAIN-SUFFIX,private.company.test,TS Clash Relay")
            .unwrap()
            < residential
    );
    assert!(p.protects("", "API.Company.Test.", None));
    assert!(!p.protects("private.company.test", "", None));
    assert!(!p.protects("notcompany.test", "", None));
    assert!(!p.protects("api.github.com", "", None));
    assert!(p.protects("api.github.com", "api.anthropic.com", None));
    assert!(!p.protects("", "", None));
    assert!(!p.protects("www.direct.company.test", "", None));
    assert!(p.protects("www.direct.company.test", "claude.ai", None));
    let restored = config::without_owned(runtime.clone()).unwrap();
    for key in ["proxies", "rules", "dns"] {
        assert_eq!(restored[key], base[key]);
    }
    p.relay = Some("missing-after-profile-switch".into());
    let unavailable = config::compile_with_routing(base, node, Some("relay"), Some(&p)).unwrap();
    let group = unavailable.runtime()["proxy-groups"]
        .as_sequence()
        .unwrap()
        .iter()
        .find(|group| group["name"] == RELAY_GROUP)
        .unwrap();
    assert_eq!(group["proxies"], serde_yaml_ng::Value::Sequence(vec!["REJECT".into()]));
}

#[test]
fn ordinary_groups_remain_selectable_without_depending_on_residential_groups() {
    use clash_verge_ai_guard::overseas::{DomainRoute, RELAY_GROUP, RouteTarget};
    let mut p = policy();
    p.relay = Some("choices".into());
    p.routes.push(DomainRoute {
        domain: "github.com".into(),
        target: RouteTarget::Relay,
        ..Default::default()
    });
    let mut base = parse_yaml("proxies: [{name: relay, type: socks5, server: relay.test, port: 1}]\nproxy-groups: [{name: choices, type: select, proxies: [relay, DIRECT, REJECT]}]\nrules: ['MATCH,choices']\ndns: {enable: true, nameserver: ['https://resolver.test/dns-query'], direct-nameserver: ['tcp://127.0.0.1:18531'], default-nameserver: [119.29.29.29]}").unwrap();
    let node = import_node("proxies: [{type: socks5, server: home.test, port: 2}]", 0).unwrap();
    let plan = config::compile_with_routing(base.clone(), node, Some("relay"), Some(&p)).unwrap();
    let groups = plan.runtime()["proxy-groups"].as_sequence().unwrap();
    assert_eq!(groups[0], base["proxy-groups"][0]);
    let managed = groups.iter().find(|group| group["name"] == RELAY_GROUP).unwrap();
    assert_eq!(
        managed["proxies"],
        serde_yaml_ng::Value::Sequence(vec!["choices".into()])
    );

    for group in [
        "{name: choices, type: select, proxies: [relay, 'AI Residential Claude']}",
        "{name: choices, type: select, proxies: [choices]}",
        "{name: choices, type: select, proxies: [relay], use: [provider]}",
        "{name: choices, type: select, proxies: [relay], include-all: true}",
        "{name: choices, type: select, proxies: [PASS]}",
    ] {
        base["proxy-groups"][0] = serde_yaml_ng::from_str(group).unwrap();
        assert!(config::check_ordinary_relay(&base, "choices").is_err(), "{group}");
    }
}

#[test]
fn custom_routes_reject_protected_domain_overlaps_and_ip_literals() {
    use clash_verge_ai_guard::overseas::{DomainRoute, RouteTarget};
    let mut local = policy();
    local.routes.push(DomainRoute { domain: "printer.local".into(), target: RouteTarget::Residential, ..Default::default() });
    assert_eq!(local.validate(), Err("Local domains cannot use residential routing"));
    for serialized in ["relay", "direct", "residential"] {
        let target: RouteTarget = serde_yaml_ng::from_str(serialized).unwrap();
        assert_eq!(serde_yaml_ng::to_value(&target).unwrap(), serialized);
        for domain in [
            "claude.ai",
            "api.anthropic.com",
            "claude-preview.example.com",
            "metrics.anthropic-edge.example",
            "http-intake.logs.us5.datadoghq.com",
            "ai",
            "com",
            "chatgpt.com",
            "openai.com",
            "oaistatic.com",
            "oaiusercontent.com",
            "ipify.org",
            "api.ipify.org",
            "icanhazip.com",
            "203.0.113.7",
        ] {
            let mut p = policy();
            p.routes.push(DomainRoute {
                domain: domain.into(),
                target: target.clone(),
                ..Default::default()
            });
            assert!(p.validate().is_err(), "{domain} {target:?}");
        }
    }
}

#[test]
fn manual_selectors_and_claude_aliases_have_label_and_port_boundaries() {
    use clash_verge_ai_guard::overseas::{DomainRoute, MatchKind, RouteTarget};
    let mut p = policy();
    for host in ["claude.ai", "ant.dev", "anthropic.com", "anthropic.team", "antspace.dev", "chatbotclaude.com", "clau.de", "claude.app",
        "claude.com", "claude.dev", "claude.new", "claude.site", "claudeacademy.com", "claudemcpclient.com", "claudemcpcontent.com", "claudepages.dev", "claudestudio.com"] {
        assert!(p.protects(host, "", None) && p.protects("", &format!("WWW.{host}."), None), "{host}");
    }
    assert!(!p.protects("notant.dev", "antspace.dev.example", None));
    p.routes = vec![
        DomainRoute { domain: "ant.dev".into(), match_kind: MatchKind::Exact, target: RouteTarget::Relay, priority: true },
        DomainRoute { domain: "203.0.113.4:61383".into(), match_kind: MatchKind::Ip, target: RouteTarget::Residential, priority: true },
        DomainRoute { domain: "127.0.0.1:61383".into(), match_kind: MatchKind::Ip, target: RouteTarget::Direct, priority: true },
    ];
    p.validate().unwrap();
    assert!(!p.protects("ant.dev", "", None) && p.protects("www.ant.dev", "", None));
    let ip = "203.0.113.4".parse().unwrap();
    assert_eq!(p.address_target(ip, Some(61383)), Some(&RouteTarget::Residential));
    assert_eq!(p.address_target(ip, Some(61384)), None);
    p.routes[2].target = RouteTarget::Relay;
    assert_eq!(p.validate(), Err("Local IP rules must use direct routing"));
}
