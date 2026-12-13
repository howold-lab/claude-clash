use clash_verge_ai_guard::{
    adapter::Connection,
    config::*,
    guard::{GROUPS, RESIDENTIAL},
};

#[test]
fn normal_ai_and_browser_diagnostics_share_the_gate_before_imported_rules() {
    let mut base = parse_yaml("proxies: [{name: relay, type: socks5, server: 127.0.0.1, port: 11001}]\nproxy-groups: [{name: Proxies, type: select, proxies: [relay]}]\nrule-providers: {dynamic: {type: file, behavior: classical, path: fixture.yaml}}\nrules: ['DOMAIN-SUFFIX,icanhazip.com,DIRECT', 'DOMAIN-SUFFIX,ping0.cc,DIRECT', 'DOMAIN,downloads.claude.ai,DIRECT', 'RULE-SET,dynamic,DIRECT', 'MATCH,DIRECT']").unwrap();
    let front = pin_front(&mut base, "Proxies", |_| Ok("relay".into())).unwrap();
    let node = import_node("proxies: [{type: socks5, server: 127.0.0.1, port: 11002}]", 0).unwrap();
    let plan = compile(base, node, Some(&front)).unwrap();
    assert_eq!(
        residential_chain(plan.runtime()).unwrap(),
        vec!["AI Residential Front 0", RESIDENTIAL]
    );
    let rs = plan.runtime()["rules"].as_sequence().unwrap();
    let provider = rs
        .iter()
        .position(|r| r.as_str() == Some("RULE-SET,dynamic,DIRECT"))
        .unwrap();
    for host in [
        "icanhazip.com",
        "ipv4.icanhazip.com",
        "ipv6.icanhazip.com",
        "claude.ai",
        "downloads.claude.ai",
        "api.anthropic.com",
        "bridge.claudeusercontent.com",
        "platform.claude.com",
        "http-intake.logs.us5.datadoghq.com",
        "claude-preview.example.com",
        "metrics.anthropic-edge.example",
        "claude.openai.com",
        "preview.claude.example.cn",
        "api.ipify.org",
        "my.ippure.com",
        "ip.net.coffee",
        "ping0.cc",
        "fuck-claude.com",
    ] {
        let (index, rule) = rs
            .iter()
            .enumerate()
            .find(|(_, r)| {
                let r = r.as_str().unwrap();
                let p: Vec<_> = r.split(',').collect();
                (p[0] == "DOMAIN" && host == p[1])
                    || (p[0] == "DOMAIN-SUFFIX" && (host == p[1] || host.ends_with(&format!(".{}", p[1]))))
                    || (p[0] == "DOMAIN-REGEX" && p[1].strip_prefix("(?i)").is_some_and(|keyword| host.to_ascii_lowercase().contains(keyword)))
            })
            .unwrap();
        assert!(index < provider);
        assert!(GROUPS.contains(&rule.as_str().unwrap().rsplit(',').next().unwrap()));
        assert!(
            Connection {
                id: "fake".into(),
                rule: String::new(),
                host: host.into(),
                sniff_host: String::new(),
                destination_ip: None, destination_port: None,
                process: String::new(),
                chains: vec![]
            }
            .protected()
        );
    }
    for name in GROUPS {
        let g = plan.runtime()["proxy-groups"]
            .as_sequence()
            .unwrap()
            .iter()
            .find(|g| g["name"].as_str() == Some(name))
            .unwrap();
        assert_eq!(
            g["proxies"].as_sequence().unwrap(),
            &vec![
                serde_yaml_ng::Value::from("REJECT"),
                serde_yaml_ng::Value::from(RESIDENTIAL)
            ]
        );
    }
    let codex = Connection { id: "codex".into(), rule: String::new(), host: "api.openai.com".into(),
        sniff_host: String::new(), destination_ip: None, destination_port: None, process: "codex".into(), chains: vec!["TS Clash Relay".into()] };
    assert!(!codex.protected());
    assert!(rs.contains(&"DOMAIN-SUFFIX,openai.com,TS Clash Relay".into()));
    assert!(
        !Connection {
            id: "fake".into(),
            rule: String::new(),
            host: "notping0.cc".into(),
            sniff_host: String::new(),
            destination_ip: None, destination_port: None,
            process: String::new(),
            chains: vec![]
        }
        .protected()
    );
    // The packet fixture consumes the actual compiler output, never a parallel rules implementation.
    if let Ok(path) = std::env::var("GUARD_SYNTHETIC_ROUTE_OUTPUT") {
        std::fs::write(path, serde_yaml_ng::to_string(plan.runtime()).unwrap()).unwrap();
    }
}

#[test]
fn lookup_hosts_are_exact_and_do_not_expand_resolver_or_probe_scope() {
    let rs = rules();
    for host in ROUTE_DIAGNOSTIC_EXACT {
        assert!(rs.contains(&format!("DOMAIN,{host},{}", GROUPS[0]).into()));
        assert!(!rs.contains(&format!("DOMAIN-SUFFIX,{host},{}", GROUPS[0]).into()));
        assert!(
            clash_verge_ai_guard::transaction::expected_rules()
                .iter()
                .any(|r| r.kind == "Domain" && r.payload == *host)
        );
    }
    for host in ["other.icanhazip.com", "icanhazip.com.evil.test", "noticanhazip.com", "http-intake.logs.us3.datadoghq.com", "other.logs.us5.datadoghq.com"] {
        assert!(
            !Connection {
                id: "test".into(),
                rule: String::new(),
                host: host.into(),
                sniff_host: String::new(),
                destination_ip: None, destination_port: None,
                process: String::new(),
                chains: vec![]
            }
            .protected()
        );
    }
}
