use clash_verge_ai_guard::{config::*, guard::RESIDENTIAL};
fn base() -> serde_yaml_ng::Mapping {
    parse_yaml("proxies: [{name: relay-a, type: socks5, server: a.test, port: 1080}, {name: relay-b, type: http, server: b.test, port: 1080}]\nproxy-groups: [{name: chain-front, type: select, proxies: [relay-a, relay-b]}]\nrules: ['DOMAIN,downloads.claude.ai,ordinary', 'MATCH,DIRECT']").unwrap()
}
fn node() -> serde_yaml_ng::Mapping {
    import_node("proxies: [{name: residential, type: socks5, server: exit.test, port: 1080, dialer-proxy: chain-front, sni: original.test}]",0).unwrap()
}
#[test]
fn imported_chain_survives_and_requires_observed_choice() {
    let n = node();
    assert_eq!(n["dialer-proxy"].as_str(), Some("chain-front"));
    let p = compile(base(), n.clone(), None).unwrap();
    assert!(residential_chain(p.runtime()).is_err());
    let mut b = base();
    let root = pin_front(&mut b, "chain-front", |_| Ok("relay-b".into())).unwrap();
    assert_eq!(b["proxy-groups"][0]["proxies"].as_sequence().unwrap().len(), 2);
    let p = compile(b, n, Some(&root)).unwrap();
    assert_eq!(
        residential_chain(p.runtime()).unwrap(),
        vec!["AI Residential Front 0", RESIDENTIAL]
    );
    let exit = p.runtime()["proxies"].as_sequence().unwrap().last().unwrap();
    assert_eq!(exit["sni"].as_str(), Some("original.test"));
    let rules = p.runtime()["rules"].as_sequence().unwrap();
    let protected = rules
        .iter()
        .position(|r| r.as_str() == Some("DOMAIN-SUFFIX,downloads.claude.ai,AI Residential Claude"))
        .unwrap();
    let ordinary = rules
        .iter()
        .position(|r| r.as_str() == Some("DOMAIN,downloads.claude.ai,ordinary"))
        .unwrap();
    assert!(protected < ordinary);
}
#[test]
fn absent_unknown_or_direct_front_never_becomes_chain_proof() {
    let mut n = node();
    n.remove("dialer-proxy");
    assert!(residential_chain(compile(base(), n, None).unwrap().runtime()).is_err());
    assert!(pin_front(&mut base(), "chain-front", |_| Err("unavailable")).is_err());
    assert!(pin_front(&mut base(), "chain-front", |_| Ok("DIRECT".into())).is_err());
}
#[test]
fn cycles_and_unbounded_group_routes_are_rejected() {
    for group in [
        "{name: chain-front, type: select, proxies: [chain-front]}",
        "{name: chain-front, type: select, proxies: [DIRECT]}",
        "{name: chain-front, type: fallback, proxies: [relay-a]}",
    ] {
        let mut b = base();
        b.insert(
            "proxy-groups".into(),
            serde_yaml_ng::from_str::<serde_yaml_ng::Value>(&format!("[{group}]")).unwrap(),
        );
        assert!(
            pin_front(&mut b, "chain-front", |_| Ok(if group.contains("DIRECT") {
                "DIRECT"
            } else {
                "chain-front"
            }
            .into()))
            .is_err()
        );
    }
}
#[test]
fn relay_choice_and_transport_change_change_bound_payload() {
    let mut a = base();
    pin_front(&mut a, "chain-front", |_| Ok("relay-a".into())).unwrap();
    let mut b = base();
    pin_front(&mut b, "chain-front", |_| Ok("relay-b".into())).unwrap();
    assert_ne!(
        compile(a, node(), None).unwrap().runtime(),
        compile(b, node(), None).unwrap().runtime()
    );
}

#[test]
fn selecting_residential_endpoint_as_relay_is_rejected() {
    let mut b = base();
    b["proxies"][0]["server"] = "exit.test".into();
    let root = pin_front(&mut b, "chain-front", |_| Ok("relay-a".into())).unwrap();
    assert!(compile(b, node(), Some(&root)).is_err());
}
#[test]
fn pinned_copy_preserves_all_ordinary_choices_and_does_not_track_them_live() {
    let mut b = base();
    let root = pin_front(&mut b, "chain-front", |_| Ok("relay-b".into())).unwrap();
    assert_eq!(b["proxy-groups"][0]["proxies"].as_sequence().unwrap().len(), 2);
    assert_eq!(b[FRONT_BINDING]["chain-front"].as_str(), Some("relay-b"));
    let p = compile(b, node(), Some(&root)).unwrap();
    let chain = residential_chain(p.runtime()).unwrap();
    assert!(!chain.iter().any(|n| n == "chain-front"));
}

#[test]
fn tun_tls_routing_is_local_to_the_tunnel_and_preserves_subscription_settings() {
    for sniffer in [
        None,
        Some("enable: false\nsniff: {HTTP: {ports: [8080]}}"),
        Some("enable: true\nparse-pure-ip: false\nsniff: {HTTP: {ports: [80]}, TLS: {ports: [8443]}}"),
        Some("enable: true\nsniffing: [HTTP, TLS]\nport-whitelist: [8443]"),
    ] {
        for enabled in [false, true] {
            let mut source = base();
            if let Some(settings) = sniffer {
                source.insert("sniffer".into(), parse_yaml(settings).unwrap().into());
            }
            let tun = parse_yaml(&format!("enable: {enabled}")).unwrap();
            source.insert("tun".into(), tun.clone().into());
            let plan = compile(source.clone(), node(), None).unwrap();
            let runtime = plan.runtime();
            assert_eq!(runtime.get("sniffer"), source.get("sniffer"));
            assert_eq!(runtime["tun"].get("x-ts-clash-tls-rule-target").and_then(|v| v.as_str()),
                       enabled.then_some("AI Residential Claude"));
            let restored = without_owned(runtime.clone()).unwrap();
            assert_eq!(restored["tun"].as_mapping(), Some(&tun));
            assert_eq!(restored.get("sniffer"), source.get("sniffer"));
        }
    }
}
