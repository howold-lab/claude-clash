use clash_verge_ai_guard::{
    config::{compile_with_routing, import_node, parse_yaml},
    overseas::Policy,
};
#[test]
fn export_synthetic_native_fixture_when_requested() {
    let Ok(path) = std::env::var("GUARD_SYNTHETIC_FIXTURE_PATH") else {
        return;
    };
    let base=parse_yaml("mixed-port: 0\nmode: rule\nlog-level: silent\nipv6: false\nallow-lan: false\nbind-address: 127.0.0.1\ndns: {enable: true, nameserver: ['tcp://127.0.0.1:18531'], direct-nameserver: ['tcp://127.0.0.1:18531'], default-nameserver: [119.29.29.29], proxy-server-nameserver: ['tcp://127.0.0.1:18531']}\ntun: {enable: false}\nhosts: {domestic.test: 127.0.0.1, foreign.test: 127.0.0.1}\nproxies: [{name: relay, type: socks5, server: 127.0.0.1, port: 9}]\nproxy-groups: []\nrules: ['MATCH,relay']").unwrap();
    let node = import_node("proxies: [{type: socks5, server: 127.0.0.1, port: 8}]", 0).unwrap();
    let policy = Policy {
        domestic_domains: vec!["domestic.test".into()],
        domestic_cidrs: vec!["1.0.1.0/24".into()],
        lan_cidrs: vec!["127.0.0.2/32".into()],
        exclusions: vec![],
        ..Default::default()
    };
    let plan = compile_with_routing(base, node, Some("relay"), Some(&policy)).unwrap();
    std::fs::write(path, serde_yaml_ng::to_string(plan.runtime()).unwrap()).unwrap();
}

#[test]
fn export_synthetic_dns_fixture_when_requested() {
    let Ok(input) = std::env::var("GUARD_SYNTHETIC_DNS_INPUT") else {
        return;
    };
    let output = std::env::var("GUARD_SYNTHETIC_DNS_OUTPUT").unwrap();
    let base = parse_yaml(&std::fs::read_to_string(input).unwrap()).unwrap();
    let node = base["proxies"].as_sequence().unwrap()[1].as_mapping().unwrap().clone();
    let mut policy = Policy {
        domestic_domains: vec!["domestic.test".into(), "*.douban.*".into()],
        domestic_cidrs: vec!["1.0.1.0/24".into()],
        lan_cidrs: vec!["192.168.0.0/16".into()],
        exclusions: vec!["apple.com".into()],
        ..Default::default()
    };
    if std::env::var_os("GUARD_SYNTHETIC_CUSTOM_ROUTES").is_some() {
        use clash_verge_ai_guard::overseas::{DomainRoute, RouteTarget};
        policy.relay = Some(std::env::var("GUARD_SYNTHETIC_RELAY").unwrap_or_else(|_| "relay".into()));
        policy.routes = vec![
            DomainRoute {
                domain: "github.com".into(),
                target: RouteTarget::Relay,
                ..Default::default()
            },
            DomainRoute {
                domain: "company.test".into(),
                target: RouteTarget::Relay,
                ..Default::default()
            },
            DomainRoute {
                domain: "private.company.test".into(),
                target: RouteTarget::Relay,
                ..Default::default()
            },
        ];
    }
    let plan = compile_with_routing(base, node, Some("relay"), Some(&policy)).unwrap();
    std::fs::write(output, serde_yaml_ng::to_string(plan.runtime()).unwrap()).unwrap();
}
