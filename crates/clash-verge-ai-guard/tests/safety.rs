use clash_verge_ai_guard::{
    config::{self, compile, import_node, parse_yaml, validate_against, validate_final},
    guard::{GROUPS, Guard, Kernel, Probe, RESIDENTIAL, State},
    simulation::{self, FakeKernel, Fault},
};

const NODE: &str = "proxies:\n - {name: test, type: socks5, server: residential.invalid, port: 1080, username: test-user, password: test-only-secret}";
const BASE: &str = "proxies:\n - {name: front, type: socks5, server: front.invalid, port: 1080}\nproxy-groups:\n - {name: Normal, type: select, proxies: [front, DIRECT]}\nrules: ['MATCH,DIRECT']\n";
fn plan() -> config::Plan {
    compile(parse_yaml(BASE).unwrap(), import_node(NODE, 0).unwrap(), Some("front")).unwrap()
}
fn ready() -> (Guard, FakeKernel) {
    let mut g = Guard::default();
    let mut k = FakeKernel::default();
    g.barrier(&mut k, false);
    let t = g.begin_test().unwrap();
    g.finish_test(&mut k, t, Probe::Healthy);
    assert!(g.enable(&mut k, g.generation, true));
    (g, k)
}

#[test]
fn defaults_are_unconfirmed_until_kernel_confirms() {
    let mut g = Guard::default();
    let mut k = FakeKernel::default();
    assert_eq!(g.state, State::Unconfirmed);
    assert!(g.begin_test().is_none());
    g.barrier(&mut k, false);
    assert_eq!(g.state, State::Blocked);
    assert_eq!(
        &k.trace[..4],
        [
            format!("select {} -> REJECT", GROUPS[0]),
            format!("read {}", GROUPS[0]),
            "close protected connections".into(),
            "verify protected connections empty".into()
        ]
    );
}
#[test]
fn transport_and_auth_failures_trip_before_connection_close() {
    for probe in [
        Probe::ResidentialFailure,
        Probe::FrontFailure,
        Probe::AuthenticationFailure,
        Probe::Unknown,
    ] {
        let (mut g, mut k) = ready();
        k.trace.clear();
        k.connections = 3;
        let t = g.begin_test().unwrap();
        g.finish_test(&mut k, t, probe);
        assert_eq!(g.state, State::Tripped);
        assert_eq!(k.connections, 0);
        assert!(k.trace[0].ends_with("REJECT"));
        assert_eq!(k.trace[2], "close protected connections");
    }
}
#[test]
fn service_errors_are_not_link_failure() {
    for status in [429, 500, 503] {
        let (mut g, mut k) = ready();
        let t = g.begin_test().unwrap();
        g.finish_test(&mut k, t, Probe::ServiceError(status));
        assert_eq!(g.state, State::Ready);
        assert_eq!(g.last_probe, Some(Probe::ServiceError(status)));
    }
}
#[test]
fn control_failures_cannot_claim_blocked() {
    for fault in [
        Fault::Api,
        Fault::Select,
        Fault::ReadBack,
        Fault::Close,
        Fault::ConnectionsRemain,
    ] {
        let (mut g, mut k) = ready();
        k.connections = 2;
        k.fault = fault;
        g.barrier(&mut k, true);
        assert_eq!(g.state, State::Unconfirmed, "{fault:?}");
        assert!(!g.enable(&mut k, g.generation, true));
    }
}
#[test]
fn reload_sleep_and_old_probe_cannot_reopen() {
    let (mut g, mut k) = ready();
    let old = g.begin_test().unwrap();
    g.barrier(&mut k, false);
    g.finish_test(&mut k, old, Probe::Healthy);
    assert_eq!(g.state, State::Blocked);
    assert!(!g.enable(&mut k, g.generation, true));
    assert!(k.selections.iter().all(|n| n == "REJECT"));
}
#[test]
fn probes_never_enable_and_require_manual_confirmation() {
    let mut g = Guard::default();
    let mut k = FakeKernel::default();
    g.barrier(&mut k, false);
    let t = g.begin_test().unwrap();
    assert!(g.begin_test().is_none());
    g.finish_test(&mut k, t, Probe::Healthy);
    assert_eq!(g.state, State::Blocked);
    assert!(!g.enable(&mut k, g.generation, false));
    assert!(g.enable(&mut k, g.generation, true));
    g.finish_test(&mut k, t, Probe::ResidentialFailure);
    assert_eq!(g.state, State::Ready);
}
#[test]
fn failed_enable_rolls_back_and_invalidates_permission() {
    let mut g = Guard::default();
    let mut k = FakeKernel::default();
    g.barrier(&mut k, false);
    let t = g.begin_test().unwrap();
    g.finish_test(&mut k, t, Probe::Healthy);
    k.fault = Fault::Select;
    assert!(!g.enable(&mut k, g.generation, true));
    assert_eq!(g.state, State::Unconfirmed);
    k.fault = Fault::None;
    assert!(!g.enable(&mut k, g.generation, true));
}
#[test]
fn concurrent_commands_are_serialized_without_reusing_probe() {
    let pair = std::sync::Arc::new(std::sync::Mutex::new(ready()));
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let pair = pair.clone();
            std::thread::spawn(move || {
                let mut pair = pair.lock().unwrap();
                let (g, k) = &mut *pair;
                g.barrier(k, false);
                assert!(!g.enable(k, g.generation, true));
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
    assert_eq!(pair.lock().unwrap().0.state, State::Blocked);
}
#[test]
fn compile_preserves_original_and_orders_udp_reject_first() {
    let plan = plan();
    let cfg = plan.runtime();
    let rules = cfg["rules"].as_sequence().unwrap();
    assert!(
        rules[0]
            .as_str()
            .unwrap()
            .starts_with("AND,((DOMAIN-SUFFIX,claude.ai),(NETWORK,UDP)),REJECT")
    );
    assert!(
        rules
            .iter()
            .any(|r| r.as_str().unwrap_or_default().contains("downloads.claude.ai"))
    );
    assert_eq!(cfg["proxies"][0], parse_yaml(BASE).unwrap()["proxies"][0]);
    assert_eq!(cfg["proxies"][1]["dialer-proxy"].as_str(), Some("front"));
    assert_eq!(cfg["proxy-groups"][1]["proxies"][0].as_str(), Some("REJECT"));
    assert_eq!(plan.restore(true).unwrap(), parse_yaml(BASE).unwrap());
    assert!(self::plan().restore(false).is_err());
}
#[test]
fn process_lookup_is_rule_driven_and_cannot_be_overridden() {
    for mode in [None, Some("off"), Some("always")] {
        let mut base = parse_yaml(BASE).unwrap();
        if let Some(mode) = mode {
            base.insert("find-process-mode".into(), mode.into());
        }
        let plan = compile(base, import_node(NODE, 0).unwrap(), Some("front")).unwrap();
        assert_eq!(plan.runtime()["find-process-mode"].as_str(), Some("strict"));
        let mut changed = plan.runtime().clone();
        if let Some(mode) = mode {
            changed.insert("find-process-mode".into(), mode.into());
        } else {
            changed.remove("find-process-mode");
        }
        assert!(validate_final(&changed).is_err());
    }
}
#[test]
fn direct_residential_is_never_direct_target() {
    let plan = compile(parse_yaml(BASE).unwrap(), import_node(NODE, 0).unwrap(), None).unwrap();
    assert!(plan.runtime()["proxies"][1].get("dialer-proxy").is_none());
    for group in plan.runtime()["proxy-groups"].as_sequence().unwrap().iter()
        .filter(|group| group["name"].as_str().is_some_and(|name| GROUPS.contains(&name))) {
        assert_eq!(
            group["proxies"].as_sequence().unwrap(),
            &vec![
                serde_yaml_ng::Value::from("REJECT"),
                serde_yaml_ng::Value::from(RESIDENTIAL)
            ]
        );
    }
}
#[test]
fn recursive_missing_and_dynamic_fronts_are_rejected() {
    let mut group_base = parse_yaml(BASE).unwrap();
    assert!(config::pin_front(&mut group_base, "Normal", |_| Ok("DIRECT".into())).is_err());
    assert!(config::pin_front(&mut group_base, "Normal", |_| Ok("front".into())).is_ok());
    for front in ["missing", RESIDENTIAL, GROUPS[0], "DIRECT"] {
        assert!(compile(parse_yaml(BASE).unwrap(), import_node(NODE, 0).unwrap(), Some(front)).is_err());
    }
    let base =
        parse_yaml("proxies: [{name: a, type: socks5, dialer-proxy: b}, {name: b, type: socks5, dialer-proxy: a}]")
            .unwrap();
    assert!(compile(base, import_node(NODE, 0).unwrap(), Some("a")).is_err());
}
#[test]
fn scripts_and_provider_overrides_cannot_change_final_plan() {
    let plan = plan();
    let mut cfg = plan.runtime().clone();
    cfg.insert("rules".into(), vec![serde_yaml_ng::Value::from("MATCH,DIRECT")].into());
    assert!(validate_final(&cfg).is_err());
    let mut cfg = plan.runtime().clone();
    cfg.get_mut("proxies").unwrap().as_sequence_mut().unwrap()[1]
        .as_mapping_mut()
        .unwrap()
        .insert("server".into(), "attacker.invalid".into());
    assert!(validate_against(&plan, &cfg).is_err());
    let mut cfg = plan.runtime().clone();
    cfg.get_mut("profile")
        .unwrap()
        .as_mapping_mut()
        .unwrap()
        .insert("store-selected".into(), true.into());
    assert!(validate_final(&cfg).is_err());
}
#[test]
fn every_group_override_is_rejected() {
    for field in ["use", "include-all", "fallback", "url"] {
        let plan = plan();
        let mut cfg = plan.runtime().clone();
        cfg.get_mut("proxy-groups").unwrap().as_sequence_mut().unwrap()[1]
            .as_mapping_mut()
            .unwrap()
            .insert(field.into(), "unsafe".into());
        assert!(validate_final(&cfg).is_err());
    }
}
#[test]
fn import_is_data_only_and_errors_and_preview_do_not_echo_secrets() {
    let input = format!("{NODE}\nscript: {{code: 'throw new Error(\"test-only-secret\")'}}");
    assert!(import_node(&input, 0).is_ok());
    let p = plan().preview().unwrap();
    for secret in ["test-only-secret", "test-user", "front.invalid", "residential.invalid"] {
        assert!(!p.contains(secret));
    }
    let err = import_node("password: test-only-secret: [", 0).unwrap_err();
    assert!(!err.contains("test-only-secret"));
    for bad in [
        NODE.replace("1080", "70000"),
        NODE.replace("socks5", "direct"),
        NODE.replace("1080", "1080, skip-cert-verify: true"),
    ] {
        assert!(import_node(&bad, 0).is_err());
    }
}
#[test]
fn end_to_end_fault_matrix_is_offline_and_never_verifies_exit_ip() {
    for (fault, expected) in [
        (Fault::None, State::Ready),
        (Fault::Residential, State::Tripped),
        (Fault::Front, State::Tripped),
        (Fault::Authentication, State::Tripped),
        (Fault::Service429, State::Ready),
        (Fault::Service503, State::Ready),
        (Fault::Api, State::Unconfirmed),
        (Fault::Select, State::Unconfirmed),
        (Fault::ReadBack, State::Unconfirmed),
        (Fault::Close, State::Unconfirmed),
        (Fault::ConnectionsRemain, State::Unconfirmed),
        (Fault::Reload, State::Blocked),
        (Fault::SleepResume, State::Blocked),
    ] {
        let report = simulation::run(BASE, NODE, 0, Some("front"), fault).unwrap();
        assert_eq!(report.claude, expected, "{fault:?}");
        assert_eq!(report.codex_route, "ordinary_relay");
        assert!(!report.live_protection);
        assert!(report.exit_ip.starts_with("Unverified"));
    }
}
#[test]
fn old_selection_is_cleared_at_barrier() {
    let mut k = FakeKernel::default();
    k.select(GROUPS[0], RESIDENTIAL).unwrap();
    let mut g = Guard::default();
    g.barrier(&mut k, false);
    for group in GROUPS {
        assert_eq!(k.selected(group).unwrap(), "REJECT");
    }
}

#[test]
fn legacy_monitor_cannot_enable_from_latency_or_poll_external_network() {
    use clash_verge_ai_guard::guard::ControlError;
    use clash_verge_ai_guard::monitor::{Action, Monitor, MonitoredKernel};
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    struct BackgroundFake(FakeKernel, Arc<AtomicBool>);
    impl Kernel for BackgroundFake {
        fn select(&mut self, g: &str, n: &str) -> Result<(), ControlError> {
            self.0.select(g, n)
        }
        fn selected(&mut self, g: &str) -> Result<String, ControlError> {
            self.0.selected(g)
        }
        fn close_protected_connections(&mut self) -> Result<(), ControlError> {
            self.0.close_protected_connections()
        }
        fn protected_connections_empty(&mut self) -> Result<bool, ControlError> {
            self.0.protected_connections_empty()
        }
    }
    impl MonitoredKernel for BackgroundFake {
        fn probe_residential(&mut self) -> Probe {
            if self.1.load(Ordering::SeqCst) {
                Probe::ResidentialFailure
            } else {
                Probe::Healthy
            }
        }
    }
    let failed = Arc::new(AtomicBool::new(false));
    let monitor = Monitor::start(
        BackgroundFake(FakeKernel::default(), failed.clone()),
        std::time::Duration::from_millis(10),
    )
    .unwrap();
    assert_eq!(monitor.request(Action::Test).unwrap().state, State::Blocked);
    assert_eq!(
        monitor
            .request(Action::Enable(monitor.request(Action::Status).unwrap().generation))
            .unwrap()
            .state,
        State::Tripped
    );
    failed.store(true, Ordering::SeqCst);
    let until = std::time::Instant::now() + std::time::Duration::from_millis(60);
    while std::time::Instant::now() < until {
        let _ = monitor.request(Action::Status).unwrap();
    }
    assert_eq!(monitor.request(Action::Status).unwrap().state, State::Tripped);
    failed.store(false, Ordering::SeqCst);
    assert_eq!(monitor.request(Action::Test).unwrap().state, State::Blocked);
    assert_eq!(monitor.request(Action::Status).unwrap().state, State::Blocked);
}

#[test]
fn adapter_closes_only_audited_scope_including_pre_rule_connections() {
    use clash_verge_ai_guard::{
        adapter::{Adapter, Connection, Controller},
        guard::ControlError,
    };
    struct Api {
        connections: Vec<Connection>,
        deleted: Vec<String>,
    }
    impl Controller for Api {
        fn select(&mut self, _: &str, _: &str) -> Result<(), ControlError> {
            Ok(())
        }
        fn selected(&mut self, _: &str) -> Result<String, ControlError> {
            Ok("REJECT".into())
        }
        fn connections(&mut self) -> Result<Vec<Connection>, ControlError> {
            Ok(self
                .connections
                .iter()
                .map(|c| Connection {
                    rule: "DomainSuffix".into(),
                    id: c.id.clone(),
                    host: c.host.clone(),
                    sniff_host: c.sniff_host.clone(),
                    destination_ip: None, destination_port: None,
                    process: c.process.clone(),
                    chains: c.chains.clone(),
                })
                .collect())
        }
        fn close(&mut self, id: &str) -> Result<(), ControlError> {
            self.deleted.push(id.into());
            self.connections.retain(|c| c.id != id);
            Ok(())
        }
        fn probe_node(&mut self, node: &str) -> Probe {
            assert_eq!(node, RESIDENTIAL);
            Probe::Healthy
        }
    }
    let make = |id: &str, host: &str, process: &str| Connection {
        rule: "DomainSuffix".into(),
        id: id.into(),
        host: host.into(),
        sniff_host: String::new(),
        destination_ip: None, destination_port: None,
        process: process.into(),
        chains: vec![],
    };
    let mut adapter = Adapter(
        Api {
            connections: vec![
                make("ai", "DOWNLOADS.CLAUDE.AI.", "Chrome"),
                make("desktop", "unknown.invalid", "Claude"),
                make("browser", "example.org", "Chrome"),
                make("suffix", "notclaude.ai", "Chrome"),
            ],
            deleted: vec![],
        },
        Vec::new(),
    );
    adapter.close_protected_connections().unwrap();
    assert_eq!(adapter.0.deleted, vec!["ai", "desktop", "suffix"]);
    assert!(adapter.protected_connections_empty().unwrap());
    use clash_verge_ai_guard::monitor::MonitoredKernel;
    assert_eq!(adapter.probe_residential(), Probe::Healthy);
}

#[test]
fn queued_manual_approval_from_an_old_generation_cannot_enable() {
    let (mut g, mut k) = ready();
    let old = g.generation;
    g.barrier(&mut k, false);
    let t = g.begin_test().unwrap();
    g.finish_test(&mut k, t, Probe::Healthy);
    assert!(!g.enable(&mut k, old, true));
    assert_eq!(g.state, State::Blocked);
}

#[test]
fn ambiguous_fronts_and_invalid_tls_fields_fail_before_application() {
    let base = BASE.replace("name: Normal", "name: front");
    assert!(compile(parse_yaml(&base).unwrap(), import_node(NODE, 0).unwrap(), Some("front")).is_err());
    assert!(import_node(&NODE.replace("port: 1080", "port: 1080, tls: invalid"), 0).is_err());
}
