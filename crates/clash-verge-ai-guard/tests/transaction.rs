use clash_verge_ai_guard::{
    adapter::{Connection, Controller},
    config::{import_node, parse_yaml},
    guard::{ControlError, GROUPS, Probe, State},
    transaction::{Session, TransactionController},
    verification::{Channel, Observation, Target, VerificationController},
};
use std::collections::HashMap;
#[derive(Default)]
struct Fake {
    selections: HashMap<String, String>,
    loads: usize,
    fail_load: bool,
    fail_select: bool,
    policy_changed: bool,
    policy_unavailable: bool,
    stale: bool,
    setup_probes: usize,
    runtime_probes: usize,
    setup_failure: bool,
    runtime_failure: bool,
    identity_lost: bool,
    payload: serde_yaml_ng::Mapping,
    evidence: Option<clash_verge_ai_guard::exit_authorization::Evidence>,
    connections: Vec<Connection>,
    closed: Vec<String>,
    fail_close: bool,
}
impl Controller for Fake {
    fn select(&mut self, g: &str, n: &str) -> Result<(), ControlError> {
        if self.fail_select {
            return Err(ControlError);
        }
        self.selections.insert(g.into(), n.into());
        Ok(())
    }
    fn selected(&mut self, g: &str) -> Result<String, ControlError> {
        self.selections.get(g).cloned().ok_or(ControlError)
    }
    fn connections(&mut self) -> Result<Vec<Connection>, ControlError> {
        Ok(self.connections.clone())
    }
    fn close(&mut self, id: &str) -> Result<(), ControlError> {
        if self.fail_close {
            return Err(ControlError);
        }
        self.closed.push(id.into());
        self.connections.retain(|c| c.id != id);
        Ok(())
    }
    fn probe_node(&mut self, _: &str) -> Probe {
        self.runtime_probes += 1;
        if self.runtime_failure {
            Probe::Unknown
        } else {
            Probe::Healthy
        }
    }
    fn probe_node_for_setup(&mut self, _: &str) -> Probe {
        assert!(GROUPS.iter().all(|g| self.selections[*g] == "REJECT"));
        self.setup_probes += 1;
        if self.setup_failure { Probe::Unknown } else { Probe::Healthy }
    }
}
impl TransactionController for Fake {
    fn probe_listener_absent(&mut self, _: u16) -> bool { true }
    fn residential_evidence(&self) -> Option<&clash_verge_ai_guard::exit_authorization::Evidence> {
        self.evidence.as_ref()
    }
    fn authorization_session_id(&self, payload: &serde_yaml_ng::Mapping) -> Option<String> {
        if self.identity_lost || &self.payload != payload {
            return None;
        }
        if let Some(bindings) = payload
            .get(clash_verge_ai_guard::config::FRONT_BINDING)
            .and_then(serde_yaml_ng::Value::as_mapping)
        {
            for (group, choice) in bindings {
                if self.selections.get(group.as_str()?).map(String::as_str) != Some(choice.as_str()?) {
                    return None;
                }
            }
        }
        Some("fixture-session".into())
    }
    fn load_memory(&mut self, payload: &str) -> Result<(), ControlError> {
        self.loads += 1;
        let cfg = parse_yaml(payload).unwrap();
        self.payload = cfg.clone();
        if cfg.get("profile").is_some() {
            assert_eq!(cfg["profile"]["store-selected"].as_bool(), Some(false));
            for g in GROUPS {
                self.selections.insert(
                    g.into(),
                    if self.stale { "AI Residential Egress" } else { "REJECT" }.into(),
                );
            }
        }
        if self.fail_load { Err(ControlError) } else { Ok(()) }
    }
    fn policy_intact(&mut self) -> Result<bool, ControlError> {
        if self.policy_unavailable { return Err(ControlError); }
        Ok(!self.policy_changed)
    }
}
impl VerificationController for Fake {
    fn exchange(&mut self, _: &Channel, target: Target, _: &dyn Fn() -> bool) -> Observation {
        Observation { target: target.url(), http_status: Some(200), echo_ip: Some("203.0.113.7".into()),
            is_residential: Some(true), residential_chain: true, error: None }
    }
    fn channel_absent(&mut self, _: &Channel) -> bool { true }
}
fn stage_without_evidence(s: &mut Session<Fake>) -> Result<clash_verge_ai_guard::transaction::Status, &'static str> {
    s.stage(
        parse_yaml("proxies: [{name: relay, type: socks5, server: relay.test, port: 1080}]\nrules: ['MATCH,DIRECT']")
            .unwrap(),
        import_node(
            "proxies: [{name: test, type: socks5, server: test.invalid, port: 1080, dialer-proxy: relay}]",
            0,
        )
        .unwrap(),
        None,
    )
}

#[test]
fn unavailable_policy_requires_a_fresh_block_and_invalidates_the_old_test() {
    let mut session = Session::new(Fake::default());
    let loaded = stage_without_evidence(&mut session).unwrap();
    assert!(loaded.test_passed);
    session.kernel.0.policy_unavailable = true;
    session.tick();
    assert_eq!(session.guard.state, State::Unconfirmed);
    assert!(!session.status().configured);
    assert!(!session.status().test_passed);
    session.kernel.0.policy_unavailable = false;
    session.tick();
    assert_eq!(session.guard.state, State::Unconfirmed);
    let blocked = session.invalidate();
    assert_eq!(blocked.state, State::Blocked);
    assert!(blocked.generation > loaded.generation);
    assert!(!blocked.exit_verified);
    assert!(!blocked.test_passed);
    assert!(session.enable(loaded.generation).is_err());
}
fn stage(s: &mut Session<Fake>) -> Result<clash_verge_ai_guard::transaction::Status, &'static str> {
    let status = stage_without_evidence(s)?;
    assert!(!status.exit_verified);
    authorize_fixture(s);
    Ok(s.status())
}
fn authorize_fixture(s: &mut Session<Fake>) {
    let channel = Channel { port: 23456, user: "a".repeat(64), password: "b".repeat(64) };
    s.collect_stable(clash_verge_ai_guard::exit_authorization::Policy::Fixed("203.0.113.7".parse().unwrap()),
        &channel, &|| true, std::time::Instant::now(), false).unwrap();
}
#[test]
fn memory_apply_requires_manual_enable_and_generation() {
    let mut s = Session::new(Fake::default());
    let st = stage(&mut s).unwrap();
    assert_eq!(st.state, State::Blocked);
    assert!(st.configured);
    assert!(st.exit_verified);
    assert!(s.enable(st.generation - 1).is_err());
    assert_eq!(s.enable(st.generation).unwrap().state, State::Ready);
    s.invalidate();
    assert!(s.enable(st.generation).is_err());
    assert!(!s.status().configured);
}
#[test]
fn failed_barrier_never_loads() {
    let mut s = Session::new(Fake {
        fail_select: true,
        ..Fake::default()
    });
    assert!(stage(&mut s).is_err());
    assert_eq!(s.kernel.0.loads, 0);
    assert_eq!(s.status().state, State::Unconfirmed);
}
#[test]
fn ambiguous_apply_blocks_without_claiming_rollback() {
    let mut s = Session::new(Fake {
        fail_load: true,
        ..Fake::default()
    });
    assert!(stage(&mut s).is_err());
    assert_eq!(s.status().state, State::Unconfirmed);
    assert!(GROUPS.iter().all(|g| s.kernel.0.selections[*g] == "REJECT"));
    assert!(!s.status().configured);
}
#[test]
fn unexpected_selection_after_load_is_reblocked() {
    let mut s = Session::new(Fake {
        stale: true,
        ..Fake::default()
    });
    assert_eq!(stage(&mut s).unwrap().state, State::Blocked);
    assert!(GROUPS.iter().all(|g| s.kernel.0.selections[*g] == "REJECT"));
}
#[test]
fn policy_mutation_prevents_enable() {
    let mut s = Session::new(Fake::default());
    let st = stage(&mut s).unwrap();
    s.kernel.0.policy_changed = true;
    assert!(s.enable(st.generation).is_err());
    assert_ne!(s.status().state, State::Ready);
}
#[test]
fn restore_requires_ack_and_never_reports_protected() {
    let mut s = Session::new(Fake::default());
    stage(&mut s).unwrap();
    assert!(s.restore(false).is_err());
    assert_eq!(s.kernel.0.loads, 2);
    let st = s.restore(true).unwrap();
    assert!(st.restored);
    assert!(!st.configured);
    assert_eq!(st.state, State::Unconfirmed);
}

#[test]
fn external_selector_change_is_not_reported_as_blocked() {
    let mut s = Session::new(Fake::default());
    stage(&mut s).unwrap();
    s.kernel
        .0
        .selections
        .insert(GROUPS[0].into(), "AI Residential Egress".into());
    s.probe();
    assert_eq!(s.status().state, State::Unconfirmed);
    assert!(GROUPS.iter().all(|g| s.kernel.0.selections[*g] == "REJECT"));
}

#[test]
fn blocked_setup_budget_is_never_used_for_ready_watchdog() {
    let mut s = Session::new(Fake::default());
    stage(&mut s).unwrap();
    assert_eq!((s.kernel.0.setup_probes, s.kernel.0.runtime_probes), (1, 0));
    s.tick();
    assert_eq!((s.kernel.0.setup_probes, s.kernel.0.runtime_probes), (1, 0));
    s.enable(s.guard.generation).unwrap();
    s.tick();
    s.probe_manual();
    assert_eq!((s.kernel.0.setup_probes, s.kernel.0.runtime_probes), (1, 1));
}
#[test]
fn setup_probe_requires_confirmed_block_and_blocked_watchdog_checks_policy() {
    let mut s = Session::new(Fake::default());
    stage(&mut s).unwrap();
    s.kernel.0.fail_select = true;
    s.probe_manual();
    assert_eq!(s.guard.state, State::Unconfirmed);
    assert_eq!(s.kernel.0.setup_probes, 1);
    let mut s = Session::new(Fake::default());
    stage(&mut s).unwrap();
    s.kernel.0.policy_changed = true;
    s.tick();
    assert_eq!(s.guard.state, State::Unconfirmed);
    assert_eq!((s.kernel.0.setup_probes, s.kernel.0.runtime_probes), (1, 0));
}

#[test]
fn setup_success_without_exit_evidence_never_allows_traffic() {
    let mut s = Session::new(Fake::default());
    stage_without_evidence(&mut s).unwrap();
    assert!(s.enable(s.guard.generation).is_err());
    assert_eq!((s.kernel.0.setup_probes, s.kernel.0.runtime_probes), (1, 0));
    assert_ne!(s.guard.state, State::Ready);
    assert!(GROUPS.iter().all(|g| s.kernel.0.selections[*g] == "REJECT"));
}

#[test]
fn fresh_verified_egress_enables_without_repeating_a_network_probe() {
    let mut s = Session::new(Fake::default());
    stage(&mut s).unwrap();
    s.kernel.0.setup_failure = true;
    s.kernel.0.runtime_failure = true;
    assert_eq!(s.enable(s.guard.generation).unwrap().state, State::Ready);
    assert_eq!((s.kernel.0.setup_probes, s.kernel.0.runtime_probes), (1, 0));
    s.probe_manual();
    assert_eq!((s.kernel.0.setup_probes, s.kernel.0.runtime_probes), (1, 1));
    assert_ne!(s.guard.state, State::Ready);
    assert!(GROUPS.iter().all(|g| s.kernel.0.selections[*g] == "REJECT"));
}

#[test]
fn ready_evidence_remains_active_after_ticket_consumption() {
    let mut ready = Session::new(Fake::default());
    stage(&mut ready).unwrap();
    ready.enable(ready.guard.generation).unwrap();
    ready.tick();
    assert_eq!(ready.guard.state, State::Ready);
    assert!(ready.status().exit_verified);
}

#[test]
fn an_admission_receipt_cannot_be_consumed_twice() {
    let mut s = Session::new(Fake::default());
    stage(&mut s).unwrap();
    let generation = s.guard.generation;
    s.enable(generation).unwrap();
    s.guard.state = State::Blocked;
    for group in GROUPS { s.kernel.0.selections.insert(group.into(), "REJECT".into()); }
    assert!(s.enable(generation).is_err());
    assert!(GROUPS.iter().all(|g| s.kernel.0.selections[*g] == "REJECT"));
}

#[test]
fn managed_restart_discards_payload_and_old_generation_without_authentication() {
    let mut old = Session::new(Fake::default());
    let ticket = stage(&mut old).unwrap().generation;
    old.enable(ticket).unwrap();
    let mut replacement = Session::new(Fake::default());
    replacement.guard.generation = old.status().generation + 1;
    let status = replacement.invalidate();
    assert_eq!(status.state, State::Blocked);
    assert!(!status.configured);
    assert!(status.generation > ticket);
    assert!(replacement.enable(ticket).is_err());
    assert_eq!(replacement.kernel.0.setup_probes, 0);
    assert_eq!(replacement.kernel.0.runtime_probes, 0);
    assert!(GROUPS.iter().all(|g| replacement.kernel.0.selections[*g] == "REJECT"));
}

#[test]
fn restarted_core_barrier_failure_never_reports_blocked() {
    let mut replacement = Session::new(Fake {
        fail_select: true,
        ..Fake::default()
    });
    replacement.guard.generation = 100;
    let status = replacement.invalidate();
    assert_ne!(status.state, State::Blocked);
    assert_ne!(status.state, State::Ready);
    assert!(!status.configured);
    assert!(replacement.enable(100).is_err());
}

#[test]
fn successful_latency_without_exit_proof_never_selects_residential() {
    let mut s = Session::new(Fake::default());
    stage_without_evidence(&mut s).unwrap();
    assert!(s.status().test_passed);
    assert!(!s.status().exit_verified);
    let before = s.kernel.0.runtime_probes;
    assert!(s.enable(s.guard.generation).is_err());
    assert_eq!(s.kernel.0.runtime_probes, before);
    assert!(GROUPS.iter().all(|g| s.kernel.0.selections[*g] == "REJECT"));
}
#[test]
fn controller_fallback_evidence_alone_cannot_create_an_admission_ticket() {
    use clash_verge_ai_guard::exit_authorization::{Binding, Evidence, Policy, Route, Sample};
    let mut s = Session::new(Fake::default());
    stage_without_evidence(&mut s).unwrap();
    let binding = Binding { session: "fixture-session".into(), generation: s.guard.generation,
        configuration: s.kernel.0.payload.clone() };
    let observed = std::time::Instant::now();
    let route = Sample { binding: binding.clone(), observed, value: Route { residential_chain: true, no_fallback: true } };
    let ip = "203.0.113.7".parse().unwrap();
    s.kernel.0.evidence = Some(Evidence { policy: Policy::Fixed(ip), echo: Sample { binding, observed, value: ip },
        classification: None, claude: route, channel_safety_confirmed: true });
    assert!(s.status().exit_verified);
    assert!(s.enable(s.guard.generation).is_err());
    assert!(GROUPS.iter().all(|group| s.kernel.0.selections[*group] == "REJECT"));
}
#[test]
fn changed_ready_proof_blocks_without_network_renewal() {
    let mut s = Session::new(Fake::default());
    stage(&mut s).unwrap();
    s.enable(s.guard.generation).unwrap();
    let before = s.kernel.0.runtime_probes;
    s.kernel.0.identity_lost = true;
    s.tick();
    assert_ne!(s.guard.state, State::Ready);
    assert_eq!(s.kernel.0.runtime_probes, before);
    assert!(GROUPS.iter().all(|g| s.kernel.0.selections[*g] == "REJECT"));
}
#[test]
fn config_or_session_evidence_change_is_not_a_ready_capability() {
    let mut s = Session::new(Fake::default());
    stage(&mut s).unwrap();
    s.kernel.0.identity_lost = true;
    assert!(s.enable(s.guard.generation).is_err());
    assert!(GROUPS.iter().all(|g| s.kernel.0.selections[*g] == "REJECT"));
}

fn followed_session() -> Session<Fake> {
    let mut s = Session::new(Fake::default());
    s.kernel.0.selections.insert("Follow".into(), "relay-a".into());
    let base=parse_yaml("proxies: [{name: relay-a, type: socks5, server: a.test, port: 1}, {name: relay-b, type: socks5, server: b.test, port: 2}]\nproxy-groups: [{name: Follow, type: select, proxies: [DIRECT, relay-a, relay-b]}]\nrules: ['MATCH,DIRECT']").unwrap();
    let node = import_node("proxies: [{type: socks5, server: home.test, port: 1080}]", 0).unwrap();
    s.stage(base, node, Some("Follow")).unwrap();
    authorize_fixture(&mut s);
    s.enable(s.guard.generation).unwrap();
    s
}
#[test]
fn changing_followed_group_revokes_proof_before_changing_transport() {
    let mut s = followed_session();
    let old = s.guard.generation;
    s.select_ordinary("Follow", "relay-b").unwrap();
    assert_eq!(s.guard.state, State::Blocked);
    assert!(s.guard.generation > old);
    assert!(!s.status().exit_verified);
    assert!(s.enable(old).is_err());
    assert_eq!(s.kernel.0.selections["Follow"], "relay-b");
    assert!(GROUPS.iter().all(|g| s.kernel.0.selections[*g] == "REJECT"));
}
#[test]
fn failed_block_prevents_relay_change_and_direct_choice_never_authorizes() {
    let mut s = followed_session();
    s.kernel.0.fail_select = true;
    assert!(s.select_ordinary("Follow", "relay-b").is_err());
    assert_eq!(s.kernel.0.selections["Follow"], "relay-a");
    let mut s = followed_session();
    s.select_ordinary("Follow", "DIRECT").unwrap();
    assert!(!s.status().exit_verified);
    assert_eq!(s.guard.state, State::Blocked);
}
#[test]
fn unrelated_group_does_not_revoke_selected_relay() {
    let mut s = followed_session();
    let generation = s.guard.generation;
    s.select_ordinary("OrdinaryOther", "relay-b").unwrap();
    assert_eq!(s.guard.state, State::Ready);
    assert_eq!(s.guard.generation, generation);
}

#[test]
fn external_selector_change_revokes_evidence_without_rerouting_the_snapshot() {
    let mut s = followed_session();
    let snapshot = s.kernel.0.payload.clone();
    s.kernel.0.selections.insert("Follow".into(), "relay-b".into());
    assert!(!s.status().exit_verified);
    s.tick();
    assert_ne!(s.guard.state, State::Ready);
    assert_eq!(s.kernel.0.payload, snapshot);
    assert!(GROUPS.iter().all(|g| s.kernel.0.selections[*g] == "REJECT"));
}

#[test]
fn loaded_identity_survives_readonly_status_but_not_restart_or_external_change() {
    let mut session = Session::new(Fake::default());
    assert!(session.loaded_session_id().is_none());
    stage(&mut session).unwrap();
    let identity = session.loaded_session_id().unwrap();
    let generation = session.status().generation;
    let loads = session.kernel.0.loads;
    for _ in 0..3 {
        assert_eq!(session.loaded_session_id().as_ref(), Some(&identity));
        assert!(session.status().exit_verified);
    }
    assert_eq!(session.kernel.0.loads, loads);
    assert_eq!(session.enable(generation).unwrap().state, State::Ready);
    session.kernel.0.identity_lost = true;
    assert!(session.loaded_session_id().is_none());
    assert!(!session.status().exit_verified);
    assert!(session.enable(generation).is_err());
    let restarted = Session::new(Fake::default());
    assert!(restarted.loaded_session_id().is_none());
    assert!(!restarted.status().exit_verified);
    let mut changed = Session::new(Fake::default());
    stage(&mut changed).unwrap();
    changed.kernel.0.payload.insert("changed".into(), true.into());
    assert!(changed.loaded_session_id().is_none());
    assert!(!changed.status().exit_verified);
    assert!(changed.enable(changed.status().generation).is_err());
}

fn overseas_session() -> Session<Fake> {
    use clash_verge_ai_guard::overseas::Policy;
    let mut s = Session::new(Fake::default());
    s.kernel.0.selections.insert("Proxies".into(), "relay-a".into());
    let base = parse_yaml("proxies: [{name: relay-a, type: socks5, server: a.test, port: 1}, {name: relay-b, type: socks5, server: b.test, port: 2}]\nproxy-groups: [{name: Proxies, type: select, proxies: [relay-a, relay-b]}]\nrules: ['MATCH,Proxies']\ndns: {enable: true, nameserver: ['tcp://127.0.0.1:18531'], direct-nameserver: ['tcp://127.0.0.1:18531'], default-nameserver: [119.29.29.29]}").unwrap();
    let node = import_node("proxies: [{type: socks5, server: home.test, port: 1080}]", 0).unwrap();
    let policy = Policy {
        domestic_domains: vec!["domestic.test".into()],
        domestic_cidrs: vec!["1.0.1.0/24".into()],
        lan_cidrs: vec!["192.168.0.0/16".into()],
        exclusions: vec!["apple.com".into()],
        ..Default::default()
    };
    s.stage_with_routing(base, node, Some("Proxies"), Some(&policy))
        .unwrap();
    s
}
#[test]
fn overseas_mode_uses_existing_admission_and_shared_group_state() {
    let mut s = overseas_session();
    assert_eq!(s.status().state, State::Blocked);
    assert!(s.enable(s.guard.generation).is_err());
    // A failed admission invalidates the ticket, so a fresh explicit stage is required.
    let mut s = overseas_session();
    authorize_fixture(&mut s);
    assert_eq!(s.enable(s.guard.generation).unwrap().state, State::Ready);
    let rules = s.kernel.0.payload["rules"].as_sequence().unwrap();
    assert!(rules.contains(&"NETWORK,UDP,REJECT".into()));
    assert_eq!(rules.last().unwrap().as_str(), Some("MATCH,TS Clash Relay"));
    assert!(
        GROUPS
            .iter()
            .all(|g| s.kernel.0.selections[*g] == "AI Residential Egress")
    );
}
#[test]
fn overseas_mode_relay_change_revokes_same_proof_and_blocks_both_routes() {
    let mut s = overseas_session();
    authorize_fixture(&mut s);
    s.enable(s.guard.generation).unwrap();
    let generation = s.guard.generation;
    s.select_ordinary("Proxies", "relay-b").unwrap();
    assert_eq!(s.guard.state, State::Blocked);
    assert!(!s.status().exit_verified);
    assert!(s.enable(generation).is_err());
    assert!(GROUPS.iter().all(|g| s.kernel.0.selections[*g] == "REJECT"));
}
#[test]
fn overseas_mode_runtime_failure_does_not_fallback() {
    let mut s = overseas_session();
    authorize_fixture(&mut s);
    s.enable(s.guard.generation).unwrap();
    s.kernel.0.policy_changed = true;
    s.tick();
    assert_ne!(s.guard.state, State::Ready);
    assert!(GROUPS.iter().all(|g| s.kernel.0.selections[*g] == "REJECT"));
}
#[test]
fn overseas_non_ai_connections_are_in_the_same_cleanup_scope() {
    let c = Connection {
        id: "fixture".into(),
        rule: "Match".into(),
        host: "unrelated.test".into(),
        sniff_host: String::new(),
        destination_ip: None, destination_port: None,
        process: String::new(),
        chains: vec![GROUPS[0].into(), "AI Residential Egress".into()],
    };
    assert!(c.protected());
}

#[test]
fn barrier_closes_claude_and_residential_flows_but_preserves_ordinary_connections() {
    use clash_verge_ai_guard::{adapter::Adapter, guard::Kernel, overseas::{DomainRoute, Policy, RouteTarget}};
    let mut controller = Fake::default();
    for (id, host, process, chain) in [
        ("ordinary", "main.vscode-cdn.net", "Code Helper", "TS Clash Relay"),
        ("unknown", "", "", "TS Clash Relay"),
        ("tool-curl", "unknown-ip-check.test", "curl", "TS Clash Relay"),
        ("tool-python", "203.0.113.9", "Python", "DIRECT"),
        ("codex", "api.openai.com", "codex", "TS Clash Relay"),
        ("claude-auth", "platform.claude.com", "Chrome", "DIRECT"),
        ("claude-keyword", "CLAUDE-preview.example.com", "Chrome", "DIRECT"),
        ("anthropic-keyword", "metrics.anthropic-edge.example", "codex", "TS Clash Relay"),
        ("claude-logs", "http-intake.logs.us5.datadoghq.com", "Chrome", "TS Clash Relay"),
        ("claude-process", "unknown.test", "Claude", "DIRECT"),
        ("claude-cli", "unknown-ip-check.test", "claude", "DIRECT"),
        ("old-residential", "discord.gg", "Chrome", "AI Residential Egress"),
    ] {
        controller.connections.push(Connection { id: id.into(), rule: String::new(),
            host: host.into(), sniff_host: String::new(), destination_ip: None, destination_port: None,
            process: process.into(), chains: vec![chain.into()] });
    }
    let mut adapter = Adapter(controller, vec![Policy {
        routes: vec![DomainRoute { domain: "vscode-cdn.net".into(), target: RouteTarget::Relay, ..Default::default() }],
        ..Default::default()
    }]);
    adapter.close_protected_connections().unwrap();
    assert_eq!(adapter.0.closed, ["claude-auth", "claude-keyword", "anthropic-keyword", "claude-logs", "claude-process", "claude-cli", "old-residential"]);
    assert_eq!(adapter.0.connections.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(), ["ordinary", "unknown", "tool-curl", "tool-python", "codex"]);
    assert!(adapter.protected_connections_empty().unwrap());
}

#[test]
fn optional_google_login_barrier_drains_old_routes_without_closing_other_google_or_vpn_traffic() {
    use clash_verge_ai_guard::{adapter::Adapter, guard::Kernel, overseas::Policy};
    let mut controller = Fake::default();
    for (id, host, process, ip) in [
        ("browser-login", "accounts.google.com", "Chrome", "203.0.113.9"),
        ("codex-login", "oauth2.googleapis.com", "codex", "203.0.113.9"),
        ("application-login", "accounts.google.com", "clash-verge", "203.0.113.9"),
        ("search", "www.google.com", "Chrome", "203.0.113.9"),
        ("codex", "api.openai.com", "codex", "203.0.113.9"),
        ("vpn", "internal.example.test", "Chrome", "172.30.1.1"),
        ("vpn-login-alias", "accounts.google.com", "Chrome", "172.19.79.15"),
    ] {
        controller.connections.push(Connection { id: id.into(), rule: "Match".into(),
            host: host.into(), sniff_host: String::new(), destination_ip: Some(ip.parse().unwrap()), destination_port: None,
            process: process.into(), chains: vec!["TS Clash Relay".into()] });
    }
    let mut adapter = Adapter(controller, vec![Policy { lan_cidrs: vec!["172.16.0.0/12".into()], ..Default::default() }]);
    adapter.close_protected_connections().unwrap();
    assert!(adapter.0.closed.is_empty());
    adapter.1[0].google_login_residential = true;
    assert!(!adapter.protected_connections_empty().unwrap());
    adapter.close_protected_connections().unwrap();
    assert_eq!(adapter.0.closed, ["browser-login", "codex-login", "application-login"]);
    assert_eq!(adapter.0.connections.iter().map(|c| c.id.as_str()).collect::<Vec<_>>(), ["search", "codex", "vpn", "vpn-login-alias"]);
    assert!(adapter.protected_connections_empty().unwrap());
}

#[test]
fn loading_routing_preserves_ordinary_flows_while_draining_residential_traffic() {
    let mut f = Fake::default();
    for (id, host, ip, process) in [
        ("foreign", "foreign.test", "1.0.1.7", ""),
        ("domestic", "domestic.test", "8.8.8.8", ""),
        ("lan", "", "192.168.1.1", ""),
        ("cn-literal", "", "1.0.1.7", ""),
        ("unknown", "", "8.8.8.8", ""),
        ("github", "api.github.com", "8.8.8.8", ""),
        ("custom-direct", "company.test", "8.8.8.8", ""),
        ("custom-residential", "cdn.home.company.test", "8.8.8.8", ""),
        ("claude-direct-whitelist", "company.test", "8.8.8.8", "claude"),
        ("codex-domain", "api.openai.com", "8.8.8.8", ""),
        ("codex-process", "unknown.endpoint.test", "8.8.8.8", "Codex"),
        ("codex-conflict", "claude.ai", "8.8.8.8", "codex"),
        ("codex-sniff-conflict", "chatgpt.com", "8.8.8.8", "codex"),
        ("subscription", "subscription.test", "8.8.8.8", "clash-verge"),
        ("windows-subscription", "subscription.test", "8.8.8.8", "clash-verge.exe"),
        ("application-claude", "claude.ai", "8.8.8.8", "clash-verge"),
        ("application-echo", "api.ipify.org", "8.8.8.8", "clash-verge"),
        ("application-classification", "my.ippure.com", "8.8.8.8", "clash-verge"),
    ] {
        f.connections.push(Connection {
            id: id.into(),
            host: host.into(),
            sniff_host: if id == "codex-sniff-conflict" { "claude.ai".into() } else { String::new() },
            destination_ip: Some(ip.parse().unwrap()), destination_port: None,
            process: process.into(),
            rule: "Match".into(),
            chains: vec!["Proxies".into()],
        });
    }
    let policy = clash_verge_ai_guard::overseas::Policy {
        domestic_domains: vec!["domestic.test".into()],
        domestic_cidrs: vec!["1.0.1.0/24".into()],
        lan_cidrs: vec!["192.168.0.0/16".into()],
        exclusions: vec![],
        relay: Some("relay".into()),
        routes: vec![
            clash_verge_ai_guard::overseas::DomainRoute {
                domain: "github.com".into(),
                target: clash_verge_ai_guard::overseas::RouteTarget::Relay,
                ..Default::default()
            },
            clash_verge_ai_guard::overseas::DomainRoute {
                domain: "company.test".into(),
                target: clash_verge_ai_guard::overseas::RouteTarget::Direct,
                ..Default::default()
            },
            clash_verge_ai_guard::overseas::DomainRoute {
                domain: "home.company.test".into(),
                target: clash_verge_ai_guard::overseas::RouteTarget::Residential,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let mut s = Session::new(f);
    let base =
        parse_yaml("proxies: [{name: relay, type: socks5, server: 127.0.0.1, port: 9}]\nrules: ['MATCH,relay']\ndns: {enable: true, nameserver: ['tcp://127.0.0.1:18531'], direct-nameserver: ['tcp://127.0.0.1:18531'], default-nameserver: [119.29.29.29]}")
            .unwrap();
    let node = import_node("proxies: [{type: socks5, server: 127.0.0.1, port: 8}]", 0).unwrap();
    s.stage_with_routing(base.clone(), node.clone(), Some("relay"), Some(&policy))
        .unwrap();
    assert_eq!(s.kernel.0.closed, vec!["custom-residential", "claude-direct-whitelist", "codex-conflict", "codex-sniff-conflict", "application-claude", "application-echo", "application-classification"]);
    assert_eq!(s.kernel.0.connections.len(), 11);
    assert_eq!(s.guard.state, State::Blocked);
    assert!(!s.kernel.0.selections.contains_key(clash_verge_ai_guard::overseas::RELAY_GROUP));
    assert!(s.kernel.0.payload["rules"].as_sequence().unwrap()
        .contains(&"PROCESS-NAME,Claude,AI Residential Claude".into()));
    s.kernel.0.connections.push(Connection {
        id: "new-claude".into(),
        host: "claude.ai".into(),
        sniff_host: String::new(),
        destination_ip: None, destination_port: None,
        process: String::new(),
        rule: String::new(),
        chains: vec!["Proxies".into()],
    });
    s.kernel.0.fail_close = true;
    let loads = s.kernel.0.loads;
    assert!(s.stage_with_routing(base, node, Some("relay"), Some(&policy)).is_err());
    assert_eq!(s.kernel.0.loads, loads);
    assert_eq!(s.kernel.1.len(), 1);
    assert_eq!(s.guard.state, State::Unconfirmed);
}
