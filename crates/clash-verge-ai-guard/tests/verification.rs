use clash_verge_ai_guard::{
    adapter::{Connection, Controller},
    config::{import_node, parse_yaml},
    guard::{ControlError, GROUPS, Probe, State},
    transaction::{Session, TransactionController},
    verification::{Channel, INBOUND, Observation, Target, VerificationController},
};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
#[derive(Default)]
struct Fake {
    selections: HashMap<String, String>,
    payloads: Vec<serde_yaml_ng::Mapping>,
    fail_load: usize,
    residual: bool,
    requests: usize,
    cancelled: Arc<AtomicBool>,
    cancel_on_exchange: bool,
    wrong_ip: bool,
    not_residential: bool,
    missing_receipt: bool,
    change_chain_during_request: bool,
    fail_segment: bool,
    allow_ready_exchange: bool,
    active_connection: bool,
    closes: usize,
    exchange_delay: std::time::Duration,
    fail_connections_after_load: Option<usize>,
}
impl Controller for Fake {
    fn select(&mut self, g: &str, n: &str) -> Result<(), ControlError> {
        assert!(matches!(n, "REJECT" | "AI Residential Egress"));
        self.selections.insert(g.into(), n.into());
        Ok(())
    }
    fn selected(&mut self, g: &str) -> Result<String, ControlError> {
        self.selections.get(g).cloned().ok_or(ControlError)
    }
    fn connections(&mut self) -> Result<Vec<Connection>, ControlError> {
        if self.fail_connections_after_load == Some(self.payloads.len()) {
            self.fail_connections_after_load = None;
            return Err(ControlError);
        }
        Ok(if self.active_connection {
            vec![Connection {
                id: "existing-ai".into(),
                rule: "".into(),
                host: "claude.ai".into(),
                sniff_host: "".into(),
                destination_ip: None, destination_port: None,
                process: "".into(),
                chains: vec!["AI Residential Egress".into()],
            }]
        } else {
            vec![]
        })
    }
    fn close(&mut self, _: &str) -> Result<(), ControlError> {
        self.closes += 1;
        self.active_connection = false;
        Ok(())
    }
    fn probe_node(&mut self, _: &str) -> Probe {
        Probe::Healthy
    }
}
impl TransactionController for Fake {
    fn probe_listener_absent(&mut self, _port: u16) -> bool {
        !self.residual
            && self.payloads.last().is_some_and(|p| {
                !p.get("listeners")
                    .and_then(serde_yaml_ng::Value::as_sequence)
                    .is_some_and(|v| {
                        v.iter()
                            .any(|v| v.get("name").and_then(serde_yaml_ng::Value::as_str) == Some(INBOUND))
                    })
            })
    }
    fn authorization_session_id(&self, payload: &serde_yaml_ng::Mapping) -> Option<String> {
        if self.missing_receipt || self.payloads.last() != Some(payload) || self.fail_load == self.payloads.len() {
            return None;
        }
        Some(format!("fixture:load:{}", self.payloads.len()))
    }
    fn load_memory(&mut self, yaml: &str) -> Result<(), ControlError> {
        self.payloads.push(parse_yaml(yaml).unwrap());
        for g in GROUPS {
            self.selections.insert(g.into(), "REJECT".into());
        }
        if self.fail_load == self.payloads.len() {
            Err(ControlError)
        } else {
            Ok(())
        }
    }
    fn policy_intact(&mut self) -> Result<bool, ControlError> {
        Ok(true)
    }
}
impl VerificationController for Fake {
    fn exchange(&mut self, _: &Channel, t: Target, _: &dyn Fn() -> bool) -> Observation {
        assert!(t != Target::Chatgpt);
        assert!(
            GROUPS.iter().all(|g| self.selections[*g] == "REJECT")
                || (self.allow_ready_exchange && GROUPS.iter().all(|g| self.selections[*g] == "AI Residential Egress"))
        );
        std::thread::sleep(self.exchange_delay);
        self.requests += 1;
        if self.change_chain_during_request {
            self.missing_receipt = true;
        }
        if self.cancel_on_exchange {
            self.cancelled.store(true, Ordering::SeqCst);
        }
        Observation {
            target: t.url(),
            http_status: Some(if matches!(t, Target::Echo | Target::IpPure) {
                200
            } else {
                429
            }),
            is_residential: (t == Target::IpPure).then_some(!self.not_residential),
            echo_ip: if matches!(t, Target::Echo | Target::IpPure) {
                Some(
                    if t == Target::IpPure && self.wrong_ip {
                        "203.0.113.9"
                    } else {
                        "203.0.113.8"
                    }
                    .into(),
                )
            } else {
                None
            },
            residential_chain: !self.fail_segment,
            error: self.fail_segment.then_some("chain_transport_failed"),
        }
    }
    fn channel_absent(&mut self, _: &Channel) -> bool {
        !self.residual
    }
}
fn channel() -> Channel {
    Channel {
        port: 19001,
        user: "a".repeat(64),
        password: "b".repeat(64),
    }
}
fn setup() -> Session<Fake> {
    let mut s = Session::new(Fake::default());
    s.stage(parse_yaml("mixed-port: 7890\nproxies: [{name: relay, type: socks5, server: relay.test, port: 1080}]\nrules: ['MATCH,DIRECT']\nlisteners: [{name: existing, type: http, port: 12345}]\nsub-rules: {existing: ['MATCH,REJECT']}").unwrap(),import_node("proxies: [{name: fake, type: socks5, server: test.invalid, port: 1080, username: fixture, password: fictional, dialer-proxy: relay}]",0).unwrap(),None).unwrap();
    s
}
#[test]
fn restores_exact_memory_payload_without_enabling_or_inferring_claude_ip() {
    let mut s = setup();
    let original = s.kernel.0.payloads[0].clone();
    let r = s.verify_exit(s.guard.generation, &channel(), &|| true).unwrap();
    assert_eq!(s.kernel.0.payloads[2], original);
    assert_eq!(r.claude.http_status, Some(429));
    assert_eq!(r.chatgpt.target, "https://chatgpt.com/");
    assert_eq!(r.chatgpt.error, Some("not_requested"));
    assert_eq!(s.kernel.0.requests, 2);
    assert!(r.configuration_unchanged);
    assert!(r.session_id.is_none());
    assert!(r.claude_seen_ip.is_none());
    assert_eq!(s.guard.state, State::Blocked);
    assert!(!s.guard.can_enable());
    assert_eq!(r.generation, s.guard.generation);
    let p = &s.kernel.0.payloads[1];
    assert_eq!(p["mixed-port"].as_u64(), Some(7890));
    assert_eq!(p["listeners"].as_sequence().unwrap().len(), 2);
    assert_eq!(p["listeners"][1]["listen"].as_str(), Some("127.0.0.1"));
    assert_eq!(p["listeners"][1]["type"].as_str(), Some("http"));
    assert!(p["listeners"][1].get("udp").is_none());
    let rules = p["sub-rules"]["ai-residential-verification"].as_sequence().unwrap();
    assert_eq!(rules.last().unwrap().as_str(), Some("MATCH,REJECT"));
    assert!(rules.iter().all(|r| !r.as_str().unwrap().contains("DIRECT")));
    assert!(rules.iter().all(|r| !r.as_str().unwrap().contains("TS Clash Relay")));
    for target in [Target::Echo, Target::Claude, Target::IpPure] {
        assert!(rules.iter().any(|rule| rule.as_str().unwrap().contains(&format!("DOMAIN,{}", target.host()))
            && rule.as_str().unwrap().ends_with(",AI Residential Egress")));
    }
}
#[test]
fn uncertain_install_still_restores_without_requests() {
    let mut s = setup();
    s.kernel.0.fail_load = 2;
    assert!(s.verify_exit(s.guard.generation, &channel(), &|| true).is_err());
    assert_eq!(s.kernel.0.payloads.len(), 3);
    assert_eq!(s.kernel.0.requests, 0);
    assert_eq!(s.guard.state, State::Blocked);
}
#[test]
fn failed_restore_or_residual_listener_is_unconfirmed() {
    for residual in [false, true] {
        let mut s = setup();
        s.kernel.0.residual = residual;
        s.kernel.0.fail_load = if residual { 0 } else { 3 };
        assert!(s.verify_exit(s.guard.generation, &channel(), &|| true).is_err());
        assert_eq!(s.guard.state, State::Unconfirmed);
        assert!(!s.status().configured);
    }
}
#[test]
fn cancelled_request_cleans_up_and_discards_results() {
    let mut s = setup();
    s.kernel.0.cancel_on_exchange = true;
    let cancel = s.kernel.0.cancelled.clone();
    assert!(
        s.verify_exit(s.guard.generation, &channel(), &|| !cancel.load(Ordering::SeqCst))
            .is_err()
    );
    assert_eq!(s.kernel.0.payloads.len(), 3);
    assert_eq!(s.kernel.0.requests, 1);
    assert_eq!(s.guard.state, State::Blocked);
}
#[test]
fn stale_generation_and_invalid_capability_never_reload() {
    let mut s = setup();
    assert!(s.verify_exit(s.guard.generation - 1, &channel(), &|| true).is_err());
    let mut c = channel();
    c.password = "' injected".into();
    assert!(s.verify_exit(s.guard.generation, &c, &|| true).is_err());
    assert_eq!(s.kernel.0.payloads.len(), 1);
}
#[test]
fn owned_name_collision_is_rejected() {
    let s = setup();
    let mut base = s.kernel.0.payloads[0].clone();
    base["listeners"]
        .as_sequence_mut()
        .unwrap()
        .push(parse_yaml(&format!("name: {INBOUND}")).unwrap().into());
    assert!(channel().overlay(&base).is_err());
}

#[test]
fn dynamic_collector_admits_only_matching_classification_after_cleanup() {
    use clash_verge_ai_guard::exit_authorization::Policy;
    let mut s = setup();
    let started = std::time::Instant::now();
    let report = s
        .verify_exit_with_classification(s.guard.generation, &channel(), &|| true, true)
        .unwrap();
    assert_eq!(s.kernel.0.requests, 3);
    assert_eq!(s.guard.state, State::Blocked);
    s.admit_exit_report(Policy::IpPureResidential, &report, started, false)
        .unwrap();
    assert!(s.status().exit_verified);
    assert_eq!(s.guard.state, State::Blocked);
    s.enable(s.guard.generation).unwrap();
    assert_eq!(s.guard.state, State::Ready);
    assert!(s.renewal_due().is_none());
}
#[test]
fn fabricated_or_replayed_reports_cannot_mint_an_admission_ticket() {
    use clash_verge_ai_guard::exit_authorization::Policy;
    let mut s = setup();
    let report = s.verify_exit(s.guard.generation, &channel(), &|| true).unwrap();
    let mut changed = report.clone();
    changed.echo.echo_ip = Some("203.0.113.9".into());
    assert!(s.admit_exit_report(Policy::Fixed("203.0.113.9".parse().unwrap()), &changed, std::time::Instant::now(), false).is_err());
    assert!(s.admit_exit_report(Policy::Fixed("203.0.113.8".parse().unwrap()), &report, std::time::Instant::now(), false).is_err());
    assert!(s.enable(s.guard.generation).is_err());
    assert!(GROUPS.iter().all(|group| s.kernel.0.selections[*group] == "REJECT"));
}
#[test]
fn mismatched_nonresidential_or_missing_receipt_cannot_authorize() {
    use clash_verge_ai_guard::exit_authorization::Policy;
    for failure in 0..3 {
        let mut s = setup();
        s.kernel.0.wrong_ip = failure == 0;
        s.kernel.0.not_residential = failure == 1;
        s.kernel.0.missing_receipt = failure == 2;
        let report = s
            .verify_exit_with_classification(s.guard.generation, &channel(), &|| true, true)
            .unwrap();
        assert!(
            s.admit_exit_report(Policy::IpPureResidential, &report, std::time::Instant::now(), false)
                .is_err()
        );
        assert!(!s.status().exit_verified);
        assert!(GROUPS.iter().all(|g| s.kernel.0.selections[*g] == "REJECT"));
    }
}
#[test]
fn fixed_policy_skips_classification_and_receipt_replacement_revokes_ready() {
    use clash_verge_ai_guard::exit_authorization::Policy;
    let mut s = setup();
    let report = s.verify_exit(s.guard.generation, &channel(), &|| true).unwrap();
    assert_eq!(s.kernel.0.requests, 2);
    s.admit_exit_report(
        Policy::Fixed("203.0.113.8".parse().unwrap()),
        &report,
        std::time::Instant::now(),
        false,
    )
    .unwrap();
    s.enable(s.guard.generation).unwrap();
    let payload = s.kernel.0.payloads.last().unwrap().clone();
    s.kernel.0.payloads.push(payload);
    s.tick();
    assert_ne!(s.guard.state, State::Ready);
    assert!(!s.status().exit_verified);
}
#[test]
fn renewal_is_opt_in_due_at_five_minutes_and_failure_cannot_reschedule() {
    use clash_verge_ai_guard::exit_authorization::Policy;
    let mut s = setup();
    let report = s.verify_exit(s.guard.generation, &channel(), &|| true).unwrap();
    let start = std::time::Instant::now() - std::time::Duration::from_secs(301);
    s.admit_exit_report(Policy::Fixed("203.0.113.8".parse().unwrap()), &report, start, true)
        .unwrap();
    s.enable(s.guard.generation).unwrap();
    assert!(s.renewal_due().is_some());
    s.pause_for_renewal();
    assert!(!s.status().exit_verified);
    assert!(s.renewal_due().is_none());
    assert!(GROUPS.iter().all(|g| s.kernel.0.selections[*g] == "REJECT"));
    assert!(
        s.admit_exit_report(Policy::Fixed("203.0.113.8".parse().unwrap()), &report, start, true)
            .is_err()
    );
}

#[test]
fn changed_chain_during_probe_stops_further_transmission_and_denies_admission() {
    use clash_verge_ai_guard::exit_authorization::Policy;
    let mut s = setup();
    s.kernel.0.change_chain_during_request = true;
    let started = std::time::Instant::now();
    let r = s
        .verify_exit_with_classification(s.guard.generation, &channel(), &|| true, true)
        .unwrap();
    assert_eq!(s.kernel.0.requests, 1);
    assert!(
        s.admit_exit_report(Policy::IpPureResidential, &r, started, false)
            .is_err()
    );
    assert_eq!(s.guard.state, State::Blocked);
}
#[test]
fn any_failed_chain_segment_cannot_authorize_or_fall_back() {
    use clash_verge_ai_guard::exit_authorization::Policy;
    let mut s = setup();
    s.kernel.0.fail_segment = true;
    let started = std::time::Instant::now();
    let r = s
        .verify_exit_with_classification(s.guard.generation, &channel(), &|| true, true)
        .unwrap();
    assert!(
        s.admit_exit_report(Policy::IpPureResidential, &r, started, false)
            .is_err()
    );
    assert!(GROUPS.iter().all(|g| s.kernel.0.selections[*g] == "REJECT"));
}

fn stable_ready(start: std::time::Instant, renew: bool) -> Session<Fake> {
    use clash_verge_ai_guard::exit_authorization::Policy;
    let mut s = setup();
    s.kernel.0.allow_ready_exchange = true;
    let report = s
        .collect_stable(Policy::IpPureResidential, &channel(), &|| true, start, renew)
        .unwrap();
    assert!(report.channel_retained && !report.cleanup_confirmed);
    assert_eq!(report.route_basis, "controlled_configuration");
    assert_eq!(report.claude.http_status, None);
    s.enable(s.guard.generation).unwrap();
    s.kernel.0.active_connection = true;
    s
}
#[test]
fn stable_renewal_neither_reloads_nor_closes_existing_connections() {
    use clash_verge_ai_guard::exit_authorization::Policy;
    let mut s = stable_ready(std::time::Instant::now(), true);
    let loads = s.kernel.0.payloads.len();
    let closes = s.kernel.0.closes;
    let generation = s.guard.generation;
    s.collect_stable(
        Policy::IpPureResidential,
        &channel(),
        &|| true,
        std::time::Instant::now(),
        true,
    )
    .unwrap();
    assert_eq!(s.kernel.0.payloads.len(), loads);
    assert_eq!(s.kernel.0.closes, closes);
    assert!(s.kernel.0.active_connection);
    assert_eq!(s.guard.generation, generation);
    assert_eq!(s.guard.state, State::Ready);
    let rules = s.kernel.0.payloads.last().unwrap()["sub-rules"][clash_verge_ai_guard::verification::SUBRULE]
        .as_sequence()
        .unwrap();
    assert_eq!(rules.len(), 4);
    assert!(!format!("{rules:?}").contains("claude.ai"));
    assert!(!format!("{rules:?}").contains("chatgpt.com"));
}
#[test]
fn ready_renewal_does_not_create_another_admission_ticket() {
    use clash_verge_ai_guard::exit_authorization::Policy;
    let mut s = stable_ready(std::time::Instant::now(), true);
    s.collect_stable(Policy::IpPureResidential, &channel(), &|| true, std::time::Instant::now(), true).unwrap();
    let generation = s.guard.generation;
    s.guard.state = State::Blocked;
    for group in GROUPS { s.kernel.0.selections.insert(group.into(), "REJECT".into()); }
    assert!(s.enable(generation).is_err());
    assert!(GROUPS.iter().all(|group| s.kernel.0.selections[*group] == "REJECT"));
}
#[test]
fn failed_segment_or_classification_blocks_and_closes_entry() {
    use clash_verge_ai_guard::exit_authorization::Policy;
    for kind in 0..3 {
        let mut s = stable_ready(std::time::Instant::now(), true);
        if kind == 0 {
            s.kernel.0.fail_segment = true;
        } else if kind == 1 {
            s.kernel.0.wrong_ip = true;
        } else {
            s.kernel.0.not_residential = true;
        }
        assert!(
            s.collect_stable(
                Policy::IpPureResidential,
                &channel(),
                &|| true,
                std::time::Instant::now(),
                true
            )
            .is_err()
        );
        assert_eq!(s.guard.state, State::Blocked);
        assert!(!s.kernel.0.active_connection);
        assert!(s.kernel.0.probe_listener_absent(channel().port));
        assert!(s.renewal_due().is_none());
    }
}
#[test]
fn elapsed_time_does_not_expire_ready_or_interrupt_refresh() {
    use clash_verge_ai_guard::exit_authorization::Policy;
    let mut s = stable_ready(
        std::time::Instant::now() - std::time::Duration::from_secs(86400 * 30),
        false,
    );
    s.tick();
    assert_eq!(s.guard.state, State::Ready);
    assert!(s.renewal_due().is_none());
    let loads = s.kernel.0.payloads.len();
    assert!(
        s.collect_stable(
            Policy::IpPureResidential,
            &channel(),
            &|| true,
            std::time::Instant::now(),
            false
        )
        .is_ok()
    );
    assert_eq!(s.guard.state, State::Ready);
    assert!(s.kernel.0.active_connection);
    assert_eq!(s.kernel.0.payloads.len(), loads);
}

#[test]
fn unchanged_identity_is_required_for_safe_entry_removal() {
    use clash_verge_ai_guard::exit_authorization::Policy;
    let mut s = stable_ready(std::time::Instant::now(), true);
    s.kernel.0.change_chain_during_request = true;
    assert!(
        s.collect_stable(
            Policy::IpPureResidential,
            &channel(),
            &|| true,
            std::time::Instant::now(),
            true
        )
        .is_err()
    );
    assert_eq!(s.guard.state, State::Unconfirmed);
    s.kernel.0.missing_receipt = false;
    s.invalidate();
    assert!(s.kernel.0.probe_listener_absent(channel().port));
}
#[test]
fn concurrent_due_checks_collect_once_and_do_not_enable_without_consent() {
    let s = stable_ready(std::time::Instant::now() - std::time::Duration::from_secs(301), true);
    let shared = std::sync::Arc::new(std::sync::Mutex::new(s));
    let before = shared.lock().unwrap().kernel.0.requests;
    std::thread::scope(|scope| {
        for _ in 0..2 {
            let shared = shared.clone();
            scope.spawn(move || {
                let mut s = shared.lock().unwrap();
                if let Some(policy) = s.renewal_due() {
                    s.collect_stable(policy, &channel(), &|| true, std::time::Instant::now(), true)
                        .unwrap();
                }
            });
        }
    });
    assert_eq!(shared.lock().unwrap().kernel.0.requests, before + 2);
    let s = stable_ready(std::time::Instant::now() - std::time::Duration::from_secs(301), false);
    assert!(s.renewal_due().is_none());
}

#[test]
fn cancelled_stable_refresh_retires_entry_and_cannot_commit() {
    use clash_verge_ai_guard::exit_authorization::Policy;
    let mut s = stable_ready(std::time::Instant::now(), false);
    s.kernel.0.cancel_on_exchange = true;
    let cancelled = s.kernel.0.cancelled.clone();
    assert!(
        s.collect_stable(
            Policy::IpPureResidential,
            &channel(),
            &|| !cancelled.load(Ordering::SeqCst),
            std::time::Instant::now(),
            false
        )
        .is_err()
    );
    assert_eq!(s.guard.state, State::Blocked);
    assert!(!s.status().exit_verified);
    assert!(s.kernel.0.probe_listener_absent(channel().port));
}

#[test]
fn explicit_restore_retires_stable_entry_and_authorization() {
    let mut s = stable_ready(std::time::Instant::now(), true);
    assert!(s.restore(true).unwrap().restored);
    assert!(!s.status().exit_verified);
    assert!(s.renewal_due().is_none());
    assert!(s.kernel.0.probe_listener_absent(channel().port));
}

#[test]
fn cleanup_can_retry_after_a_confirmed_restore_with_failed_block_readback() {
    let mut s = stable_ready(std::time::Instant::now(), false);
    s.kernel.0.fail_connections_after_load = Some(s.kernel.0.payloads.len() + 1);
    let requests = s.kernel.0.requests;
    assert_eq!(s.invalidate().state, State::Unconfirmed);
    assert!(s.kernel.0.probe_listener_absent(channel().port));
    assert!(GROUPS.iter().all(|group| s.kernel.0.selections[*group] == "REJECT"));
    let status = s.invalidate();
    assert_eq!(status.state, State::Blocked);
    assert!(!status.exit_verified);
    assert!(!status.configured);
    assert_eq!(s.kernel.0.requests, requests);
    assert!(s.enable(status.generation).is_err());
}

#[test]
fn collected_receipt_survives_status_reads_and_gates_enable_without_new_requests() {
    use clash_verge_ai_guard::exit_authorization::Policy;
    let mut s = setup();
    let report = s
        .collect_stable(
            Policy::IpPureResidential,
            &channel(),
            &|| true,
            std::time::Instant::now(),
            false,
        )
        .unwrap();
    assert!(report.authorization_admitted);
    let receipt = s.loaded_session_id().unwrap();
    let loads = s.kernel.0.payloads.len();
    let requests = s.kernel.0.requests;
    for _ in 0..4 {
        assert_eq!(s.loaded_session_id().as_deref(), Some(receipt.as_str()));
        assert!(s.status().exit_verified);
        assert_eq!(s.status().state, State::Blocked);
    }
    s.enable(s.guard.generation).unwrap();
    assert_eq!(s.kernel.0.payloads.len(), loads);
    assert_eq!(s.kernel.0.requests, requests);
    s.kernel.0.missing_receipt = true;
    assert!(s.loaded_session_id().is_none());
    assert!(!s.status().exit_verified);
    assert!(s.enable(s.guard.generation).is_err());
}

#[test]
fn stable_policy_failures_have_specific_safe_codes_and_remain_blocked() {
    use clash_verge_ai_guard::exit_authorization::Policy;
    for (wrong_ip, not_residential, expected) in [
        (true, false, "exit_ip_mismatch"),
        (false, true, "ippure_not_residential"),
    ] {
        let mut session = setup();
        session.kernel.0.wrong_ip = wrong_ip;
        session.kernel.0.not_residential = not_residential;
        let result = session.collect_stable(
            Policy::IpPureResidential,
            &channel(),
            &|| true,
            std::time::Instant::now(),
            false,
        );
        assert_eq!(result.err(), Some(expected));
        assert!(!session.status().exit_verified);
        assert!(
            GROUPS
                .iter()
                .all(|group| session.kernel.0.selections[*group] == "REJECT")
        );
        assert_eq!(session.kernel.0.requests, 2);
    }
}
