use crate::{
    adapter::{Adapter, Controller},
    config::{self, routing_scopes},
    guard::{ControlError, GROUPS, Guard, Probe, State},
};
use serde::Serialize;
use serde_yaml_ng::Mapping;
use std::time::{Duration, Instant, SystemTime};

const ADMISSION_MAX_AGE: Duration = Duration::from_secs(30);

pub(crate) struct AdmissionTicket {
    pub(crate) binding: crate::exit_authorization::Binding,
    pub(crate) issued_at: Instant,
}
impl AdmissionTicket {
    fn is_fresh(&self, now: Instant) -> bool {
        now.checked_duration_since(self.issued_at).is_some_and(|age| age <= ADMISSION_MAX_AGE)
    }
    pub(crate) fn matches(&self, binding: &crate::exit_authorization::Binding, now: Instant) -> bool {
        &self.binding == binding && self.is_fresh(now)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub kind: String,
    pub payload: String,
    pub target: String,
    pub disabled: bool,
}
pub fn expected_rules() -> Vec<Rule> {
    let mut result = vec![];
    for (i, (_, domains, processes)) in routing_scopes().iter().enumerate() {
        for (kind, payload) in domains
            .iter()
            .map(|s| ("DomainSuffix", (*s).to_owned()))
            .chain(
                config::RESIDENTIAL_DOMAIN_KEYWORDS
                    .iter()
                    .filter(|_| i == 0)
                    .map(|s| ("DomainRegex", format!("(?i){s}"))),
            )
            .chain(
                config::ROUTE_DIAGNOSTIC_EXACT
                    .iter()
                    .filter(|_| i == 0)
                    .map(|s| ("Domain", (*s).to_owned())),
            )
            .chain(processes.iter().map(|s| ("ProcessName", (*s).to_owned())))
        {
            result.push(Rule {
                kind: "AND".into(),
                payload: format!("(({kind},{payload}) && (Network,UDP))"),
                target: "REJECT".into(),
                disabled: false,
            });
            result.push(Rule {
                kind: kind.into(),
                payload: payload.into(),
                target: GROUPS[i].into(),
                disabled: false,
            });
        }
    }
    result.extend(config::DIAGNOSTIC_HTTPS_RULES.iter().map(|(_, payload, target)| Rule {
        kind: "AND".into(),
        payload: (*payload).into(),
        target: (*target).into(),
        disabled: false,
    }));
    result.extend(crate::cloudflared::rules().map(|(_, rule)| rule));
    for (kind, payload) in config::CODEX_DOMAINS.iter().map(|domain| ("DomainSuffix", *domain))
        .chain(config::CODEX_PROCESSES.iter().map(|process| ("ProcessName", *process)))
        .chain(config::APPLICATION_PROCESSES.iter().map(|process| ("ProcessName", *process)))
    {
        result.push(Rule { kind: "AND".into(), payload: format!("(({kind},{payload}) && (Network,UDP))"), target: "REJECT".into(), disabled: false });
        result.push(Rule { kind: kind.into(), payload: payload.into(), target: crate::overseas::RELAY_GROUP.into(), disabled: false });
    }
    result
}

pub trait TransactionController: Controller {
    fn observe_invalidation(&self, _reason: &'static str) {}
    /// Parse and apply bytes in core memory. Never serialize them to a file.
    fn load_memory(&mut self, yaml: &str) -> Result<(), ControlError>;
    fn policy_intact(&mut self) -> Result<bool, ControlError>;
    fn probe_listener_absent(&mut self, _port: u16) -> bool {
        false
    }
    /// Trusted adapter only. Missing producer/policy is a hard denial, never a latency fallback.
    fn residential_evidence(&self) -> Option<&crate::exit_authorization::Evidence> {
        None
    }
    fn authorization_session_id(&self, _payload: &Mapping) -> Option<String> {
        None
    }
}

#[derive(Serialize, Clone)]
pub struct Status {
    pub state: State,
    pub generation: u64,
    pub configured: bool,
    pub restored: bool,
    pub last_probe: Option<Probe>,
    pub exit_verified: bool,
    pub test_passed: bool,
}

pub struct Session<C: TransactionController> {
    pub guard: Guard,
    pub kernel: Adapter<C>,
    backup: Option<Mapping>,
    pub(crate) active_payload: Option<Mapping>,
    pub(crate) stable_probe: Option<crate::verification::StableProbe>,
    configured: bool,
    restored: bool,
    last_tick: SystemTime,
    pub(crate) authorization: Option<crate::exit_authorization::Evidence>,
    pub(crate) renewal: Option<crate::exit_authorization::Policy>,
    pub(crate) admission: Option<AdmissionTicket>,
    pub(crate) verified_report: Option<crate::verification::VerifiedReportReceipt>,
}
impl<C: TransactionController> Session<C> {
    pub fn new(controller: C) -> Self {
        Self {
            guard: Guard::default(),
            kernel: Adapter(controller, Vec::new()),
            backup: None,
            active_payload: None,
            stable_probe: None,
            configured: false,
            restored: false,
            last_tick: SystemTime::now(),
            authorization: None,
            renewal: None,
            admission: None,
            verified_report: None,
        }
    }
    pub(crate) fn reset_probe_clock(&mut self) {
        self.last_tick = SystemTime::now();
    }
    pub(crate) fn verification_payload(&self) -> config::Result<&Mapping> {
        if !self.configured || self.restored {
            return Err("No loaded residential configuration");
        }
        self.active_payload.as_ref().ok_or("No memory payload")
    }
    pub fn source_matches(&self, source: &Mapping) -> bool {
        self.backup.as_ref() == Some(source)
    }
    pub fn has_loaded_config(&self) -> bool {
        self.configured && !self.restored
    }
    /// Read the admitted load identity without changing protection or loading configuration.
    pub fn loaded_session_id(&self) -> Option<String> {
        self.kernel
            .0
            .authorization_session_id(self.verification_payload().ok()?)
    }

    fn exit_authorized(&self) -> bool {
        let Some(configuration) = self.active_payload.as_ref() else {
            return false;
        };
        let Some(session) = self.kernel.0.authorization_session_id(configuration) else {
            return false;
        };
        self.exit_authorized_for(configuration, session)
    }

    fn exit_authorized_for(&self, configuration: &Mapping, session: String) -> bool {
        let binding = crate::exit_authorization::Binding {
            session,
            generation: self.guard.generation,
            configuration: configuration.clone(),
        };
        self.authorization
            .as_ref()
            .or_else(|| self.kernel.0.residential_evidence())
            .is_some_and(|e| e.valid(&binding, std::time::Instant::now()))
    }

    fn verify_admission(&self, ticket: Option<&AdmissionTicket>, now: Instant) -> bool {
        let Some(ticket) = ticket else { return false };
        let Some(configuration) = self.active_payload.clone() else { return false };
        let Some(session) = self.kernel.0.authorization_session_id(&configuration) else { return false };
        let binding = crate::exit_authorization::Binding {
            session,
            generation: self.guard.generation,
            configuration,
        };
        let Some(proof) = self.authorization.as_ref() else { return false };
        ticket.matches(&binding, now) && proof.valid(&binding, now)
    }
    pub fn status(&self) -> Status {
        self.status_with_verification(self.exit_authorized())
    }
    /// Share one live identity check between status and receipt, never between calls.
    pub fn status_with_session(&self) -> (Status, Option<String>) {
        let session = self.loaded_session_id();
        let verified = self.active_payload.as_ref().zip(session.as_ref())
            .is_some_and(|(configuration, session)| self.exit_authorized_for(configuration, session.clone()));
        (self.status_with_verification(verified), session)
    }
    fn status_with_verification(&self, exit_verified: bool) -> Status {
        Status {
            state: self.guard.state,
            generation: self.guard.generation,
            configured: self.configured,
            restored: self.restored,
            last_probe: self.guard.last_probe,
            exit_verified,
            test_passed: self.guard.can_enable(),
        }
    }
    pub fn invalidate(&mut self) -> Status {
        self.authorization = None;
        self.renewal = None;
        self.admission = None;
        self.verified_report = None;
        let probe_closed = self.retire_probe();
        self.configured = false;
        self.guard.last_probe = None;
        self.restored = false;
        self.backup = None;
        if probe_closed {
            self.active_payload = None;
        }
        self.kernel.0.phase("block");
        self.guard.barrier(&mut self.kernel, false);
        if !probe_closed {
            self.guard.state = State::Unconfirmed;
        }
        self.status()
    }
    pub(crate) fn retire_probe(&mut self) -> bool {
        self.admission = None;
        self.verified_report = None;
        let Some(lease) = self.stable_probe.take() else {
            return true;
        };
        self.guard.barrier(&mut self.kernel, false);
        let owned = self
            .active_payload
            .as_ref()
            .is_some_and(|p| self.kernel.0.authorization_session_id(p).is_some());
        let closed = owned
            && self.guard.state == State::Blocked
            && serde_yaml_ng::to_string(&lease.base)
                .ok()
                .is_some_and(|yaml| self.kernel.0.load_memory(&yaml).is_ok());
        if closed {
            // A later cleanup failure must retry against the configuration confirmed loaded.
            self.active_payload = Some(lease.base.clone());
        }
        self.guard.barrier(&mut self.kernel, false);
        if closed
            && self.guard.state == State::Blocked
            && self.kernel.0.policy_intact().unwrap_or(false)
            && self.kernel.0.probe_listener_absent(lease.channel.port)
        {
            true
        } else {
            self.stable_probe = Some(lease);
            self.guard.state = State::Unconfirmed;
            false
        }
    }
    pub fn stage(&mut self, base: Mapping, node: Mapping, front: Option<&str>) -> config::Result<Status> {
        self.stage_with_routing(base, node, front, None)
    }
    pub fn stage_with_routing(
        &mut self,
        base: Mapping,
        node: Mapping,
        front: Option<&str>,
        policy: Option<&crate::overseas::Policy>,
    ) -> config::Result<Status> {
        // Drain the union of old and requested scopes before any configuration mutation.
        // Retain that union on failure/uncertain load; never narrow cleanup after an error.
        if let Some(policy) = policy {
            policy.validate()?;
            if !self.kernel.1.contains(policy) {
                self.kernel.1.push(policy.clone());
            }
        }
        let was_restored = self.restored;
        self.invalidate();
        if was_restored {
            let blocked = config::blocked_runtime(base.clone())?;
            let payload = serde_yaml_ng::to_string(&blocked).map_err(|_| "Blocked configuration encoding failed")?;
            if self.kernel.0.load_memory(&payload).is_err() {
                return Err("Rearming outcome unconfirmed");
            }
            self.kernel.0.phase("block");
            self.guard.barrier(&mut self.kernel, false);
        }
        if self.guard.state != State::Blocked {
            return Err("Blocking could not be confirmed; configuration was not applied");
        }
        self.kernel.0.phase("validate");
        let base = config::without_owned(base)?;
        let mut pinned = base.clone();
        let declared = node.get("dialer-proxy").and_then(serde_yaml_ng::Value::as_str);
        let pinned_front = if let Some(front) = front.or(declared) {
            Some(config::pin_front(&mut pinned, front, |name| {
                self.kernel
                    .0
                    .selected(name)
                    .map_err(|_| "Front selection could not be read")
            })?)
        } else {
            None
        };
        let plan = config::compile_with_routing(pinned, node, pinned_front.as_deref(), policy)?;
        config::validate_against(&plan, plan.runtime())?;
        self.backup = Some(base);
        let payload = serde_yaml_ng::to_string(plan.runtime()).map_err(|_| "Configuration could not be encoded")?;
        self.kernel.0.phase("apply");
        let loaded = self.kernel.0.load_memory(&payload).is_ok();
        // A timeout can mean the core applied the request. Never infer rollback.
        self.kernel.0.phase("block");
        self.guard.barrier(&mut self.kernel, false);
        if !loaded {
            self.guard.state = State::Unconfirmed;
            self.kernel.0.phase("apply");
            return Err("Memory configuration load failed or timed out; application outcome unconfirmed");
        }
        if self.guard.state != State::Blocked {
            return Err("Configuration loaded but blocking readback or connection cleanup failed");
        }
        self.kernel.0.phase("policy");
        if !self.kernel.0.policy_intact().unwrap_or(false) {
            self.guard.state = State::Unconfirmed;
            return Err("Loaded protection policy could not be verified");
        }
        self.kernel.1 = policy.cloned().into_iter().collect();
        self.active_payload = Some(plan.runtime().clone());
        self.configured = true;
        self.probe_manual();
        Ok(self.status())
    }
    pub fn select_ordinary(&mut self, group: &str, node: &str) -> config::Result<()> {
        if config::is_owned(group) || config::is_owned(node) {
            return Err("Protected routes require the protection workflow");
        }
        let follows = self
            .active_payload
            .as_ref()
            .and_then(|p| p.get(config::FRONT_BINDING))
            .and_then(serde_yaml_ng::Value::as_mapping)
            .is_some_and(|m| m.contains_key(group));
        if follows {
            self.invalidate();
            if self.guard.state != State::Blocked {
                return Err("Relay change stopped: blocking is unconfirmed");
            }
        }
        self.kernel.0.select(group, node).map_err(|_| "Node selection failed")?;
        if self
            .kernel
            .0
            .selected(group)
            .map_err(|_| "Node selection readback failed")?
            != node
        {
            return Err("Node selection changed concurrently");
        }
        Ok(())
    }
    fn selections_match_state(&mut self) -> Result<bool, ControlError> {
        let expected = if self.guard.state == State::Ready {
            crate::guard::RESIDENTIAL
        } else {
            "REJECT"
        };
        for group in GROUPS {
            if self.kernel.0.selected(group)? != expected {
                return Ok(false);
            }
        }
        Ok(true)
    }
    pub fn enable(&mut self, generation: u64) -> config::Result<Status> {
        self.enable_with_clock(generation, Instant::now)
    }
    fn enable_with_clock(&mut self, generation: u64, mut now: impl FnMut() -> Instant) -> config::Result<Status> {
        self.kernel.0.phase("enable");
        if generation != self.guard.generation {
            return Err("Configuration changed; test the current generation");
        }
        if self.guard.state != State::Blocked {
            return Err("A current successful test and manual confirmation are required");
        }
        let ticket = self.admission.take();
        if !self.configured
            || self.restored
            || !self.selections_match_state().unwrap_or(false)
            || !self.kernel.0.policy_intact().unwrap_or(false)
        {
            self.guard.barrier(&mut self.kernel, true);
            return Err("Policy changed or residential node is unavailable");
        }
        if !self.verify_admission(ticket.as_ref(), now()) {
            self.guard.barrier(&mut self.kernel, true);
            return Err("Residential exit evidence missing, stale or mismatched; blocked");
        }
        // A verified, bound egress receipt is single-use and is not a runtime watchdog probe.
        if !self.guard.admit_verified_egress() {
            self.guard.barrier(&mut self.kernel, true);
            return Err("A current successful test and manual confirmation are required");
        }
        if !self.exit_authorized() {
            self.guard.barrier(&mut self.kernel, true);
            return Err("Residential exit evidence changed during verification; blocked");
        }
        if !ticket.as_ref().is_some_and(|ticket| ticket.is_fresh(now())) {
            self.guard.barrier(&mut self.kernel, true);
            return Err("Residential exit evidence missing, stale or mismatched; blocked");
        }
        if !self.guard.enable(&mut self.kernel, generation, true) {
            return Err("A current successful test and manual confirmation are required");
        }
        // An explicit bounded operation is not a suspended watchdog interval.
        // Evidence is bound to the controlled session, never to a wall-clock validity period.
        self.reset_probe_clock();
        Ok(self.status())
    }
    pub fn probe_manual(&mut self) {
        let setup = self.guard.state != State::Ready;
        if setup && self.configured && !self.restored {
            self.guard.barrier(&mut self.kernel, false);
            if self.guard.state != State::Blocked {
                return;
            }
        }
        self.probe_with_budget(setup);
        self.reset_probe_clock();
    }
    pub fn probe(&mut self) {
        self.probe_with_budget(false);
    }
    fn probe_with_budget(&mut self, setup: bool) {
        if !self.configured || self.restored {
            return;
        }
        if self.active_payload.as_ref().is_none_or(|payload| {
            config::residential_chain(payload).is_err() || self.kernel.0.authorization_session_id(payload).is_none()
        }) {
            self.guard.barrier(&mut self.kernel, false);
            return;
        }
        self.kernel.0.phase("policy");
        if !self.selections_match_state().unwrap_or(false) || !self.kernel.0.policy_intact().unwrap_or(false) {
            self.invalidate();
            self.guard.state = State::Unconfirmed;
            return;
        }
        if let Some(ticket) = self.guard.begin_test() {
            self.kernel.0.phase("probe");
            let started = SystemTime::now();
            let result = if setup {
                self.kernel.0.probe_node_for_setup(crate::guard::RESIDENTIAL)
            } else {
                self.kernel.0.probe_node(crate::guard::RESIDENTIAL)
            };
            if started.elapsed().map_or(true, |elapsed| {
                elapsed > Duration::from_secs(if setup { 16 } else { 8 })
            }) {
                self.invalidate();
            } else {
                self.guard.finish_test(&mut self.kernel, ticket, result);
            }
        }
    }
    pub fn tick(&mut self) {
        let now = SystemTime::now();
        if self.restored {
            self.last_tick = now;
            return;
        }
        self.last_tick = now;
        // Local watchdog only: no implicit recurring credential-bearing network probes.
        if self.guard.state == State::Ready && !self.exit_authorized() {
            self.kernel.0.observe_invalidation("exit_evidence_invalid");
            self.invalidate();
        }
        if self.configured {
            let reason = match self.selections_match_state() {
                Ok(false) => Some("selection_changed"),
                Err(_) => Some("selection_unconfirmed"),
                Ok(true) => match self.kernel.0.policy_intact() {
                    Ok(false) => Some("policy_changed"),
                    Err(_) => Some("policy_unconfirmed"),
                    Ok(true) => None,
                },
            };
            if let Some(reason) = reason {
                self.kernel.0.observe_invalidation(reason);
                self.invalidate();
                self.guard.state = State::Unconfirmed;
            }
        }
    }
    pub fn restore(&mut self, confirms_removal: bool) -> config::Result<Status> {
        if !confirms_removal {
            return Err("Restoring removes protection until the next reload or restart");
        }
        self.authorization = None;
        self.renewal = None;
        self.admission = None;
        self.verified_report = None;
        if !self.retire_probe() {
            return Err("Evidence entry cleanup unconfirmed; restoration was not attempted");
        }
        self.kernel.0.phase("block");
        self.guard.barrier(&mut self.kernel, false);
        if self.guard.state != State::Blocked {
            return Err("Blocking unconfirmed; restoration was not attempted");
        }
        let base = self
            .backup
            .as_ref()
            .ok_or("No backup for this configuration generation")?;
        let payload = serde_yaml_ng::to_string(base).map_err(|_| "Backup encoding failed")?;
        self.configured = false;
        self.guard.state = State::Unconfirmed;
        self.guard.generation += 1;
        if self.kernel.0.load_memory(&payload).is_err() {
            return Err("Restoration outcome unconfirmed");
        }
        self.kernel.1.clear();
        self.restored = true;
        Ok(self.status())
    }
}

#[cfg(test)]
mod admission_tests {
    use super::{ADMISSION_MAX_AGE, AdmissionTicket, Session, TransactionController};
    use crate::{adapter::{Connection, Controller}, config::parse_yaml,
        exit_authorization::{Binding, Evidence, Policy, Route, Sample}, guard::{ControlError, GROUPS, Probe, State}};
    use std::collections::HashMap;
    use std::cell::Cell;
    use std::time::{Duration, Instant};

    #[test]
    fn admission_requires_recent_exact_generation_session_and_configuration() {
        let now = Instant::now();
        let binding = Binding { session: "fixture-session".into(), generation: 7,
            configuration: parse_yaml("proxies: []").unwrap() };
        let ticket = AdmissionTicket { binding: binding.clone(), issued_at: now };
        assert!(ticket.matches(&binding, now));
        assert!(ticket.matches(&binding, now + ADMISSION_MAX_AGE));
        assert!(!ticket.matches(&binding, now + ADMISSION_MAX_AGE + Duration::from_millis(1)));
        assert!(!ticket.matches(&binding, now - Duration::from_millis(1)));
        let mut changed = binding.clone();
        changed.generation += 1;
        assert!(!ticket.matches(&changed, now));
        changed = binding.clone();
        changed.session = "other-session".into();
        assert!(!ticket.matches(&changed, now));
        changed = binding;
        changed.configuration.insert("changed".into(), true.into());
        assert!(!ticket.matches(&changed, now));
    }

    #[derive(Default)]
    struct Fake { selections: HashMap<String, String>, probes: usize, identity_reads: Cell<usize>, identity_changed: Cell<bool> }
    impl Controller for Fake {
        fn select(&mut self, group: &str, node: &str) -> Result<(), ControlError> { self.selections.insert(group.into(), node.into()); Ok(()) }
        fn selected(&mut self, group: &str) -> Result<String, ControlError> { self.selections.get(group).cloned().ok_or(ControlError) }
        fn connections(&mut self) -> Result<Vec<Connection>, ControlError> { Ok(vec![]) }
        fn close(&mut self, _: &str) -> Result<(), ControlError> { Ok(()) }
        fn probe_node(&mut self, _: &str) -> Probe { self.probes += 1; Probe::Healthy }
    }
    impl TransactionController for Fake {
        fn authorization_session_id(&self, _: &serde_yaml_ng::Mapping) -> Option<String> {
            self.identity_reads.set(self.identity_reads.get() + 1);
            Some(if self.identity_changed.get() { "changed-session" } else { "fixture-session" }.into())
        }
        fn load_memory(&mut self, _: &str) -> Result<(), ControlError> { Ok(()) }
        fn policy_intact(&mut self) -> Result<bool, ControlError> { Ok(true) }
    }
    #[test]
    fn export_source_matches_only_the_staged_subscription_snapshot() {
        let source = crate::config::without_owned(parse_yaml("proxies: [{name: relay, type: socks5, server: relay.test, port: 1080}]\nrules: ['MATCH,relay']").unwrap()).unwrap();
        let node = crate::config::import_node("proxies: [{type: socks5, server: exit.test, port: 1080}]", 0).unwrap();
        let mut session = Session::new(Fake::default());
        assert!(!session.source_matches(&source));
        assert!(!session.has_loaded_config());
        session.stage(source.clone(), node, Some("relay")).unwrap();
        assert!(session.source_matches(&source));
        assert!(session.has_loaded_config());
        let mut changed = source;
        changed.insert("rules".into(), vec![serde_yaml_ng::Value::from("MATCH,DIRECT")].into());
        assert!(!session.source_matches(&changed));
        session.restore(true).unwrap();
        assert!(!session.has_loaded_config());
    }
    fn session_with_ticket(now: Instant, issued_at: Instant) -> Session<Fake> {
        let config = parse_yaml("proxies: [{name: relay, type: socks5, server: relay.test, port: 1080}, {name: AI Residential Egress, type: socks5, dialer-proxy: relay, server: exit.test, port: 1080}]").unwrap();
        let binding = Binding { session: "fixture-session".into(), generation: 7, configuration: config.clone() };
        let route = Sample { binding: binding.clone(), observed: now, value: Route { residential_chain: true, no_fallback: true } };
        let ip = "203.0.113.7".parse().unwrap();
        let mut s = Session::new(Fake::default());
        s.active_payload = Some(config);
        s.configured = true;
        s.guard.state = State::Blocked;
        s.guard.generation = 7;
        for group in GROUPS { s.kernel.0.selections.insert(group.into(), "REJECT".into()); }
        s.authorization = Some(Evidence { policy: Policy::Fixed(ip), echo: Sample { binding: binding.clone(), observed: now, value: ip },
            classification: None, claude: route, channel_safety_confirmed: true });
        s.admission = Some(AdmissionTicket { binding, issued_at });
        s
    }
    #[test]
    fn expired_admission_is_consumed_without_unblocking_or_probing() {
        let now = Instant::now();
        let mut s = session_with_ticket(now, now - ADMISSION_MAX_AGE - Duration::from_millis(1));
        assert!(s.status().exit_verified);
        assert!(s.enable(7).is_err());
        assert!(s.admission.is_none());
        assert_eq!(s.kernel.0.probes, 0);
        assert!(GROUPS.iter().all(|group| s.kernel.0.selections[*group] == "REJECT"));
    }

    #[test]
    fn status_and_receipt_share_one_current_identity_without_caching_authorization() {
        let now = Instant::now();
        let mut s = session_with_ticket(now, now);
        let (status, receipt) = s.status_with_session();
        assert!(status.exit_verified);
        assert_eq!(receipt.as_deref(), Some("fixture-session"));
        assert_eq!(s.kernel.0.identity_reads.get(), 1);
        s.kernel.0.identity_changed.set(true);
        let (status, receipt) = s.status_with_session();
        assert!(!status.exit_verified);
        assert_eq!(receipt.as_deref(), Some("changed-session"));
        assert_eq!(s.kernel.0.identity_reads.get(), 2);
        s.configured = false;
        let (status, receipt) = s.status_with_session();
        assert!(!status.exit_verified);
        assert!(receipt.is_none());
    }

    #[test]
    fn admission_expiring_during_local_readback_is_rejected_before_selecting_routes() {
        let now = Instant::now();
        let mut s = session_with_ticket(now, now);
        let mut instants = [now, now + ADMISSION_MAX_AGE + Duration::from_millis(1)].into_iter();
        assert!(s.enable_with_clock(7, || instants.next().unwrap()).is_err());
        assert!(s.admission.is_none());
        assert_eq!(s.kernel.0.probes, 0);
        assert!(GROUPS.iter().all(|group| s.kernel.0.selections[*group] == "REJECT"));
    }
}
