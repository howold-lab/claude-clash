//! An opt-in, temporary probe channel. Its capability never enables business groups.
use crate::{
    config,
    guard::{RESIDENTIAL, State},
    transaction::{Session, TransactionController},
};
use serde::Serialize;
use serde_yaml_ng::{Mapping, Value};

pub const INBOUND: &str = "AI Residential Verification";
pub const SUBRULE: &str = "ai-residential-verification";
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Echo,
    Claude,
    Chatgpt,
    IpPure,
}
impl Target {
    pub fn url(self) -> &'static str {
        match self {
            Self::Echo => "https://api.ipify.org?format=json",
            Self::Claude => "https://claude.ai/",
            Self::Chatgpt => "https://chatgpt.com/",
            Self::IpPure => "https://my.ippure.com/v1/info",
        }
    }
    pub fn host(self) -> &'static str {
        match self {
            Self::Echo => "api.ipify.org",
            Self::Claude => "claude.ai",
            Self::Chatgpt => "chatgpt.com",
            Self::IpPure => "my.ippure.com",
        }
    }
}
// Never Debug or Serialize: the random capability belongs only in core memory.
#[derive(Clone)]
pub struct Channel {
    pub port: u16,
    pub user: String,
    pub password: String,
}
pub(crate) struct StableProbe {
    pub channel: Channel,
    pub base: Mapping,
}
impl Channel {
    pub fn evidence_overlay(&self, base: &Mapping) -> config::Result<Mapping> {
        let mut result = self.overlay(base)?;
        let rules = result
            .get_mut("sub-rules")
            .and_then(Value::as_mapping_mut)
            .and_then(|m| m.get_mut(SUBRULE))
            .and_then(Value::as_sequence_mut)
            .ok_or("Missing probe rules")?;
        rules.retain(|rule| {
            !rule
                .as_str()
                .is_some_and(|s| s.contains("DOMAIN,claude.ai"))
        });
        Ok(result)
    }
    pub fn overlay(&self, base: &Mapping) -> config::Result<Mapping> {
        config::validate_final(base)?;
        config::residential_chain(base)?;
        if self.port == 0
            || [&self.user, &self.password]
                .iter()
                .any(|s| s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err("Invalid verification capability");
        }
        let mut result = base.clone();
        let listeners = result
            .entry(Value::from("listeners"))
            .or_insert(Value::Sequence(vec![]))
            .as_sequence_mut()
            .ok_or("Invalid listeners")?;
        if listeners
            .iter()
            .any(|v| v.get("name").and_then(Value::as_str) == Some(INBOUND))
        {
            return Err("Verification name collision");
        }
        let listener = format!(
            "name: {INBOUND}\ntype: http\nlisten: 127.0.0.1\nport: {}\nrule: {SUBRULE}\nusers:\n  - username: '{}'\n    password: '{}'\n",
            self.port, self.user, self.password
        );
        listeners.push(Value::Mapping(config::parse_yaml(&listener)?));
        let subrules = result
            .entry(Value::from("sub-rules"))
            .or_insert(Value::Mapping(Mapping::new()))
            .as_mapping_mut()
            .ok_or("Invalid subrules")?;
        if subrules.contains_key(SUBRULE) {
            return Err("Verification subrule collision");
        }
        subrules.insert(
            SUBRULE.into(),
            Value::Sequence(vec![
                "NETWORK,UDP,REJECT".into(),
                format!("AND,((DOMAIN,api.ipify.org),(DST-PORT,443),(NETWORK,TCP)),{RESIDENTIAL}").into(),
                format!("AND,((DOMAIN,claude.ai),(DST-PORT,443),(NETWORK,TCP)),{RESIDENTIAL}").into(),
                format!("AND,((DOMAIN,my.ippure.com),(DST-PORT,443),(NETWORK,TCP)),{RESIDENTIAL}").into(),
                "MATCH,REJECT".into(),
            ]),
        );
        config::validate_final(&result)?;
        Ok(result)
    }
}
#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct Observation {
    pub target: &'static str,
    pub http_status: Option<u16>,
    pub echo_ip: Option<String>,
    pub is_residential: Option<bool>,
    pub residential_chain: bool,
    pub error: Option<&'static str>,
}
#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct Report {
    pub generation: u64,
    pub observed_at_ms: u64,
    pub echo: Observation,
    pub claude: Observation,
    pub chatgpt: Observation,
    pub ippure: Option<Observation>,
    pub authorization_admitted: bool,
    pub channel_retained: bool,
    pub route_basis: &'static str,
    pub session_id: Option<String>,
    pub probe_id: Option<String>,
    pub configuration_unchanged: bool,
    pub claude_seen_ip: Option<String>,
    pub cleanup_confirmed: bool,
}
pub(crate) struct VerifiedReportReceipt {
    pub(crate) report: Report,
    pub(crate) ticket: crate::transaction::AdmissionTicket,
}
pub trait VerificationController: TransactionController {
    fn exchange(&mut self, channel: &Channel, target: Target, current: &dyn Fn() -> bool) -> Observation;
    fn channel_absent(&mut self, channel: &Channel) -> bool;
}
impl<C: VerificationController> Session<C> {
    pub fn verify_exit(
        &mut self,
        expected: u64,
        channel: &Channel,
        current: &dyn Fn() -> bool,
    ) -> config::Result<Report> {
        self.verify_exit_with_classification(expected, channel, current, false)
    }
    pub fn verify_exit_with_classification(
        &mut self,
        expected: u64,
        channel: &Channel,
        current: &dyn Fn() -> bool,
        classify: bool,
    ) -> config::Result<Report> {
        self.admission = None;
        self.verified_report = None;
        if !current() || self.guard.generation != expected || self.guard.state != State::Blocked {
            return Err("Verification requires the current blocked generation");
        }
        let original = self.verification_payload()?.clone();
        let overlay = channel.overlay(&original)?;
        let original_yaml = serde_yaml_ng::to_string(&original).map_err(|_| "Verification encoding failed")?;
        let overlay_yaml = serde_yaml_ng::to_string(&overlay).map_err(|_| "Verification encoding failed")?;
        self.guard.barrier(&mut self.kernel, false);
        if self.guard.state != State::Blocked || !current() {
            return Err("Verification barrier unconfirmed");
        }
        // Even an unsuccessful load may have applied. Always restore and verify cleanup.
        self.kernel.0.phase("verify_prepare");
        let loaded = self.kernel.0.load_memory(&overlay_yaml).is_ok();
        self.guard.barrier(&mut self.kernel, false);
        let receipt = self.kernel.0.authorization_session_id(&overlay);
        let attempted = if loaded
            && current()
            && self.guard.state == State::Blocked
            && self.kernel.0.policy_intact().unwrap_or(false)
        {
            self.kernel.0.phase("verify_echo");
            let echo = guarded_exchange(&mut self.kernel.0, &overlay, &receipt, channel, Target::Echo, current);
            self.kernel.0.phase("verify_claude");
            let claude = if current() {
                guarded_exchange(&mut self.kernel.0, &overlay, &receipt, channel, Target::Claude, current)
            } else {
                failed(Target::Claude, "cancelled")
            };
            let ippure = if classify {
                Some(if current() {
                    guarded_exchange(&mut self.kernel.0, &overlay, &receipt, channel, Target::IpPure, current)
                } else {
                    failed(Target::IpPure, "cancelled")
                })
            } else {
                None
            };
            Some((echo, claude, ippure))
        } else {
            None
        };
        self.kernel.0.phase("verify_restore");
        let restored = self.kernel.0.load_memory(&original_yaml).is_ok();
        self.guard.barrier(&mut self.kernel, false);
        self.kernel.0.phase("verify_cleanup");
        let cleanup_error = if !restored {
            Some("Verification configuration restore failed")
        } else if self.guard.state != State::Blocked {
            Some("Verification blocking readback or connection cleanup failed")
        } else if !self.kernel.0.policy_intact().unwrap_or(false) {
            Some("Verification restored policy readback failed")
        } else if !self.kernel.0.channel_absent(channel) {
            Some("Verification temporary listener cleanup failed")
        } else { None };
        if let Some(error) = cleanup_error {
            self.invalidate();
            self.guard.state = State::Unconfirmed;
            return Err(error);
        }
        self.reset_probe_clock();
        if !current() {
            return Err("Verification cancelled; results discarded");
        }
        let (echo, claude, ippure) = attempted.ok_or("Verification configuration was not confirmed")?;
        if self.verification_payload()? != &original {
            return Err("Verification configuration changed; results discarded");
        }
        let report = Report {
            generation: self.guard.generation,
            observed_at_ms: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
            echo,
            claude,
            chatgpt: failed(Target::Chatgpt, "not_requested"),
            ippure,
            authorization_admitted: false,
            channel_retained: false,
            route_basis: "anonymous_target_requests",
            session_id: None,
            probe_id: None,
            configuration_unchanged: true,
            claude_seen_ip: None,
            cleanup_confirmed: true,
        };
        if let Some(session) = self.kernel.0.authorization_session_id(&original) {
            self.verified_report = Some(VerifiedReportReceipt {
                report: report.clone(),
                ticket: crate::transaction::AdmissionTicket {
                    binding: crate::exit_authorization::Binding { session, generation: self.guard.generation, configuration: original },
                    issued_at: std::time::Instant::now(),
                },
            });
        }
        Ok(report)
    }
}
pub fn failed(target: Target, reason: &'static str) -> Observation {
    Observation {
        target: target.url(),
        http_status: None,
        echo_ip: None,
        is_residential: None,
        residential_chain: false,
        error: Some(reason),
    }
}

fn guarded_exchange<C: VerificationController>(
    controller: &mut C,
    payload: &Mapping,
    receipt: &Option<String>,
    channel: &Channel,
    target: Target,
    current: &dyn Fn() -> bool,
) -> Observation {
    if receipt.is_none() || &controller.authorization_session_id(payload) != receipt || !current() {
        return failed(target, "chain_identity_unconfirmed");
    }
    let observation = controller.exchange(channel, target, current);
    if &controller.authorization_session_id(payload) != receipt || !current() {
        return failed(target, "chain_identity_changed");
    }
    observation
}
