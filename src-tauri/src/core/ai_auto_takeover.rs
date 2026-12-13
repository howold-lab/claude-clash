use super::ai_saved;
use clash_verge_ai_guard::{exit_authorization::Policy, guard::State as GuardState, verification::Report};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{
    net::IpAddr,
    sync::{
        LazyLock,
        atomic::{AtomicU64, Ordering},
    },
};

#[cfg(test)]
#[path = "ai_auto_takeover_tests.rs"]
mod tests;
#[path = "ai_auto_takeover_worker.rs"]
#[cfg(target_os = "macos")]
mod worker;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExitPolicy {
    Fixed(IpAddr),
    IpPureResidential,
}
impl From<ExitPolicy> for Policy {
    fn from(policy: ExitPolicy) -> Self {
        match policy {
            ExitPolicy::Fixed(ip) => Self::Fixed(ip),
            ExitPolicy::IpPureResidential => Self::IpPureResidential,
        }
    }
}

#[derive(Clone, Serialize)]
pub struct Snapshot {
    pub phase: &'static str,
    pub failures: u8,
    pub detail: &'static str,
    pub authorized: bool,
    pub last_success_at_ms: Option<u64>,
    pub next_retry_at_ms: Option<u64>,
    pub waiting_for: Option<&'static str>,
    pub report: Option<Report>,
}
impl Default for Snapshot {
    fn default() -> Self {
        Self {
            phase: "idle",
            failures: 0,
            detail: "",
            authorized: false,
            last_success_at_ms: None,
            next_retry_at_ms: None,
            waiting_for: None,
            report: None,
        }
    }
}
#[derive(Default)]
struct State {
    revision: u64,
    snapshot: Snapshot,
}

#[derive(Debug, PartialEq, Eq)]
enum Settlement {
    Waiting,
    Complete,
    Retry(&'static str),
    Stop(&'static str),
}

struct PowerGate(AtomicU64);
impl PowerGate {
    const fn new() -> Self {
        Self(AtomicU64::new(0))
    }
    fn generation(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
    fn current(&self, generation: u64) -> bool {
        generation & 1 == 0 && self.generation() == generation
    }
    fn suspend(&self) -> u64 {
        let mut previous = self.generation();
        loop {
            let next = previous.wrapping_add(2) | 1;
            match self
                .0
                .compare_exchange_weak(previous, next, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return next,
                Err(current) => previous = current,
            }
        }
    }
    fn resume(&self, generation: u64) -> bool {
        generation & 1 != 0
            && self
                .0
                .compare_exchange(generation, generation & !1, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
    }
}
static POWER: PowerGate = PowerGate::new();

#[derive(Clone, Copy)]
pub(crate) enum ReloadCause {
    Configuration,
    Routing,
}

impl State {
    fn accepts(&self, revision: u64) -> bool {
        self.revision == revision && !matches!(self.snapshot.phase, "stopped" | "revoked") && self.snapshot.failures < 3
    }
    fn before_reload(&mut self, cause: ReloadCause, authorized: bool) {
        if !authorized {
            return;
        }
        self.revision = self.revision.wrapping_add(1);
        self.snapshot.report = None;
        match cause {
            ReloadCause::Routing => {
                if !matches!(self.snapshot.phase, "stopped" | "revoked") {
                    self.snapshot.phase = "waiting";
                    self.snapshot.detail = "";
                    self.snapshot.waiting_for = Some("configuration");
                    self.snapshot.next_retry_at_ms = None;
                }
            }
            ReloadCause::Configuration => {
                self.snapshot.phase = "revoked";
                self.snapshot.detail = "自动恢复授权已失效，请验证并连接。";
                self.snapshot.waiting_for = None;
                self.snapshot.next_retry_at_ms = None;
            }
        }
    }
    fn settle(&mut self, revision: u64, power_current: bool, result: Result<(), &'static str>) -> Settlement {
        if !self.accepts(revision) {
            return Settlement::Stop("cancelled");
        }
        if !power_current {
            self.snapshot.phase = "waiting";
            self.snapshot.report = None;
            self.snapshot.waiting_for = Some("wake");
            self.snapshot.next_retry_at_ms = None;
            return Settlement::Waiting;
        }
        match result {
            Ok(()) => {
                self.snapshot = Snapshot {
                    last_success_at_ms: Some(super::ai_evidence::now_ms()),
                    ..Snapshot::default()
                };
                Settlement::Complete
            }
            Err(error) => {
                self.failed();
                if self.snapshot.phase == "stopped" {
                    Settlement::Stop(error)
                } else {
                    Settlement::Retry(error)
                }
            }
        }
    }
    fn reset(&mut self, phase: &'static str) {
        self.revision = self.revision.wrapping_add(1);
        self.snapshot = Snapshot {
            phase,
            last_success_at_ms: self.snapshot.last_success_at_ms,
            ..Snapshot::default()
        };
        super::diagnostics::automatic(self.revision, phase, self.snapshot.failures, "configured");
    }
    fn failed(&mut self) {
        self.snapshot.failures += 1;
        self.snapshot.phase = if self.snapshot.failures >= 3 {
            "stopped"
        } else {
            "retrying"
        };
        self.snapshot.detail = "自动接管未完成，已请求阻断；请检查链路和出口验证结果。";
        self.snapshot.waiting_for = None;
        self.snapshot.next_retry_at_ms =
            (self.snapshot.failures < 3).then(|| super::ai_evidence::now_ms().saturating_add(30_000));
    }
}
static STATE: LazyLock<Mutex<State>> = LazyLock::new(|| Mutex::new(State::default()));

pub(super) fn power_generation() -> u64 {
    POWER.generation()
}
pub(super) fn power_current(generation: u64) -> bool {
    POWER.current(generation)
}
pub(super) fn power_available() -> bool {
    power_current(power_generation())
}
pub(super) fn suspend_for_power(code: &'static str) -> u64 {
    // Power invalidation and result settlement share STATE so cancelled work cannot spend a retry.
    let mut state = STATE.lock();
    let generation = POWER.suspend();
    if matches!(state.snapshot.phase, "running" | "retrying" | "waiting") {
        state.snapshot.phase = "waiting";
        state.snapshot.waiting_for = Some("wake");
    }
    state.snapshot.report = None;
    state.snapshot.next_retry_at_ms = None;
    super::diagnostics::automatic(state.revision, state.snapshot.phase, state.snapshot.failures, code);
    generation
}
pub(super) fn finish_power_wake(generation: u64) {
    let _state = STATE.lock();
    POWER.resume(generation);
}

pub fn snapshot() -> Snapshot {
    observed_snapshot(&STATE.lock())
}
fn observed_snapshot(state: &State) -> Snapshot {
    let mut snapshot = state.snapshot.clone();
    snapshot.authorized = ai_saved::automatic_recipe().is_some();
    snapshot
}
pub(super) fn waiting(revision: u64, reason: &'static str) {
    let mut state = STATE.lock();
    if state.accepts(revision) {
        state.snapshot.phase = "waiting";
        state.snapshot.detail = "";
        state.snapshot.waiting_for = Some(reason);
        state.snapshot.next_retry_at_ms = None;
    }
}
pub fn revision() -> u64 {
    STATE.lock().revision
}
pub(super) fn current(revision: u64) -> bool {
    STATE.lock().revision == revision && !super::ai_residential::is_stopping()
}
pub fn cancel() -> Result<(), &'static str> {
    // Reload suspension must observe cancellation and its persisted consent as one change.
    let (running, result) = {
        let mut state = STATE.lock();
        let running = state.snapshot.phase == "running";
        state.reset("idle");
        super::diagnostics::automatic(state.revision, "idle", state.snapshot.failures, "consent_revoked");
        let result = ai_saved::cancel_automatic();
        drop(state);
        (running, result)
    };
    if running {
        super::ai_residential::request_block();
    }
    result
}
pub(super) fn revoke() -> Result<(), &'static str> {
    before_reload(ReloadCause::Configuration)
}
pub(super) fn before_reload(cause: ReloadCause) -> Result<(), &'static str> {
    let mut state = STATE.lock();
    let authorized = ai_saved::automatic_recipe().is_some();
    state.before_reload(cause, authorized);
    if authorized {
        let code = match cause {
            ReloadCause::Configuration => "consent_revoked",
            ReloadCause::Routing => "configuration_reload",
        };
        super::diagnostics::automatic(state.revision, state.snapshot.phase, state.snapshot.failures, code);
    }
    let result = match cause {
        ReloadCause::Configuration => ai_saved::cancel_automatic(),
        ReloadCause::Routing => Ok(()),
    };
    drop(state);
    result
}
pub fn configure(
    front: &str,
    policy: Option<&str>,
    expected_ip: Option<&str>,
    revision: u64,
    binding: Option<(u64, &str)>,
) -> Result<Snapshot, &'static str> {
    if !current(revision) {
        return Err("Automatic takeover request superseded");
    }
    let epoch = super::ai_residential::operation_epoch();
    if let Some((generation, receipt)) = binding {
        super::ai_residential::with_session(|session| {
            let status = session.status();
            if status.state != GuardState::Ready
                || !status.exit_verified
                || status.generation != generation
                || session.loaded_session_id().as_deref() != Some(receipt)
            {
                return Err("Manual takeover changed; automatic consent refused");
            }
            Ok(())
        })?;
    }
    // Existing backend consent and its retry budget survive every WebView recreation.
    if ai_saved::automatic_recipe().is_some() {
        return Ok(snapshot());
    }
    if binding.is_none() && revision != 0 {
        return Err("Legacy consent superseded by a manual operation");
    }
    let policy = match super::ai_verification::parse_policy(policy, expected_ip)? {
        Some(Policy::Fixed(ip)) => ExitPolicy::Fixed(ip),
        Some(Policy::IpPureResidential) => ExitPolicy::IpPureResidential,
        None => return Err("Automatic takeover requires an explicit exit policy"),
    };
    let (version, recipe) = ai_saved::saved_recipe()?;
    if recipe.front.as_deref() != Some(front) || front.is_empty() {
        return Err("Saved relay changed; complete manual takeover first");
    }
    if recipe.routing.is_none() {
        return Err("Saved native DNS routing migration requires explicit loading");
    }
    ai_saved::set_automatic(version, Some(policy))?;
    let mut state = STATE.lock();
    if state.revision != revision || super::ai_residential::operation_epoch() != epoch {
        drop(state);
        ai_saved::cancel_automatic()?;
        return Err("Automatic takeover request superseded");
    }
    state.reset(if binding.is_some() { "idle" } else { "waiting" });
    Ok(observed_snapshot(&state))
}
pub fn retry() -> Result<Snapshot, &'static str> {
    if ai_saved::automatic_recipe().is_none() {
        return Err("Automatic takeover consent is unavailable");
    }
    let mut state = STATE.lock();
    if state.snapshot.phase != "stopped" {
        return Err("Automatic takeover has not stopped");
    }
    state.reset("waiting");
    super::diagnostics::automatic(state.revision, "waiting", 0, "manual_retry");
    Ok(observed_snapshot(&state))
}

#[cfg(target_os = "macos")]
pub use worker::start;

pub(super) fn running(revision: u64, power: u64) -> bool {
    let mut state = STATE.lock();
    if !state.accepts(revision) || !power_current(power) || !super::ai_residential::recovery_allowed() {
        return false;
    }
    state.snapshot.phase = "running";
    state.snapshot.detail = "";
    state.snapshot.waiting_for = None;
    state.snapshot.next_retry_at_ms = None;
    super::diagnostics::automatic(revision, "running", state.snapshot.failures, "started");
    true
}
