use serde::Serialize;

pub const GROUPS: [&str; 1] = ["AI Residential Claude"];
pub const LEGACY_CODEX_GROUP: &str = "AI Residential Codex";
pub const RESIDENTIAL: &str = "AI Residential Egress";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum State {
    Blocked,
    Testing,
    Ready,
    Tripped,
    Unconfirmed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Probe {
    Healthy,
    ResidentialFailure,
    FrontFailure,
    AuthenticationFailure,
    ServiceError(u16),
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    generation: u64,
    sequence: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ControlError;

// Implementations must bound every call and authenticate a local controller.
// Connection enumeration includes pre-rule connections matching the protected scope.
pub trait Kernel {
    fn select(&mut self, group: &str, node: &str) -> Result<(), ControlError>;
    fn selected(&mut self, group: &str) -> Result<String, ControlError>;
    fn close_protected_connections(&mut self) -> Result<(), ControlError>;
    fn protected_connections_empty(&mut self) -> Result<bool, ControlError>;
}

#[derive(Serialize)]
pub struct Guard {
    pub state: State,
    pub generation: u64,
    pub last_probe: Option<Probe>,
    sequence: u64,
    #[serde(skip)]
    pending: Option<Ticket>,
    #[serde(skip)]
    tested: Option<Ticket>,
}

impl Default for Guard {
    fn default() -> Self {
        Self {
            state: State::Unconfirmed,
            generation: 0,
            sequence: 0,
            pending: None,
            tested: None,
            last_probe: None,
        }
    }
}

impl Guard {
    pub fn can_enable(&self) -> bool {
        self.state == State::Blocked && self.tested.is_some() && self.pending.is_none()
    }

    // Exclusive ownership serializes effects; callers must never release it between
    // selection and read-back. Network probes run outside ownership using tickets.
    pub fn barrier(&mut self, kernel: &mut impl Kernel, tripped: bool) {
        self.generation += 1;
        self.pending = None;
        self.tested = None;
        self.state = State::Unconfirmed;
        let mut confirmed = true;
        for group in GROUPS {
            let changed = kernel.select(group, "REJECT").is_ok();
            let read_back = kernel.selected(group).is_ok_and(|s| s == "REJECT");
            confirmed &= changed && read_back;
        }
        if !confirmed {
            return;
        }
        let closed = kernel.close_protected_connections().is_ok();
        let empty = kernel.protected_connections_empty().unwrap_or(false);
        let still_blocked = GROUPS.iter().all(|g| kernel.selected(g).is_ok_and(|s| s == "REJECT"));
        if closed && empty && still_blocked {
            self.state = if tripped { State::Tripped } else { State::Blocked };
        }
    }

    pub fn begin_test(&mut self) -> Option<Ticket> {
        if !matches!(self.state, State::Blocked | State::Tripped | State::Ready) || self.pending.is_some() {
            return None;
        }
        self.sequence += 1;
        let ticket = Ticket {
            generation: self.generation,
            sequence: self.sequence,
        };
        self.pending = Some(ticket);
        self.tested = None;
        if self.state != State::Ready {
            self.state = State::Testing;
        }
        Some(ticket)
    }

    pub fn finish_test(&mut self, kernel: &mut impl Kernel, ticket: Ticket, result: Probe) {
        if self.pending != Some(ticket) || ticket.generation != self.generation {
            return;
        }
        self.pending = None;
        self.last_probe = Some(result);
        match result {
            Probe::Healthy => {
                self.tested = Some(ticket);
                if self.state != State::Ready {
                    self.state = State::Blocked;
                }
            }
            Probe::ServiceError(_) => {
                // A service response is not evidence that the proxy transport failed.
                if self.state != State::Ready {
                    self.state = State::Blocked;
                }
            }
            _ => self.barrier(kernel, true),
        }
    }

    pub(crate) fn admit_verified_egress(&mut self) -> bool {
        if self.state != State::Blocked || self.pending.is_some() {
            return false;
        }
        self.sequence += 1;
        self.tested = Some(Ticket { generation: self.generation, sequence: self.sequence });
        true
    }

    pub fn enable(&mut self, kernel: &mut impl Kernel, generation: u64, manually_confirmed: bool) -> bool {
        if generation != self.generation
            || !manually_confirmed
            || self.state != State::Blocked
            || self.tested.is_none()
            || self.pending.is_some()
        {
            return false;
        }
        self.tested = None;
        for group in GROUPS {
            if kernel.select(group, RESIDENTIAL).is_err() || !kernel.selected(group).is_ok_and(|s| s == RESIDENTIAL) {
                self.barrier(kernel, true);
                return false;
            }
        }
        self.state = State::Ready;
        true
    }
}
