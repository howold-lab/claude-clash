use crate::{
    config,
    guard::{ControlError, GROUPS, Guard, Kernel, Probe, RESIDENTIAL, State},
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize)]
pub enum Fault {
    #[default]
    None,
    Residential,
    Front,
    Authentication,
    Service429,
    Service503,
    Api,
    Select,
    ReadBack,
    Close,
    ConnectionsRemain,
    Reload,
    SleepResume,
}

pub struct FakeKernel {
    pub fault: Fault,
    pub selections: [String; GROUPS.len()],
    pub connections: usize,
    pub trace: Vec<String>,
}
impl Default for FakeKernel {
    fn default() -> Self {
        Self {
            fault: Fault::None,
            selections: std::array::from_fn(|_| RESIDENTIAL.into()),
            connections: 2,
            trace: vec![],
        }
    }
}
impl Kernel for FakeKernel {
    fn select(&mut self, group: &str, node: &str) -> Result<(), ControlError> {
        self.trace.push(format!("select {group} -> {node}"));
        if matches!(self.fault, Fault::Api | Fault::Select) {
            return Err(ControlError);
        }
        let index = GROUPS.iter().position(|g| *g == group).ok_or(ControlError)?;
        self.selections[index] = node.into();
        Ok(())
    }
    fn selected(&mut self, group: &str) -> Result<String, ControlError> {
        self.trace.push(format!("read {group}"));
        if matches!(self.fault, Fault::Api) {
            return Err(ControlError);
        }
        if matches!(self.fault, Fault::ReadBack) {
            return Ok("DIRECT".into());
        }
        Ok(self.selections[GROUPS.iter().position(|g| *g == group).ok_or(ControlError)?].clone())
    }
    fn close_protected_connections(&mut self) -> Result<(), ControlError> {
        self.trace.push("close protected connections".into());
        if matches!(self.fault, Fault::Close) {
            return Err(ControlError);
        }
        if !matches!(self.fault, Fault::ConnectionsRemain) {
            self.connections = 0;
        }
        Ok(())
    }
    fn protected_connections_empty(&mut self) -> Result<bool, ControlError> {
        self.trace.push("verify protected connections empty".into());
        Ok(self.connections == 0)
    }
}

#[derive(Serialize)]
pub struct Report {
    pub preview: String,
    pub states: Vec<State>,
    pub trace: Vec<String>,
    pub claude: State,
    pub codex_route: &'static str,
    pub exit_ip: &'static str,
    pub live_protection: bool,
}

pub fn run(base: &str, yaml: &str, index: usize, front: Option<&str>, fault: Fault) -> config::Result<Report> {
    let plan = config::compile(config::parse_yaml(base)?, config::import_node(yaml, index)?, front)?;
    config::validate_against(&plan, plan.runtime())?;
    let preview = plan.preview()?;
    let mut kernel = FakeKernel::default();
    let mut guard = Guard::default();
    guard.barrier(&mut kernel, false);
    let mut states = vec![guard.state];
    let test = guard.begin_test().ok_or("Simulation could not start test")?;
    states.push(guard.state);
    guard.finish_test(&mut kernel, test, Probe::Healthy);
    states.push(guard.state);
    guard.enable(&mut kernel, guard.generation, true);
    states.push(guard.state);
    kernel.connections = 2;
    kernel.fault = fault;
    match fault {
        Fault::Reload | Fault::SleepResume => guard.barrier(&mut kernel, false),
        _ => {
            let test = guard.begin_test().ok_or("Simulation could not start monitor")?;
            let probe = match fault {
                Fault::None => Probe::Healthy,
                Fault::Residential => Probe::ResidentialFailure,
                Fault::Front => Probe::FrontFailure,
                Fault::Authentication => Probe::AuthenticationFailure,
                Fault::Service429 => Probe::ServiceError(429),
                Fault::Service503 => Probe::ServiceError(503),
                _ => Probe::Unknown,
            };
            guard.finish_test(&mut kernel, test, probe);
        }
    }
    states.push(guard.state);
    Ok(Report {
        preview,
        states,
        trace: kernel.trace,
        claude: guard.state,
        codex_route: "ordinary_relay",
        exit_ip: "Unverified: no same-chain egress measurement",
        live_protection: false,
    })
}
