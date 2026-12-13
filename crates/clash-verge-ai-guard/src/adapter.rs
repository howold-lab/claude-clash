use crate::{
    config::{APPLICATION_PROCESSES, CODEX_PROCESSES, ROUTE_DIAGNOSTIC_EXACT, routing_scopes},
    guard::{ControlError, GROUPS, Kernel, Probe, RESIDENTIAL},
    monitor::MonitoredKernel,
};

#[derive(Clone)]
pub struct Connection {
    pub id: String,
    pub rule: String,
    pub host: String,
    pub sniff_host: String,
    pub destination_ip: Option<std::net::IpAddr>,
    pub destination_port: Option<u16>,
    pub process: String,
    pub chains: Vec<String>,
}

impl Connection {
    pub fn protected(&self) -> bool {
        self.chains
            .iter()
            .any(|c| c == RESIDENTIAL || GROUPS.contains(&c.as_str()))
            || [&self.host, &self.sniff_host]
                .iter()
                .any(|h| crate::config::residential_domain_keyword(h).is_some()
                    || ROUTE_DIAGNOSTIC_EXACT.contains(&h.trim_end_matches('.').to_ascii_lowercase().as_str()))
            || routing_scopes().iter().any(|(_, domains, processes)| {
                processes.contains(&self.process.as_str())
                    || [&self.host, &self.sniff_host].iter().any(|h| {
                        let host = h.trim_end_matches('.').to_ascii_lowercase();
                        domains
                            .iter()
                            .any(|d| host == *d || host.strip_suffix(d).is_some_and(|p| p.ends_with('.')))
                    })
            })
    }
}

pub trait Controller: Send + 'static {
    fn phase(&mut self, _: &'static str) {}
    fn select(&mut self, group: &str, node: &str) -> Result<(), ControlError>;
    fn selected(&mut self, group: &str) -> Result<String, ControlError>;
    fn connections(&mut self) -> Result<Vec<Connection>, ControlError>;
    fn close(&mut self, id: &str) -> Result<(), ControlError>;
    fn probe_node(&mut self, node: &str) -> Probe;
    fn probe_node_for_setup(&mut self, node: &str) -> Probe {
        self.probe_node(node)
    }
}

pub struct Adapter<C>(pub C, pub Vec<crate::overseas::Policy>);
impl<C> Adapter<C> {
    fn protects(&self, connection: &Connection) -> bool {
        if self.1.is_empty() {
            return connection.protected();
        }
        let ordinary_process = (CODEX_PROCESSES.contains(&connection.process.as_str())
            || APPLICATION_PROCESSES.contains(&connection.process.as_str())) && !connection.protected();
        connection
            .chains
            .iter()
            .any(|c| c == RESIDENTIAL || GROUPS.contains(&c.as_str()))
            || self
                .1
                .iter()
                .any(|p| {
                    let ip = connection.destination_ip.or_else(|| connection.host.parse().ok());
                    let address = ip.and_then(|ip| p.matching_address(ip, connection.destination_port));
                    if ip.is_some_and(|ip| p.is_lan(ip)) {
                        return address.is_none_or(|r| !r.priority) && connection.protected();
                    }
                    for raw in [&connection.host, &connection.sniff_host] {
                        let name = raw.trim_end_matches('.').to_ascii_lowercase();
                        if let Some(route) = p.matching_domain(&name).filter(|r| r.priority) {
                            return route.target == crate::overseas::RouteTarget::Residential;
                        }
                    }
                    if let Some(route) = address.filter(|r| r.priority) {
                        return route.target == crate::overseas::RouteTarget::Residential;
                    }
                    if connection.protected() || p.protects_google_login(&connection.host, &connection.sniff_host) { return true; }
                    if let Some(route) = address { return route.target == crate::overseas::RouteTarget::Residential; }
                    !ordinary_process && p.protects(&connection.host, &connection.sniff_host, ip)
                })
    }
}
impl<C: Controller> Kernel for Adapter<C> {
    fn select(&mut self, group: &str, node: &str) -> Result<(), ControlError> {
        self.0.select(group, node)
    }
    fn selected(&mut self, group: &str) -> Result<String, ControlError> {
        self.0.selected(group)
    }
    fn close_protected_connections(&mut self) -> Result<(), ControlError> {
        let connections = self.0.connections()?;
        for connection in connections {
            if !self.protects(&connection) {
                continue;
            }
            // After a failed close, leave the barrier unconfirmed instead of queuing
            // one full timeout per remaining connection. The caller still reads back.
            self.0.close(&connection.id)?;
        }
        Ok(())
    }
    fn protected_connections_empty(&mut self) -> Result<bool, ControlError> {
        let connections = self.0.connections()?;
        Ok(!connections.iter().any(|c| self.protects(c)))
    }
}
impl<C: Controller> MonitoredKernel for Adapter<C> {
    fn probe_residential(&mut self) -> Probe {
        self.0.probe_node(RESIDENTIAL)
    }
}
