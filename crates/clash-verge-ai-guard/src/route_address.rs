use crate::{
    guard::GROUPS,
    overseas::{RELAY_GROUP, RouteTarget},
    transaction::Rule,
};
use std::{
    fmt,
    net::{IpAddr, SocketAddr},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteAddress {
    pub ip: IpAddr,
    pub port: Option<u16>,
}

impl RouteAddress {
    pub fn parse(input: &str) -> Option<Self> {
        if input.contains('%') {
            return None;
        }
        if let Ok(ip) = input.parse::<IpAddr>() {
            return Some(Self {
                ip: ip.to_canonical(),
                port: None,
            });
        }
        let socket: SocketAddr = input.parse().ok()?;
        (socket.port() > 0).then_some(Self {
            ip: socket.ip().to_canonical(),
            port: Some(socket.port()),
        })
    }

    pub fn local(self) -> bool {
        self.ip.is_loopback()
            || self.ip.is_unspecified()
            || match self.ip {
                IpAddr::V4(ip) => ip.is_private() || ip.is_link_local(),
                IpAddr::V6(ip) => ip.is_unique_local() || ip.is_unicast_link_local(),
            }
    }

    pub fn matches(self, ip: IpAddr, port: Option<u16>) -> bool {
        self.ip == ip.to_canonical() && (self.port.is_none() || self.port == port)
    }

    pub(crate) fn rules(self, target: &RouteTarget) -> Vec<(String, Rule)> {
        let kind = if self.ip.is_ipv4() { "IP-CIDR" } else { "IP-CIDR6" };
        let cidr = format!("{}/{}", self.ip, if self.ip.is_ipv4() { 32 } else { 128 });
        let policy = match target {
            RouteTarget::Direct => "DIRECT",
            RouteTarget::Relay => RELAY_GROUP,
            RouteTarget::Residential => GROUPS[0],
        };
        let mut terms = vec![(format!("{kind},{cidr},no-resolve"), format!("IPCIDR,{cidr}"))];
        if let Some(port) = self.port {
            terms.push((format!("DST-PORT,{port}"), format!("DstPort,{port}")));
        }
        let compound = |terms: &[(String, String)], target: &str| {
            let raw = terms
                .iter()
                .map(|(raw, _)| format!("({raw})"))
                .collect::<Vec<_>>()
                .join(",");
            let payload = terms
                .iter()
                .map(|(_, native)| format!("({native})"))
                .collect::<Vec<_>>()
                .join(" && ");
            (
                format!("AND,({raw}),{target}"),
                Rule {
                    kind: "AND".into(),
                    payload: format!("({payload})"),
                    target: target.into(),
                    disabled: false,
                },
            )
        };
        let route = if self.port.is_some() {
            compound(&terms, policy)
        } else {
            (
                format!("{kind},{cidr},{policy},no-resolve"),
                Rule {
                    kind: "IPCIDR".into(),
                    payload: cidr,
                    target: policy.into(),
                    disabled: false,
                },
            )
        };
        if *target == RouteTarget::Direct {
            return vec![route];
        }
        terms.push(("NETWORK,UDP".into(), "Network,UDP".into()));
        vec![compound(&terms, "REJECT"), route]
    }
}

impl fmt::Display for RouteAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.port {
            Some(port) => write!(f, "{}", SocketAddr::new(self.ip, port)),
            None => write!(f, "{}", self.ip),
        }
    }
}
