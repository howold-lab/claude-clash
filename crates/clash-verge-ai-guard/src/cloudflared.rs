use crate::transaction::Rule;

pub const EDGE_PORT: u16 = 7844;
// Dedicated tunnel endpoints, not Cloudflare's shared HTTPS address ranges.
// https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/tunnel-with-firewall/
pub const EDGE_ADDRESSES: &[&str] = &[
    "198.41.192.167",
    "198.41.192.67",
    "198.41.192.57",
    "198.41.192.107",
    "198.41.192.27",
    "198.41.192.7",
    "198.41.192.227",
    "198.41.192.47",
    "198.41.192.37",
    "198.41.192.77",
    "198.41.200.13",
    "198.41.200.193",
    "198.41.200.33",
    "198.41.200.233",
    "198.41.200.53",
    "198.41.200.63",
    "198.41.200.113",
    "198.41.200.73",
    "198.41.200.43",
    "198.41.200.23",
    "2606:4700:a0::1",
    "2606:4700:a0::2",
    "2606:4700:a0::3",
    "2606:4700:a0::4",
    "2606:4700:a0::5",
    "2606:4700:a0::6",
    "2606:4700:a0::7",
    "2606:4700:a0::8",
    "2606:4700:a0::9",
    "2606:4700:a0::10",
    "2606:4700:a8::1",
    "2606:4700:a8::2",
    "2606:4700:a8::3",
    "2606:4700:a8::4",
    "2606:4700:a8::5",
    "2606:4700:a8::6",
    "2606:4700:a8::7",
    "2606:4700:a8::8",
    "2606:4700:a8::9",
    "2606:4700:a8::10",
];

pub fn firewall_rules() -> String {
    format!(
        "table <tsks_cloudflared> const {{ {} }}\n\
         pass out quick proto tcp to <tsks_cloudflared> port {EDGE_PORT} flags any no state\n\
         pass out quick proto udp to <tsks_cloudflared> port {EDGE_PORT} no state\n",
        EDGE_ADDRESSES.join(", ")
    )
}

pub(crate) fn rules() -> impl Iterator<Item = (String, Rule)> {
    EDGE_ADDRESSES.iter().map(|address| {
        let (kind, prefix) = if address.contains(':') {
            ("IP-CIDR6", 128)
        } else {
            ("IP-CIDR", 32)
        };
        let cidr = format!("{address}/{prefix}");
        (
            format!("AND,(({kind},{cidr},no-resolve),(DST-PORT,{EDGE_PORT})),DIRECT"),
            Rule {
                kind: "AND".into(),
                payload: format!("((IPCIDR,{cidr}) && (DstPort,{EDGE_PORT}))"),
                target: "DIRECT".into(),
                disabled: false,
            },
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::HashSet, net::IpAddr};

    #[test]
    fn firewall_exception_is_limited_to_dedicated_edges_and_tunnel_port() {
        let addresses: HashSet<IpAddr> = EDGE_ADDRESSES.iter().map(|address| address.parse().unwrap()).collect();
        assert_eq!(addresses.len(), 40);
        assert!(addresses.contains(&"198.41.192.27".parse().unwrap()));
        assert!(addresses.contains(&"198.41.200.193".parse().unwrap()));
        assert!(!addresses.contains(&"1.1.1.1".parse().unwrap()));
        let firewall = firewall_rules();
        let passes: Vec<_> = firewall.lines().filter(|line| line.starts_with("pass ")).collect();
        assert_eq!(passes.len(), 2);
        assert!(
            passes
                .iter()
                .all(|line| line.contains("to <tsks_cloudflared> port 7844 ") && line.ends_with("no state"))
        );
        assert!(
            passes
                .iter()
                .any(|line| line.contains("proto tcp ") && line.contains("flags any"))
        );
        assert!(passes.iter().any(|line| line.contains("proto udp ")));
        assert!(!firewall.contains("tsks_allow") && !firewall.contains("port 443"));
    }
}
