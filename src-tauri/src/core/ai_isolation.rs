//! Fixed identity and execution ownership for the review-only residential fork.
pub const ENABLED: bool = true;
pub const APP_ID: &str = "local.ai-residential.clash-verge";
pub const NAME: &str = "AI Residential Guard";

/// The upstream client and installer must be built for Guard, never the old client's service.
pub fn service_namespace_isolated() -> bool {
    clash_verge_service_ipc::MACOS_APP_BUNDLE_ID == APP_ID
        && clash_verge_service_ipc::MACOS_SERVICE_ID == "local.ai-residential.clash-verge.service"
        && clash_verge_service_ipc::SERVICE_SLUG == "clash-verge-service-guard"
        && clash_verge_service_ipc::IPC_PATH.contains("clash-verge-service-guard")
}
pub fn require_isolated_service() -> anyhow::Result<()> {
    anyhow::ensure!(
        service_namespace_isolated(),
        "Guard service namespace is not isolated; the old Clash service will not be used"
    );
    Ok(())
}

pub enum Reservation {
    Upstream(clash_verge_service_ipc::execution::CoreExecutionGuard),
    #[cfg(unix)]
    Isolated(std::fs::File),
}
impl Reservation {
    pub fn release_after_exit(
        self,
        pid: u32,
        terminated: tokio::sync::oneshot::Receiver<()>,
    ) -> tokio::task::JoinHandle<()> {
        match self {
            Self::Upstream(owner) => owner.release_after_exit(pid, terminated),
            #[cfg(unix)]
            Self::Isolated(file) => tokio::spawn(async move {
                let _ = terminated.await;
                while unsafe { libc::kill(pid as i32, 0) } == 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                drop(file);
            }),
        }
    }
}
pub async fn reserve() -> anyhow::Result<Reservation> {
    #[cfg(unix)]
    if ENABLED {
        use std::os::unix::fs::OpenOptionsExt as _;
        let path = crate::utils::dirs::app_home_dir()?.join("ai-core.lock");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        file.try_lock()?;
        return Ok(Reservation::Isolated(file));
    }
    Ok(Reservation::Upstream(
        clash_verge_service_ipc::execution::reserve_sidecar().await?,
    ))
}

/// Apply last, after scripts and subscription merges, and before writing disk bytes.
pub fn runtime(mut config: serde_yaml_ng::Mapping) -> anyhow::Result<serde_yaml_ng::Mapping> {
    use serde_yaml_ng::Value;
    let tun_enabled = config.get("tun").and_then(|v| v.get("enable")).and_then(Value::as_bool) == Some(true);
    if tun_enabled {
        require_isolated_service()?;
    }
    if !config.contains_key("tun") {
        config.insert("tun".into(), serde_yaml_ng::from_str("enable: false")?);
    }
    if let Some(tun) = config.get_mut("tun").and_then(Value::as_mapping_mut) {
        tun.entry(Value::from("dns-hijack"))
            .or_insert_with(|| Value::Sequence(vec!["any:53".into()]));
    }
    for section in ["iptables", "ntp"] {
        let mut value = config
            .get(section)
            .and_then(Value::as_mapping)
            .cloned()
            .unwrap_or_default();
        value.insert("enable".into(), false.into());
        config.insert(section.into(), Value::Mapping(value));
    }
    config.insert("external-controller".into(), "".into());
    config.insert("external-controller-tls".into(), "".into());
    config.insert(
        "external-controller-unix".into(),
        crate::config::IClashTemp::guard_external_controller_ipc().into(),
    );
    config.insert("allow-lan".into(), false.into());
    config.insert("bind-address".into(), "127.0.0.1".into());
    config.insert("external-ui-url".into(), "".into());
    config.insert("geo-auto-update".into(), false.into());
    super::ai_dns::isolate(&mut config)?;
    Ok(config)
}

#[cfg(test)]
mod tests {
    #[test]
    fn blocked_ai_does_not_replace_ordinary_nodes_groups_or_rules() {
        let base = serde_yaml_ng::from_str("proxies: [{name: Ordinary, type: socks5, server: example.invalid, port: 1080}]\nproxy-groups: [{name: Proxies, type: select, proxies: [Ordinary]}]\nrules: [MATCH,Proxies]").unwrap();
        let mut base: serde_yaml_ng::Mapping = base;
        base.insert("rules".into(), serde_yaml_ng::from_str("['MATCH,Proxies']").unwrap());
        let output = clash_verge_ai_guard::config::blocked_runtime(super::runtime(base.clone()).unwrap()).unwrap();
        assert_eq!(output["proxies"][0], base["proxies"][0]);
        assert_eq!(output["proxy-groups"][0], base["proxy-groups"][0]);
        assert_eq!(
            output["rules"].as_sequence().unwrap().last(),
            base["rules"].as_sequence().unwrap().last()
        );
        for group in output["proxy-groups"].as_sequence().unwrap().iter().skip(1) {
            let expected = if group["name"].as_str() == Some(clash_verge_ai_guard::overseas::RELAY_GROUP) {
                "Ordinary"
            } else {
                "REJECT"
            };
            assert_eq!(group["proxies"][0].as_str(), Some(expected));
            assert!(
                !group["proxies"]
                    .as_sequence()
                    .unwrap()
                    .iter()
                    .any(|v| v.as_str() == Some("DIRECT"))
            );
        }
    }
    #[test]
    fn final_runtime_disables_os_mutation_and_public_controller() {
        let mut input = serde_yaml_ng::Mapping::new();
        input.insert("external-controller".into(), "0.0.0.0:9090".into());
        input.insert("allow-lan".into(), true.into());
        let output = super::runtime(input).unwrap();
        assert_eq!(output["external-controller"].as_str(), Some(""));
        assert_eq!(output["allow-lan"].as_bool(), Some(false));
        for section in ["tun", "iptables", "ntp"] {
            assert_eq!(output[section]["enable"].as_bool(), Some(false));
        }
        assert!(
            output["external-controller-unix"]
                .as_str()
                .is_some_and(|s| s.ends_with("ai-residential.sock") || s.ends_with("ai-residential-dev.sock"))
        );
        assert_ne!(super::APP_ID, "io.github.clash-verge-rev.clash-verge-rev");
    }
}

#[cfg(test)]
mod defaults_regression {
    #[test]
    fn verge_defaults_match_isolated_core_ports_without_changing_explicit_values() {
        let mut settings = crate::config::IVerge::template();
        assert_eq!(settings.verge_mixed_port, Some(17997));
        assert_eq!(settings.verge_socks_port, Some(17998));
        assert_eq!(settings.verge_port, Some(17999));
        assert_eq!(settings.verge_socks_enabled, Some(false));
        assert_eq!(settings.verge_http_enabled, Some(false));
        settings.verge_socks_port = Some(12345);
        settings.patch_config(&crate::config::IVerge::default());
        assert_eq!(settings.verge_socks_port, Some(12345));
    }
}
