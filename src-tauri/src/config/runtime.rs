use serde_yaml_ng::{Mapping, Value};
use sha2::{Digest as _, Sha256};
use smartstring::alias::String;
use std::collections::{HashMap, HashSet};

use crate::enhance::field::use_keys;

const PATCH_CONFIG_INNER: [&str; 5] = ["allow-lan", "ipv6", "log-level", "unified-delay", "tunnels"];

#[derive(Default, Clone)]
pub struct IRuntime {
    pub config: Option<Mapping>,
    pub(crate) profile_revision: Option<ProfileRevision>,
    pub(crate) dns_override: Option<super::dns::DnsOverrideState>,
    // Keys seen in the profile pipeline, including merge and script output.
    pub exists_keys: HashSet<String>,
    // TODO 或许可以用 FixMap 来存储以提升效率
    pub chain_logs: HashMap<String, Vec<(String, String)>>,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ProfileRevision {
    pub uid: String,
    digest: Vec<u8>,
    source: std::sync::Arc<Mapping>,
}

impl std::fmt::Debug for ProfileRevision {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileRevision")
            .field("uid", &self.uid)
            .finish_non_exhaustive()
    }
}

impl ProfileRevision {
    pub fn from_mapping(uid: &str, source: &Mapping) -> anyhow::Result<Self> {
        let mut canonical = serde_json::to_value(source)?;
        canonical.sort_all_objects();
        Ok(Self {
            uid: uid.into(),
            digest: Sha256::digest(serde_json::to_vec(&canonical)?).to_vec(),
            source: std::sync::Arc::new(source.clone()),
        })
    }

    pub fn source_for(&self, uid: &str, activate: bool) -> Option<Mapping> {
        (!activate && self.uid == uid).then(|| self.source.as_ref().clone())
    }

    pub fn application_state(&self, saved: Option<&Self>, running: bool) -> ProfileApplicationState {
        if !running || saved.is_none() {
            ProfileApplicationState::Unconfirmed
        } else if saved == Some(self) {
            ProfileApplicationState::Applied
        } else {
            ProfileApplicationState::Pending
        }
    }
}

#[derive(Clone, Copy, serde::Serialize, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProfileApplicationState {
    Applied,
    Pending,
    Unconfirmed,
}

impl IRuntime {
    #[inline]
    pub fn patch_config(&mut self, patch: &Mapping) {
        let config = if let Some(config) = self.config.as_mut() {
            config
        } else {
            return;
        };

        for key in PATCH_CONFIG_INNER.iter() {
            if let Some(value) = patch.get(key) {
                config.insert((*key).into(), value.clone());
            }
        }

        let Some(patch_tun) = patch.get("tun") else {
            return;
        };

        let tun_key = Value::from("tun");
        if !matches!(config.get(&tun_key), Some(Value::Mapping(_))) {
            config.insert(tun_key.clone(), Value::Mapping(Mapping::new()));
        }

        if let (Some(patch_tun_mapping), Some(Value::Mapping(tun))) = (patch_tun.as_mapping(), config.get_mut(&tun_key))
        {
            for key in use_keys(patch_tun_mapping) {
                if let Some(value) = patch_tun_mapping.get(key.as_str()) {
                    tun.insert(Value::from(key.as_str()), value.clone());
                }
            }
        }
    }

    /// Rebuilds `dialer-proxy` links from an ordered proxy chain, or removes them for `None`.
    #[inline]
    pub fn update_proxy_chain_config(&mut self, proxy_chain_config: Option<Value>) {
        let config = if let Some(config) = self.config.as_mut() {
            config
        } else {
            return;
        };

        if let Some(Value::Sequence(proxies)) = config.get_mut("proxies") {
            proxies.iter_mut().for_each(|proxy| {
                if let Some(proxy) = proxy.as_mapping_mut()
                    && proxy.get("dialer-proxy").is_some()
                {
                    proxy.remove("dialer-proxy");
                }
            });
        }

        if let Some(Value::Sequence(dialer_proxies)) = proxy_chain_config
            && let Some(Value::Sequence(proxies)) = config.get_mut("proxies")
        {
            for (i, dialer_proxy) in dialer_proxies.iter().enumerate() {
                if let Some(Value::Mapping(proxy)) =
                    proxies.iter_mut().find(|proxy| proxy.get("name") == Some(dialer_proxy))
                    && i != 0
                    && let Some(dialer_proxy) = dialer_proxies.get(i - 1)
                {
                    proxy.insert("dialer-proxy".into(), dialer_proxy.to_owned());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ProfileApplicationState, ProfileRevision};

    #[test]
    fn applied_revision_tracks_content_instead_of_yaml_formatting() -> anyhow::Result<()> {
        let original = serde_yaml_ng::from_str("proxies: [{name: relay, server: old.test, port: 9}]")?;
        let reordered = serde_yaml_ng::from_str("proxies:\n- port: 9\n  server: old.test\n  name: relay\n")?;
        let changed = serde_yaml_ng::from_str("proxies: [{name: relay, server: new.test, port: 9}]")?;
        let applied = ProfileRevision::from_mapping("subscription", &original)?;
        let same = ProfileRevision::from_mapping("subscription", &reordered)?;
        let downloaded = ProfileRevision::from_mapping("subscription", &changed)?;
        let other = ProfileRevision::from_mapping("other", &original)?;

        assert_eq!(
            applied.application_state(Some(&same), true),
            ProfileApplicationState::Applied
        );
        assert_eq!(
            applied.application_state(Some(&downloaded), true),
            ProfileApplicationState::Pending
        );
        assert_eq!(
            applied.application_state(Some(&other), true),
            ProfileApplicationState::Pending
        );
        assert_eq!(
            applied.application_state(Some(&same), false),
            ProfileApplicationState::Unconfirmed
        );
        assert_eq!(
            applied.application_state(None, true),
            ProfileApplicationState::Unconfirmed
        );
        assert_eq!(applied, ProfileRevision::from_mapping("subscription", &original)?);
        assert_eq!(applied.source_for("subscription", false), Some(original));
        assert!(applied.source_for("subscription", true).is_none());
        assert!(applied.source_for("other", false).is_none());
        assert!(!format!("{applied:?}").contains("old.test"));
        Ok(())
    }
}
