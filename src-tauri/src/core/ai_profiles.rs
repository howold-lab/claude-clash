use super::{ai_auto_takeover::ExitPolicy, ai_saved::Recipe};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

type Result<T> = std::result::Result<T, &'static str>;
pub const CHANGED: &str = "Residential profile changed; refresh before connecting";

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub id: usize,
    pub version: u64,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verification {
    #[default]
    Legacy,
    Pending,
    Diagnostic,
    Fixed(IpAddr),
    IpPureResidential,
}
impl From<ExitPolicy> for Verification {
    fn from(policy: ExitPolicy) -> Self {
        match policy {
            ExitPolicy::Fixed(ip) => Self::Fixed(ip),
            ExitPolicy::IpPureResidential => Self::IpPureResidential,
        }
    }
}
impl Verification {
    pub fn parse(policy: &str, expected_ip: Option<&str>) -> Result<Self> {
        use clash_verge_ai_guard::exit_authorization::Policy;
        if policy == "fixed" && expected_ip.is_none_or(|ip| ip.trim().is_empty()) {
            return Ok(Self::Pending);
        }
        Ok(match super::ai_verification::parse_policy(Some(policy), expected_ip)? {
            Some(Policy::Fixed(ip)) => Self::Fixed(ip),
            Some(Policy::IpPureResidential) => Self::IpPureResidential,
            None => Self::Diagnostic,
        })
    }
    fn display(&self) -> (Option<&'static str>, Option<String>) {
        match self {
            Self::Legacy => (None, None),
            Self::Pending => (Some("fixed"), None),
            Self::Diagnostic => (Some("diagnostic"), None),
            Self::Fixed(ip) => (Some("fixed"), Some(ip.to_string())),
            Self::IpPureResidential => (Some("ippure"), None),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    version: u64,
    recipe: Recipe,
    verification: Verification,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profiles {
    revision: u64,
    active: Option<Selection>,
    entries: [Option<Profile>; 2],
}

#[derive(Clone, Serialize)]
pub struct ProfileStatus {
    pub id: usize,
    pub version: u64,
    pub saved: bool,
    pub front: Option<String>,
    pub policy: Option<&'static str>,
    pub expected_ip: Option<String>,
}
#[derive(Clone, Serialize)]
pub struct Snapshot {
    pub revision: u64,
    pub active: Option<Selection>,
    pub items: [ProfileStatus; 2],
}

impl Profiles {
    pub fn legacy(recipe: Option<&Recipe>, policy: Option<&ExitPolicy>) -> Self {
        let mut profiles = Self::default();
        if let Some(recipe) = recipe {
            profiles.revision = 1;
            profiles.entries[0] = Some(Profile {
                version: 1,
                recipe: recipe.clone(),
                verification: policy.cloned().map(Verification::from).unwrap_or_default(),
            });
            profiles.active = Some(Selection { id: 0, version: 1 });
        }
        profiles
    }
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            revision: self.revision,
            active: self.active,
            items: std::array::from_fn(|id| {
                let entry = self.entries[id].as_ref();
                let (policy, expected_ip) = entry.map(|p| p.verification.display()).unwrap_or_default();
                ProfileStatus {
                    id,
                    version: entry.map_or(0, |p| p.version),
                    saved: entry.is_some(),
                    front: entry.and_then(|p| p.recipe.front.clone()),
                    policy,
                    expected_ip,
                }
            }),
        }
    }
    pub fn recipe(&self, selection: Selection) -> Result<Recipe> {
        let profile = self.entries.get(selection.id).and_then(Option::as_ref).ok_or(CHANGED)?;
        if profile.version != selection.version {
            return Err(CHANGED);
        }
        Ok(profile.recipe.clone())
    }
    pub fn store(
        &mut self,
        id: usize,
        expected_revision: u64,
        recipe: Recipe,
        verification: Verification,
    ) -> Result<()> {
        if id >= self.entries.len() || expected_revision != self.revision {
            return Err(CHANGED);
        }
        let version = self.revision.checked_add(1).ok_or(CHANGED)?;
        self.entries[id] = Some(Profile {
            version,
            recipe,
            verification,
        });
        self.revision = version;
        Ok(())
    }
    pub fn activate(&mut self, selection: Selection, recipe: Recipe) -> Result<()> {
        self.recipe(selection)?;
        let verification = self.entries[selection.id].as_ref().ok_or(CHANGED)?.verification.clone();
        self.store(selection.id, self.revision, recipe, verification)?;
        self.active = Some(Selection {
            id: selection.id,
            version: self.revision,
        });
        Ok(())
    }
    pub fn replace_active(&mut self, recipe: Recipe) -> Result<()> {
        let id = self.active.map_or(0, |selection| selection.id);
        let verification = self
            .entries
            .get(id)
            .and_then(Option::as_ref)
            .map(|entry| entry.verification.clone())
            .unwrap_or_default();
        self.store(id, self.revision, recipe, verification)?;
        self.active = Some(Selection {
            id,
            version: self.revision,
        });
        Ok(())
    }
    pub fn remember_policy(&mut self, policy: ExitPolicy) -> Result<()> {
        let Some(selection) = self.active else { return Ok(()) };
        let Some(profile) = self.entries.get(selection.id).and_then(Option::as_ref) else {
            return Err(CHANGED);
        };
        let verification = Verification::from(policy);
        // A running session must never overwrite a newer saved draft.
        if profile.version != selection.version || profile.verification == verification {
            return Ok(());
        }
        self.store(selection.id, self.revision, profile.recipe.clone(), verification)?;
        self.active = Some(Selection {
            id: selection.id,
            version: self.revision,
        });
        Ok(())
    }
    pub fn clear(&mut self) -> Result<()> {
        self.revision = self.revision.checked_add(1).ok_or(CHANGED)?;
        self.entries = [None, None];
        self.active = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recipe(secret: &str) -> Recipe {
        let mut node = serde_yaml_ng::Mapping::new();
        node.insert("password".into(), secret.into());
        Recipe {
            node,
            front: Some("fixture-relay".into()),
            context: "fixture".into(),
            routing: None,
        }
    }
    fn fixed(ip: &str) -> Verification {
        Verification::parse("fixed", Some(ip)).unwrap()
    }
    #[test]
    fn an_import_can_be_saved_before_connection_settings_without_authorizing_an_exit() {
        for expected in [None, Some(""), Some(" ")] {
            assert!(matches!(Verification::parse("fixed", expected).unwrap(), Verification::Pending));
            assert!(super::super::ai_verification::parse_policy(Some("fixed"), expected).is_err());
        }
        assert!(Verification::parse("fixed", Some("invalid")).is_err());
        let mut profiles = Profiles::default();
        let mut imported = recipe("imported-secret");
        imported.front = None;
        profiles.store(1, 0, imported, Verification::Pending).unwrap();
        let restored: Profiles = serde_json::from_slice(&serde_json::to_vec(&profiles).unwrap()).unwrap();
        let snapshot = restored.snapshot();
        assert!(snapshot.active.is_none());
        assert!(snapshot.items[1].saved);
        assert!(snapshot.items[1].front.is_none());
        assert_eq!(snapshot.items[1].policy, Some("fixed"));
        assert!(snapshot.items[1].expected_ip.is_none());
        let saved = restored.recipe(Selection { id: 1, version: 1 }).unwrap();
        assert_eq!(saved.node["password"].as_str(), Some("imported-secret"));
        assert!(!serde_json::to_string(&snapshot).unwrap().contains("imported-secret"));
    }
    #[test]
    fn legacy_recipe_and_policy_become_profile_one_without_changing_credentials() {
        let profiles = Profiles::legacy(
            Some(&recipe("first-secret")),
            Some(&ExitPolicy::Fixed("203.0.113.1".parse().unwrap())),
        );
        let snapshot = profiles.snapshot();
        assert_eq!(snapshot.active.unwrap().id, 0);
        assert_eq!(snapshot.items[0].expected_ip.as_deref(), Some("203.0.113.1"));
        assert!(!snapshot.items[1].saved);
        assert_eq!(
            profiles.recipe(snapshot.active.unwrap()).unwrap().node["password"].as_str(),
            Some("first-secret")
        );
    }
    #[test]
    fn saving_either_profile_keeps_the_loaded_snapshot_until_explicit_activation() {
        let mut profiles = Profiles::legacy(Some(&recipe("first-secret")), None);
        let active = profiles.active;
        profiles
            .store(1, 1, recipe("second-secret"), fixed("203.0.113.2"))
            .unwrap();
        assert!(profiles.active == active);
        profiles
            .store(0, 2, recipe("changed-first"), fixed("203.0.113.3"))
            .unwrap();
        assert!(profiles.active == active);
        assert_ne!(profiles.snapshot().items[0].version, active.unwrap().version);
        profiles
            .remember_policy(ExitPolicy::Fixed("203.0.113.1".parse().unwrap()))
            .unwrap();
        assert_eq!(profiles.snapshot().items[0].expected_ip.as_deref(), Some("203.0.113.3"));
    }
    #[test]
    fn switching_both_directions_retains_independent_recipes_and_expected_ips() {
        let mut profiles = Profiles::legacy(
            Some(&recipe("first-secret")),
            Some(&ExitPolicy::Fixed("203.0.113.1".parse().unwrap())),
        );
        profiles
            .store(1, 1, recipe("second-secret"), fixed("203.0.113.2"))
            .unwrap();
        for id in [1, 0] {
            let selection = Selection {
                id,
                version: profiles.snapshot().items[id].version,
            };
            let candidate = profiles.recipe(selection).unwrap();
            profiles.activate(selection, candidate).unwrap();
            assert_eq!(profiles.active.unwrap().id, id);
        }
        let restored: Profiles = serde_json::from_slice(&serde_json::to_vec(&profiles).unwrap()).unwrap();
        let snapshot = restored.snapshot();
        assert_eq!(snapshot.items[0].expected_ip.as_deref(), Some("203.0.113.1"));
        assert_eq!(snapshot.items[1].expected_ip.as_deref(), Some("203.0.113.2"));
        let exposed = serde_json::to_string(&snapshot).unwrap();
        assert!(!exposed.contains("secret") && !exposed.contains("password") && !exposed.contains("context"));
    }
    #[test]
    fn changed_drafts_and_a_third_profile_cannot_replace_a_selected_recipe() {
        let mut profiles = Profiles::legacy(Some(&recipe("first")), None);
        let old = profiles.active.unwrap();
        let candidate = profiles.recipe(old).unwrap();
        profiles.store(0, 1, recipe("newer"), fixed("203.0.113.2")).unwrap();
        assert!(profiles.activate(old, candidate).is_err());
        assert!(profiles.store(1, 1, recipe("stale"), Verification::Diagnostic).is_err());
        assert!(profiles.store(2, 2, recipe("third"), Verification::Diagnostic).is_err());
        assert_eq!(profiles.snapshot().items[0].version, 2);
        assert!(!profiles.snapshot().items[1].saved);
    }
    #[test]
    fn clearing_all_profiles_removes_secrets_and_rejects_pre_clear_edits() {
        let mut profiles = Profiles::legacy(Some(&recipe("first-secret")), None);
        profiles
            .store(1, 1, recipe("second-secret"), Verification::IpPureResidential)
            .unwrap();
        profiles.clear().unwrap();
        assert!(!serde_json::to_string(&profiles).unwrap().contains("secret"));
        assert!(profiles.active.is_none());
        assert!(
            profiles
                .store(0, 2, recipe("late-secret"), Verification::Diagnostic)
                .is_err()
        );
        assert!(profiles.snapshot().items.iter().all(|item| !item.saved));
    }
}
