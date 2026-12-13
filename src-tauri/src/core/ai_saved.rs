//! Private, plaintext residential settings, outside normal configuration backups.
use serde::{Deserialize, Serialize};
use serde_yaml_ng::Mapping;
#[cfg(unix)]
use std::os::{
    fd::{AsRawFd as _, FromRawFd as _},
    unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _},
};
use std::{
    fs::{File, OpenOptions},
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex},
};
type Result<T> = std::result::Result<T, &'static str>;
const ERROR: &str = "Saved residential storage unavailable or unsafe";
const MAX_RECORD_BYTES: usize = 4_194_304;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Resume {
    Manual,
    Running,
    Clean,
    Recovering,
    Fault,
    Invalidated,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    pub node: Mapping,
    pub front: Option<String>,
    pub context: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing: Option<clash_verge_ai_guard::overseas::Policy>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    schema: u8,
    pub version: u64,
    pub resume: Resume,
    pub recipe: Option<Recipe>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub automatic: Option<super::ai_auto_takeover::ExitPolicy>,
    // Legacy settings remain readable, but renewal no longer grants runtime permission.
    #[serde(default)]
    pub automatic_renew: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profiles: Option<super::ai_profiles::Profiles>,
}
impl Default for Record {
    fn default() -> Self {
        Self {
            schema: 1,
            version: 0,
            resume: Resume::Manual,
            recipe: None,
            automatic: None,
            automatic_renew: false,
            profiles: None,
        }
    }
}
impl Record {
    fn profiles(&mut self) -> &mut super::ai_profiles::Profiles {
        self.profiles.get_or_insert_with(|| {
            super::ai_profiles::Profiles::legacy(self.recipe.as_ref(), self.automatic.as_ref())
        })
    }
    fn claim(&mut self) -> Option<(u64, Recipe)> {
        let candidate = if self.resume == Resume::Clean {
            self.recipe.clone().map(|p| (self.version, p))
        } else {
            None
        };
        self.resume = if candidate.is_some() {
            Resume::Recovering
        } else if matches!(self.resume, Resume::Running | Resume::Recovering) {
            Resume::Fault
        } else {
            self.resume
        };
        candidate
    }
    fn latch(&mut self, reason: Resume) {
        if self.recipe.is_some()
            && !(reason == Resume::Invalidated && matches!(self.resume, Resume::Manual | Resume::Fault))
        {
            self.resume = reason;
        }
    }
    const fn arm(&mut self, version: u64) -> Result<()> {
        if self.version != version || self.recipe.is_none() {
            return Err("Saved residential version changed");
        }
        self.resume = Resume::Running;
        Ok(())
    }
    fn clean(&mut self, version: u64) {
        if self.version == version && self.resume == Resume::Running {
            self.resume = Resume::Clean;
        }
    }
}

#[derive(Clone, Serialize)]
pub struct SavedStatus {
    pub saved: bool,
    pub version: u64,
    pub resume: Resume,
    pub error: Option<&'static str>,
    pub profiles: super::ai_profiles::Snapshot,
}
struct State {
    record: Record,
    error: Option<&'static str>,
}
static STATE: LazyLock<Mutex<State>> = LazyLock::new(|| {
    Mutex::new(State {
        record: Record::default(),
        error: None,
    })
});
fn path() -> Result<PathBuf> {
    crate::utils::dirs::app_home_dir()
        .map(|p| p.with_file_name(format!("{}.residential-private", crate::utils::dirs::APP_ID)))
        .map_err(|_| ERROR)
}
// Hold a directory descriptor across all operations; never follow a file symlink.
struct Store {
    directory: File,
    _lock: File,
}
#[cfg(unix)]
impl Store {
    fn open(path: &Path) -> Result<Self> {
        for parent in path.parent().ok_or(ERROR)?.ancestors() {
            let m = std::fs::symlink_metadata(parent).map_err(|_| ERROR)?;
            if !m.is_dir()
                || m.file_type().is_symlink()
                || (m.uid() != 0 && m.uid() != unsafe { libc::geteuid() })
                || m.mode() & 0o022 != 0
            {
                return Err(ERROR);
            }
        }
        match std::fs::DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(_) => return Err(ERROR),
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| ERROR)?;
        let m = directory.metadata().map_err(|_| ERROR)?;
        if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o777 != 0o700 {
            return Err(ERROR);
        }
        let lock = Self::file(&directory, c"lock", libc::O_RDWR | libc::O_CREAT)?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(ERROR);
        }
        Ok(Self { directory, _lock: lock })
    }
    fn file(dir: &File, name: &std::ffi::CStr, flags: i32) -> Result<File> {
        let fd = unsafe {
            libc::openat(
                dir.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(ERROR);
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let m = file.metadata().map_err(|_| ERROR)?;
        if !m.is_file() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o777 != 0o600 || m.nlink() != 1 {
            return Err(ERROR);
        }
        Ok(file)
    }
    fn read(&self) -> Result<Record> {
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                c"settings.json".as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return if std::io::Error::last_os_error().kind() == std::io::ErrorKind::NotFound {
                Ok(Record::default())
            } else {
                Err(ERROR)
            };
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let m = file.metadata().map_err(|_| ERROR)?;
        if !m.is_file()
            || m.uid() != unsafe { libc::geteuid() }
            || m.mode() & 0o777 != 0o600
            || m.nlink() != 1
            || m.len() > MAX_RECORD_BYTES as u64
        {
            return Err(ERROR);
        }
        let mut bytes = Vec::new();
        file.take((MAX_RECORD_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| ERROR)?;
        let mut record: Record = serde_json::from_slice(&bytes).map_err(|_| ERROR)?;
        if record.schema != 1 {
            return Err(ERROR);
        }
        record.profiles();
        Ok(record)
    }
    fn write(&self, record: &Record) -> Result<()> {
        // Reject an unsafe existing destination even though rename would replace it.
        self.read()?;
        let name = std::ffi::CString::new(format!("pending-{}", nanoid::nanoid!())).map_err(|_| ERROR)?;
        let result = (|| {
            let mut file = Self::file(&self.directory, &name, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL)?;
            let bytes = serde_json::to_vec(record).map_err(|_| ERROR)?;
            if bytes.len() > MAX_RECORD_BYTES {
                return Err(ERROR);
            }
            file.write_all(&bytes)
                .and_then(|()| file.sync_all())
                .map_err(|_| ERROR)?;
            if unsafe {
                libc::renameat(
                    self.directory.as_raw_fd(),
                    name.as_ptr(),
                    self.directory.as_raw_fd(),
                    c"settings.json".as_ptr(),
                )
            } != 0
            {
                return Err(ERROR);
            }
            self.directory.sync_all().map_err(|_| ERROR)
        })();
        if result.is_err() {
            unsafe {
                libc::unlinkat(self.directory.as_raw_fd(), name.as_ptr(), 0);
            }
        }
        result
    }
}
fn update<T>(op: impl FnOnce(&mut Record) -> Result<T>) -> Result<T> {
    let mut state = STATE.lock().map_err(|_| ERROR)?;
    let result = (|| {
        let store = Store::open(&path()?)?;
        let mut record = store.read()?;
        if record.version < state.record.version {
            return Err(ERROR);
        }
        let value = op(&mut record)?;
        store.write(&record)?;
        state.record = record;
        Ok(value)
    })();
    state.error = result.as_ref().err().copied();
    result
}
pub fn status() -> SavedStatus {
    let s = STATE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let profiles = s.record.profiles.as_ref().map(super::ai_profiles::Profiles::snapshot).unwrap_or_else(|| {
        super::ai_profiles::Profiles::legacy(s.record.recipe.as_ref(), s.record.automatic.as_ref()).snapshot()
    });
    SavedStatus {
        saved: s.record.recipe.is_some() || profiles.items.iter().any(|profile| profile.saved),
        version: s.record.version,
        resume: s.record.resume,
        error: s.error,
        profiles,
    }
}
pub fn claim_boot() -> Result<Option<(u64, Recipe)>> {
    update(|r| Ok(r.claim()))
}
pub fn save(recipe: Recipe) -> Result<u64> {
    update(|r| {
        r.profiles().replace_active(recipe.clone())?;
        r.version = r.version.checked_add(1).ok_or(ERROR)?;
        r.recipe = Some(recipe);
        r.automatic = None;
        r.automatic_renew = false;
        r.resume = Resume::Manual;
        Ok(r.version)
    })
}

pub fn automatic_recipe() -> Option<(u64, Recipe, super::ai_auto_takeover::ExitPolicy)> {
    let state = STATE.lock().ok()?;
    if state.error.is_some() { return None; }
    Some((state.record.version, state.record.recipe.clone()?, state.record.automatic.clone()?))
}

pub fn saved_recipe() -> Result<(u64, Recipe)> {
    let state = STATE.lock().map_err(|_| ERROR)?;
    if state.error.is_some() { return Err(ERROR); }
    Ok((state.record.version, state.record.recipe.clone().ok_or("No saved residential configuration")?))
}

pub fn set_automatic(version: u64, policy: Option<super::ai_auto_takeover::ExitPolicy>) -> Result<()> {
    update(|record| {
        if record.version != version || policy.is_some() && record.recipe.is_none() {
            return Err("Saved configuration changed; refresh before loading");
        }
        record.automatic_renew = false;
        if let Some(policy) = &policy {
            record.profiles().remember_policy(policy.clone())?;
        }
        record.automatic = policy;
        Ok(())
    })
}

pub fn cancel_automatic() -> Result<()> {
    {
        let state = STATE.lock().map_err(|_| ERROR)?;
        if state.record.automatic.is_none() && state.error.is_none() { return Ok(()); }
    }
    update(|record| { record.automatic = None; record.automatic_renew = false; Ok(()) })
}

pub fn routing_for_load(recipe: &mut Recipe, all_overseas: Option<bool>) -> Result<()> {
    if all_overseas == Some(true) || recipe.routing.is_none() {
        recipe.routing = Some(domestic_routing_policy()?);
    }
    Ok(())
}
pub fn refresh_routing(recipe: &mut Recipe, base: &Mapping, front: Option<&str>) -> Result<()> {
    recipe.routing = Some(global_routing(
        recipe.routing.clone(),
        base,
        front.or(recipe.front.as_deref()),
    )?);
    Ok(())
}
pub fn global_routing(
    routing: Option<clash_verge_ai_guard::overseas::Policy>,
    base: &Mapping,
    front: Option<&str>,
) -> Result<clash_verge_ai_guard::overseas::Policy> {
    let base = clash_verge_ai_guard::config::without_owned(base.clone())?;
    let mut policy = routing.map(Ok).unwrap_or_else(default_routing_policy)?;
    crate::config::routing::load(&base, &policy)?.apply(&mut policy, &base, front);
    policy.validate()?;
    Ok(policy)
}
/// Rebind only the relay; credentials never cross IPC or leave this backend object.
pub fn rebound(recipe: &Recipe, base: &Mapping, front: &str) -> Result<Recipe> {
    if front.is_empty()
        || clash_verge_ai_guard::config::is_owned(front)
        || matches!(front, "DIRECT" | "REJECT" | "PASS")
    {
        return Err("Select a valid relay node or group");
    }
    preflight_routing(base, &recipe.node, Some(front), recipe.routing.as_ref())?;
    Ok(Recipe {
        node: recipe.node.clone(),
        front: Some(front.to_owned()),
        context: fingerprint(base)?,
        routing: recipe.routing.clone(),
    })
}
pub fn load_rebound<C: clash_verge_ai_guard::transaction::TransactionController>(
    session: &mut clash_verge_ai_guard::transaction::Session<C>,
    base: Mapping,
    candidate: Recipe,
    current: impl Fn() -> bool,
    commit: impl FnOnce(Recipe) -> Result<u64>,
) -> Result<(clash_verge_ai_guard::transaction::Status, u64)> {
    if !current() {
        session.invalidate();
        return Err("Operation superseded");
    }
    let result = session.stage_with_routing(
        base,
        candidate.node.clone(),
        candidate.front.as_deref(),
        candidate.routing.as_ref(),
    );
    if !current() {
        session.invalidate();
        return Err("Operation superseded");
    }
    match result {
        Err(error) => {
            session.invalidate();
            return Err(error);
        }
        Ok(status) if !status.test_passed => {
            session.invalidate();
            return Err("probe_failed");
        }
        Ok(_) => {}
    }
    match commit(candidate) {
        Ok(version) => Ok((session.status(), version)),
        Err(error) => {
            session.invalidate();
            Err(error)
        }
    }
}
pub fn save_if_version(expected: u64, recipe: Recipe) -> Result<u64> {
    save_loaded_profile(expected, recipe, None)
}
pub fn save_loaded_profile(expected: u64, recipe: Recipe, profile: Option<super::ai_profiles::Selection>) -> Result<u64> {
    update(|r| {
        if r.version != expected {
            return Err("Saved configuration changed; reload its status");
        }
        if let Some(profile) = profile {
            r.profiles().activate(profile, recipe.clone())?;
        }
        r.version = r.version.checked_add(1).ok_or(ERROR)?;
        r.recipe = Some(recipe);
        r.resume = Resume::Manual;
        Ok(r.version)
    })
}
pub fn recipe_for_load(profile: Option<super::ai_profiles::Selection>) -> Result<(u64, Recipe)> {
    update(|r| {
        let recipe = if let Some(profile) = profile {
            r.profiles().recipe(profile)?
        } else {
            r.recipe.clone().ok_or("No saved residential configuration")?
        };
        r.resume = Resume::Manual;
        Ok((r.version, recipe))
    })
}
pub fn profile_recipe(profile: super::ai_profiles::Selection) -> Result<Recipe> {
    let mut state = STATE.lock().map_err(|_| ERROR)?;
    if state.error.is_some() { return Err(ERROR); }
    state.record.profiles().recipe(profile)
}
pub fn save_profile(id: usize, expected_revision: u64, recipe: Recipe, policy: super::ai_profiles::Verification) -> Result<SavedStatus> {
    // Rejecting a stale draft must not revoke the running session's recovery.
    update(|record| Ok(record.profiles().store(id, expected_revision, recipe, policy)))??;
    Ok(status())
}
pub fn latch(reason: Resume) -> Result<()> {
    let current = status();
    if current.error.is_none()
        && (!current.saved
            || current.resume == reason
            || reason == Resume::Invalidated && matches!(current.resume, Resume::Manual | Resume::Fault))
    {
        return Ok(());
    }
    update(|r| {
        r.latch(reason);
        Ok(())
    })
}
pub fn arm(version: u64) -> Result<()> {
    update(|r| r.arm(version))
}
pub fn clean(version: u64) -> Result<()> {
    update(|r| {
        r.clean(version);
        Ok(())
    })
}
pub fn boot_valid(version: u64) -> bool {
    let s = status();
    s.error.is_none() && s.version == version && s.resume == Resume::Recovering
}
pub fn recovery_current(version: u64) -> bool {
    let s = status();
    s.error.is_none() && s.version == version && matches!(s.resume, Resume::Recovering | Resume::Running)
}
pub fn clear() -> Result<()> {
    update(|r| {
        r.profiles().clear()?;
        r.version = r.version.checked_add(1).ok_or(ERROR)?;
        r.recipe = None;
        r.automatic = None;
        r.resume = Resume::Manual;
        Ok(())
    })
}
pub fn verify_running(version: u64) -> Result<()> {
    let mut state = STATE.lock().map_err(|_| ERROR)?;
    let result = (|| {
        let record = Store::open(&path()?)?.read()?;
        if record.version != version || record.resume != Resume::Running || record.recipe.is_none() {
            return Err(ERROR);
        }
        Ok(())
    })();
    state.error = result.as_ref().err().copied();
    result
}
#[cfg(test)]
pub fn preflight(base: &Mapping, node: &Mapping, front: Option<&str>) -> Result<()> {
    preflight_routing(base, node, front, None)
}
static RUNTIME_ISSUE: Mutex<Option<&'static str>> = Mutex::new(None);
pub fn runtime_issue() -> Option<&'static str> {
    *RUNTIME_ISSUE.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}
pub(super) fn confirm_runtime() {
    *RUNTIME_ISSUE.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
}
pub(super) fn record_applied_runtime(config: Option<&Mapping>) {
    *RUNTIME_ISSUE.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = config
        .and_then(|config| config.get(clash_verge_ai_guard::overseas_dns::INCOMPLETE))
        .map(|_| "Applied residential DNS configuration is incomplete");
}
pub fn blocked_runtime(config: Mapping) -> Result<Mapping> {
    let recipe = Store::open(&path()?)?.read()?.recipe;
    let base = clash_verge_ai_guard::config::without_owned(config)?;
    let policy = Some(global_routing(
        recipe.as_ref().map(|recipe| recipe.routing.clone().map(Ok)
            .unwrap_or_else(domestic_routing_policy)).transpose()?,
        &base,
        recipe.as_ref().and_then(|recipe| recipe.front.as_deref()),
    )?);
    let placeholder = clash_verge_ai_guard::config::import_node(
        "proxies: [{type: socks5, server: unavailable.invalid, port: 9}]",
        0,
    )?;
    let result = clash_verge_ai_guard::config::compile_with_routing(base.clone(), placeholder, None, policy.as_ref());
    match result {
        Ok(plan) => Ok(plan.runtime().clone()),
        Err(error) => clash_verge_ai_guard::overseas_dns::unavailable_runtime(
            base, policy.as_ref().ok_or("Residential routing is not configured")?, error,
        ),
    }
}

pub fn default_routing_policy() -> Result<clash_verge_ai_guard::overseas::Policy> {
    domestic_routing_policy()
}

pub fn domestic_routing_policy() -> Result<clash_verge_ai_guard::overseas::Policy> {
    let domains = include_str!("../../resources/domestic-routing/allow-list.sorl")
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with([';', '[']))
        .filter(|s| !s.chars().all(|c| c.is_ascii_digit() || c == '.' || c == '*'))
        .map(str::to_ascii_lowercase)
        .collect();
    let ip: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(include_str!("../../resources/domestic-routing/cncidr.yaml"))
            .map_err(|_| "Domestic IP source is invalid")?;
    let policy = clash_verge_ai_guard::overseas::Policy {
        domestic_domains: domains,
        builtin_direct: true,
        domestic_cidrs: ip
            .get("payload")
            .and_then(|v| v.as_sequence())
            .ok_or("Domestic IP list is missing")?
            .iter()
            .map(|v| v.as_str().map(str::to_owned).ok_or("Invalid domestic IP entry"))
            .collect::<Result<Vec<_>>>()?,
        lan_cidrs: [
            "0.0.0.0/8",
            "198.18.0.0/16",
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "::1/128",
            "fc00::/7",
            "fe80::/10",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
        ..Default::default()
    };
    policy.validate()?;
    Ok(policy)
}

pub fn preflight_routing(
    base: &Mapping,
    node: &Mapping,
    front: Option<&str>,
    routing: Option<&clash_verge_ai_guard::overseas::Policy>,
) -> Result<()> {
    clash_verge_ai_guard::config::compile_with_routing(
        clash_verge_ai_guard::config::without_owned(base.clone())?,
        node.clone(),
        front,
        routing,
    )
    .map(|_| ())
}
pub fn recover_session<C: clash_verge_ai_guard::transaction::TransactionController>(
    session: &mut clash_verge_ai_guard::transaction::Session<C>,
    base: Mapping,
    recipe: Recipe,
    current: impl Fn() -> bool,
    arm: impl FnOnce() -> Result<()>,
) -> Result<clash_verge_ai_guard::transaction::Status> {
    let result = (|| {
        if !current() {
            return Err("Saved recovery cancelled");
        }
        if fingerprint(&base)? != recipe.context {
            return Err("Saved configuration context changed; manual recovery required");
        }
        if recipe.routing.is_none() {
            return Err("Saved native DNS routing migration requires explicit loading");
        }
        let state = session.stage_with_routing(base, recipe.node, recipe.front.as_deref(), recipe.routing.as_ref())?;
        if !state.test_passed || !current() {
            return Err("Saved recovery requires a current successful test");
        }
        if !session.status().exit_verified {
            return Err("Saved recovery requires current residential exit evidence");
        }
        arm()?;
        // Version/cancellation checks remain effective after durable intent writes.
        if !current() {
            return Err("Saved recovery cancelled");
        }
        session.enable(state.generation)
    })();
    if result.is_err() {
        session.invalidate();
    }
    result
}
pub fn fingerprint(base: &Mapping) -> Result<String> {
    use sha2::{Digest as _, Sha256};
    let base = clash_verge_ai_guard::config::without_owned(base.clone())?;
    let bytes = serde_yaml_ng::to_string(&base).map_err(|_| ERROR)?;
    Ok(Sha256::digest(bytes.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

#[cfg(not(unix))]
impl Store {
    fn open(_: &Path) -> Result<Self> {
        Err(ERROR)
    }
    fn read(&self) -> Result<Record> {
        Err(ERROR)
    }
    fn write(&self, _: &Record) -> Result<()> {
        Err(ERROR)
    }
}
#[cfg(all(test, unix))]
#[allow(clippy::expect_used, reason = "Offline tests assert fixture setup and outcomes")]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    fn temp() -> PathBuf {
        std::env::temp_dir()
            .canonicalize()
            .expect("offline fixture")
            .join(format!("guard-fake-store-{}", nanoid::nanoid!()))
    }
    #[test]
    fn private_atomic_roundtrip_and_clear() {
        let path = temp();
        let store = Store::open(&path).expect("offline fixture");
        let record = Record {
            version: 7,
            recipe: Some(Recipe {
                node: serde_yaml_ng::from_str("password: invented-test-only").expect("offline fixture"),
                front: None,
                context: "fixture".into(),
                routing: None,
            }),
            ..Record::default()
        };
        store.write(&record).expect("offline fixture");
        assert_eq!(store.read().expect("offline fixture").version, 7);
        assert_eq!(std::fs::metadata(&path).expect("offline fixture").mode() & 0o777, 0o700);
        assert_eq!(
            std::fs::metadata(path.join("settings.json"))
                .expect("offline fixture")
                .mode()
                & 0o777,
            0o600
        );
        store.write(&Record::default()).expect("offline fixture");
        assert!(
            !std::fs::read_to_string(path.join("settings.json"))
                .expect("offline fixture")
                .contains("invented-test-only")
        );
        drop(store);
        std::fs::remove_dir_all(path).expect("offline fixture");
    }
    #[test]
    fn large_routing_record_roundtrip_and_legacy_default() {
        let path = temp();
        let store = Store::open(&path).expect("offline fixture");
        let routing = clash_verge_ai_guard::overseas::Policy {
            domestic_domains: (0..4000).map(|i| format!("domestic-{i}.example.test")).collect(),
            domestic_cidrs: vec!["1.0.1.0/24".into()],
            lan_cidrs: vec!["192.168.0.0/16".into()],
            exclusions: vec!["apple.com".into()],
            ..Default::default()
        };
        let record = Record {
            recipe: Some(Recipe {
                node: Mapping::new(),
                front: Some("Proxies".into()),
                context: "synthetic".into(),
                routing: Some(routing.clone()),
            }),
            ..Record::default()
        };
        assert!(serde_json::to_vec(&record).unwrap().len() > 65536);
        store.write(&record).expect("large private record");
        assert!(store.read().unwrap().recipe.unwrap().routing == Some(routing));
        let legacy: Recipe = serde_json::from_str(r#"{"node":{},"front":null,"context":"legacy"}"#).unwrap();
        assert!(legacy.routing.is_none());
        drop(store);
        std::fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn automatic_reload_preserves_custom_routing_and_only_explicit_all_replaces_it() {
        let custom = clash_verge_ai_guard::overseas::Policy {
            domestic_domains: vec!["custom.example.test".into()],
            domestic_cidrs: vec!["203.0.113.0/24".into()],
            lan_cidrs: vec!["192.168.0.0/16".into()],
            exclusions: vec!["apple.com".into()],
            ..Default::default()
        };
        let mut recipe = Recipe { node: Mapping::new(), front: Some("relay".into()), context: "fixture".into(), routing: Some(custom.clone()) };
        for choice in [None, Some(false)] {
            routing_for_load(&mut recipe, choice).unwrap();
            assert!(recipe.routing.as_ref() == Some(&custom));
        }
        routing_for_load(&mut recipe, Some(true)).unwrap();
        assert!(recipe.routing.as_ref() != Some(&custom));
        let mut record = Record { recipe: Some(recipe), automatic: Some(super::super::ai_auto_takeover::ExitPolicy::IpPureResidential), automatic_renew: true, ..Record::default() };
        let restored: Record = serde_json::from_slice(&serde_json::to_vec(&record).unwrap()).unwrap();
        assert!(restored.automatic.is_some());
        assert!(restored.automatic_renew);
        let mut legacy = serde_json::to_value(&record).unwrap();
        legacy.as_object_mut().unwrap().remove("automatic_renew");
        let legacy: Record = serde_json::from_value(legacy).unwrap();
        assert!(legacy.automatic.is_some());
        assert!(!legacy.automatic_renew);
        record.automatic = None;
        record.automatic_renew = false;
        let value = serde_json::to_value(record).unwrap();
        assert!(value.get("automatic").is_none());
        assert!(serde_json::from_value::<Record>(value).unwrap().automatic.is_none());
    }
    #[test]
    fn rejects_public_symlink_corrupt_and_concurrent_storage() {
        let path = temp();
        let store = Store::open(&path).expect("offline fixture");
        assert!(Store::open(&path).is_err());
        symlink("missing", path.join("settings.json")).expect("offline fixture");
        assert!(store.read().is_err());
        assert!(store.write(&Record::default()).is_err());
        std::fs::remove_file(path.join("settings.json")).expect("offline fixture");
        store.write(&Record::default()).expect("offline fixture");
        std::fs::set_permissions(path.join("settings.json"), std::fs::Permissions::from_mode(0o644))
            .expect("offline fixture");
        assert!(store.read().is_err());
        std::fs::set_permissions(path.join("settings.json"), std::fs::Permissions::from_mode(0o600))
            .expect("offline fixture");
        std::fs::write(path.join("settings.json"), "invalid-json").expect("offline fixture");
        assert!(store.read().is_err());
        drop(store);
        let link = temp();
        symlink(&path, &link).expect("offline fixture");
        assert!(Store::open(&link).is_err());
        std::fs::remove_file(link).expect("offline fixture");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("offline fixture");
        assert!(Store::open(&path).is_err());
        std::fs::remove_dir_all(path).expect("offline fixture");
    }
    fn saved_record() -> Record {
        Record {
            version: 2,
            recipe: Some(Recipe {
                node: Mapping::new(),
                front: None,
                context: "fake".into(),
                routing: None,
            }),
            ..Record::default()
        }
    }
    #[test]
    fn only_clean_enabled_shutdown_can_resume_once() {
        let mut r = saved_record();
        assert!(r.claim().is_none());
        r.arm(2).expect("offline fixture");
        r.clean(2);
        assert!(r.claim().is_some());
        assert_eq!(r.resume, Resume::Recovering);
        assert!(r.claim().is_none());
        assert_eq!(r.resume, Resume::Fault);
        r.arm(2).expect("offline fixture");
        assert!(r.claim().is_none());
        assert_eq!(r.resume, Resume::Fault);
    }
    #[test]
    fn manual_fault_reload_and_stale_versions_cannot_resume() {
        for reason in [Resume::Manual, Resume::Fault, Resume::Invalidated] {
            let mut r = saved_record();
            r.arm(2).expect("offline fixture");
            r.latch(reason);
            r.clean(2);
            assert!(r.claim().is_none());
            assert!(r.arm(1).is_err());
            r.clean(1);
            assert!(r.claim().is_none());
        }
        let mut r = saved_record();
        r.latch(Resume::Fault);
        r.latch(Resume::Invalidated);
        assert_eq!(r.resume, Resume::Fault);
        r.latch(Resume::Manual);
        r.latch(Resume::Invalidated);
        assert_eq!(r.resume, Resume::Manual);
    }
    #[test]
    fn status_excludes_recipe_and_credentials() {
        let view = SavedStatus {
            saved: true,
            version: 2,
            resume: Resume::Manual,
            error: None,
            profiles: super::super::ai_profiles::Profiles::legacy(saved_record().recipe.as_ref(), None).snapshot(),
        };
        let json = serde_json::to_value(view).expect("offline fixture");
        assert_eq!(json.as_object().expect("offline fixture").len(), 5);
        assert!(json.get("recipe").is_none());
        assert!(!json.to_string().contains("password"));
    }
    #[test]
    fn offline_profile_edits_preserve_active_recovery_and_private_roundtrip() {
        use super::super::{ai_auto_takeover::ExitPolicy, ai_profiles::{Selection, Verification}};
        let path = temp();
        let store = Store::open(&path).unwrap();
        let mut record = saved_record();
        record.resume = Resume::Running;
        let policy = ExitPolicy::Fixed("203.0.113.1".parse().unwrap());
        record.automatic = Some(policy.clone());
        let original = serde_json::to_vec(&record.recipe).unwrap();
        let version = record.version;
        let mut second = record.recipe.clone().unwrap();
        second.node.insert("password".into(), "second-private-password".into());
        record.profiles().store(1, 1, second, Verification::Fixed("203.0.113.2".parse().unwrap())).unwrap();
        assert_eq!(record.version, version);
        assert_eq!(record.resume, Resume::Running);
        assert!(record.automatic == Some(policy));
        assert_eq!(serde_json::to_vec(&record.recipe).unwrap(), original);
        store.write(&record).unwrap();
        let restored = store.read().unwrap();
        let profiles = restored.profiles.as_ref().unwrap();
        assert_eq!(profiles.recipe(Selection { id: 1, version: 2 }).unwrap().node["password"].as_str(), Some("second-private-password"));
        assert!(!serde_json::to_string(&profiles.snapshot()).unwrap().contains("private-password"));
        drop(store);
        std::fs::remove_dir_all(path).unwrap();
    }
    #[derive(Default)]
    struct Fake {
        selected: std::collections::HashMap<String, String>,
        probe: Option<clash_verge_ai_guard::guard::Probe>,
        api_failed: bool,
        loaded: usize,
        mixed_port: Option<u64>,
    }
    impl clash_verge_ai_guard::adapter::Controller for Fake {
        fn select(
            &mut self,
            group: &str,
            node: &str,
        ) -> std::result::Result<(), clash_verge_ai_guard::guard::ControlError> {
            if self.api_failed {
                return Err(clash_verge_ai_guard::guard::ControlError);
            }
            self.selected.insert(group.into(), node.into());
            Ok(())
        }
        fn selected(&mut self, group: &str) -> std::result::Result<String, clash_verge_ai_guard::guard::ControlError> {
            self.selected
                .get(group)
                .cloned()
                .ok_or(clash_verge_ai_guard::guard::ControlError)
        }
        fn connections(
            &mut self,
        ) -> std::result::Result<
            Vec<clash_verge_ai_guard::adapter::Connection>,
            clash_verge_ai_guard::guard::ControlError,
        > {
            Ok(vec![])
        }
        fn close(&mut self, _: &str) -> std::result::Result<(), clash_verge_ai_guard::guard::ControlError> {
            Ok(())
        }
        fn probe_node(&mut self, _: &str) -> clash_verge_ai_guard::guard::Probe {
            self.probe.unwrap_or(clash_verge_ai_guard::guard::Probe::Healthy)
        }
    }
    impl clash_verge_ai_guard::transaction::TransactionController for Fake {
        fn authorization_session_id(&self, _: &Mapping) -> Option<String> {
            (!self.api_failed).then(|| "fixture-controlled".into())
        }
        fn load_memory(&mut self, yaml: &str) -> std::result::Result<(), clash_verge_ai_guard::guard::ControlError> {
            self.loaded += 1;
            self.mixed_port = clash_verge_ai_guard::config::parse_yaml(yaml)
                .ok()
                .and_then(|m| m.get("mixed-port").and_then(serde_yaml_ng::Value::as_u64));
            for group in clash_verge_ai_guard::guard::GROUPS {
                self.selected.insert(group.into(), "REJECT".into());
            }
            Ok(())
        }
        fn policy_intact(&mut self) -> std::result::Result<bool, clash_verge_ai_guard::guard::ControlError> {
            Ok(true)
        }
    }
    fn fixture() -> (Mapping, Recipe) {
        let base = clash_verge_ai_guard::config::parse_yaml("rules: ['MATCH,DIRECT']").expect("offline fixture");
        let node = clash_verge_ai_guard::config::import_node(
            "proxies: [{name: fake, type: socks5, server: fake.invalid, port: 1080, password: invented-only}]",
            0,
        )
        .expect("offline fixture");
        let context = fingerprint(&base).expect("offline fixture");
        (
            base,
            Recipe {
                node,
                front: None,
                context,
                routing: None,
            },
        )
    }
    #[test]
    fn saved_none_front_migrates_without_changing_credentials_or_returning_them() {
        use clash_verge_ai_guard::{guard::State, transaction::Session};
        let (_, original) = fixture();
        let base = clash_verge_ai_guard::config::parse_yaml("proxies: [{name: relay, type: socks5, server: relay.test, port: 1080}]\nproxy-groups: [{name: Proxies, type: select, proxies: [relay]}]\nrules: ['MATCH,DIRECT']").unwrap();
        let candidate = rebound(&original, &base, "Proxies").unwrap();
        assert_eq!(candidate.node, original.node);
        assert!(original.front.is_none());
        for mode in 0..4 {
            let mut fake = Fake::default();
            fake.selected.insert("Proxies".into(), "relay".into());
            if mode == 1 {
                fake.probe = Some(clash_verge_ai_guard::guard::Probe::AuthenticationFailure);
            }
            let mut session = Session::new(fake);
            let mut saved = original.clone();
            let result = load_rebound(
                &mut session,
                base.clone(),
                candidate.clone(),
                || mode != 2,
                |r| {
                    if mode == 3 {
                        return Err("fixture write failed");
                    }
                    saved = r;
                    Ok(2)
                },
            );
            assert_eq!(session.guard.state, State::Blocked);
            assert!(!session.status().exit_verified);
            assert_eq!(saved.node, original.node);
            if mode == 0 {
                let (status, version) = result.unwrap();
                assert_eq!(version, 2);
                assert_eq!(saved.front.as_deref(), Some("Proxies"));
                assert!(!serde_json::to_string(&status).unwrap().contains("invented-only"));
            } else {
                assert!(result.is_err());
                assert!(saved.front.is_none());
            }
        }
        for bad in ["DIRECT", "REJECT", "AI Residential Egress", "missing"] {
            assert!(rebound(&original, &base, bad).is_err());
        }
    }
    #[test]
    fn saved_restart_requires_new_exit_proof_not_saved_latency_success() {
        use clash_verge_ai_guard::{guard::State, transaction::Session};
        let path = temp();
        let store = Store::open(&path).expect("offline fixture");
        let (mut base, mut recipe) = fixture();
        base.remove("rules");
        base.insert("proxies".into(), serde_yaml_ng::from_str("[{name: relay, type: socks5, server: relay.invalid, port: 1080}]").unwrap());
        base.insert("dns".into(), serde_yaml_ng::from_str("enable: true\nnameserver: ['https://1.1.1.1/dns-query']\ndirect-nameserver: ['223.5.5.5']\ndefault-nameserver: [system]").unwrap());
        recipe.front = Some("relay".into());
        recipe.context = fingerprint(&base).unwrap();
        recipe.routing = Some(domestic_routing_policy().unwrap());
        let mut record = saved_record();
        record.recipe = Some(recipe);
        record.arm(2).expect("offline fixture");
        record.clean(2);
        store.write(&record).expect("offline fixture");
        drop(store);
        let store = Store::open(&path).expect("offline fixture");
        let mut record = store.read().expect("offline fixture");
        let (version, recipe) = record.claim().expect("offline fixture");
        store.write(&record).expect("offline fixture");
        let mut session = Session::new(Fake::default());
        let result = recover_session(
            &mut session,
            base,
            recipe,
            || true,
            || {
                record.arm(version)?;
                store.write(&record)
            },
        );
        assert_eq!(result.err(), Some("Saved recovery requires current residential exit evidence"));
        assert_ne!(session.status().state, State::Ready);
        assert_eq!(session.kernel.0.loaded, 1);
        assert!(
            !serde_json::to_string(&session.status())
                .expect("offline fixture")
                .contains("invented-only")
        );
        assert_eq!(store.read().expect("offline fixture").resume, Resume::Recovering);
        let mut crash = store.read().expect("offline fixture");
        assert!(crash.claim().is_none());
        drop(store);
        std::fs::remove_dir_all(path).expect("offline fixture");
    }
    #[test]
    fn recovery_never_allows_failed_probe_api_storage_or_changed_context() {
        use clash_verge_ai_guard::{
            guard::{Probe, State},
            transaction::Session,
        };
        for probe in [
            Probe::Unknown,
            Probe::AuthenticationFailure,
            Probe::ServiceError(429),
            Probe::ServiceError(503),
        ] {
            let (base, recipe) = fixture();
            let mut session = Session::new(Fake {
                probe: Some(probe),
                ..Fake::default()
            });
            let armed = std::cell::Cell::new(false);
            assert!(
                recover_session(
                    &mut session,
                    base,
                    recipe,
                    || true,
                    || {
                        armed.set(true);
                        Ok(())
                    }
                )
                .is_err()
            );
            assert!(!armed.get());
            assert_ne!(session.status().state, State::Ready);
        }
        for (api_failed, store_failed, changed_context) in
            [(true, false, false), (false, true, false), (false, false, true)]
        {
            let (base, mut recipe) = fixture();
            if changed_context {
                recipe.context = "changed".into();
            }
            let mut session = Session::new(Fake {
                api_failed,
                ..Fake::default()
            });
            assert!(
                recover_session(
                    &mut session,
                    base,
                    recipe,
                    || true,
                    || if store_failed { Err(ERROR) } else { Ok(()) }
                )
                .is_err()
            );
            assert_ne!(session.status().state, State::Ready);
        }
    }
    #[test]
    fn recovery_cancellation_or_stale_version_before_and_after_probe_never_allows() {
        use clash_verge_ai_guard::{guard::State, transaction::Session};
        for cancel_at in [1, 2, 3] {
            let (base, recipe) = fixture();
            let mut session = Session::new(Fake::default());
            let checks = std::cell::Cell::new(0);
            assert!(
                recover_session(
                    &mut session,
                    base,
                    recipe,
                    || {
                        checks.set(checks.get() + 1);
                        checks.get() < cancel_at
                    },
                    || Ok(())
                )
                .is_err()
            );
            assert_ne!(session.status().state, State::Ready);
        }
    }
    #[test]
    fn command_preflight_save_and_reload_accept_owned_overlay_and_preserve_port() {
        use clash_verge_ai_guard::{config, guard::State, transaction::Session};
        let (mut base, recipe) = fixture();
        base.insert("mixed-port".into(), 7890.into());
        let runtime = config::blocked_runtime(base).expect("blocked fixture");
        // This is the old command-level regression, before any core transaction ran.
        assert!(config::compile(runtime.clone(), recipe.node.clone(), None).is_err());
        preflight(&runtime, &recipe.node, None).expect("command preflight");
        let path = temp();
        let store = Store::open(&path).expect("fake store");
        let mut record = saved_record();
        record.recipe = Some(Recipe {
            context: fingerprint(&runtime).expect("context"),
            routing: None,
            ..recipe
        });
        store.write(&record).expect("save after preflight");
        let saved = store.read().expect("reload").recipe.expect("saved recipe");
        let mut session = Session::new(Fake::default());
        let result = session
            .stage(runtime, saved.node, saved.front.as_deref())
            .expect("load saved");
        assert_eq!(result.state, State::Blocked);
        assert!(!result.test_passed);
        assert_eq!(session.kernel.0.mixed_port, Some(7890));
        drop(store);
        std::fs::remove_dir_all(path).expect("cleanup fixture");
    }
}
