use clash_verge_ai_guard::simulation::{Fault, Report};

fn read_current_sample<D, S>(
    mut current: impl FnMut() -> bool,
    read_dns: impl FnOnce() -> D,
    read_session: impl FnOnce() -> S,
) -> Option<(D, S)> {
    if !current() {
        return None;
    }
    let dns = read_dns();
    if !current() {
        return None;
    }
    let session = read_session();
    current().then_some((dns, session))
}

const fn unconfirm_status(status: &mut clash_verge_ai_guard::transaction::Status) {
    status.exit_verified = false;
    status.test_passed = false;
    status.state = clash_verge_ai_guard::guard::State::Unconfirmed;
}

fn confirm_ready_listeners(
    status: &mut clash_verge_ai_guard::transaction::Status,
    mixed: &str,
    dns_tcp: &str,
    dns_udp: &str,
) -> bool {
    if status.state == clash_verge_ai_guard::guard::State::Ready
        && (mixed != "listening" || dns_tcp != "listening" || dns_udp != "listening")
    {
        unconfirm_status(status);
        return false;
    }
    true
}

#[tauri::command]
pub async fn ai_residential_rehearse(
    base: std::string::String,
    yaml: std::string::String,
    index: usize,
    front: Option<std::string::String>,
    fault: Fault,
) -> Result<Report, &'static str> {
    tauri::async_runtime::spawn_blocking(move || {
        clash_verge_ai_guard::simulation::run(&base, &yaml, index, front.as_deref(), fault)
    })
    .await
    .map_err(|_| "Offline rehearsal failed")?
}

#[tauri::command]
pub async fn ai_residential_status() -> crate::core::ai_residential::DisplayStatus {
    let port = crate::config::MixedPort::desired().await;
    let mut status = crate::core::ai_residential::display_status(port);
    let generation = status.protection.generation;
    let epoch = crate::core::ai_residential::operation_epoch();
    let identity = crate::core::ai_residential::managed_core_identity();
    let pid = identity.map(|(pid, _)| pid);
    let dns_enabled = crate::config::Config::runtime()
        .await
        .data_arc()
        .config
        .as_ref()
        .and_then(|config| config.get("dns"))
        .and_then(|dns| dns.get("enable"))
        .and_then(serde_yaml_ng::Value::as_bool);
    let listeners = crate::core::ai_evidence::StatusListeners::capture(identity, epoch).await;
    let sample = tauri::async_runtime::spawn_blocking(move || {
        let sample = read_current_sample(
            || listeners.is_current(),
            || crate::core::ai_dns::evidence(&listeners, dns_enabled),
            || crate::core::ai_residential::read_session_snapshot(generation, pid, &listeners),
        );
        (sample, listeners)
    })
    .await
    .ok();
    status.system_proxy =
        tauri::async_runtime::spawn_blocking(move || crate::core::ai_residential::read_system_proxy(port))
            .await
            .unwrap_or("unknown");
    let mut fresh = crate::core::ai_residential::display_status(port);
    fresh.system_proxy = status.system_proxy;
    if fresh.protection.generation == generation
        && identity.is_some()
        && crate::core::ai_residential::managed_core_identity() == identity
        && crate::core::ai_residential::operation_epoch() == epoch
        && !crate::core::ai_residential::is_stopping()
        && let Some((Some((dns, snapshot)), _)) = sample.filter(|(_, listeners)| listeners.is_current())
    {
        if let Some((mut protection, evidence)) = snapshot {
            if !confirm_ready_listeners(&mut protection, evidence.listener, dns.tcp, dns.udp) {
                fresh.issue = fresh.issue.or(Some("Managed listeners are unconfirmed"));
            }
            fresh.dns = Some(dns);
            fresh.protection = protection;
            fresh.evidence = Some(evidence);
            fresh.retain_current_exit();
            return fresh;
        }
        fresh.dns = Some(dns);
    }
    unconfirm_status(&mut fresh.protection);
    fresh.evidence = None;
    fresh.exit_verification = None;
    fresh.issue = fresh.issue.or(Some("Managed status snapshot identity unconfirmed"));
    fresh
}

#[cfg(test)]
mod status_sample_tests {
    use super::{confirm_ready_listeners, read_current_sample, unconfirm_status};
    use std::cell::Cell;

    #[test]
    fn status_sample_rejects_changed_or_missing_proof_at_each_step() {
        for rejected_at in 0..3 {
            let checks = Cell::new(0);
            let dns_reads = Cell::new(0);
            let session_reads = Cell::new(0);
            let sample = read_current_sample(
                || {
                    let check = checks.get();
                    checks.set(check + 1);
                    check != rejected_at
                },
                || {
                    dns_reads.set(dns_reads.get() + 1);
                    "dns"
                },
                || {
                    session_reads.set(session_reads.get() + 1);
                    "session"
                },
            );
            assert_eq!(sample, None);
            assert_eq!(dns_reads.get(), usize::from(rejected_at > 0));
            assert_eq!(session_reads.get(), usize::from(rejected_at > 1));
        }
        assert_eq!(read_current_sample(|| true, || "dns", || "session"), Some(("dns", "session")));
    }

    #[test]
    fn unavailable_proof_clears_ready_flags_without_changing_generation() {
        let mut status = crate::core::ai_residential::unavailable_status();
        status.generation = 7;
        status.state = clash_verge_ai_guard::guard::State::Ready;
        status.exit_verified = true;
        status.test_passed = true;
        unconfirm_status(&mut status);
        assert_eq!(status.generation, 7);
        assert!(matches!(status.state, clash_verge_ai_guard::guard::State::Unconfirmed));
        assert!(!status.exit_verified);
        assert!(!status.test_passed);
    }

    #[test]
    fn ready_requires_all_listeners_but_blocked_and_testing_are_preserved() {
        use clash_verge_ai_guard::guard::State;

        for (mixed, tcp, udp, expected) in [
            ("listening", "listening", "listening", State::Ready),
            ("unknown", "listening", "listening", State::Unconfirmed),
            ("listening", "unknown", "listening", State::Unconfirmed),
            ("listening", "listening", "unknown", State::Unconfirmed),
            ("listening", "disabled", "disabled", State::Unconfirmed),
        ] {
            let mut status = crate::core::ai_residential::unavailable_status();
            status.generation = 7;
            status.state = State::Ready;
            status.exit_verified = true;
            status.test_passed = true;
            assert_eq!(confirm_ready_listeners(&mut status, mixed, tcp, udp), expected == State::Ready);
            assert_eq!(status.state, expected);
            assert_eq!(status.generation, 7);
            assert_eq!(status.exit_verified, expected == State::Ready);
            assert_eq!(status.test_passed, expected == State::Ready);
        }

        for state in [State::Blocked, State::Testing, State::Tripped] {
            let mut status = crate::core::ai_residential::unavailable_status();
            status.state = state;
            status.test_passed = true;
            assert!(confirm_ready_listeners(&mut status, "unknown", "disabled", "disabled"));
            assert_eq!(status.state, state);
            assert!(status.test_passed);
        }
    }
}

#[derive(serde::Serialize)]
pub struct FrontOption {
    name: std::string::String,
    kind: &'static str,
}
#[tauri::command]
pub async fn ai_residential_fronts() -> Result<Vec<FrontOption>, &'static str> {
    let runtime = crate::config::Config::runtime().await.data_arc();
    let Some(config) = runtime.config.as_ref() else {
        return Err("configuration_not_ready");
    };
    Ok(["proxies", "proxy-groups"]
        .into_iter()
        .flat_map(|key| {
            config
                .get(key)
                .and_then(serde_yaml_ng::Value::as_sequence)
                .into_iter()
                .flatten()
        })
        .filter(|p| p.get("type").and_then(serde_yaml_ng::Value::as_str) != Some("direct"))
        .filter_map(|p| {
            let name = p.get("name")?.as_str()?;
            if clash_verge_ai_guard::config::is_owned(name) {
                return None;
            }
            let kind = match p.get("type")?.as_str()? {
                "select" => "group",
                "fallback" | "url-test" | "load-balance" | "relay" | "direct" | "reject" | "pass" => return None,
                _ => "node",
            };
            Some(FrontOption {
                name: name.to_owned(),
                kind,
            })
        })
        .collect())
}

#[derive(serde::Serialize)]
pub struct OperationError {
    stage: &'static str,
    code: &'static str,
}
impl crate::core::ai_attempt::DiagnosticError for OperationError {
    fn diagnostic_code(&self) -> &str {
        self.code
    }
}
impl OperationError {
    const fn new(stage: &'static str, code: &'static str) -> Self {
        Self { stage, code }
    }
}

#[tauri::command]
pub async fn ai_residential_stage(
    yaml: std::string::String,
    index: usize,
    front: Option<std::string::String>,
    save: bool,
    routing: Option<clash_verge_ai_guard::overseas::Policy>,
    all_overseas: Option<bool>,
) -> Result<clash_verge_ai_guard::transaction::Status, OperationError> {
    let routing = if all_overseas == Some(true) {
        Some(
            crate::core::ai_saved::domestic_routing_policy()
                .map_err(|_| OperationError::new("validate", "invalid_domestic_policy"))?,
        )
    } else {
        Some(
            routing
                .map(Ok)
                .unwrap_or_else(crate::core::ai_saved::default_routing_policy)
                .map_err(|_| OperationError::new("validate", "invalid_domestic_policy"))?,
        )
    };
    let attempt_stage = Some("load");
    let operation = async {
        crate::core::ai_residential::request_block();
        crate::core::ai_auto_takeover::cancel()
            .map_err(|_| OperationError::new("save", "storage_unavailable"))?;
        let _write = crate::config::Config::lock_config_write().await;
        let _lifecycle = crate::core::CoreManager::global().lifecycle_lock.lock().await;
        let base = crate::config::Config::runtime()
            .await
            .data_arc()
            .config
            .clone()
            .ok_or_else(|| OperationError::new("validate", "no_runtime"))?;
        tauri::async_runtime::spawn_blocking(move || {
            let routing = Some(
                crate::core::ai_saved::global_routing(routing, &base, front.as_deref())
                    .map_err(|_| OperationError::new("validate", "invalid_global_routing"))?,
            );
            if routing.is_some() {
                require_overseas_runtime().map_err(|_| OperationError::new("validate", "isolated_tun_required"))?;
            }
            let node = clash_verge_ai_guard::config::import_node(&yaml, index)
                .map_err(|_| OperationError::new("validate", "invalid_node"))?;
            crate::core::ai_saved::preflight_routing(&base, &node, front.as_deref(), routing.as_ref())
                .map_err(|_| OperationError::new("validate", "invalid_plan"))?;
            let version = if save {
                crate::core::ai_saved::save(crate::core::ai_saved::Recipe {
                    node: node.clone(),
                    front: front.clone(),
                    routing: routing.clone(),
                    context: crate::core::ai_saved::fingerprint(&base)
                        .map_err(|_| OperationError::new("validate", "invalid_plan"))?,
                })
            } else {
                crate::core::ai_saved::latch(crate::core::ai_saved::Resume::Manual).map(|()| 0)
            }
            .map_err(|_| OperationError::new("save", "storage_unavailable"))?;
            crate::core::ai_residential::set_saved_version(version);
            let mut failed_stage = "controller";
            let result = crate::core::ai_residential::with_session(|s| {
                let result = s.stage_with_routing(base, node, front.as_deref(), routing.as_ref());
                failed_stage = crate::core::ai_residential::current_operation_stage();
                result
            });
            result.map_err(|_| OperationError::new(failed_stage, "transaction_failed"))
        })
        .await
        .map_err(|_| OperationError::new("controller", "worker_failed"))?
    };
    if let Some(stage) = attempt_stage {
        crate::core::ai_attempt::track(stage, operation).await
    } else {
        operation.await
    }
}

#[tauri::command]
pub async fn ai_residential_action(
    action: std::string::String,
    generation: u64,
    confirms_removal: bool,
) -> Result<clash_verge_ai_guard::transaction::Status, &'static str> {
    let attempt_stage = match action.as_str() {
        "enable" => Some("enable"),
        "test" => Some("probe"),
        _ => None,
    };
    let operation = async {
        let cancelled = crate::core::ai_auto_takeover::cancel();
        if action != "enable" && action != "test" {
            crate::core::ai_residential::request_block();
        }
        if action != "block" { cancelled?; }
        let _write = crate::config::Config::lock_config_write().await;
        let _lifecycle = crate::core::CoreManager::global().lifecycle_lock.lock().await;
        tauri::async_runtime::spawn_blocking(move || {
            crate::core::ai_residential::with_session(|s| match action.as_str() {
                "enable" => {
                    if !crate::core::ai_dns::is_running() {
                        return Err("DNS guard is unconfirmed");
                    }
                    crate::core::ai_residential::arm_saved()?;
                    s.enable(generation)
                }
                "block" => {
                    let saved = crate::core::ai_saved::latch(crate::core::ai_saved::Resume::Manual);
                    s.guard.barrier(&mut s.kernel, false);
                    cancelled?;
                    saved?;
                    Ok(s.status())
                }
                "test" => {
                    crate::core::ai_dns::sync(false);
                    s.probe_manual();
                    Ok(s.status())
                }
                "restore" => {
                    if matches!(
                        crate::core::ai_resolver::status(),
                        "verified" | "configured_unverified" | "partial" | "unknown"
                    ) {
                        return Err("Administrator DNS rollback required before removing protection");
                    }
                    crate::core::ai_saved::latch(crate::core::ai_saved::Resume::Manual)?;
                    crate::core::ai_residential::set_saved_version(0);
                    s.restore(confirms_removal)
                }
                _ => Err("Unknown protection operation"),
            })
        })
        .await
        .map_err(|_| "Protection operation unconfirmed")?
    };
    if let Some(stage) = attempt_stage {
        crate::core::ai_attempt::track(stage, operation).await
    } else {
        operation.await
    }
}

#[tauri::command]
pub async fn ai_residential_preview(
    yaml: std::string::String,
    index: usize,
    front: Option<std::string::String>,
) -> Result<std::string::String, &'static str> {
    let base = crate::config::Config::runtime()
        .await
        .data_arc()
        .config
        .clone()
        .ok_or("No configuration")?;
    let base = clash_verge_ai_guard::config::without_owned(base)?;
    clash_verge_ai_guard::config::compile(
        base,
        clash_verge_ai_guard::config::import_node(&yaml, index)?,
        front.as_deref(),
    )?
    .preview()
}

#[tauri::command]
pub async fn ai_select_node(group_name: std::string::String, node: std::string::String) -> Result<(), &'static str> {
    if !crate::core::ai_isolation::ENABLED {
        return crate::core::handle::Handle::mihomo()
            .select_node_for_group(&group_name, &node)
            .await
            .map_err(|_| "Node selection failed");
    }
    let _write = crate::config::Config::lock_config_write().await;
    let _life = crate::core::CoreManager::global().lifecycle_lock.lock().await;
    tauri::async_runtime::spawn_blocking(move || {
        crate::core::ai_residential::with_session(|s| s.select_ordinary(&group_name, &node))
    })
    .await
    .map_err(|_| "Node selection worker failed")?
}

#[tauri::command]
pub async fn ai_residential_profile_save(
    profile: crate::core::ai_profiles::Selection,
    expected_revision: u64,
    yaml: Option<String>,
    front: Option<String>,
    policy: String,
    expected_ip: Option<String>,
    all_overseas: Option<bool>,
) -> Result<crate::core::ai_saved::SavedStatus, &'static str> {
    let verification = crate::core::ai_profiles::Verification::parse(&policy, expected_ip.as_deref())?;
    let front = front.filter(|front| !front.is_empty());
    let _write = crate::config::Config::lock_config_write().await;
    let base = crate::config::Config::runtime().await.data_arc().config.clone()
        .ok_or("No running configuration")?;
    tauri::async_runtime::spawn_blocking(move || {
        let mut recipe = if let Some(yaml) = yaml {
            crate::core::ai_saved::Recipe {
                node: clash_verge_ai_guard::config::import_node(&yaml, 0)?,
                front: front.clone(),
                context: crate::core::ai_saved::fingerprint(&base)?,
                routing: None,
            }
        } else {
            crate::core::ai_saved::profile_recipe(profile)?
        };
        recipe.front = front.clone();
        crate::core::ai_saved::routing_for_load(&mut recipe, all_overseas)?;
        crate::core::ai_saved::refresh_routing(&mut recipe, &base, front.as_deref())?;
        let recipe = if let Some(front) = front {
            crate::core::ai_saved::rebound(&recipe, &base, &front)?
        } else {
            recipe.context = crate::core::ai_saved::fingerprint(&base)?;
            recipe
        };
        crate::core::ai_saved::save_profile(profile.id, expected_revision, recipe, verification)
    }).await.map_err(|_| "Residential profile save unconfirmed")?
}

#[tauri::command]
pub async fn ai_residential_saved(
    action: std::string::String,
    front: Option<String>,
    expected_version: Option<u64>,
    all_overseas: Option<bool>,
    profile: Option<crate::core::ai_profiles::Selection>,
) -> Result<clash_verge_ai_guard::transaction::Status, &'static str> {
    let attempt_stage = (action == "load").then_some("load");
    let operation = async {
        crate::core::ai_residential::request_block();
        crate::core::ai_auto_takeover::cancel()?;
        let _write = crate::config::Config::lock_config_write().await;
        let _life = crate::core::CoreManager::global().lifecycle_lock.lock().await;
        let base = crate::config::Config::runtime()
            .await
            .data_arc()
            .config
            .clone()
            .ok_or("No running configuration")?;
        tauri::async_runtime::spawn_blocking(move || {
            if action == "load" {
                let (version, mut recipe) = crate::core::ai_saved::recipe_for_load(profile)?;
                crate::core::ai_saved::routing_for_load(&mut recipe, all_overseas)?;
                require_overseas_runtime()?;
                if expected_version != Some(version) {
                    return Err("Saved configuration changed; refresh before loading");
                }
                let front = front.as_deref().ok_or("Select the relay binding before loading")?;
                crate::core::ai_saved::refresh_routing(&mut recipe, &base, Some(front))?;
                let candidate = crate::core::ai_saved::rebound(&recipe, &base, front)?;
                let epoch = crate::core::ai_residential::operation_epoch();
                crate::core::ai_residential::with_session(|s| {
                    let (status, version) = crate::core::ai_saved::load_rebound(
                        s,
                        base,
                        candidate,
                        || epoch == crate::core::ai_residential::operation_epoch(),
                        |candidate| crate::core::ai_saved::save_loaded_profile(version, candidate, profile),
                    )?;
                    crate::core::ai_residential::set_saved_version(version);
                    Ok(status)
                })
            } else if action == "clear" {
                let cleared = crate::core::ai_saved::clear();
                crate::core::ai_residential::set_saved_version(0);
                crate::core::ai_residential::with_session(|s| {
                    use clash_verge_ai_guard::transaction::TransactionController as _;
                    let status = s.invalidate();
                    cleared?;
                    if status.state != clash_verge_ai_guard::guard::State::Blocked {
                        return Err("Saved data cleared; runtime blocking unconfirmed");
                    }
                    let safe = crate::core::ai_saved::blocked_runtime(base)?;
                    let payload = serde_yaml_ng::to_string(&safe)
                        .map_err(|_| "Saved data cleared; runtime cleanup unconfirmed")?;
                    s.kernel
                        .0
                        .load_memory(&payload)
                        .map_err(|_| "Saved data cleared; runtime cleanup unconfirmed")?;
                    Ok(s.invalidate())
                })
            } else {
                Err("Unknown saved residential operation")
            }
        })
        .await
        .map_err(|_| "Saved residential operation unconfirmed")?
    };
    if let Some(stage) = attempt_stage {
        crate::core::ai_attempt::track(stage, operation).await
    } else {
        operation.await
    }
}

#[tauri::command]
pub async fn ai_residential_verify(
    generation: u64,
    confirms_probe: bool,
    policy: Option<String>,
    expected_ip: Option<String>,
) -> Result<clash_verge_ai_guard::verification::Report, &'static str> {
    let attempt_stage = Some("verify");
    let operation = async {
        if !confirms_probe {
            return Err("Explicit verification consent required");
        }
        crate::core::ai_auto_takeover::cancel()?;
        let _write = crate::config::Config::lock_config_write().await;
        let _lifecycle = crate::core::CoreManager::global().lifecycle_lock.lock().await;
        tauri::async_runtime::spawn_blocking(move || {
            let epoch = crate::core::ai_residential::operation_epoch();
            crate::core::ai_residential::with_session(|session| {
                if session.status().generation != generation
                    || session.status().state != clash_verge_ai_guard::guard::State::Blocked
                {
                    return Err("Verification requires the current blocked generation");
                }
                // A verification must never leave a clean-restart permission armed.
                // The recipe and its credential version are preserved unchanged.
                crate::core::ai_saved::latch(crate::core::ai_saved::Resume::Manual)?;
                let policy = crate::core::ai_verification::parse_policy(policy.as_deref(), expected_ip.as_deref())?;
                crate::core::ai_verification::collect(session, policy, epoch)
            })
        })
        .await
        .map_err(|_| "Verification worker failed; state unconfirmed")?
    };
    if let Some(stage) = attempt_stage {
        crate::core::ai_attempt::track(stage, operation).await
    } else {
        operation.await
    }
}

fn dispatch_proxy_lease<T>(
    action: &str,
    generation: Option<u64>,
    receipt: Option<&str>,
    ordinary: impl FnOnce() -> Result<T, String>,
    residential: impl FnOnce(u64, &str) -> Result<T, String>,
    restore: impl FnOnce() -> Result<T, String>,
    status: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    match action {
        "enable" => ordinary(),
        "enable_residential" => {
            let generation = generation.filter(|g| *g != 0).ok_or("Current generation is required")?;
            let receipt = receipt
                .filter(|r| !r.is_empty())
                .ok_or("Current load receipt is required")?;
            residential(generation, receipt)
        }
        "restore" => restore(),
        "status" => status(),
        _ => Err("Unknown proxy action".into()),
    }
}

#[tauri::command]
pub async fn ai_proxy_lease(
    action: String,
    generation: Option<u64>,
    receipt: Option<String>,
) -> Result<serde_json::Value, String> {
    let attempt_stage = matches!(action.as_str(), "enable" | "enable_residential").then_some("takeover");
    let operation = async {
        #[cfg(target_os = "macos")]
        {
            if !matches!(action.as_str(), "status" | "enable" | "enable_residential" | "restore") {
                return Err("Unknown proxy action".into());
            }
            if action == "status" {
                return tauri::async_runtime::spawn_blocking(|| {
                    crate::core::ai_proxy_lease::status()
                        .map_err(|e| e.to_string())
                        .and_then(|s| serde_json::to_value(s).map_err(|e| e.to_string()))
                }).await.map_err(|_| "Proxy status unavailable".to_string())?;
            }
            crate::core::ai_auto_takeover::cancel().map_err(str::to_owned)?;
            let _write = crate::config::Config::lock_config_write().await;
            let _life = crate::core::CoreManager::global().lifecycle_lock.lock().await;
            tauri::async_runtime::spawn_blocking(move || {
                let result = dispatch_proxy_lease(
                    &action,
                    generation,
                    receipt.as_deref(),
                    || crate::core::ai_proxy_lease::enable().map_err(|e| e.to_string()),
                    |g, r| crate::core::ai_proxy_lease::enable_residential(g, r).map_err(|e| e.to_string()),
                    || crate::core::ai_proxy_lease::restore(true).map_err(|e| e.to_string()),
                    || crate::core::ai_proxy_lease::status().map_err(|e| e.to_string()),
                );
                result.and_then(|s| serde_json::to_value(s).map_err(|e| e.to_string()))
            })
            .await
            .map_err(|_| "Proxy operation outcome unconfirmed".to_string())?
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (action, generation, receipt);
            Err("Guard proxy ownership is supported only on macOS".into())
        }
    };
    if let Some(stage) = attempt_stage {
        crate::core::ai_attempt::track(stage, operation).await
    } else {
        operation.await
    }
}

#[tauri::command]
pub async fn ai_resolver_verify() -> Result<(), String> {
    Err("TS clash uses Mihomo DNS; legacy system resolver verification is retired".into())
}

#[tauri::command]
pub async fn ai_resolver_change(enabled: bool) -> Result<(), String> {
    let _ = enabled;
    Err("TS clash uses Mihomo DNS; legacy system resolver changes require separate migration".into())
}

#[cfg(test)]
mod proxy_command_dispatch_tests {
    use super::dispatch_proxy_lease;
    #[test]
    fn actual_command_dispatch_separates_ordinary_residential_and_restore() {
        let run = |action, generation, receipt| {
            dispatch_proxy_lease(
                action,
                generation,
                receipt,
                || Ok("ordinary"),
                |g, r| {
                    if g == 7 && r == "load:7" {
                        Ok("residential")
                    } else {
                        Err("stale".into())
                    }
                },
                || Ok("restore"),
                || Ok("status"),
            )
        };
        assert_eq!(run("enable", None, None), Ok("ordinary"));
        assert_eq!(run("restore", None, None), Ok("restore"));
        assert_eq!(run("restore", Some(0), Some("stale")), Ok("restore"));
        assert_eq!(run("enable_residential", Some(7), Some("load:7")), Ok("residential"));
        assert!(run("enable_residential", None, None).is_err());
        assert!(run("enable_residential", Some(0), Some("load:7")).is_err());
        assert!(run("enable_residential", Some(7), Some("")).is_err());
        assert!(run("enable_residential", Some(8), Some("load:7")).is_err());
        assert!(run("unknown", None, None).is_err());
    }
}

fn require_overseas_runtime() -> Result<(), &'static str> {
    if !crate::core::ai_dns::is_running() {
        return Err("Mihomo DNS listener is not confirmed");
    }
    Ok(())
}
