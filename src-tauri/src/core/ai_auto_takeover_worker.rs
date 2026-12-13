use super::{GuardState, STATE, Settlement, current, power_current, power_generation, running};
use std::{
    num::NonZeroUsize,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
static STARTED: AtomicBool = AtomicBool::new(false);
use crate::{
    config::Config,
    core::{CoreManager, ai_proxy_lease, ai_residential, ai_saved, ai_verification},
};
use clash_verge_ai_guard::{guard::State, verification::Report};

pub async fn attempt(revision: u64, power: u64) -> Result<Option<Report>, &'static str> {
    let Ok(_write) = Config::try_lock_config_write() else {
        super::waiting(revision, "configuration");
        return Ok(None);
    };
    let Ok(_life) = CoreManager::global().lifecycle_lock.try_lock() else {
        super::waiting(revision, "core");
        return Ok(None);
    };
    if !current(revision) {
        return Err("cancelled");
    }
    if !power_current(power) || !ai_residential::recovery_allowed() {
        return Ok(None);
    }
    if ai_residential::display_status(0).protection.state != State::Blocked
        && !ai_residential::automatic_recovery_pending()
    {
        return Ok(None);
    }
    let base = Config::runtime()
        .await
        .data_arc()
        .config
        .clone()
        .ok_or("No running configuration")?;
    if !running(revision, power) {
        return Err("cancelled");
    }
    let result = crate::core::ai_attempt::track("automatic_takeover", async {
        tauri::async_runtime::spawn_blocking(move || {
            let active = || current(revision) && power_current(power) && ai_residential::recovery_allowed();
            if !active() {
                return Err("cancelled");
            }
            let (version, mut recipe, policy) =
                ai_saved::automatic_recipe().ok_or("Automatic takeover consent is unavailable")?;
            if recipe.routing.is_none() {
                return Err("Saved native DNS routing migration requires explicit loading");
            }
            let front = recipe.front.clone().ok_or("Saved relay is unavailable")?;
            ai_saved::refresh_routing(&mut recipe, &base, Some(&front))?;
            let candidate = ai_saved::rebound(&recipe, &base, &front)?;
            let port = ai_residential::verified_mixed_port().map_err(|_| "Managed listener is unconfirmed")?;
            if !active() {
                return Err("cancelled");
            }
            ai_residential::request_block();
            let epoch = ai_residential::operation_epoch();
            let check = || active() && ai_residential::operation_epoch() == epoch;
            let operation = (|| {
                let report = ai_residential::with_session(|session| {
                    if !check() || !crate::core::ai_dns::is_running() {
                        return Err("cancelled_or_dns");
                    }
                    ai_residential::reconfirm_automatic_block(session)?;
                    if !check() {
                        return Err("cancelled");
                    }
                    let (_, version) = ai_saved::load_rebound(session, base, candidate, check, |candidate| {
                        ai_saved::save_if_version(version, candidate)
                    })?;
                    ai_residential::set_saved_version(version);
                    let report = ai_verification::collect(session, Some(policy.into()), epoch)?;
                    if !check() || !report.authorization_admitted || !report.configuration_unchanged {
                        return Err("Residential policy rejected");
                    }
                    if report.session_id.as_deref() != session.loaded_session_id().as_deref() {
                        return Err("Loaded session identity changed");
                    }
                    if !check() {
                        return Err("cancelled");
                    }
                    ai_residential::arm_saved()?;
                    if !check() {
                        return Err("cancelled");
                    }
                    let ready = session.enable(report.generation)?;
                    if !check() || ready.state != State::Ready || !ready.exit_verified {
                        return Err("Residential enable unconfirmed");
                    }
                    Ok(report)
                })?;
                if !check() {
                    return Err("cancelled");
                }
                let receipt = report.session_id.as_deref().ok_or("Current load receipt is required")?;
                let proxy = ai_proxy_lease::enable_residential(report.generation, receipt)
                    .map_err(|_| "Proxy takeover unconfirmed")?;
                if !check()
                    || proxy.state != "owned"
                    || ai_residential::verified_mixed_port().ok() != Some(port)
                    || ai_residential::read_system_proxy(port) != "points_to_guard"
                {
                    return Err("Proxy takeover readback unconfirmed");
                }
                ai_residential::with_session(|session| {
                    let status = session.status();
                    if !check()
                        || status.state != State::Ready
                        || !status.exit_verified
                        || status.generation != report.generation
                        || session.loaded_session_id().as_deref() != Some(receipt)
                    {
                        return Err("Residential takeover changed");
                    }
                    Ok(())
                })?;
                Ok(report)
            })();
            let cancelled = !check();
            if operation.is_err() || cancelled {
                let _ = ai_residential::with_session(|session| {
                    session.invalidate();
                    Ok(())
                });
            }
            if cancelled { Err("cancelled") } else { operation }
        })
        .await
        .map_err(|_| "Automatic takeover worker failed")?
    })
    .await;
    result.map(Some)
}

pub fn start() {
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    tauri::async_runtime::spawn(async {
        let mut poll = tokio::time::interval(Duration::from_secs(5));
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            poll.tick().await;
            if !ai_residential::recovery_allowed() || ai_saved::automatic_recipe().is_none() {
                continue;
            }
            let revision = {
                let state = STATE.lock();
                if state.snapshot.phase == "stopped" {
                    continue;
                }
                state.revision
            };
            if ai_residential::display_status(0).protection.state != GuardState::Blocked
                && !ai_residential::automatic_recovery_pending()
            {
                continue;
            }
            run(revision).await;
        }
    });
}

async fn run(revision: u64) {
    use crate::utils::retry::{RetryError, RetryPolicy, retry};
    let policy = RetryPolicy::fixed(NonZeroUsize::MIN.saturating_add(2), Duration::from_secs(30));
    let _ = retry(policy, |_| async move {
        loop {
            if !current(revision) || !STATE.lock().accepts(revision) || ai_saved::automatic_recipe().is_none() {
                return Err(RetryError::Stop("cancelled"));
            }
            let power = power_generation();
            if !power_current(power) || !ai_residential::recovery_allowed() {
                super::waiting(revision, "wake");
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
            let (report, result) = match attempt(revision, power).await {
                Ok(Some(report)) => (Some(report), Ok(())),
                Ok(None) => {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }
                Err(error) => (None, Err(error)),
            };
            if !current(revision) || ai_saved::automatic_recipe().is_none() {
                return Err(RetryError::Stop("cancelled"));
            }
            let (settlement, phase, failures) = {
                let mut state = STATE.lock();
                let settlement = state.settle(
                    revision,
                    power_current(power) && ai_residential::recovery_allowed(),
                    result,
                );
                if settlement == Settlement::Complete {
                    state.snapshot.report = report;
                }
                (settlement, state.snapshot.phase, state.snapshot.failures)
            };
            match settlement {
                Settlement::Waiting => tokio::time::sleep(Duration::from_secs(5)).await,
                Settlement::Complete => {
                    crate::core::diagnostics::automatic(revision, phase, failures, "completed");
                    return Ok(());
                }
                Settlement::Retry(error) => {
                    crate::core::diagnostics::automatic(revision, phase, failures, error);
                    return Err(RetryError::Retry(error));
                }
                Settlement::Stop(error) => {
                    if error != "cancelled" {
                        crate::core::diagnostics::automatic(revision, phase, failures, error);
                    }
                    return Err(RetryError::Stop(error));
                }
            }
        }
    })
    .await;
}
