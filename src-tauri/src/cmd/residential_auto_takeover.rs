use crate::core::ai_auto_takeover::{self, Snapshot};

#[tauri::command]
pub async fn ai_residential_auto_takeover(
    action: String,
    front: Option<String>,
    policy: Option<String>,
    expected_ip: Option<String>,
    generation: Option<u64>,
    receipt: Option<String>,
) -> Result<Snapshot, &'static str> {
    if action == "status" {
        return Ok(ai_auto_takeover::snapshot());
    }
    if action == "stop" {
        tauri::async_runtime::spawn_blocking(ai_auto_takeover::cancel)
            .await
            .map_err(|_| "Automatic takeover cancellation unconfirmed")??;
        return Ok(ai_auto_takeover::snapshot());
    }
    let revision = ai_auto_takeover::revision();
    let _write = crate::config::Config::lock_config_write().await;
    let _life = crate::core::CoreManager::global().lifecycle_lock.lock().await;
    tauri::async_runtime::spawn_blocking(move || match action.as_str() {
        "start" | "migrate" => {
            let binding = if action == "start" {
                Some((
                    generation.filter(|g| *g != 0).ok_or("Current generation is required")?,
                    receipt
                        .as_deref()
                        .filter(|r| !r.is_empty())
                        .ok_or("Current load receipt is required")?,
                ))
            } else {
                None
            };
            ai_auto_takeover::configure(
                front.as_deref().ok_or("Saved relay is required")?,
                policy.as_deref(),
                expected_ip.as_deref(),
                revision,
                binding,
            )
        }
        "retry" => ai_auto_takeover::retry(),
        _ => Err("Unknown automatic takeover action"),
    })
    .await
    .map_err(|_| "Automatic takeover command unconfirmed")?
}
