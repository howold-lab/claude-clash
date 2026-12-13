#[cfg(target_os = "macos")]
use crate::core::kill_switch;

#[cfg(target_os = "macos")]
static OPERATION: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[cfg(target_os = "macos")]
#[tauri::command]
pub async fn kill_switch_get() -> Result<kill_switch::Snapshot, String> {
    let mut snapshot = tauri::async_runtime::spawn_blocking(kill_switch::snapshot)
        .await
        .map_err(|_| "读取断网保护状态失败".to_owned())?
        .map_err(|error| error.to_string())?;
    snapshot.firewall = kill_switch::live_firewall().await;
    Ok(snapshot)
}

#[cfg(target_os = "macos")]
#[tauri::command]
pub async fn kill_switch_save(settings: kill_switch::Settings) -> Result<kill_switch::Snapshot, String> {
    let _operation = OPERATION.lock().await;
    tauri::async_runtime::spawn_blocking(move || {
        kill_switch::save(settings)?;
        kill_switch::snapshot()
    })
    .await
    .map_err(|_| "后台任务失败".to_owned())?
    .map_err(|e| e.to_string())
}

#[cfg(target_os = "macos")]
#[tauri::command]
pub async fn kill_switch_enable() -> Result<kill_switch::EnableOutcome, String> {
    let _operation = OPERATION.lock().await;
    kill_switch::enable().await.map_err(|e| e.to_string())
}

#[cfg(target_os = "macos")]
#[tauri::command]
pub async fn kill_switch_disable() -> Result<kill_switch::Snapshot, String> {
    let _operation = OPERATION.lock().await;
    tauri::async_runtime::spawn_blocking(|| {
        kill_switch::disable()?;
        kill_switch::snapshot().map_err(|_| anyhow::anyhow!("已请求关闭保护，但状态读取失败；实际规则未核验"))
    })
    .await
    .map_err(|_| "后台任务失败".to_owned())?
    .map_err(|e| e.to_string())
}

#[cfg(not(target_os = "macos"))]
#[tauri::command]
pub async fn kill_switch_get() -> Result<(), String> {
    Err("仅支持 macOS".into())
}
#[cfg(not(target_os = "macos"))]
#[tauri::command]
pub async fn kill_switch_save(_settings: serde_json::Value) -> Result<(), String> {
    Err("仅支持 macOS".into())
}
#[cfg(not(target_os = "macos"))]
#[tauri::command]
pub async fn kill_switch_enable() -> Result<(), String> {
    Err("仅支持 macOS".into())
}
#[cfg(not(target_os = "macos"))]
#[tauri::command]
pub async fn kill_switch_disable() -> Result<(), String> {
    Err("仅支持 macOS".into())
}
