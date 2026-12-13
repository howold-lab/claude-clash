use crate::{
    config::routing::{Settings, Snapshot},
    feat,
};

#[tauri::command]
pub async fn routing_rules_get() -> Result<Snapshot, String> {
    feat::routing_snapshot().await.map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn routing_rules_save(settings: Settings, expected: Option<Settings>) -> Result<feat::SaveOutcome, String> {
    feat::save_routing(settings, expected).await.map_err(|error| error.to_string())
}

#[tauri::command]
pub async fn routing_dns_check() -> Result<crate::core::ai_dns::CheckReport, String> {
    if !feat::routing_snapshot().await.map_err(|error| error.to_string())?.applied {
        return Err("DNS settings are not applied".into());
    }
    crate::core::ai_dns::check().await.map_err(str::to_owned)
}
