use crate::{
    config::{
        Config,
        routing::{self, Settings, Snapshot},
    },
    core::{CoreManager, ai_residential, ai_saved, handle::Handle},
};
use anyhow::{Result, anyhow};
use clash_verge_draft::DraftTransaction;

#[derive(serde::Serialize)]
pub struct SaveOutcome {
    pub snapshot: Snapshot,
    pub applied: bool,
    pub error: Option<&'static str>,
}

pub async fn routing_snapshot() -> Result<Snapshot> {
    let runtime = Config::runtime()
        .await
        .data_arc()
        .config
        .clone()
        .ok_or_else(|| anyhow!("No running configuration"))?;
    let front = ai_saved::saved_recipe().ok().and_then(|(_, recipe)| recipe.front);
    let active = tauri::async_runtime::spawn_blocking(ai_residential::routing_policy).await?;
    routing::snapshot(&runtime, front.as_deref(), active.as_ref()).map_err(anyhow::Error::msg)
}

#[allow(
    clippy::significant_drop_tightening,
    reason = "Keep configuration writes serialized through routing persistence, runtime application and readback"
)]
pub async fn save_routing(settings: Settings, expected: Option<Settings>) -> Result<SaveOutcome> {
    let write = Config::try_lock_config_write()?;
    let manager = CoreManager::global();
    let update = manager.claim_config_update(&write)?;
    let runtime_draft = Config::runtime().await;
    let transaction = DraftTransaction::begin(vec![&runtime_draft])?;
    let runtime = runtime_draft
        .data_arc()
        .config
        .clone()
        .ok_or_else(|| anyhow!("No running configuration"))?;
    let base = clash_verge_ai_guard::config::without_owned(runtime).map_err(anyhow::Error::msg)?;
    let policy = ai_saved::domestic_routing_policy().map_err(anyhow::Error::msg)?;
    routing::save(settings, expected.as_ref(), &base, &policy).map_err(anyhow::Error::msg)?;
    let result = manager.update_routing_config_in_patch(&update).await;
    if result.is_ok() {
        transaction.commit();
    } else {
        transaction.rollback();
    }
    Handle::refresh_clash();
    let snapshot = routing_snapshot().await?;
    let applied = snapshot.applied;
    let error = if !applied {
        Some("规则已保存，但应用失败；请重试应用。")
    } else if result.is_err() {
        Some("分流规则已应用，但住宅连接未恢复；请到连接设置重试。")
    } else if !snapshot.relay_available {
        Some("规则已应用，但普通中转不可用；请重新选择节点。")
    } else {
        None
    };
    Ok(SaveOutcome {
        snapshot,
        applied,
        error,
    })
}
