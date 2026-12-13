use super::{CmdResult, coded_error};
use crate::core::profile_export::{self, ExportInfo};
use std::path::PathBuf;

#[tauri::command]
pub async fn profile_export_info(index: String) -> CmdResult<ExportInfo> {
    profile_export::info(&index)
        .await
        .map_err(|error| coded_error("PROFILE_EXPORT_FAILED", error))
}

#[tauri::command]
pub async fn export_profile(index: String, destination: String, residential: bool) -> CmdResult<()> {
    profile_export::export(&index, PathBuf::from(destination), residential)
        .await
        .map_err(|error| coded_error("PROFILE_EXPORT_FAILED", error))
}
