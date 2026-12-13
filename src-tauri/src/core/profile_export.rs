use crate::config::{Config, PrfItem, PrfSelected, profiles::PROFILE_WRITE_LOCK};
use clash_verge_ai_guard::{config, portable};
use serde::Serialize;
use serde_yaml_ng::Mapping;
use std::{
    fs::{self, OpenOptions},
    io::Write as _,
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, &'static str>;

#[derive(Serialize)]
pub struct ExportInfo {
    pub residential_available: bool,
    pub residential_reason: Option<&'static str>,
}

fn exportable(item: &PrfItem) -> Result<()> {
    if matches!(item.itype.as_deref(), Some("remote" | "local")) {
        Ok(())
    } else {
        Err("Only local and remote subscription profiles can be exported")
    }
}

fn residential_snapshot(runtime: Mapping, selected: &[PrfSelected]) -> Result<Mapping> {
    let base = config::without_owned(runtime)?;
    if let Some(config) = super::ai_residential::portable_config(&base)? {
        return Ok(config);
    }
    let (_, recipe) = super::ai_saved::saved_recipe()?;
    if super::ai_saved::fingerprint(&base)? != recipe.context {
        return Err("Saved residential settings do not match this subscription; load them again before exporting");
    }
    let mut routing = recipe
        .routing
        .map(Ok)
        .unwrap_or_else(super::ai_saved::domestic_routing_policy)?;
    crate::config::routing::read(&base, &routing)?.apply(&mut routing, &base, recipe.front.as_deref());
    routing.validate()?;
    let mut pinned = base;
    let declared = recipe.node.get("dialer-proxy").and_then(serde_yaml_ng::Value::as_str);
    let front = recipe
        .front
        .as_deref()
        .or(declared)
        .map(|front| {
            config::pin_front(&mut pinned, front, |name| {
                selected
                    .iter()
                    .find(|entry| entry.name.as_deref() == Some(name))
                    .and_then(|entry| entry.now.as_deref())
                    .map(str::to_owned)
                    .ok_or("Select a fixed relay before exporting the saved residential settings")
            })
        })
        .transpose()?;
    let plan = config::compile_with_routing(pinned, recipe.node, front.as_deref(), Some(&routing))?;
    portable::residential(plan.runtime())
}

pub async fn info(index: &str) -> Result<ExportInfo> {
    let profiles = Config::profiles().await.data_arc();
    exportable(
        profiles
            .get_item(index)
            .map_err(|_| "Subscription profile is unavailable")?,
    )?;
    let reason = if profiles.current.as_deref() != Some(index) {
        Some("profile_not_selected")
    } else {
        let saved = super::ai_saved::status();
        let runtime = Config::runtime().await.data_arc().config.clone();
        match runtime {
            Some(runtime) => {
                let selected = profiles
                    .get_item(index)
                    .ok()
                    .and_then(|item| item.selected.clone())
                    .unwrap_or_default();
                let available = tauri::async_runtime::spawn_blocking(move || residential_snapshot(runtime, &selected))
                    .await
                    .map_err(|_| "Residential export availability could not be checked")?
                    .is_ok();
                if available {
                    None
                } else if !saved.saved && saved.error.is_none() {
                    Some("residential_not_configured")
                } else {
                    Some("residential_unavailable")
                }
            }
            None => Some("residential_unavailable"),
        }
    };
    Ok(ExportInfo {
        residential_available: reason.is_none(),
        residential_reason: reason,
    })
}

async fn snapshot(index: &str, residential: bool) -> Result<Mapping> {
    let profile_write = PROFILE_WRITE_LOCK.lock().await;
    let config_write = Config::lock_config_write().await;
    let profiles = Config::profiles().await.data_arc();
    let item = profiles
        .get_item(index)
        .map_err(|_| "Subscription profile is unavailable")?;
    exportable(item)?;
    let result = if residential {
        if profiles.current.as_deref() != Some(index) {
            return Err("The selected subscription changed; reopen the export dialog");
        }
        let runtime = Config::runtime()
            .await
            .data_arc()
            .config
            .clone()
            .ok_or("No current residential runtime is available")?;
        let selected = item.selected.clone().unwrap_or_default();
        tauri::async_runtime::spawn_blocking(move || residential_snapshot(runtime, &selected))
            .await
            .map_err(|_| "Residential export could not be prepared")?
    } else {
        let yaml = item
            .read_file()
            .await
            .map_err(|_| "Subscription file could not be read")?;
        tauri::async_runtime::spawn_blocking(move || {
            let profile = serde_yaml_ng::from_str::<Mapping>(&yaml)
                .map_err(|_| "Subscription YAML is invalid; details are withheld to protect credentials")?;
            portable::subscription(&profile)
        })
        .await
        .map_err(|_| "Subscription export could not be prepared")?
    };
    drop(config_write);
    drop(profile_write);
    result
}

pub async fn export(index: &str, destination: PathBuf, residential: bool) -> Result<()> {
    let config = snapshot(index, residential).await?;
    tauri::async_runtime::spawn_blocking(move || {
        let yaml = crate::utils::yaml_emitter::to_mihomo_config_string(&config)
            .map_err(|_| "Export YAML could not be encoded")?;
        let app_home = crate::utils::dirs::app_home_dir().map_err(|_| "Application directory is unavailable")?;
        let parent = destination
            .parent()
            .and_then(|parent| parent.canonicalize().ok())
            .ok_or("Choose an existing export directory")?;
        for protected in [
            app_home.clone(),
            app_home.with_file_name(format!("{}.residential-private", crate::utils::dirs::APP_ID)),
        ] {
            if protected.canonicalize().is_ok_and(|protected| parent.starts_with(protected)) {
                return Err("Choose an export location outside the application's configuration directories");
            }
        }
        let header = if residential {
            "# TS clash residential export for Mihomo\n# Contains proxy credentials. TS clash runtime and system protection are not included.\n\n"
        } else {
            "# TS clash subscription export for Mihomo\n# Contains proxy credentials.\n\n"
        };
        write_private(&destination, &format!("{header}{yaml}"))
    })
    .await
    .map_err(|_| "Export file could not be written")?
}

fn write_private(destination: &Path, yaml: &str) -> Result<()> {
    if !destination.is_absolute()
        || !destination
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| extension.eq_ignore_ascii_case("yaml") || extension.eq_ignore_ascii_case("yml"))
    {
        return Err("Choose an absolute destination with a .yaml or .yml extension");
    }
    if let Ok(metadata) = fs::symlink_metadata(destination)
        && (!metadata.is_file() || metadata.file_type().is_symlink())
    {
        return Err("The export destination must be a regular file");
    }
    let parent = destination.parent().ok_or("Export directory is unavailable")?;
    let temporary = parent.join(format!(".ts-clash-export-{}.tmp", nanoid::nanoid!()));
    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut file = options
            .open(&temporary)
            .map_err(|_| "Export file could not be created")?;
        file.write_all(yaml.as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|_| "Export file could not be saved")?;
        fs::rename(&temporary, destination).map_err(|_| "Export file could not be replaced")?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    #[test]
    fn credential_exports_are_private_and_replace_existing_files() {
        let directory = std::env::temp_dir().join(format!("ts-clash-export-{}", nanoid::nanoid!()));
        fs::create_dir(&directory).expect("fixture directory");
        let destination = directory.join("profile.yaml");
        fs::write(&destination, "previous").expect("fixture file");
        write_private(&destination, "new credentials").expect("export");
        assert_eq!(
            fs::read_to_string(&destination).expect("exported file"),
            "new credentials"
        );
        assert_eq!(
            fs::metadata(&destination).expect("metadata").permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_dir(&directory).expect("directory").count(), 1);
        fs::remove_dir_all(directory).expect("fixture cleanup");
    }

    #[test]
    fn invalid_destinations_leave_existing_content_untouched() {
        let directory = std::env::temp_dir().join(format!("ts-clash-export-{}", nanoid::nanoid!()));
        fs::create_dir(&directory).expect("fixture directory");
        let original = directory.join("original.yaml");
        fs::write(&original, "previous").expect("fixture file");
        let link = directory.join("link.yaml");
        symlink(&original, &link).expect("fixture symlink");
        assert!(write_private(&link, "credentials").is_err());
        assert!(write_private(&directory.join("profile.json"), "credentials").is_err());
        assert!(write_private(Path::new("relative.yaml"), "credentials").is_err());
        assert_eq!(fs::read_to_string(&original).expect("original file"), "previous");
        assert_eq!(fs::read_dir(&directory).expect("directory").count(), 2);
        fs::remove_dir_all(directory).expect("fixture cleanup");
    }
}
