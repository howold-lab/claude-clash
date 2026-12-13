pub(crate) mod ai_attempt;
pub mod ai_auto_takeover;
pub mod ai_dns;
#[cfg(target_os = "macos")]
pub mod ai_dns_service;
pub mod ai_evidence;
#[cfg(target_os = "macos")]
pub mod ai_exit;
pub mod ai_isolation;
pub mod ai_profiles;
#[cfg(target_os = "macos")]
pub mod ai_proxy_lease;
#[cfg(target_os = "macos")]
pub mod ai_proxy_native;
pub mod ai_residential;
#[cfg(target_os = "macos")]
pub mod ai_resolver;
#[cfg(target_os = "macos")]
pub mod ai_resolver_ui;
#[cfg(not(target_os = "macos"))]
pub mod ai_resolver {
    pub fn status() -> &'static str {
        "inactive"
    }
    pub fn verify_system() -> anyhow::Result<()> {
        anyhow::bail!("macOS only")
    }
    pub fn cli(_: &str) -> anyhow::Result<()> {
        anyhow::bail!("macOS only")
    }
}
pub mod ai_saved;
pub mod ai_verification;
pub mod auto_backup;
pub mod autostart;
pub mod backup;
pub(crate) mod diagnostics;
pub mod hotkey;
#[cfg(target_os = "macos")]
pub mod kill_switch;
pub mod lightweight;
pub mod listener;
pub mod logger;
pub mod manager;
pub(crate) mod network_diagnostics;
#[cfg(target_os = "macos")]
pub mod network_watch;
pub mod notify;
pub(crate) mod owner_identity;
pub mod profile_export;
pub mod proxy_control;
pub mod proxy_view;
pub mod runstate;
pub(crate) mod runtime_bundle;
pub mod service;
pub mod sysopt;
pub mod timer;
pub mod tray;
pub mod updater;
pub mod validate;
pub mod win_uwp;

pub use self::{manager::CoreManager, timer::Timer, updater::SilentUpdater};
pub use notify::{handle, notification};

#[cfg(not(target_os = "macos"))]
pub mod ai_resolver_ui {
    pub fn busy() -> bool {
        false
    }
    pub fn change(_: bool) -> anyhow::Result<()> {
        anyhow::bail!("macOS only")
    }
}
