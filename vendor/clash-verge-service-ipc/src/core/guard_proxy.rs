use super::auth::AuthenticatedOwner;
use crate::{GuardProxyCommit, GuardProxyTransaction};
use anyhow::Result;

pub(super) async fn commit(owner: &AuthenticatedOwner, request: GuardProxyTransaction) -> Result<GuardProxyCommit> {
    #[cfg(all(target_os = "macos", feature = "guard-channel", not(feature = "test")))]
    {
        if let crate::GuardProxyUpdate::Acquire { port, .. } = &request.update {
            let status = super::status::service_status_snapshot_fresh(owner).await?;
            anyhow::ensure!(
                status.guard_core.is_some_and(|core| core.tcp_ports.contains(port)),
                "Guard proxy port is not owned by the active core"
            );
        }
        tokio::task::spawn_blocking(move || crate::macos_proxy::commit(&request)).await?
    }
    #[cfg(not(all(target_os = "macos", feature = "guard-channel", not(feature = "test"))))]
    {
        let _ = (owner, request);
        anyhow::bail!("Guard proxy transactions require the installed macOS guard service")
    }
}
