//! Read-only proxy evidence and snapshot encoding; writes belong to the installed service.
pub use clash_verge_service_ipc::macos_proxy::{
    Locked, active_service, equivalent, reacquire_original, recovery_snapshot, same, target, uses_guard_or_unknown,
};
