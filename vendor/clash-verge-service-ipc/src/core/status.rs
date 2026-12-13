use crate::core::auth::AuthenticatedOwner;
use crate::core::desired::{load_active_owner, load_owner_desired_state};
use crate::core::manager::CORE_MANAGER;
use crate::core::state::{core_lifecycle_state, service_lifecycle_state};
use crate::core::structure::{ServiceLifecycleState, ServiceStatusSnapshot};
use anyhow::Result;
use once_cell::sync::Lazy;
use parking_lot::Mutex;
use std::time::{Duration, Instant};

pub async fn service_status_snapshot(owner: &AuthenticatedOwner) -> Result<ServiceStatusSnapshot> {
    service_status_snapshot_inner(owner, true).await
}

#[cfg(all(target_os = "macos", feature = "guard-channel", not(feature = "test")))]
pub async fn service_status_snapshot_fresh(owner: &AuthenticatedOwner) -> Result<ServiceStatusSnapshot> {
    service_status_snapshot_inner(owner, false).await
}

async fn service_status_snapshot_inner(
    owner: &AuthenticatedOwner,
    allow_cached_ports: bool,
) -> Result<ServiceStatusSnapshot> {
    let reported_service_state = service_lifecycle_state();
    let reported_core_state = core_lifecycle_state();
    let desired = load_owner_desired_state(&owner.key).await.unwrap_or_default();
    let active_owner = load_active_owner().await?;
    let active_generation = active_owner
        .as_ref()
        .filter(|active| active.owner_key == owner.key)
        .map(|active| active.generation);
    let is_active = active_generation.is_some();
    let core = if is_active {
        Some(CORE_MANAGER.lock().await.status().await)
    } else {
        None
    };

    let core_pid = core.as_ref().and_then(|core| core.core_pid);
    let service_state = effective_service_state(
        reported_service_state,
        reported_core_state,
        is_active,
        desired.core_should_be_running,
        core_pid,
    );

    let guard_core = if cfg!(feature = "guard-channel") && is_active {
        guard_core_identity(core_pid, allow_cached_ports).await
    } else {
        None
    };
    Ok(ServiceStatusSnapshot {
        guard_core,
        is_active,
        active_generation,
        service_state,
        core_pid,
        core_started_at: core.as_ref().and_then(|core| core.core_started_at),
        last_core_exit_reason: core.as_ref().and_then(|core| core.last_core_exit_reason.clone()),
        restart_count: core.as_ref().map_or(0, |core| core.restart_count),
        last_recovery_at: core.as_ref().and_then(|core| core.last_recovery_at),
        desired_core_should_be_running: desired.core_should_be_running,
        desired_generation: desired.generation,
        desired_updated_at: desired.updated_at,
    })
}

fn effective_service_state(
    reported: ServiceLifecycleState,
    core_reported: ServiceLifecycleState,
    is_active: bool,
    desired_running: bool,
    core_pid: Option<u32>,
) -> ServiceLifecycleState {
    if matches!(
        core_reported,
        ServiceLifecycleState::Fatal | ServiceLifecycleState::RecoveringCore | ServiceLifecycleState::Starting
    ) && is_active
        && desired_running
    {
        core_reported
    } else if reported != ServiceLifecycleState::Fatal && is_active && desired_running && core_pid.is_none() {
        ServiceLifecycleState::RecoveringCore
    } else {
        reported
    }
}

#[cfg(test)]
mod tests {
    use super::{effective_service_state, service_status_snapshot};
    use crate::core::auth::AuthenticatedOwner;
    use crate::core::desired::{clear_active_owner, commit_active_owner_session};
    use crate::{OwnerIdentity, ServiceLifecycleState};
    use serial_test::serial;

    #[test]
    fn core_recovery_takes_precedence_over_ipc_running_state() {
        assert_eq!(
            effective_service_state(
                ServiceLifecycleState::Running,
                ServiceLifecycleState::Running,
                true,
                true,
                None,
            ),
            ServiceLifecycleState::RecoveringCore
        );
        assert_eq!(
            effective_service_state(
                ServiceLifecycleState::Fatal,
                ServiceLifecycleState::Running,
                true,
                true,
                None,
            ),
            ServiceLifecycleState::Fatal
        );
        assert_eq!(
            effective_service_state(
                ServiceLifecycleState::Running,
                ServiceLifecycleState::Fatal,
                true,
                true,
                None,
            ),
            ServiceLifecycleState::Fatal
        );
    }

    fn owner(uid: u32) -> AuthenticatedOwner {
        AuthenticatedOwner {
            key: uid.to_string(),
            identity: OwnerIdentity::Unix { uid, gid: 20 },
            app_data_root: std::env::temp_dir(),
        }
    }

    #[tokio::test]
    #[serial]
    async fn inactive_owner_status_hides_active_core_details() -> anyhow::Result<()> {
        let active = owner(91_001);
        let inactive = owner(91_002);
        let active_session = commit_active_owner_session(&active, &"66".repeat(32)).await?;

        let status = service_status_snapshot(&inactive).await?;

        assert!(!status.is_active);
        assert_eq!(status.active_generation, None);
        assert_eq!(status.core_pid, None);
        assert_eq!(status.core_started_at, None);
        assert_eq!(status.last_core_exit_reason, None);
        assert_eq!(status.restart_count, 0);
        assert_eq!(status.last_recovery_at, None);
        assert_eq!(
            service_status_snapshot(&active).await?.active_generation,
            Some(active_session.generation)
        );
        clear_active_owner().await?;
        Ok(())
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_libproc_probe_finds_local_tcp_and_udp_listeners() {
        let tcp4 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp6 = std::net::TcpListener::bind("[::1]:0").unwrap();
        let udp4 = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let tcp4_port = tcp4.local_addr().unwrap().port();
        let tcp6_port = tcp6.local_addr().unwrap().port();
        let udp4_port = udp4.local_addr().unwrap().port();

        let (tcp_ports, udp_ports) = super::probe_listener_ports(std::process::id()).unwrap();
        assert!(tcp_ports.contains(&tcp4_port), "missing IPv4 TCP port {tcp4_port} in {tcp_ports:?}");
        assert!(tcp_ports.contains(&tcp6_port), "missing IPv6 TCP port {tcp6_port} in {tcp_ports:?}");
        assert!(udp_ports.contains(&udp4_port), "missing IPv4 UDP port {udp4_port} in {udp_ports:?}");
    }

    #[tokio::test]
    async fn bounded_listener_ports_skips_while_probe_is_stuck_in_flight() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static TEST_STATE: once_cell::sync::Lazy<parking_lot::Mutex<super::ListenerProbeState>> =
            once_cell::sync::Lazy::new(|| parking_lot::Mutex::new(super::ListenerProbeState::default()));

        let calls = std::sync::Arc::new(AtomicUsize::new(0));
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let calls_first = calls.clone();

        let first = super::bounded_listener_ports(
            &TEST_STATE,
            42,
            false,
            std::time::Duration::from_millis(50),
            move |_| {
                calls_first.fetch_add(1, Ordering::SeqCst);
                let _ = release_rx.recv();
                Some((vec![7890], vec![]))
            },
        )
        .await;
        assert_eq!(first, None);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        // Even with cooldown cleared, in_flight=true must prevent spawning a second probe.
        TEST_STATE.lock().cooldown_until = None;
        let calls_second = calls.clone();
        let second = super::bounded_listener_ports(
            &TEST_STATE,
            42,
            false,
            std::time::Duration::from_millis(50),
            move |_| {
                calls_second.fetch_add(1, Ordering::SeqCst);
                Some((vec![7890], vec![]))
            },
        )
        .await;
        assert_eq!(second, None);
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let _ = release_tx.send(());
        for _ in 0..50 {
            if !TEST_STATE.lock().in_flight {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(!TEST_STATE.lock().in_flight);
    }
}

const LISTENER_PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const LISTENER_CACHE_TTL: Duration = Duration::from_secs(2);
const LISTENER_BACKOFF_BASE: Duration = Duration::from_secs(5);
const LISTENER_BACKOFF_MAX: Duration = Duration::from_secs(30);

#[derive(Clone)]
struct CachedListenerPorts {
    pid: u32,
    observed_at: Instant,
    tcp_ports: Vec<u16>,
    udp_ports: Vec<u16>,
}

#[derive(Default)]
struct ListenerProbeState {
    in_flight: bool,
    consecutive_failures: u32,
    cooldown_until: Option<Instant>,
    cache: Option<CachedListenerPorts>,
}

static LISTENER_PROBE_STATE: Lazy<Mutex<ListenerProbeState>> = Lazy::new(|| Mutex::new(ListenerProbeState::default()));

struct InFlightReset<'a>(&'a Mutex<ListenerProbeState>);

impl Drop for InFlightReset<'_> {
    fn drop(&mut self) {
        // Released only when the probe thread actually exits, so a TH_UNINT hang keeps
        // in_flight=true and prevents spawning additional probes.
        self.0.lock().in_flight = false;
    }
}

fn probe_backoff(failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(4);
    let secs = LISTENER_BACKOFF_BASE.as_secs().saturating_mul(1_u64 << shift);
    Duration::from_secs(secs.min(LISTENER_BACKOFF_MAX.as_secs()))
}

async fn guard_core_identity(
    pid: Option<u32>,
    allow_cached_ports: bool,
) -> Option<crate::core::structure::GuardCoreIdentity> {
    let pid = pid?;
    let (running_pid, config) = CORE_MANAGER.lock().await.running_core_config().await?;
    if running_pid != pid {
        return None;
    }
    let executable = std::path::PathBuf::from(&config.core_config.core_path);
    let approved = crate::core::paths::service_paths().ok()?.core_dir();
    if executable.parent()? != approved || std::fs::symlink_metadata(&executable).ok()?.file_type().is_symlink() {
        return None;
    }
    let proof = super::guard_executable::attest(&executable).await?;
    let (tcp_ports, udp_ports) =
        bounded_listener_ports(&LISTENER_PROBE_STATE, pid, allow_cached_ports, LISTENER_PROBE_TIMEOUT, probe_listener_ports)
            .await?;
    if CORE_MANAGER.lock().await.running_core_config().await?.0 != pid
        || !super::guard_executable::unchanged(&executable, &proof)
    {
        return None;
    }
    Some(crate::core::structure::GuardCoreIdentity {
        pid,
        executable_sha256: proof.sha256,
        socket: config.core_config.core_ipc_path,
        tcp_ports,
        udp_ports,
    })
}

async fn bounded_listener_ports<F>(
    state: &'static Mutex<ListenerProbeState>,
    pid: u32,
    allow_cached: bool,
    timeout: Duration,
    probe: F,
) -> Option<(Vec<u16>, Vec<u16>)>
where
    F: FnOnce(u32) -> Option<(Vec<u16>, Vec<u16>)> + Send + 'static,
{
    let now = Instant::now();
    {
        let mut guard = state.lock();
        if allow_cached
            && let Some(cached) = &guard.cache
            && cached.pid == pid
            && now.saturating_duration_since(cached.observed_at) < LISTENER_CACHE_TTL
        {
            return Some((cached.tcp_ports.clone(), cached.udp_ports.clone()));
        }
        if guard.in_flight {
            return None;
        }
        if guard.cooldown_until.is_some_and(|until| now < until) {
            return None;
        }
        guard.in_flight = true;
    }

    let (tx, rx) = tokio::sync::oneshot::channel();
    let spawned = std::thread::Builder::new()
        .name("guard-port-probe".to_string())
        .spawn(move || {
            let _reset = InFlightReset(state);
            let result = probe(pid);
            let _ = tx.send(result);
        });

    if spawned.is_err() {
        state.lock().in_flight = false;
        return None;
    }

    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(Some((tcp_ports, udp_ports)))) => {
            let mut guard = state.lock();
            guard.consecutive_failures = 0;
            guard.cooldown_until = None;
            guard.cache = Some(CachedListenerPorts {
                pid,
                observed_at: Instant::now(),
                tcp_ports: tcp_ports.clone(),
                udp_ports: udp_ports.clone(),
            });
            Some((tcp_ports, udp_ports))
        }
        Ok(Ok(None)) | Ok(Err(_)) | Err(_) => {
            let mut guard = state.lock();
            guard.consecutive_failures = guard.consecutive_failures.saturating_add(1);
            guard.cooldown_until = Some(Instant::now() + probe_backoff(guard.consecutive_failures));
            None
        }
    }
}

#[cfg(target_os = "macos")]
fn is_local_or_any_v4(addr: &[u8]) -> bool {
    addr == [127, 0, 0, 1] || addr == [0, 0, 0, 0]
}

#[cfg(target_os = "macos")]
fn is_local_or_any_v6(addr: &[u8; 16]) -> bool {
    *addr == std::net::Ipv6Addr::LOCALHOST.octets()
        || *addr == std::net::Ipv6Addr::UNSPECIFIED.octets()
        || (addr[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] && is_local_or_any_v4(&addr[12..]))
}

#[cfg(target_os = "macos")]
fn probe_listener_ports(pid: u32) -> Option<(Vec<u16>, Vec<u16>)> {
    // Stable XNU sys/proc_info.h ABI constants and offsets for 64-bit macOS `struct socket_fdinfo`.
    const PROC_PIDFDSOCKETINFO: platform_lib::c_int = 3;
    const SOCKET_FDINFO_SIZE: usize = 792;
    const OFF_SOI_PROTOCOL: usize = 180;
    const OFF_SOI_FAMILY: usize = 184;
    const OFF_SOI_KIND: usize = 256;
    const OFF_INSI_LPORT: usize = 268;
    const OFF_INSI_VFLAG: usize = 288;
    const OFF_INSI_LADDR_V6: usize = 312;
    const OFF_INSI_LADDR_V4: usize = 324;
    const OFF_TCPSI_STATE: usize = 344;
    const SOCKINFO_IN: i32 = 1;
    const SOCKINFO_TCP: i32 = 2;
    const TSI_S_LISTEN: i32 = 1;
    const INI_IPV4: u8 = 1;
    const INI_IPV6: u8 = 2;

    #[repr(C, align(8))]
    struct RawSocketFdInfo([u8; SOCKET_FDINFO_SIZE]);

    impl RawSocketFdInfo {
        fn read_i32(&self, offset: usize) -> i32 {
            i32::from_ne_bytes(self.0[offset..offset + 4].try_into().unwrap())
        }
    }

    let pid_i32 = i32::try_from(pid).ok()?;
    let fd_size = std::mem::size_of::<platform_lib::proc_fdinfo>();
    let needed = unsafe {
        platform_lib::proc_pidinfo(pid_i32, platform_lib::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0)
    };
    if needed <= 0 {
        return None;
    }
    let capacity = (needed as usize / fd_size).saturating_add(16);
    let mut fds = vec![
        platform_lib::proc_fdinfo {
            proc_fd: 0,
            proc_fdtype: 0,
        };
        capacity
    ];
    let filled = unsafe {
        platform_lib::proc_pidinfo(
            pid_i32,
            platform_lib::PROC_PIDLISTFDS,
            0,
            fds.as_mut_ptr().cast(),
            (fds.len() * fd_size) as platform_lib::c_int,
        )
    };
    if filled < 0 {
        return None;
    }
    let count = (filled as usize / fd_size).min(fds.len());

    let mut tcp_ports = Vec::new();
    let mut udp_ports = Vec::new();
    for fd in &fds[..count] {
        if fd.proc_fdtype != platform_lib::PROX_FDTYPE_SOCKET as u32 {
            continue;
        }
        let mut info = RawSocketFdInfo([0_u8; SOCKET_FDINFO_SIZE]);
        let got = unsafe {
            platform_lib::proc_pidfdinfo(
                pid_i32,
                fd.proc_fd,
                PROC_PIDFDSOCKETINFO,
                info.0.as_mut_ptr().cast(),
                SOCKET_FDINFO_SIZE as platform_lib::c_int,
            )
        };
        if got < SOCKET_FDINFO_SIZE as platform_lib::c_int {
            continue;
        }
        let family = info.read_i32(OFF_SOI_FAMILY);
        if family != platform_lib::AF_INET && family != platform_lib::AF_INET6 {
            continue;
        }
        let kind = info.read_i32(OFF_SOI_KIND);
        let protocol = info.read_i32(OFF_SOI_PROTOCOL);
        let is_tcp_listen = kind == SOCKINFO_TCP && info.read_i32(OFF_TCPSI_STATE) == TSI_S_LISTEN;
        let is_udp = kind == SOCKINFO_IN && protocol == platform_lib::IPPROTO_UDP;
        if !is_tcp_listen && !is_udp {
            continue;
        }
        let port = u16::from_be((info.read_i32(OFF_INSI_LPORT) as u32) as u16);
        if port == 0 {
            continue;
        }
        let vflag = info.0[OFF_INSI_VFLAG];
        let local_or_any = if family == platform_lib::AF_INET {
            (vflag & INI_IPV4) != 0 && is_local_or_any_v4(&info.0[OFF_INSI_LADDR_V4..OFF_INSI_LADDR_V4 + 4])
        } else if family == platform_lib::AF_INET6 {
            if (vflag & INI_IPV6) != 0 {
                let addr6: [u8; 16] = info.0[OFF_INSI_LADDR_V6..OFF_INSI_LADDR_V6 + 16].try_into().unwrap();
                is_local_or_any_v6(&addr6)
            } else if (vflag & INI_IPV4) != 0 {
                is_local_or_any_v4(&info.0[OFF_INSI_LADDR_V4..OFF_INSI_LADDR_V4 + 4])
            } else {
                false
            }
        } else {
            false
        };
        if !local_or_any {
            continue;
        }
        if is_tcp_listen {
            if !tcp_ports.contains(&port) {
                tcp_ports.push(port);
            }
        } else if !udp_ports.contains(&port) {
            udp_ports.push(port);
        }
    }
    Some((tcp_ports, udp_ports))
}

#[cfg(not(target_os = "macos"))]
fn probe_listener_ports(pid: u32) -> Option<(Vec<u16>, Vec<u16>)> {
    let tcp_ports = probe_lsof_ports(pid, false)?;
    let udp_ports = probe_lsof_ports(pid, true)?;
    Some((tcp_ports, udp_ports))
}

#[cfg(not(target_os = "macos"))]
fn probe_lsof_ports(pid: u32, udp: bool) -> Option<Vec<u16>> {
    let mut command = std::process::Command::new("/usr/sbin/lsof");
    command.args(["-nP", "-a", "-p", &pid.to_string(), if udp { "-iUDP" } else { "-iTCP" }]);
    if !udp {
        command.arg("-sTCP:LISTEN");
    }
    command.args(["-Fpn"]);
    let output = command.output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let mut current = None;
    let mut ports = Vec::new();
    for line in text.lines() {
        if let Some(value) = line.strip_prefix('p') {
            current = value.parse::<u32>().ok();
        }
        if current == Some(pid)
            && let Some(value) = line.strip_prefix('n')
            && let Some((host, port)) = value.rsplit_once(':')
            && matches!(host, "127.0.0.1" | "[::1]" | "*")
            && let Ok(port) = port.parse::<u16>()
        {
            ports.push(port);
        }
    }
    Some(ports)
}
