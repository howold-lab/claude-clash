use super::{Code, Detail, record};
use std::{
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    time::Duration,
};
use tauri_plugin_mihomo::{
    Mihomo, MihomoExt as _,
    models::{Log, LogLevel},
};

static STARTED: AtomicBool = AtomicBool::new(false);
static CONNECTION_STATE: AtomicU8 = AtomicU8::new(0);
static LAST_WARNING: AtomicU64 = AtomicU64::new(0);

pub(super) fn status() -> serde_json::Value {
    serde_json::json!({ "connected": CONNECTION_STATE.load(Ordering::Relaxed) == 1,
        "last_warning_at_ms": LAST_WARNING.load(Ordering::Relaxed) })
}
fn private_destination(payload: &str) -> bool {
    let destination = payload.split_once(" --> ").map_or("", |(_, destination)| destination);
    destination.split_whitespace().any(|word| {
        let word = word
            .trim_matches(|c| matches!(c, ',' | '(' | ')' | '"'))
            .trim_end_matches(':');
        let ip = word
            .parse::<SocketAddr>()
            .map(|socket| socket.ip())
            .or_else(|_| word.parse::<IpAddr>());
        match ip {
            Ok(IpAddr::V4(ip)) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
            Ok(IpAddr::V6(ip)) => ip.is_unique_local() || ip.is_loopback() || ip.is_unicast_link_local(),
            Err(_) => false,
        }
    })
}
fn classify(payload: &str) -> Detail {
    let protected = clash_verge_ai_guard::guard::GROUPS
        .iter()
        .any(|group| payload.contains(group))
        || payload.contains(clash_verge_ai_guard::guard::RESIDENTIAL);
    let scope = if protected {
        "protected"
    } else if private_destination(payload) {
        "private_network"
    } else if payload.contains(" --> ") {
        "ordinary"
    } else {
        "unknown"
    };
    let lower = payload.to_ascii_lowercase();
    let reason = if lower.contains("remote: invalid listen") {
        "remote_listener_rejected"
    } else if lower.contains("no route to host") || lower.contains("network is unreachable") {
        "network_unreachable"
    } else if lower.contains("permission denied") || lower.contains("operation not permitted") {
        "permission_denied"
    } else if lower.contains("connection reset") {
        "connection_reset"
    } else if lower.contains("timeout") || lower.contains("deadline exceeded") {
        "tcp_timeout"
    } else if lower.contains("connection refused") {
        "connection_refused"
    } else if lower.contains("dns") || lower.contains("no such host") {
        "dns_failure"
    } else if lower.contains("tls") || lower.contains("certificate") {
        "tls_failure"
    } else if lower.contains("authentication") || lower.contains("unauthorized") {
        "authentication_failed"
    } else if lower.contains("dial ") {
        "dial_failed"
    } else {
        "unknown"
    };
    let route = if payload.contains("dial DIRECT") || payload.contains("using DIRECT") {
        "direct"
    } else if lower.contains("dial ") {
        "proxy"
    } else {
        "unconfirmed"
    };
    Detail::CoreWarning {
        scope: Code::new(scope),
        route: Code::new(route),
        reason: Code::new(reason),
        occurrences: 1,
        last_seen_at_ms: None,
    }
}
fn observe(bytes: Vec<u8>) {
    if bytes.len() > 16 * 1024 {
        return;
    }
    if let Ok(log) = serde_json::from_slice::<Log>(&bytes)
        && matches!(log.log_type.as_str(), "warning" | "error" | "fatal")
    {
        LAST_WARNING.store(super::super::ai_evidence::now_ms(), Ordering::Relaxed);
        record(classify(&log.payload));
    }
}
fn connection_state(connected: bool) {
    let state = if connected { 1 } else { 2 };
    if CONNECTION_STATE.swap(state, Ordering::Relaxed) != state {
        super::watchdog(if connected {
            "monitor_connected"
        } else {
            "monitor_unavailable"
        });
    }
}

pub(super) fn start() {
    if STARTED.swap(true, Ordering::Relaxed) {
        return;
    }
    tauri::async_runtime::spawn(async {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if super::super::ai_residential::is_stopping() {
                connection_state(false);
                continue;
            }
            let Some(identity) = super::super::ai_residential::managed_core_identity() else {
                connection_state(false);
                continue;
            };
            let Some(handle) = crate::APP_HANDLE.get() else {
                continue;
            };
            // A separate manager keeps this subscription independent of WebView connections.
            let api = Mihomo::new((**handle.mihomo().load_ctx()).clone());
            let connection =
                tokio::time::timeout(Duration::from_secs(5), api.ws_logs(LogLevel::WARNING, observe)).await;
            let id = match connection {
                Ok(Ok(id)) => id,
                _ => {
                    connection_state(false);
                    continue;
                }
            };
            connection_state(true);
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if super::super::ai_residential::is_stopping()
                    || super::super::ai_residential::managed_core_identity() != Some(identity)
                    || !api.connection_manager.0.contains_key(&id)
                {
                    break;
                }
            }
            connection_state(false);
            let _ = tokio::time::timeout(Duration::from_secs(1), api.disconnect(id, Some(0))).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn route_permission_and_reset_failures_have_distinct_private_safe_reasons() {
        for (message, reason) in [
            ("no route to host", "network_unreachable"),
            ("network is unreachable", "network_unreachable"),
            ("permission denied", "permission_denied"),
            ("operation not permitted", "permission_denied"),
            ("connection reset by peer", "connection_reset"),
        ] {
            let event = serde_json::to_value(classify(&format!(
                "[TCP] dial DIRECT 127.0.0.1:50000 --> 172.19.79.15:8848 error: {message}"
            ))).unwrap();
            assert_eq!(event["scope"], "private_network");
            assert_eq!(event["route"], "direct");
            assert_eq!(event["reason"], reason);
            assert!(!event.to_string().contains("172.19.79.15"));
        }
    }

    #[test]
    fn private_direct_failures_are_distinct_from_protected_proxy_failures() {
        let event = serde_json::to_value(classify(
            "[TCP] dial DIRECT 127.0.0.1:50000 --> internal.example:443 error: dial tcp 172.19.74.232:443: i/o timeout",
        ))
        .unwrap();
        assert_eq!(event["scope"], "private_network");
        assert_eq!(event["route"], "direct");
        assert_eq!(event["reason"], "tcp_timeout");
        assert!(!event.to_string().contains("internal.example"));
        let event = serde_json::to_value(classify(
            "[TCP] dial AI Residential Claude 127.0.0.1:50000 --> claude.ai:443 error: connection refused",
        ))
        .unwrap();
        assert_eq!(event["scope"], "protected");
        assert_eq!(event["reason"], "connection_refused");
        let event = serde_json::to_value(classify(
            "[TCP] dial AI Residential Egress 127.0.0.1:50000 --> claude.ai:443 error: remote: invalid listen",
        ))
        .unwrap();
        assert_eq!(event["scope"], "protected");
        assert_eq!(event["route"], "proxy");
        assert_eq!(event["reason"], "remote_listener_rejected");
    }
}
