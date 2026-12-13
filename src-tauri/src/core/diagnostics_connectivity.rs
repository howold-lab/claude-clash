use super::{Code, Detail, record};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

static READER: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
const TARGETS: [(&str, &str); 4] = [
    ("domestic", "https://www.baidu.com/"),
    ("gstatic", "https://www.gstatic.com/generate_204"),
    ("claude", "https://claude.ai/cdn-cgi/trace"),
    ("chatgpt", "https://chatgpt.com/cdn-cgi/trace"),
];
pub(super) async fn check() -> Value {
    let Ok(_permit) = READER.try_acquire() else {
        return json!({ "app_reachable": true, "fresh": false, "reason": "connectivity_busy" });
    };
    let identity = super::super::ai_residential::managed_core_identity();
    let epoch = super::super::ai_residential::operation_epoch();
    let port = tauri::async_runtime::spawn_blocking(super::super::ai_residential::verified_mixed_port).await;
    let Ok(Ok(port)) = port else {
        return json!({ "app_reachable": true, "fresh": false, "reason": "listener_unconfirmed" });
    };
    let client = reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).and_then(|proxy| {
        reqwest::Client::builder()
            .no_proxy()
            .proxy(proxy)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8))
            .build()
    });
    let Ok(client) = client else {
        return json!({ "app_reachable": true, "fresh": false, "reason": "client_setup" });
    };
    let started_at_ms = super::super::ai_evidence::now_ms();
    let results = futures::future::join_all(TARGETS.into_iter().map(|(target, url)| {
        let client = &client;
        async move {
            let started = Instant::now();
            let result = client.get(url).send().await;
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let (http_status, reason) = match result {
                Ok(response) => (
                    Some(response.status().as_u16()),
                    if response.status().is_success() {
                        "ok"
                    } else {
                        "http_error"
                    },
                ),
                Err(error) => (
                    None,
                    if error.is_timeout() {
                        "timeout"
                    } else if error.is_connect() {
                        "dial_failed"
                    } else {
                        "transport_error"
                    },
                ),
            };
            record(Detail::Probe {
                pending_attempt_id: None,
                target: Code::new(target),
                reason: Code::new(reason),
                http_status,
                route_confirmed: None,
                residential: None,
                timeout_ms: Some(8000),
                elapsed_ms: Some(elapsed_ms),
            });
            json!({ "target": target, "http_status": http_status, "elapsed_ms": elapsed_ms, "reason": reason })
        }
    }))
    .await;
    json!({ "app_reachable": true,
        "fresh": identity.is_some() && super::super::ai_residential::managed_core_identity() == identity
            && super::super::ai_residential::operation_epoch() == epoch && !super::super::ai_residential::is_stopping(),
        "started_at_ms": started_at_ms, "finished_at_ms": super::super::ai_evidence::now_ms(),
        "results": results, "scope": "Fixed HTTPS targets through the verified local proxy; HTTP availability only, not residential identity proof." })
}
