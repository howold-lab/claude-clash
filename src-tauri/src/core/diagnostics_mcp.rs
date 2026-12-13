use super::{EVENT_LIMIT, offline_report};
use serde_json::{Value, json};
use std::io::{self, BufRead as _, Read as _};

const MODERN_VERSION: &str = "2026-07-28";
const LEGACY_VERSION: &str = "2025-11-25";
const VERSIONS: &[&str] = &[MODERN_VERSION, LEGACY_VERSION, "2025-06-18"];
const MAX_REQUEST_BYTES: usize = 64 * 1024;
const INSTRUCTIONS: &str = "Read-only TS clash diagnostics. Check app_reachable, freshness and recording gaps before drawing conclusions. A missing shutdown confirmation is not proof of a crash. Historical events are evidence from their recorded session, not the current protection state. Adjacent identical core warnings are grouped: occurrences is the count, at_ms is the first observation and last_seen_at_ms is the last. No tool changes proxy settings, authorization, credentials or the core.";

pub fn run(mcp: bool) -> bool {
    let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(_) => {
            eprintln!("Diagnostics runtime unavailable");
            return false;
        }
    };
    if !mcp {
        let report = runtime.block_on(fetch("report", 100, None));
        return write_message(&mut io::stdout().lock(), &report).is_ok();
    }
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let mut initialized = false;
    loop {
        let mut line = Vec::new();
        match stdin
            .by_ref()
            .take((MAX_REQUEST_BYTES + 1) as u64)
            .read_until(b'\n', &mut line)
        {
            Ok(0) => return true,
            Ok(_) if line.len() > MAX_REQUEST_BYTES => {
                let _ = write_message(&mut stdout, &error(Value::Null, -32600, "Request exceeds 64 KiB"));
                return false;
            }
            Ok(_) => {}
            Err(_) => return false,
        }
        let request = match serde_json::from_slice::<Value>(&line) {
            Ok(request) => request,
            Err(_) => {
                if write_message(&mut stdout, &error(Value::Null, -32700, "Parse error")).is_err() {
                    return false;
                }
                continue;
            }
        };
        if let Some(response) = runtime.block_on(dispatch(request, &mut initialized))
            && write_message(&mut stdout, &response).is_err()
        {
            return false;
        }
    }
}
fn write_message(writer: &mut impl io::Write, value: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *writer, value).map_err(io::Error::other)?;
    writer.write_all(b"\n")?;
    writer.flush()
}
fn error(id: Value, code: i32, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}
async fn fetch(view: &str, limit: usize, before_ms: Option<u64>) -> Value {
    match crate::utils::server::read_diagnostics(view, limit, before_ms).await {
        Ok(value) => value,
        Err(_) => offline_report(limit, before_ms),
    }
}
fn tools() -> Value {
    let empty = json!({ "type": "object", "properties": {}, "additionalProperties": false });
    let history = json!({ "type": "object", "properties": {
        "limit": { "type": "integer", "minimum": 1, "maximum": EVENT_LIMIT, "default": 100 },
        "before_ms": { "type": "integer", "minimum": 0, "description": "Only history entries whose first observation precedes this Unix timestamp in milliseconds. A grouped warning may include later observations; check last_seen_at_ms." }
    }, "additionalProperties": false });
    let definitions = [
        (
            "get_status",
            "Get current protection, listener, DNS, core and automatic recovery status, with freshness and reachability.",
            empty.clone(),
        ),
        (
            "get_recent_events",
            "Read chronological, sanitized disconnect events retained across app restarts. Includes recording gaps and persistence health.",
            history.clone(),
        ),
        (
            "get_diagnostic_report",
            "Get current status and recent history together. Correlate the first failure with subsequent blocking, recovery, sleep or shutdown.",
            history,
        ),
        (
            "check_connectivity",
            "Check four fixed HTTPS targets through the verified local proxy without changing configuration. Returns HTTP status and elapsed time; does not verify residential identity. Makes external network requests.",
            empty,
        ),
    ];
    json!({ "tools": definitions.into_iter().map(|(name, description, input_schema)| json!({
        "name": name, "description": description, "inputSchema": input_schema,
        "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": name == "check_connectivity" }
    })).collect::<Vec<_>>() })
}

async fn dispatch(request: Value, initialized: &mut bool) -> Option<Value> {
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = request.get("method").and_then(Value::as_str) else {
        return Some(error(id, -32600, "Invalid request"));
    };
    if request.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || request.get("params").is_some_and(|params| !params.is_object())
        || request
            .get("id")
            .is_some_and(|id| !id.is_string() && !id.is_i64() && !id.is_u64())
    {
        return Some(error(Value::Null, -32600, "Invalid request"));
    }
    request.get("id")?;
    let params = request.get("params").cloned().unwrap_or_else(|| json!({}));
    let version = params
        .pointer("/_meta/io.modelcontextprotocol~1protocolVersion")
        .and_then(Value::as_str);
    let modern = version == Some(MODERN_VERSION) || method == "server/discover";
    if let Some(version) = version
        && !VERSIONS.contains(&version)
    {
        return Some(json!({ "jsonrpc": "2.0", "id": id, "error": {
            "code": -32022, "message": "Unsupported protocol version", "data": { "supported": VERSIONS, "requested": version }
        } }));
    }
    let mut result = match method {
        "server/discover" => json!({ "supportedVersions": VERSIONS, "capabilities": { "tools": {} },
            "_meta": { "io.modelcontextprotocol/serverInfo": { "name": "ts-clash-diagnostics", "version": env!("CARGO_PKG_VERSION") } },
            "instructions": INSTRUCTIONS, "ttlMs": 3_600_000, "cacheScope": "public" }),
        "initialize" => {
            *initialized = true;
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(LEGACY_VERSION);
            json!({ "protocolVersion": if VERSIONS[1..].contains(&requested) { requested } else { LEGACY_VERSION },
                "capabilities": { "tools": {} }, "serverInfo": { "name": "ts-clash-diagnostics", "version": env!("CARGO_PKG_VERSION") },
                "instructions": INSTRUCTIONS })
        }
        "ping" => json!({}),
        "tools/list" if modern || *initialized => tools(),
        "tools/call" if modern || *initialized => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(error(id, -32602, "Tool name is required"));
            };
            let view = match name {
                "get_status" => "status",
                "get_recent_events" => "events",
                "get_diagnostic_report" => "report",
                "check_connectivity" => "connectivity",
                _ => return Some(error(id, -32602, "Unknown diagnostic tool")),
            };
            let arguments = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let Some(arguments) = arguments.as_object() else {
                return Some(error(id, -32602, "Arguments must be an object"));
            };
            if arguments
                .keys()
                .any(|key| !matches!(key.as_str(), "limit" | "before_ms"))
                || (matches!(view, "status" | "connectivity") && !arguments.is_empty())
                || arguments
                    .get("limit")
                    .is_some_and(|limit| !limit.as_u64().is_some_and(|n| (1..=EVENT_LIMIT as u64).contains(&n)))
                || arguments
                    .get("before_ms")
                    .is_some_and(|before| before.as_u64().is_none())
            {
                return Some(error(id, -32602, "Invalid diagnostic arguments"));
            }
            let limit = arguments.get("limit").and_then(Value::as_u64).unwrap_or(100) as usize;
            let data = fetch(
                view,
                if view == "status" { 0 } else { limit },
                arguments.get("before_ms").and_then(Value::as_u64),
            )
            .await;
            json!({ "content": [{ "type": "text", "text": data.to_string() }], "structuredContent": data, "isError": false })
        }
        "tools/list" | "tools/call" => {
            return Some(error(id, -32000, "Initialize the server or provide protocol metadata"));
        }
        _ => return Some(error(id, -32601, "Method not found")),
    };
    if modern {
        result["resultType"] = json!("complete");
    }
    Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn legacy_and_current_discovery_expose_only_read_only_tools() {
        let mut initialized = false;
        let response = dispatch(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "protocolVersion": LEGACY_VERSION, "capabilities": {}, "clientInfo": { "name": "test", "version": "1" } } }), &mut initialized).await.unwrap();
        assert_eq!(response["result"]["protocolVersion"], LEGACY_VERSION);
        let response = dispatch(
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
            &mut initialized,
        )
        .await
        .unwrap();
        assert_eq!(response["result"]["tools"].as_array().unwrap().len(), 4);
        assert!(
            response["result"]["tools"]
                .as_array()
                .unwrap()
                .iter()
                .all(|tool| tool["annotations"]["readOnlyHint"] == true)
        );
        let response = dispatch(
            json!({ "jsonrpc": "2.0", "id": 3, "method": "server/discover" }),
            &mut false,
        )
        .await
        .unwrap();
        assert_eq!(response["result"]["resultType"], "complete");
        let response = dispatch(
            json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": { "name": "restart_core" } }),
            &mut initialized,
        )
        .await
        .unwrap();
        assert_eq!(response["error"]["code"], -32602);
        let response = dispatch(
            json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": { "name": "get_recent_events", "arguments": { "limit": 201 } } }),
            &mut initialized,
        )
        .await
        .unwrap();
        assert_eq!(response["error"]["code"], -32602);
        assert!(
            dispatch(
                json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
                &mut initialized
            )
            .await
            .is_none()
        );
    }
}
