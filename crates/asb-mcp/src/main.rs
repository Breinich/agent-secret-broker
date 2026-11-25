//! `asb-mcp`: MCP over stdio. This is the portable adapter — any MCP-capable
//! agent (Pi, Claude Code, Codex, OpenCode) gets `secret_list` and
//! `secret_resolve` with no per-harness code.
//!
//! It owns no credentials and no vault: every call is forwarded to the daemon
//! with the caller token from `ASB_TOKEN_FILE`. If the daemon is down the answer
//! is a refusal; there is no fallback that reads the vault.

use std::io::{BufRead, Write};
use std::process::ExitCode;

use serde_json::{json, Value};

use asb_core::client;
use asb_core::config::Home;
use asb_core::protocol::Outcome;

const SUPPORTED_PROTOCOLS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];
const VERSION: &str = env!("CARGO_PKG_VERSION");

fn tool_catalogue() -> Value {
    json!([
        {
            "name": "secret_list",
            "description": "List the secrets this caller may resolve: name, kind (registered|detected) and expiry. Never returns values.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        },
        {
            "name": "secret_resolve",
            "description": "Resolve one secret value from the local asb daemon. Refused unless the daemon's policy allows this caller this name; an expired or missing entry is an error, never an empty string.",
            "inputSchema": {
                "type": "object",
                "properties": { "name": { "type": "string", "description": "Exact secret name, as returned by secret_list." } },
                "required": ["name"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        }
    ])
}

fn text(content: impl Into<String>, is_error: bool) -> Value {
    let content = content.into();
    if is_error {
        json!({ "content": [{ "type": "text", "text": content }], "isError": true })
    } else {
        json!({ "content": [{ "type": "text", "text": content }] })
    }
}

fn refused(code: asb_core::protocol::RefusalCode) -> Value {
    text(format!("refused: {}", code.as_str()), true)
}

fn call_tool(home: &Home, name: &str, arguments: &Value) -> Value {
    match name {
        "secret_list" => match client::list(home, None) {
            Outcome::Names(names) => text(
                serde_json::to_string(&names).unwrap_or_else(|_| "[]".into()),
                false,
            ),
            Outcome::Refused(code) => refused(code),
            _ => refused(asb_core::protocol::RefusalCode::Unavailable),
        },
        "secret_resolve" => {
            let Some(secret) = arguments.get("name").and_then(Value::as_str) else {
                return refused(asb_core::protocol::RefusalCode::BadRequest);
            };
            match client::resolve(home, secret, None) {
                Outcome::Value { value, .. } => text(value, false),
                Outcome::Refused(code) => refused(code),
                _ => refused(asb_core::protocol::RefusalCode::Unavailable),
            }
        }
        other => text(format!("unknown tool: {other}"), true),
    }
}

/// Returns `None` for notifications, which take no response.
fn handle(home: &Home, line: &str) -> Option<Value> {
    let message: Value = match serde_json::from_str(line) {
        Ok(message) => message,
        Err(_) => {
            return Some(
                json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32700, "message": "parse error" } }),
            );
        }
    };
    let id = message.get("id").cloned().unwrap_or(Value::Null);
    let method = message
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if method.starts_with("notifications/") {
        return None;
    }
    let params = message.get("params").cloned().unwrap_or(Value::Null);

    let result = match method {
        "initialize" => {
            let requested = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let protocol = if SUPPORTED_PROTOCOLS.contains(&requested) {
                requested
            } else {
                SUPPORTED_PROTOCOLS[0]
            };
            Ok(json!({
                "protocolVersion": protocol,
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": "agent-secret-broker", "version": VERSION }
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tool_catalogue() })),
        "tools/call" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(
                    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32602, "message": "tools/call needs a tool name" } }),
                );
            };
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            Ok(call_tool(home, name, &arguments))
        }
        other => Err(json!({ "code": -32601, "message": format!("method not found: {other}") })),
    };

    Some(match result {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err(error) => json!({ "jsonrpc": "2.0", "id": id, "error": error }),
    })
}

fn main() -> ExitCode {
    let home = Home::resolve();
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        if let Some(response) = handle(&home, line.trim()) {
            if writeln!(stdout, "{response}")
                .and_then(|()| stdout.flush())
                .is_err()
            {
                break;
            }
        }
    }
    ExitCode::SUCCESS
}
