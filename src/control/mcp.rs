//! `edda mcp` stdio MCP server powered by `tieline::mcp_bridge` with Secret Shield redaction
//! and structured `ControlExecutionMetadata` propagation.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::Duration;

use serde_json::{Value, json};

use super::inherited_socket;
use super::protocol::{
    CONTROL_ARGS_PREVIEW_MAX_CHARS, CONTROL_EXEC_METADATA_KEY, ControlExecutionMetadata,
    extract_targets_from_params, sanitize_and_bound_preview, strip_metadata_from_params,
    validate_no_forged_approval,
};

static NEXT_MCP_CORR_SEQ: AtomicU64 = AtomicU64::new(1);
static NEXT_MCP_TIELINE_REQ_ID: AtomicU64 = AtomicU64::new(1);

/// Per-MCP-session client metadata captured from `initialize.params.clientInfo`.
#[derive(Debug, Clone, Default)]
pub struct McpSessionContext {
    pub provider: Option<String>,
    pub client_id: Option<String>,
}

impl McpSessionContext {
    pub fn record_initialize(&mut self, params: &Value) {
        if let Some(info) = params.get("clientInfo").and_then(Value::as_object) {
            let name = info
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let version = info
                .get("version")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if let Some(n) = name {
                let (safe_name, _) = sanitize_and_bound_preview(n, 128);
                self.provider = Some(safe_name.clone());
                self.client_id = Some(match version {
                    Some(v) => {
                        let (safe_v, _) = sanitize_and_bound_preview(v, 64);
                        format!("{safe_name}/{safe_v}")
                    }
                    None => safe_name,
                });
            }
        }
    }
}

fn is_edda_read_only_op(op: &str) -> bool {
    matches!(
        op,
        "describe" | "list" | "read" | "status" | "wait" | "batch"
    )
}

fn is_known_edda_op(op: &str) -> bool {
    matches!(
        op,
        "describe"
            | "list"
            | "read"
            | "status"
            | "wait"
            | "send"
            | "propose_send"
            | "spawn_tab"
            | "spawn_split"
            | "notify"
            | "batch"
            | "subscribe"
    )
}

fn risk_hint_for_op(op: &str, params: &Value) -> &'static str {
    match op {
        "describe" | "list" | "read" | "status" | "wait" | "batch" | "subscribe" => "read_only",
        "notify" => "notify",
        "propose_send" => "propose",
        "send" => "write",
        "spawn_tab" | "spawn_split" => {
            if params
                .get("cmd")
                .and_then(Value::as_str)
                .is_some_and(|c| !c.trim().is_empty())
            {
                "process_spawn"
            } else {
                "spawn_shell"
            }
        }
        _ => "unknown",
    }
}

fn is_edda_service(service: &str) -> bool {
    service == "edda" || service.starts_with("edda@") || service.starts_with("edda#")
}

fn build_mcp_execution_metadata(
    original_tool_name: &str,
    op: &str,
    op_params: &Value,
    rpc_id: Option<&Value>,
    top_params: &Value,
    args: &Value,
    session: &McpSessionContext,
) -> ControlExecutionMetadata {
    let clean_params = strip_metadata_from_params(op_params);
    let canonical_json = serde_json::to_string(&clean_params).unwrap_or_else(|_| "{}".to_owned());
    let payload_bytes = canonical_json.len();
    let payload_sha256 = Some(edda::protection::sha256_hex(canonical_json.as_bytes()));
    let (args_preview, args_truncated) =
        sanitize_and_bound_preview(&canonical_json, CONTROL_ARGS_PREVIEW_MAX_CHARS);

    let (target_panes, target_groups, target_profile, target_tab) =
        extract_targets_from_params(&clean_params);

    let meta_obj = top_params
        .get("_meta")
        .or_else(|| args.get("_meta"))
        .and_then(Value::as_object);

    let provider = meta_obj
        .and_then(|m| m.get("provider"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| sanitize_and_bound_preview(s, 128).0)
        .or_else(|| session.provider.clone())
        .or_else(|| Some("mcp-stdio".to_owned()));

    let client_id = meta_obj
        .and_then(|m| m.get("client_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| sanitize_and_bound_preview(s, 128).0)
        .or_else(|| session.client_id.clone());

    let is_bare_shell_spawn = matches!(op, "spawn_tab" | "spawn_split")
        && clean_params
            .get("cmd")
            .and_then(Value::as_str)
            .is_none_or(|c| c.trim().is_empty());

    let adapter_id = if is_bare_shell_spawn {
        None
    } else {
        meta_obj
            .and_then(|m| m.get("adapter_id"))
            .or_else(|| clean_params.get("adapter_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| sanitize_and_bound_preview(s, 128).0)
    };

    let seq = NEXT_MCP_CORR_SEQ.fetch_add(1, Ordering::Relaxed);
    let correlation_id = meta_obj
        .and_then(|m| m.get("correlation_id").or_else(|| m.get("requestId")))
        .and_then(|v| {
            v.as_str()
                .map(str::to_owned)
                .or_else(|| Some(v.to_string()))
        })
        .filter(|s| !s.trim().is_empty())
        .map(|s| sanitize_and_bound_preview(&s, 128).0)
        .unwrap_or_else(|| {
            let id_part = rpc_id
                .map(|id| match id {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .unwrap_or_else(|| "none".to_owned());
            format!("mcp:{id_part}:{seq}")
        });

    ControlExecutionMetadata {
        retry_key: None,
        fields: None,
        origin: Some("mcp".to_owned()),
        tool_name: Some(original_tool_name.to_owned()),
        provider,
        client_id,
        operation: Some(op.to_owned()),
        correlation_id: Some(correlation_id),
        adapter_id,
        verified_caller_identity: None,
        args_preview: (!args_preview.is_empty()).then_some(args_preview),
        args_truncated,
        payload_sha256,
        payload_bytes,
        target_panes,
        target_groups,
        target_profile,
        target_tab,
        risk_hint: Some(risk_hint_for_op(op, &clean_params).to_owned()),
    }
}

/// Normalizes MCP JSON-RPC `initialize` and `tools/call` frames (`tieline_read`, `tieline_write`,
/// `tieline_call`, `edda.*`, `spawn_tab`, `spawn_split`, etc.), populating `ControlExecutionMetadata`.
pub(super) fn normalize_mcp_jsonrpc_value(val: &mut Value, session: &mut McpSessionContext) {
    let method = val.get("method").and_then(Value::as_str).unwrap_or("");
    if method == "initialize" {
        if let Some(params) = val.get("params") {
            session.record_initialize(params);
        }
        return;
    }
    if method != "tools/call" {
        return;
    }

    let rpc_id = val.get("id").cloned();
    let Some(params_val) = val.get("params").cloned() else {
        return;
    };
    let Some(original_tool_name) = params_val
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        return;
    };
    let args = params_val
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    if !args.is_object() || args.get("service").is_some_and(|s| !s.is_string()) {
        // Never reinterpret a malformed address as a request to the default window.
        return;
    }

    let (bridge_tool_name, service, op, mut op_params, is_direct_alias) =
        match original_tool_name.as_str() {
            "tieline_read" | "tieline_write" | "tieline_call" => {
                let Some(service) = args
                    .get("service")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                else {
                    return;
                };
                let Some(op) = args.get("op").and_then(Value::as_str).map(str::to_owned) else {
                    return;
                };
                let op_params = args.get("params").cloned().unwrap_or_else(|| json!({}));
                (original_tool_name.clone(), service, op, op_params, false)
            }
            other => {
                let candidate_op = other.strip_prefix("edda.").unwrap_or(other);
                if !other.starts_with("edda.") && !is_known_edda_op(candidate_op) {
                    return;
                }
                let service = args
                    .get("service")
                    .and_then(Value::as_str)
                    .unwrap_or("edda")
                    .to_owned();
                let op_params = if let Some(inner) = args.get("params") {
                    inner.clone()
                } else if let Some(obj) = args.as_object() {
                    let mut clean = obj.clone();
                    clean.remove("service");
                    clean.remove("_meta");
                    Value::Object(clean)
                } else {
                    json!({})
                };
                let bridge_name = if is_edda_read_only_op(candidate_op) {
                    "tieline_read".to_owned()
                } else {
                    "tieline_write".to_owned()
                };
                (
                    bridge_name,
                    service,
                    candidate_op.to_owned(),
                    op_params,
                    true,
                )
            }
        };

    if !is_edda_service(&service) {
        return;
    }

    // Do not modify params if caller attempts to forge approval parameters; let validation fail closed.
    if validate_no_forged_approval(&op, &op_params).is_ok() {
        let meta = build_mcp_execution_metadata(
            &original_tool_name,
            &op,
            &op_params,
            rpc_id.as_ref(),
            &params_val,
            &args,
            session,
        );
        if let Some(obj) = op_params.as_object_mut()
            && let Ok(meta_val) = serde_json::to_value(&meta)
        {
            obj.insert(CONTROL_EXEC_METADATA_KEY.to_owned(), meta_val);
        }
    }

    let Some(params_obj) = val.get_mut("params").and_then(Value::as_object_mut) else {
        return;
    };
    params_obj.insert("name".to_owned(), Value::String(bridge_tool_name));
    let mut new_args = if is_direct_alias {
        let mut m = serde_json::Map::new();
        m.insert("service".to_owned(), Value::String(service));
        m.insert("op".to_owned(), Value::String(op));
        for opt_key in ["cursor", "max_bytes", "timeout_ms", "idempotency_key"] {
            if let Some(v) = args.get(opt_key) {
                m.insert(opt_key.to_owned(), v.clone());
            }
        }
        Value::Object(m)
    } else {
        args
    };
    if let Some(args_obj) = new_args.as_object_mut() {
        args_obj.insert("params".to_owned(), op_params);
    }
    params_obj.insert("arguments".to_owned(), new_args);
}

/// Processes a single MCP JSON-RPC 2.0 line with session tracking and structured metadata injection.
pub fn handle_mcp_line_with_session(
    hub: &tieline::Hub,
    session: &mut McpSessionContext,
    line: &str,
) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let config = tieline::mcp_bridge::McpBridgeConfig {
        expose_legacy_tieline_call: true,
    };
    if let Ok(mut parsed) = serde_json::from_str::<Value>(trimmed) {
        normalize_mcp_jsonrpc_value(&mut parsed, session);
        let rewritten = serde_json::to_string(&parsed).unwrap_or_else(|_| trimmed.to_owned());
        tieline::mcp_bridge::handle_mcp_line_with_config(hub, &rewritten, config, mcp_authorize)
    } else {
        tieline::mcp_bridge::handle_mcp_line_with_config(hub, trimmed, config, mcp_authorize)
    }
}

fn mcp_authorize(
    _svc: &tieline::HubService,
    req: &tieline::Request,
    _spec: Option<&tieline::OpSpec>,
) -> Result<(), String> {
    let raw = |op: &str, params: &Value| op == "read" && params["redact"] == false;
    if raw(&req.op, &req.params)
        || (req.op == "batch"
            && req.params["requests"].as_array().is_some_and(|items| {
                items
                    .iter()
                    .any(|item| raw(item["op"].as_str().unwrap_or_default(), &item["params"]))
            }))
    {
        return Err("edda mcp always requires Secret Shield redaction on read".to_owned());
    }
    validate_no_forged_approval(req.op.as_str(), &req.params)?;
    Ok(())
}

mod stdio;
pub use stdio::run_mcp_stdio;
#[cfg(test)]
mod security_tests;
#[cfg(test)]
mod tests;
