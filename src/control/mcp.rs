//! `edda mcp` stdio MCP server powered by `tieline::mcp_bridge` with Secret Shield redaction
//! and structured `ControlExecutionMetadata` propagation.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::Duration;

use serde_json::{Value, json};

use super::default_socket_path;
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
    matches!(op, "describe" | "list" | "read" | "status" | "wait")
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
            | "subscribe"
    )
}

fn risk_hint_for_op(op: &str, params: &Value) -> &'static str {
    match op {
        "describe" | "list" | "read" | "status" | "wait" | "subscribe" => "read_only",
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
        for opt_key in ["cursor", "max_bytes", "timeout_ms"] {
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
    if req.op == "read" && req.params.get("redact").and_then(Value::as_bool) == Some(false) {
        return Err("edda mcp always requires Secret Shield redaction on read".to_owned());
    }
    validate_no_forged_approval(req.op.as_str(), &req.params)?;
    Ok(())
}

#[derive(Default)]
struct McpCancelSlot {
    cancelled: AtomicBool,
    finished: AtomicBool,
    target: Mutex<Option<(PathBuf, u64)>>,
}

type ActiveMcpCalls = Arc<Mutex<HashMap<String, Arc<McpCancelSlot>>>>;

struct ActiveMcpCallGuard {
    active_calls: ActiveMcpCalls,
    key: String,
    slot: Arc<McpCancelSlot>,
}

impl Drop for ActiveMcpCallGuard {
    fn drop(&mut self) {
        self.slot.finished.store(true, Ordering::Release);
        let mut map = self
            .active_calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = map.get(&self.key)
            && Arc::ptr_eq(existing, &self.slot)
        {
            map.remove(&self.key);
        }
    }
}

struct McpToolCallTask {
    id: Value,
    raw_msg: Value,
    slot: Arc<McpCancelSlot>,
}

fn write_mcp_json_line<W: io::Write>(out: &Arc<Mutex<W>>, frame: &str) -> io::Result<()> {
    let mut guard = out.lock().unwrap_or_else(PoisonError::into_inner);
    guard.write_all(frame.as_bytes())?;
    guard.write_all(b"\n")?;
    guard.flush()
}

fn format_mcp_progress(progress_token: &Value, ev: &tieline::Event) -> Option<Value> {
    match ev.event.as_str() {
        "heartbeat" => {
            let phase = ev
                .data
                .get("phase")
                .and_then(Value::as_str)
                .unwrap_or("wait");
            let elapsed_ms = ev
                .data
                .get("elapsed_ms")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            Some(json!({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {
                    "progressToken": progress_token,
                    "progress": elapsed_ms,
                    "message": format!("heartbeat: {phase} ({elapsed_ms}ms)"),
                }
            }))
        }
        "progress" => {
            let phase = ev
                .data
                .get("phase")
                .or_else(|| ev.data.get("status"))
                .and_then(Value::as_str)
                .unwrap_or("work");
            let message = ev
                .data
                .get("message")
                .or_else(|| ev.data.get("tail"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let current = ev
                .data
                .get("current")
                .or_else(|| ev.data.get("elapsed_secs"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let total = ev.data.get("total").and_then(Value::as_u64).unwrap_or(0);
            Some(json!({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {
                    "progressToken": progress_token,
                    "progress": current,
                    "total": total,
                    "message": format!("[{phase}] {message}"),
                }
            }))
        }
        _ => None,
    }
}

fn mcp_tool_result(id: &Value, resp: &tieline::Response) -> Value {
    let text = serde_json::to_string(resp).unwrap_or_default();
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": text }],
            "isError": !resp.ok,
        }
    })
}

fn dispatch_mcp_cancel_with_retry(slot: &McpCancelSlot, socket_path: &Path, tieline_req_id: u64) {
    for _ in 0..15 {
        if slot.finished.load(Ordering::Acquire) {
            return;
        }
        if let Ok(resp) = tieline::Client::new(socket_path)
            .with_timeout(Duration::from_secs(2))
            .cancel(tieline_req_id)
            && resp.ok
            && resp
                .data
                .as_ref()
                .and_then(|d| d.get("cancelled"))
                .and_then(Value::as_bool)
                == Some(true)
        {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn execute_mcp_tool_call_task<E>(
    hub: &tieline::Hub,
    session: &mut McpSessionContext,
    task: &McpToolCallTask,
    mut on_event: E,
) -> String
where
    E: FnMut(tieline::Event),
{
    let mut normalized = task.raw_msg.clone();
    normalize_mcp_jsonrpc_value(&mut normalized, session);

    let params = normalized.get("params").cloned().unwrap_or(Value::Null);
    let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let args = params
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    let Some(service) = args.get("service").and_then(Value::as_str) else {
        let fallback_line = serde_json::to_string(&normalized).unwrap_or_default();
        return tieline::mcp_bridge::handle_mcp_line_with_config(
            hub,
            &fallback_line,
            tieline::mcp_bridge::McpBridgeConfig {
                expose_legacy_tieline_call: true,
            },
            mcp_authorize,
        )
        .unwrap_or_default();
    };
    let Some(op) = args.get("op").and_then(Value::as_str) else {
        let fallback_line = serde_json::to_string(&normalized).unwrap_or_default();
        return tieline::mcp_bridge::handle_mcp_line_with_config(
            hub,
            &fallback_line,
            tieline::mcp_bridge::McpBridgeConfig {
                expose_legacy_tieline_call: true,
            },
            mcp_authorize,
        )
        .unwrap_or_default();
    };

    if service == "hub" || !matches!(tool_name, "tieline_read" | "tieline_write" | "tieline_call") {
        let fallback_line = serde_json::to_string(&normalized).unwrap_or_default();
        return tieline::mcp_bridge::handle_mcp_line_with_config(
            hub,
            &fallback_line,
            tieline::mcp_bridge::McpBridgeConfig {
                expose_legacy_tieline_call: true,
            },
            mcp_authorize,
        )
        .unwrap_or_default();
    }

    if hub.find(service).is_none() {
        hub.refresh();
    }
    let tieline_req_id = NEXT_MCP_TIELINE_REQ_ID.fetch_add(1, Ordering::Relaxed);
    if task.slot.cancelled.load(Ordering::SeqCst) {
        return mcp_tool_result(
            &task.id,
            &tieline::Response::err(tieline::ErrorCode::Cancelled, "cancelled by client")
                .with_id(Some(tieline_req_id)),
        )
        .to_string();
    }

    if tool_name == "tieline_read"
        && !matches!(op, "describe" | "ping")
        && let Some(svc) = hub.find(service)
        && !svc
            .manifest
            .ops
            .iter()
            .find(|o| o.op == op)
            .is_some_and(|s| !s.is_write())
    {
        return mcp_tool_result(
            &task.id,
            &tieline::Response::err(
                tieline::ErrorCode::Denied,
                format!(
                    "operation '{service}.{op}' denied in tieline_read: only read-only ops are allowed"
                ),
            )
            .with_id(Some(tieline_req_id)),
        )
        .to_string();
    }

    let op_params = args.get("params").cloned().unwrap_or_else(|| json!({}));
    let mut tieline_req = tieline::Request::new(op, op_params).with_id(tieline_req_id);
    if let Some(c) = args.get("cursor").and_then(Value::as_u64) {
        tieline_req = tieline_req.with_cursor(c);
    }
    if let Some(mb) = args.get("max_bytes").and_then(Value::as_u64) {
        tieline_req = tieline_req.with_max_bytes(mb as usize);
    }
    if let Some(ms) = args.get("timeout_ms").and_then(Value::as_u64) {
        tieline_req = tieline_req.with_timeout_ms(ms.min(600_000));
    }

    let client_timeout = tieline_req
        .timeout_ms
        .map(|ms| Duration::from_millis(ms.min(600_000)).saturating_add(Duration::from_secs(2)))
        .unwrap_or_else(|| hub.timeout().max(Duration::from_secs(62)));

    if let Some(sock) = hub.socket_for(service) {
        *task
            .slot
            .target
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some((sock, tieline_req_id));
    }
    if task.slot.cancelled.load(Ordering::SeqCst) {
        return mcp_tool_result(
            &task.id,
            &tieline::Response::err(tieline::ErrorCode::Cancelled, "cancelled by client")
                .with_id(Some(tieline_req_id)),
        )
        .to_string();
    }

    let resp = hub.call_with_events(
        service,
        &tieline_req,
        client_timeout,
        mcp_authorize,
        &mut on_event,
    );
    mcp_tool_result(&task.id, &resp).to_string()
}

fn run_mcp_io_with_session<R, W>(hub: &tieline::Hub, reader: R, writer: W) -> io::Result<()>
where
    R: io::Read,
    W: io::Write + Send,
{
    let stdout = Arc::new(Mutex::new(writer));
    let active_calls: ActiveMcpCalls = Arc::new(Mutex::new(HashMap::new()));
    let session_ctx = Arc::new(Mutex::new(McpSessionContext::default()));
    let (tx, rx) = mpsc::channel::<McpToolCallTask>();

    std::thread::scope(|scope| {
        let out_worker = Arc::clone(&stdout);
        let active_worker = Arc::clone(&active_calls);
        let session_worker = Arc::clone(&session_ctx);
        let worker = scope.spawn(move || -> io::Result<()> {
            while let Ok(task) = rx.recv() {
                let _guard = ActiveMcpCallGuard {
                    active_calls: Arc::clone(&active_worker),
                    key: task.id.to_string(),
                    slot: Arc::clone(&task.slot),
                };
                let progress_token = task.raw_msg.pointer("/params/_meta/progressToken").cloned();
                let mut sess = session_worker
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                let reply = execute_mcp_tool_call_task(hub, &mut sess, &task, |ev| {
                    if let Some(ref tok) = progress_token
                        && let Some(note) = format_mcp_progress(tok, &ev)
                    {
                        let _ = write_mcp_json_line(&out_worker, &note.to_string());
                    }
                });
                write_mcp_json_line(&out_worker, &reply)?;
            }
            Ok(())
        });

        let mut buf = io::BufReader::new(reader);
        let reader_res: io::Result<()> = loop {
            match tieline::read_bounded_line(&mut buf, tieline::DEFAULT_MAX_LINE_BYTES) {
                Ok(Some(line)) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let req: Value = match serde_json::from_str(trimmed) {
                        Ok(v) => v,
                        Err(e) => {
                            let err = json!({
                                "jsonrpc": "2.0",
                                "id": Value::Null,
                                "error": { "code": -32700, "message": format!("parse error: {e}") }
                            })
                            .to_string();
                            write_mcp_json_line(&stdout, &err)?;
                            continue;
                        }
                    };
                    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                    if method == "notifications/cancelled" {
                        if let Some(rid) = req.pointer("/params/requestId")
                            && let Some(slot) = active_calls
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .get(&rid.to_string())
                                .cloned()
                        {
                            slot.cancelled.store(true, Ordering::SeqCst);
                            let target = slot
                                .target
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .clone();
                            if let Some((sock, req_id)) = target {
                                scope.spawn(move || {
                                    dispatch_mcp_cancel_with_retry(&slot, &sock, req_id);
                                });
                            }
                        }
                        continue;
                    }
                    let Some(id) = req.get("id").cloned() else {
                        continue;
                    };
                    if method == "tools/call" {
                        let slot = Arc::new(McpCancelSlot::default());
                        active_calls
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert(id.to_string(), Arc::clone(&slot));
                        let _ = tx.send(McpToolCallTask {
                            id,
                            raw_msg: req,
                            slot,
                        });
                    } else {
                        let mut sess = session_ctx.lock().unwrap_or_else(PoisonError::into_inner);
                        if let Some(reply) = handle_mcp_line_with_session(hub, &mut sess, trimmed) {
                            write_mcp_json_line(&stdout, &reply)?;
                        }
                    }
                }
                Ok(None) => break Ok(()),
                Err(tieline::TransportError::FrameTooLarge(limit)) => {
                    let err = json!({
                        "jsonrpc": "2.0",
                        "id": Value::Null,
                        "error": { "code": -32600, "message": format!("frame exceeds {limit} bytes") }
                    })
                    .to_string();
                    write_mcp_json_line(&stdout, &err)?;
                }
                Err(tieline::TransportError::Io(e)) => break Err(e),
                Err(e) => break Err(io::Error::other(e.to_string())),
            }
        };
        drop(tx);
        let worker_res = worker
            .join()
            .map_err(|_| io::Error::other("mcp worker thread panicked"))?;
        reader_res?;
        worker_res
    })
}

pub fn run_mcp_stdio(args: &[String]) -> i32 {
    let mut socket = default_socket_path();
    let mut idx = 0usize;
    while idx < args.len() {
        if args[idx] == "--socket" {
            let Some(path) = args.get(idx + 1) else {
                eprintln!("edda mcp: --socket requires a path");
                return 2;
            };
            socket = PathBuf::from(path);
            idx += 2;
        } else {
            idx += 1;
        }
    }

    let hub = tieline::Hub::new();
    hub.register_socket("edda", socket);
    if let Err(err) = run_mcp_io_with_session(&hub, io::stdin(), io::stdout()) {
        eprintln!("edda mcp error: {err}");
        return 1;
    }
    0
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::thread;

    use std::time::Duration;

    use serde_json::json;

    use super::*;
    use crate::control::cli::parse_ctl_request;
    use crate::control::protocol::{
        ControlRequest, ControlResponse, PendingControlRequest, edda_manifest,
    };
    use crate::control::server::{
        ControlServer, call_session_retry_eintr, connect_session_retry_eintr, is_eintr,
        send_request,
    };

    fn read_frame_retry_eintr(
        session: &mut tieline::Session,
    ) -> Result<Option<tieline::StreamFrame>, tieline::TransportError> {
        for _ in 0..16 {
            match session.read_frame() {
                Ok(frame) => return Ok(frame),
                Err(err) if is_eintr(&err) => continue,
                Err(err) => return Err(err),
            }
        }
        session.read_frame()
    }

    fn subscribe_retry_eintr(
        session: &mut tieline::Session,
        topics: &[&str],
    ) -> Result<u64, tieline::TransportError> {
        let req = tieline::Request::new("subscribe", json!({ "topics": topics })).with_id(99);
        let resp = call_session_retry_eintr(session, &req, Duration::from_secs(5), |_| {})?;
        assert!(resp.ok, "subscribe should succeed: {resp:?}");
        Ok(resp
            .data
            .as_ref()
            .and_then(|d| d.get("subscription_id"))
            .and_then(Value::as_u64)
            .unwrap())
    }

    #[test]
    fn parses_ctl_subcommands() {
        let req = parse_ctl_request(
            "tab",
            &[
                "--group".into(),
                "Agentes".into(),
                "--color".into(),
                "2".into(),
                "--cmd".into(),
                "cargo test".into(),
            ],
        )
        .unwrap();
        assert!(matches!(
            req,
            ControlRequest::SpawnTab {
                group: Some(ref g),
                color: Some(2),
                cmd: Some(ref c),
                share: true,
                ..
            } if g == "Agentes" && c == "cargo test"
        ));

        let read =
            parse_ctl_request("read", &["42".into(), "--lines".into(), "50".into()]).unwrap();
        assert!(matches!(
            read,
            ControlRequest::Read {
                pane_id: Some(42),
                lines: 50,
                redact: true,
                cursor: None,
                max_bytes: None,
            }
        ));

        let prop = parse_ctl_request(
            "propose",
            &[
                "7".into(),
                "cargo".into(),
                "test".into(),
                "--reason".into(),
                "Run suite".into(),
            ],
        )
        .unwrap();
        assert!(matches!(
            prop,
            ControlRequest::ProposeSend {
                pane_id: 7,
                ref text,
                reason: Some(ref r),
            } if text == "cargo test" && r == "Run suite"
        ));

        // Out-of-range color, missing args, and escape handling.
        assert!(parse_ctl_request("tab", &["--color".into(), "6".into()]).is_err());
        assert!(parse_ctl_request("notify", &["--pane".into()]).is_err());
        assert!(parse_ctl_request("list", &["extra".into()]).is_err());
        let send = parse_ctl_request("send", &["3".into(), r"echo a\\nb\n".into()]).unwrap();
        assert!(matches!(
            send,
            ControlRequest::Send { pane_id: 3, ref text } if text == "echo a\\nb\n"
        ));
    }

    #[test]
    fn manifest_exposes_propose_and_read_write_effects() {
        let m = edda_manifest(Some("/tmp/ws".to_owned()));
        assert_eq!(m.protocol, "tieline/1");
        let propose = m.ops.iter().find(|o| o.op == "propose_send").unwrap();
        assert_eq!(propose.effective_effect(), tieline::OpEffect::Propose);
        let list = m.ops.iter().find(|o| o.op == "list").unwrap();
        assert_eq!(list.effective_effect(), tieline::OpEffect::ReadOnly);
        let send = m.ops.iter().find(|o| o.op == "send").unwrap();
        assert_eq!(send.effective_effect(), tieline::OpEffect::Write);
    }

    #[test]
    fn unified_tieline_server_supports_discovery_pubsub_progress_and_mcp_bridge() {
        let dir = std::env::temp_dir().join(format!("edda-ctrl-test-{}", std::process::id()));
        let tieline_dir = dir.join("tieline");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (tx, rx) = async_channel::unbounded::<PendingControlRequest>();
        let responder = thread::spawn(move || {
            let mut status_polls = 0usize;
            while let Ok(pending) = rx.recv_blocking() {
                let resp = match pending.request {
                    ControlRequest::Describe => {
                        let m = edda_manifest(Some("/tmp/demo".to_owned()));
                        ControlResponse::ok(serde_json::to_value(m).unwrap())
                    }
                    ControlRequest::Status { pane_id } => {
                        status_polls += 1;
                        let st = if status_polls >= 2 { "idle" } else { "working" };
                        ControlResponse::ok(json!({
                            "pane_id": pane_id.unwrap_or(1),
                            "status": st,
                            "tail": format!("poll {status_polls}"),
                        }))
                    }
                    ControlRequest::List => ControlResponse::ok(json!({
                        "peer_pid": pending.peer_pid,
                    })),
                    _ => ControlResponse::ok(json!({ "ok": true })),
                };
                let _ = pending.reply.send(resp);
            }
        });

        let server = ControlServer::start_in_dir(&dir, &tieline_dir, tx).unwrap();
        let sock_path = server.socket_path().to_path_buf();
        let link_path = dir.join("edda.sock");

        #[cfg(unix)]
        {
            // 1. Verify 0600 permissions + atomic symlink + tieline service discovery.
            let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "control socket must be 0600");
            assert_eq!(std::fs::read_link(&link_path).unwrap(), sock_path);
        }

        let discovered = tieline::discover_services_in(&tieline_dir);
        assert_eq!(discovered.len(), 1);
        assert_eq!(discovered[0].tool, "edda");

        // 2. Verify `send_request` (used by `edda ctl`) receives kernel peer_pid.
        let list_resp = send_request(&link_path, &ControlRequest::List).unwrap();
        match list_resp {
            ControlResponse::Ok { data, .. } => {
                assert_eq!(
                    data.get("peer_pid").and_then(Value::as_u64),
                    Some(std::process::id() as u64)
                );
            }
            ControlResponse::Error { error, .. } => panic!("unexpected error: {error}"),
        }

        // 3. Verify `EventBus` pub-sub fan-out and subscriber_count.
        let mut session = connect_session_retry_eintr(&sock_path, Duration::from_secs(5)).unwrap();
        let sub_id = subscribe_retry_eintr(&mut session, &["pane.*"]).unwrap();
        assert!(sub_id > 0);
        assert_eq!(server.subscriber_count(), 1);
        let delivered = server.publish_event("pane.proposal", json!({ "pane_id": 1 }));
        assert_eq!(delivered, 1);
        let frame = read_frame_retry_eintr(&mut session).unwrap().unwrap();
        assert!(matches!(
            frame,
            tieline::StreamFrame::Event(ev) if ev.event == "pane.proposal"
        ));

        // 4. Verify `wait` streams live `progress` events before completing.
        let mut saw_progress = false;
        let wait_req = tieline::Request::new(
            "wait",
            json!({ "pane_id": 1, "until": "idle", "timeout_secs": 5 }),
        )
        .with_id(42);
        let wait_resp =
            call_session_retry_eintr(&mut session, &wait_req, Duration::from_secs(5), |ev| {
                if ev.event == "progress" {
                    saw_progress = true;
                }
            })
            .unwrap();
        assert!(wait_resp.ok);
        assert!(saw_progress, "wait should emit at least one progress event");

        // 5. Verify `tieline::mcp_bridge` exposes `tieline_read` / `tieline_write` & enforces redaction.
        let mut hub = tieline::Hub::new();
        assert!(hub.register_socket("edda", sock_path.clone()));
        let init_line = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let init_out =
            tieline::mcp_bridge::handle_mcp_line(&mut hub, init_line, mcp_authorize).unwrap();
        let init_val: Value = serde_json::from_str(&init_out).unwrap();
        assert!(init_val["result"]["serverInfo"]["name"].is_string());

        let raw_read = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"tieline_read","arguments":{"service":"edda","op":"read","params":{"pane_id":1,"redact":false}}}}"#;
        let raw_out =
            tieline::mcp_bridge::handle_mcp_line(&mut hub, raw_read, mcp_authorize).unwrap();
        let raw_val: Value = serde_json::from_str(&raw_out).unwrap();
        assert_eq!(raw_val["result"]["isError"], true);

        // Dropping server cleans up socket and symlink.
        drop(session);
        drop(hub);
        drop(server);
        assert!(!sock_path.exists(), "socket should be removed on drop");
        assert!(!link_path.exists(), "symlink should be removed on drop");

        let _ = responder.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_includes_color_and_share_for_spawn_tab_and_split() {
        let m = edda_manifest(None);
        let spawn_tab = m.ops.iter().find(|o| o.op == "spawn_tab").unwrap();
        let tab_props = spawn_tab
            .params_schema
            .as_ref()
            .and_then(|s| s.get("properties"))
            .unwrap();
        assert!(tab_props.get("color").is_some(), "spawn_tab missing color");
        assert!(tab_props.get("share").is_some(), "spawn_tab missing share");

        let spawn_split = m.ops.iter().find(|o| o.op == "spawn_split").unwrap();
        let split_props = spawn_split
            .params_schema
            .as_ref()
            .and_then(|s| s.get("properties"))
            .unwrap();
        assert!(
            split_props.get("share").is_some(),
            "spawn_split missing share"
        );
    }

    #[cfg(unix)]
    #[test]
    fn dropping_second_control_server_keeps_edda_symlink_reaching_first() {
        let dir = std::env::temp_dir().join(format!("edda-ctrl-multi-test-{}", std::process::id()));
        let tieline_dir = dir.join("tieline");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (tx1, rx1) = async_channel::unbounded::<PendingControlRequest>();
        let r1 = thread::spawn(move || {
            while let Ok(pending) = rx1.recv_blocking() {
                let _ = pending
                    .reply
                    .send(ControlResponse::ok(json!({ "server": 1 })));
            }
        });

        let (tx2, rx2) = async_channel::unbounded::<PendingControlRequest>();
        let r2 = thread::spawn(move || {
            while let Ok(pending) = rx2.recv_blocking() {
                let _ = pending
                    .reply
                    .send(ControlResponse::ok(json!({ "server": 2 })));
            }
        });

        let srv1 = ControlServer::start_in_dir(&dir, &tieline_dir, tx1).unwrap();
        let srv2 = ControlServer::start_in_dir(&dir, &tieline_dir, tx2).unwrap();
        let link_path = dir.join("edda.sock");

        match send_request(&link_path, &ControlRequest::List).unwrap() {
            ControlResponse::Ok { data, .. } => assert_eq!(data["server"], 2),
            other => panic!("expected server 2 ok, got {other:?}"),
        }

        // Drop the second server; `edda.sock` must be repaired to still reach the first server.
        drop(srv2);
        assert!(
            link_path.exists(),
            "edda.sock should remain alive for surviving server"
        );
        match send_request(&link_path, &ControlRequest::List).unwrap() {
            ControlResponse::Ok { data, .. } => assert_eq!(data["server"], 1),
            other => panic!("expected server 1 ok after srv2 drop, got {other:?}"),
        }

        drop(srv1);
        assert!(
            !link_path.exists(),
            "edda.sock should be removed after last server drops"
        );
        let _ = r1.join();
        let _ = r2.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn structured_control_error_codes_round_trip_and_mcp_enforces_redaction() {
        use crate::control::protocol::ControlErrorCode;

        let dir = std::env::temp_dir().join(format!("edda-ctrl-prot-err-{}", std::process::id()));
        let tieline_dir = dir.join("tieline");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (tx, rx) = async_channel::unbounded::<PendingControlRequest>();
        let responder = thread::spawn(move || {
            while let Ok(pending) = rx.recv_blocking() {
                let resp = match pending.request {
                    ControlRequest::Describe => {
                        let m = edda_manifest(None);
                        ControlResponse::ok(json!(m))
                    }
                    ControlRequest::Send { pane_id: 1, .. } => {
                        ControlResponse::protected_denied("pane 1 is protected (deny policy)")
                    }
                    ControlRequest::Send { pane_id: 2, .. } => {
                        ControlResponse::requires_confirmation("pane 2 requires confirmation")
                    }
                    ControlRequest::Read { pane_id, .. } => ControlResponse::ok(json!({
                        "pane_id": pane_id.unwrap_or(1),
                        "text": "ok",
                        "protected": true,
                    })),
                    _ => ControlResponse::ok(json!({ "protected": true })),
                };
                let _ = pending.reply.send(resp);
            }
        });

        let srv = ControlServer::start_in_dir(&dir, &tieline_dir, tx).unwrap();
        let sock = dir.join("edda.sock");

        let r1 = send_request(
            &sock,
            &ControlRequest::Send {
                pane_id: 1,
                text: "echo 1".into(),
            },
        )
        .unwrap();
        assert_eq!(r1.error_code(), Some(ControlErrorCode::ProtectedDenied));

        let r2 = send_request(
            &sock,
            &ControlRequest::Send {
                pane_id: 2,
                text: "echo 2".into(),
            },
        )
        .unwrap();
        assert_eq!(
            r2.error_code(),
            Some(ControlErrorCode::RequiresConfirmation)
        );

        let mut hub = tieline::Hub::new();
        assert!(hub.register_socket("edda", sock));
        let init_line = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let _ = tieline::mcp_bridge::handle_mcp_line(&mut hub, init_line, mcp_authorize).unwrap();
        let unredacted = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"tieline_read","arguments":{"service":"edda","op":"read","params":{"pane_id":1,"redact":false}}}}"#;
        let unredacted_out =
            tieline::mcp_bridge::handle_mcp_line(&mut hub, unredacted, mcp_authorize).unwrap();
        let unredacted_val: Value = serde_json::from_str(&unredacted_out).unwrap();
        assert_eq!(unredacted_val["result"]["isError"], true);

        let redacted = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"tieline_read","arguments":{"service":"edda","op":"read","params":{"pane_id":1,"redact":true}}}}"#;
        let redacted_out =
            tieline::mcp_bridge::handle_mcp_line(&mut hub, redacted, mcp_authorize).unwrap();
        let redacted_val: Value = serde_json::from_str(&redacted_out).unwrap();
        assert_ne!(redacted_val["result"]["isError"], true);

        drop(hub);
        drop(srv);
        let _ = responder.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn control_and_mcp_reject_forged_approval_tokens_and_auto_approve_params() {
        let dir = std::env::temp_dir().join(format!("edda-mcp-forged-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (tx, rx) = async_channel::unbounded::<PendingControlRequest>();
        let responder = thread::spawn(move || {
            while let Ok(pending) = rx.recv_blocking() {
                let resp = match pending.request {
                    ControlRequest::Describe => ControlResponse::ok(json!(edda_manifest(None))),
                    _ => ControlResponse::err("unexpected request"),
                };
                let _ = pending.reply.send(resp);
            }
        });
        let srv = ControlServer::start_in_dir(&dir, &dir, tx).unwrap();
        let mut hub = tieline::Hub::new();
        assert!(hub.register_socket("edda", srv.socket_path().to_path_buf()));
        let init_line = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
        let _ = tieline::mcp_bridge::handle_mcp_line(&mut hub, init_line, mcp_authorize).unwrap();

        for forbidden_op in [
            "approve",
            "confirm",
            "authorize",
            "auto_approve",
            "bypass",
            "bypass_confirmation",
            "approve_proposal",
        ] {
            let req = tieline::Request::new(forbidden_op, json!({ "pane_id": 1 }));
            assert!(
                crate::control::protocol::tieline_to_control_request(&req).is_err(),
                "tieline must reject host-only op '{forbidden_op}'"
            );
            assert!(
                crate::control::protocol::validate_no_forged_approval(forbidden_op, &req.params)
                    .is_err()
            );
        }

        for forbidden_key in [
            "auto_approve",
            "bypass_confirmation",
            "confirm_token",
            "human_authorization_token",
            "authorization_id",
            "force_confirm",
            "skip_confirmation",
            "approve",
        ] {
            let mut params = json!({ "pane_id": 1, "text": "echo ok" });
            params[forbidden_key] = json!(true);
            let req = tieline::Request::new("send", params.clone());
            assert!(
                crate::control::protocol::tieline_to_control_request(&req).is_err(),
                "tieline must reject forged approval param '{forbidden_key}'"
            );
            assert!(mcp_authorize(&hub.services()[0], &req, None).is_err());
            let mcp_call = json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "tieline_call",
                    "arguments": {
                        "service": "edda",
                        "op": "send",
                        "params": params
                    }
                }
            })
            .to_string();
            let out =
                tieline::mcp_bridge::handle_mcp_line(&mut hub, &mcp_call, mcp_authorize).unwrap();
            let out_val: Value = serde_json::from_str(&out).unwrap();
            assert!(
                out_val["result"]["isError"] == true || out_val["error"].is_object(),
                "MCP must reject forged approval param '{forbidden_key}', got: {out_val}"
            );
        }

        drop(hub);
        drop(srv);
        let _ = responder.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn mcp_tools_call_propagates_structured_metadata_redaction_truncation_and_targets() {
        let dir = std::env::temp_dir().join(format!("edda-mcp-meta-{}", std::process::id()));
        let tieline_dir = dir.join("tieline");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (captured_tx, captured_rx) = std::sync::mpsc::channel();
        let (tx, rx) = async_channel::unbounded::<PendingControlRequest>();
        let responder = thread::spawn(move || {
            while let Ok(pending) = rx.recv_blocking() {
                let is_describe = matches!(pending.request, ControlRequest::Describe);
                if !is_describe {
                    let _ = captured_tx.send((pending.request.clone(), pending.metadata.clone()));
                }
                let resp = match pending.request {
                    ControlRequest::Describe => ControlResponse::ok(json!(edda_manifest(None))),
                    ControlRequest::Send { pane_id: 99, .. } => {
                        ControlResponse::requires_confirmation_with_pending(
                            "protected pane 99 requires confirmation",
                            "pending-ctrl-99",
                        )
                    }
                    _ => ControlResponse::ok(json!({ "ok": true })),
                };
                let _ = pending.reply.send(resp);
            }
        });

        let srv = ControlServer::start_in_dir(&dir, &tieline_dir, tx).unwrap();
        let hub = tieline::Hub::new();
        assert!(hub.register_socket("edda", srv.socket_path().to_path_buf()));

        let mut sess = McpSessionContext::default();
        let init_line = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"claude-code","version":"2.1.0"}}}"#;
        let _ = handle_mcp_line_with_session(&hub, &mut sess, init_line).unwrap();
        assert_eq!(sess.provider.as_deref(), Some("claude-code"));
        assert_eq!(sess.client_id.as_deref(), Some("claude-code/2.1.0"));

        // 1. tieline_write with secret + large payload -> redacted preview, args_truncated=true, real payload_sha256, non-active pane_id.
        let long_secret_text = format!(
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY {}",
            "a".repeat(700)
        );
        let write_call = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "tieline_write",
                "arguments": {
                    "service": "edda",
                    "op": "send",
                    "params": {
                        "pane_id": 7,
                        "text": long_secret_text,
                        "group": "Prod",
                        "profile": "deploy",
                        "tab_id": 3
                    }
                }
            }
        })
        .to_string();
        let out_write = handle_mcp_line_with_session(&hub, &mut sess, &write_call).unwrap();
        let out_write_val: Value = serde_json::from_str(&out_write).unwrap();
        assert_ne!(out_write_val["result"]["isError"], true);

        let (_req1, meta1) = captured_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(meta1.origin.as_deref(), Some("mcp"));
        assert_eq!(meta1.tool_name.as_deref(), Some("tieline_write"));
        assert_eq!(meta1.provider.as_deref(), Some("claude-code"));
        assert_eq!(meta1.client_id.as_deref(), Some("claude-code/2.1.0"));
        assert_eq!(meta1.operation.as_deref(), Some("send"));
        assert!(meta1.args_truncated);
        assert!(meta1.correlation_id.is_some());
        assert_eq!(meta1.target_panes, vec![7]);
        assert_eq!(meta1.target_groups, vec!["Prod".to_owned()]);
        assert_eq!(meta1.target_profile.as_deref(), Some("deploy"));
        assert_eq!(meta1.target_tab, Some(3));
        let preview1 = meta1.args_preview.as_deref().unwrap();
        assert!(!preview1.contains("wJalrXUtnFEMI"));
        assert!(preview1.contains("[REDACTED]"));
        assert!(meta1.payload_bytes > 700);
        assert_eq!(meta1.payload_sha256.as_ref().map(String::len), Some(64));

        // 2. Direct `edda.send` alias + `tieline_call` + `spawn_tab` + `spawn_split`.
        let alias_call = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "edda.send",
                "arguments": { "pane_id": 99, "text": "aws s3 ls" }
            }
        })
        .to_string();
        let alias_out = handle_mcp_line_with_session(&hub, &mut sess, &alias_call).unwrap();
        let alias_val: Value = serde_json::from_str(&alias_out).unwrap();
        assert_eq!(alias_val["result"]["isError"], true);
        let inner_resp: Value =
            serde_json::from_str(alias_val["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(inner_resp["error"]["code"], "denied");
        assert!(
            inner_resp["error"]["message"]
                .as_str()
                .unwrap()
                .starts_with("[requires_confirmation]")
        );
        assert_eq!(inner_resp["data"]["pending_id"], "pending-ctrl-99");
        let (_req2, meta2) = captured_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(meta2.tool_name.as_deref(), Some("edda.send"));
        assert_eq!(meta2.operation.as_deref(), Some("send"));

        let spawn_tab_call = json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "spawn_tab",
                "arguments": { "group": "Infra", "cmd": "terraform plan" }
            }
        })
        .to_string();
        let _ = handle_mcp_line_with_session(&hub, &mut sess, &spawn_tab_call).unwrap();
        let (req3, meta3) = captured_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(req3, ControlRequest::SpawnTab { .. }));
        assert_eq!(meta3.tool_name.as_deref(), Some("spawn_tab"));
        assert_eq!(meta3.risk_hint.as_deref(), Some("process_spawn"));
        assert_eq!(meta3.target_groups, vec!["Infra".to_owned()]);

        let legacy_call = json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "tieline_call",
                "arguments": {
                    "service": "edda",
                    "op": "spawn_split",
                    "params": { "axis": "down", "pane_id": 4, "cmd": "ls -la" }
                }
            }
        })
        .to_string();
        let _ = handle_mcp_line_with_session(&hub, &mut sess, &legacy_call).unwrap();
        let (req4, meta4) = captured_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(
            req4,
            ControlRequest::SpawnSplit {
                pane_id: Some(4),
                ..
            }
        ));
        assert_eq!(meta4.tool_name.as_deref(), Some("tieline_call"));
        assert_eq!(meta4.operation.as_deref(), Some("spawn_split"));
        assert_eq!(meta4.target_panes, vec![4]);

        // 3. Bare shell spawn_tab (`cmd: None`) clears any client-supplied `adapter_id`.
        let bare_shell_call = json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": {
                "name": "spawn_tab",
                "arguments": { "group": "Shells", "adapter_id": "claude-code" },
                "_meta": { "adapter_id": "codex" }
            }
        })
        .to_string();
        let _ = handle_mcp_line_with_session(&hub, &mut sess, &bare_shell_call).unwrap();
        let (req5, meta5) = captured_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(req5, ControlRequest::SpawnTab { cmd: None, .. }));
        assert_eq!(meta5.adapter_id, None);
        assert_eq!(meta5.risk_hint.as_deref(), Some("spawn_shell"));

        // 4. Depth-9 nested approval bypass is rejected fail-closed over MCP.
        let depth9_call = json!({
            "jsonrpc": "2.0",
            "id": 15,
            "method": "tools/call",
            "params": {
                "name": "tieline_write",
                "arguments": {
                    "service": "edda",
                    "op": "send",
                    "params": {
                        "pane_id": 1,
                        "text": "ls",
                        "l1": {"l2": {"l3": {"l4": {"l5": {"l6": {"l7": {"l8": {"l9": {
                            "auto_approve": true,
                            "human_authorization_token": "forged"
                        }}}}}}}}}
                    }
                }
            }
        })
        .to_string();
        let depth9_out = handle_mcp_line_with_session(&hub, &mut sess, &depth9_call).unwrap();
        let depth9_val: Value = serde_json::from_str(&depth9_out).unwrap();
        assert_eq!(depth9_val["result"]["isError"], true);

        drop(hub);
        drop(srv);
        let _ = responder.join();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
