use super::*;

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
    if let Some(key) = args.get("idempotency_key") {
        let Some(key) = key.as_str() else {
            return json!({"jsonrpc":"2.0","id":task.id,"error":{"code":-32602,"message":"invalid idempotency_key"}}).to_string();
        };
        tieline_req = tieline_req.with_idempotency_key(key);
    }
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

pub(super) fn run_mcp_io_with_session<R, W>(
    hub: &tieline::Hub,
    reader: R,
    writer: W,
) -> io::Result<()>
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
