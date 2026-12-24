use super::*;

#[derive(Default)]
pub(super) struct McpCancelSlot {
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
    message: Value,
    guard: ActiveMcpCallGuard,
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

fn tool_request(args: &Value, op: &str, id: u64) -> Result<tieline::Request, &'static str> {
    if args.get("params").is_some_and(|p| !p.is_object()) {
        return Err("invalid params");
    }
    let params = args.get("params").cloned().unwrap_or_else(|| json!({}));
    let mut request = tieline::Request::new(op, params).with_id(id);
    if let Some(key) = args.get("idempotency_key") {
        request = request.with_idempotency_key(key.as_str().ok_or("invalid idempotency_key")?);
    }
    if let Some(cursor) = args.get("cursor") {
        request = request.with_cursor(cursor.as_u64().ok_or("invalid cursor")?);
    }
    if let Some(bytes) = args.get("max_bytes") {
        let bytes = bytes
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or("invalid max_bytes")?;
        request = request.with_max_bytes(bytes);
    }
    if let Some(timeout) = args.get("timeout_ms") {
        request =
            request.with_timeout_ms(timeout.as_u64().ok_or("invalid timeout_ms")?.min(600_000));
    }
    Ok(request)
}

fn effective_mcp_call_timeout(
    op: &str,
    request: &tieline::Request,
    hub_timeout: Duration,
) -> Duration {
    if let Some(ms) = request.timeout_ms {
        return Duration::from_millis(ms) + Duration::from_secs(2);
    }
    if op == "wait"
        && let Some(secs) = request.params.get("timeout_secs").and_then(Value::as_u64)
    {
        return Duration::from_secs(secs.clamp(1, 300)) + Duration::from_secs(2);
    }
    hub_timeout.max(Duration::from_secs(62))
}

pub(super) fn execute_tool_call(
    hub: &tieline::Hub,
    id: &Value,
    message: &Value,
    slot: &McpCancelSlot,
    discovery: Option<&Discovery>,
    on_event: impl FnMut(tieline::Event),
) -> String {
    let params = &message["params"];
    let tool = params["name"].as_str().unwrap_or("");
    let args = &params["arguments"];
    let req_id = NEXT_MCP_TIELINE_REQ_ID.fetch_add(1, Ordering::Relaxed);
    let cancelled = || {
        mcp_tool_result(
            id,
            &tieline::Response::err(tieline::ErrorCode::Cancelled, "cancelled by client")
                .with_id(Some(req_id)),
        )
        .to_string()
    };
    if slot.cancelled.load(Ordering::SeqCst) {
        return cancelled();
    }

    // Let Tieline handle its catalog, unsupported tools and missing fields.
    let (service, op) = match (args["service"].as_str(), args["op"].as_str()) {
        (Some(service), Some(op))
            if service != "hub"
                && matches!(tool, "tieline_read" | "tieline_write" | "tieline_call") =>
        {
            (service, op)
        }
        _ => {
            if let Some(discovery) = discovery
                && args["service"] == "hub"
                && args["op"] == "list"
                && matches!(tool, "tieline_read" | "tieline_call")
            {
                discovery.refresh(hub, true);
            }
            return tieline::mcp_bridge::handle_mcp_line_with_config(
                hub,
                &message.to_string(),
                tieline::mcp_bridge::McpBridgeConfig {
                    expose_legacy_tieline_call: true,
                },
                mcp_authorize,
            )
            .unwrap_or_default();
        }
    };
    let request = match tool_request(args, op, req_id) {
        Ok(request) => request,
        Err(message) => {
            return json!({"jsonrpc":"2.0","id":id,"error":{"code":-32602,"message":message}})
                .to_string();
        }
    };
    discovery::ensure_route(hub, discovery, service);
    let resolved_service = match resolve_edda_service_alias(hub, service) {
        Ok(resolved) => resolved,
        Err(msg) => {
            return mcp_tool_result(
                id,
                &tieline::Response::err(tieline::ErrorCode::InvalidRequest, msg)
                    .with_id(Some(req_id)),
            )
            .to_string();
        }
    };
    let effective_service = resolved_service.as_deref().unwrap_or(service);
    let timeout = effective_mcp_call_timeout(op, &request, hub.timeout());
    let mut cancelled_before_send = false;
    let response = hub.call_with_events(
        effective_service,
        &request,
        timeout,
        |svc, req, spec| {
            // Check the exact route of this request, including the cancellation target.
            if tool == "tieline_read"
                && spec.map_or_else(
                    || !matches!(op, "describe" | "ping"),
                    tieline::OpSpec::is_write,
                )
            {
                return Err(format!("operation '{service}.{op}' denied in tieline_read"));
            }
            mcp_authorize(svc, req, spec)?;
            *slot.target.lock().unwrap_or_else(PoisonError::into_inner) =
                Some((svc.endpoint.socket_path.clone(), req_id));
            if slot.cancelled.load(Ordering::SeqCst) {
                cancelled_before_send = true;
                return Err("cancelled by client".into());
            }
            Ok(())
        },
        on_event,
    );
    if cancelled_before_send {
        return cancelled();
    }
    mcp_tool_result(id, &response).to_string()
}

// One ordered worker for Edda. Keep the reader available for cancellation under load.
const MCP_QUEUE_DEPTH: usize = 8;

fn admit(
    active: &ActiveMcpCalls,
    tx: &mpsc::SyncSender<McpToolCallTask>,
    id: Value,
    message: Value,
) -> io::Result<Option<Value>> {
    let key = id.to_string();
    let slot = Arc::new(McpCancelSlot::default());
    active
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key.clone(), slot.clone());
    let guard = ActiveMcpCallGuard {
        active_calls: active.clone(),
        key,
        slot,
    };
    // Dropping a rejected task releases its reservation immediately.
    match tx.try_send(McpToolCallTask { id, message, guard }) {
        Ok(()) => Ok(None),
        Err(mpsc::TrySendError::Full(task)) => Ok(Some(mcp_tool_result(
            &task.id,
            &tieline::Response::err(tieline::ErrorCode::Busy, "bridge queue full"),
        ))),
        Err(mpsc::TrySendError::Disconnected(_)) => Err(io::Error::other("MCP worker stopped")),
    }
}

#[cfg(test)]
pub(super) fn run_mcp_io_with_session<R, W>(
    hub: &tieline::Hub,
    reader: R,
    writer: W,
) -> io::Result<()>
where
    R: io::Read,
    W: io::Write + Send,
{
    run_mcp_io_with_session_and_env(hub, reader, writer, &McpEnvContext::from_env())
}

#[cfg(test)]
pub(super) fn run_mcp_io_with_session_and_env<R, W>(
    hub: &tieline::Hub,
    reader: R,
    writer: W,
    env: &McpEnvContext,
) -> io::Result<()>
where
    R: io::Read,
    W: io::Write + Send,
{
    run_mcp_io_with_options(hub, reader, writer, env, None)
}

pub(super) fn run_mcp_io_with_options<R, W>(
    hub: &tieline::Hub,
    reader: R,
    writer: W,
    env: &McpEnvContext,
    discovery: Option<&Discovery>,
) -> io::Result<()>
where
    R: io::Read,
    W: io::Write + Send,
{
    let stdout = Arc::new(Mutex::new(writer));
    let active_calls: ActiveMcpCalls = Arc::new(Mutex::new(HashMap::new()));
    let mut session = McpSessionContext::default();
    let (tx, rx) = mpsc::sync_channel::<McpToolCallTask>(MCP_QUEUE_DEPTH);

    std::thread::scope(|scope| {
        let out_worker = Arc::clone(&stdout);
        let worker = scope.spawn(move || -> io::Result<()> {
            while let Ok(task) = rx.recv() {
                let progress_token = task.message.pointer("/params/_meta/progressToken");
                let reply = execute_tool_call(
                    hub,
                    &task.id,
                    &task.message,
                    &task.guard.slot,
                    discovery,
                    |ev| {
                        if let Some(tok) = progress_token
                            && let Some(note) = format_mcp_progress(tok, &ev)
                        {
                            let _ = write_mcp_json_line(&out_worker, &note.to_string());
                        }
                    },
                );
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
                    let mut req: Value = match serde_json::from_str(trimmed) {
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
                            if slot.cancelled.swap(true, Ordering::SeqCst) {
                                continue;
                            }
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
                    // Only this reader reserves IDs. The worker can only release them.
                    if active_calls
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .contains_key(&id.to_string())
                    {
                        let err = json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"duplicate active request id"}});
                        write_mcp_json_line(&stdout, &err.to_string())?;
                    } else if method == "tools/call" {
                        normalize_mcp_jsonrpc_value(&mut req, &mut session);
                        if let Some(reply) = admit(&active_calls, &tx, id, req)? {
                            write_mcp_json_line(&stdout, &reply.to_string())?;
                        }
                    } else {
                        let refresh_on_read_thread = discovery.filter(|_| {
                            method == "tools/list"
                                && active_calls
                                    .lock()
                                    .unwrap_or_else(PoisonError::into_inner)
                                    .is_empty()
                        });
                        if let Some(reply) = handle_mcp_line_with_options(
                            hub,
                            &mut session,
                            env,
                            trimmed,
                            refresh_on_read_thread,
                        ) {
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
                    break Ok(());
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

fn select_socket(args: &[String], env: &mut McpEnvContext) -> Result<Option<PathBuf>, ()> {
    match args {
        [] => Ok(inherited_socket()),
        [flag, path] if flag == "--socket" && !path.is_empty() => {
            if env.edda_socket.as_deref() != Some(path) {
                // The CLI selects the route. It cannot supply inherited pane
                // context for a different endpoint, or invent an environment.
                *env = McpEnvContext::default();
            }
            Ok(Some(PathBuf::from(path)))
        }
        _ => Err(()),
    }
}

pub fn run_mcp_stdio(args: &[String]) -> i32 {
    let mut env = McpEnvContext::from_env();
    let Ok(socket) = select_socket(args, &mut env) else {
        eprintln!("usage: edda mcp [--socket PATH]");
        return 2;
    };
    let (hub, discovery) = discovery::open_hub(
        socket,
        &tieline::tieline_runtime_dir(),
        &crate::runtime_dir().join("edda.sock"),
    );
    if let Err(err) =
        run_mcp_io_with_options(&hub, io::stdin(), io::stdout(), &env, discovery.as_ref())
    {
        eprintln!("edda mcp error: {err}");
        return 1;
    }
    0
}

#[cfg(test)]
mod tests;
