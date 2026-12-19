use super::*;

pub(in crate::control) fn validate_request_size(tl_req: &tieline::Request) -> Result<(), String> {
    let serialized =
        serde_json::to_string(tl_req).map_err(|e| format!("serialize control request: {e}"))?;
    let line_bytes = serialized.len() + 1;
    if line_bytes > MAX_REQUEST_BYTES {
        return Err(format!(
            "request exceeds 64 KiB limit ({line_bytes} bytes > {MAX_REQUEST_BYTES})"
        ));
    }
    Ok(())
}

fn is_eintr(err: &tieline::TransportError) -> bool {
    matches!(err, tieline::TransportError::Io(e) if e.kind() == ErrorKind::Interrupted)
}

#[cfg(unix)]
fn is_connect_recoverable(err: &tieline::TransportError) -> bool {
    matches!(
        err,
        tieline::TransportError::Io(e)
            if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound)
    )
}

pub(in crate::control) fn connect_session_retry_eintr(
    socket: &Path,
    timeout: Duration,
) -> Result<tieline::Session, tieline::TransportError> {
    let client = tieline::Client::new(socket).with_timeout(timeout);
    let mut attempts = 0usize;
    loop {
        match client.connect_session() {
            Ok(session) => return Ok(session),
            Err(err) if is_eintr(&err) && attempts < MAX_EINTR_RETRIES => {
                attempts += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

fn connect_with_fallback(socket: &Path, timeout: Duration) -> Result<tieline::Session, String> {
    match connect_session_retry_eintr(socket, timeout) {
        Ok(session) => Ok(session),
        Err(first_err) => {
            #[cfg(unix)]
            if is_connect_recoverable(&first_err)
                && socket.file_name().is_some_and(|n| n == "edda.sock")
            {
                let mut search_dirs = Vec::new();
                if let Some(parent) = socket.parent() {
                    search_dirs.push(parent.join("tieline"));
                    search_dirs.push(parent.to_path_buf());
                }
                let global_tieline = tieline::tieline_runtime_dir();
                if !search_dirs.contains(&global_tieline) {
                    search_dirs.push(global_tieline);
                }
                for dir in search_dirs {
                    if let Some(live) = find_live_edda_socket(&dir, None)
                        && let Ok(session) = connect_session_retry_eintr(&live, timeout)
                    {
                        return Ok(session);
                    }
                }
            }
            Err(format!(
                "cannot connect to edda control socket ({}): {first_err}\n\
                 Hint: enable `[control] enabled = true` in ~/.config/edda/config.toml and restart edda.",
                socket.display()
            ))
        }
    }
}

/// Sends a single `ControlRequest` to a running Edda instance over `tieline/1`.
#[cfg(test)]
pub fn send_request(socket: &Path, req: &ControlRequest) -> Result<ControlResponse, String> {
    send_keyed_request(socket, req, None)
}

pub fn send_keyed_request(
    socket: &Path,
    req: &ControlRequest,
    key: Option<String>,
) -> Result<ControlResponse, String> {
    static NEXT_CLI_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = NEXT_CLI_SEQ.fetch_add(1, Ordering::Relaxed);
    let corr_id = format!("cli:{}:{seq}", std::process::id());
    let cli_meta = build_control_metadata_from_request(
        req,
        None,
        "cli",
        Some("edda_ctl"),
        Some("edda-cli"),
        Some("edda-ctl"),
        Some(&corr_id),
    );
    let mut tl_req = control_request_to_tieline_with_metadata(req, &cli_meta).with_id(1);
    tl_req.idempotency_key = key;
    validate_request_size(&tl_req)?;
    let (call_timeout, checkpoint) = match req {
        ControlRequest::Wait {
            timeout_secs,
            after_turn,
            ..
        } => (
            Duration::from_secs((*timeout_secs).clamp(1, 300) + 5),
            *after_turn,
        ),
        _ => (CLIENT_TIMEOUT, None),
    };
    // A turn checkpoint is local to this instance. Never silently reroute it.
    let mut session = if checkpoint.is_some() {
        connect_session_retry_eintr(socket, call_timeout).map_err(|e| e.to_string())?
    } else {
        connect_with_fallback(socket, call_timeout)?
    };
    let resp = session
        .call_with_events(&tl_req, call_timeout, |ev| {
            if matches!(req, ControlRequest::Wait { .. }) && ev.event == "progress" {
                let st = ev
                    .data
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("working");
                let secs = ev
                    .data
                    .get("elapsed_secs")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                eprintln!("[edda wait] {st} ({secs}s)...");
            }
        })
        .map_err(|e| format!("tieline call error: {e}"))?;

    decode_response(resp, checkpoint)
}

fn decode_response(
    resp: tieline::Response,
    checkpoint: Option<u64>,
) -> Result<ControlResponse, String> {
    if resp.ok {
        let data = resp.data.unwrap_or(Value::Null);
        if let Some(turn) = checkpoint
            && data["matched"] == true
            && data["turn_id"].as_u64().is_none_or(|id| id <= turn)
        {
            return Err("server did not confirm a newer agent turn".into());
        }
        Ok(ControlResponse::ok(data))
    } else {
        decode_error(resp)
    }
}
fn decode_error(resp: tieline::Response) -> Result<ControlResponse, String> {
    let pending_id = resp
        .data
        .as_ref()
        .and_then(|d| d.get("pending_id"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let (tl_code, msg) = resp.error.map_or_else(
        || (tieline::ErrorCode::Internal, "unknown error".to_owned()),
        |e| (e.code, e.message),
    );
    if let Some(stripped) = msg.strip_prefix("[protected_denied] ") {
        Ok(ControlResponse::protected_denied(stripped))
    } else if let Some(stripped) = msg.strip_prefix("[requires_confirmation] ") {
        if let Some(pid) = pending_id {
            Ok(ControlResponse::requires_confirmation_with_pending(
                stripped, pid,
            ))
        } else {
            Ok(ControlResponse::requires_confirmation(stripped))
        }
    } else {
        control_error(tl_code, msg)
    }
}
fn control_error(tl_code: tieline::ErrorCode, msg: String) -> Result<ControlResponse, String> {
    match tl_code {
        tieline::ErrorCode::NotFound => Ok(ControlResponse::err_with_code(
            ControlErrorCode::NotFound,
            msg,
        )),
        tieline::ErrorCode::Cancelled => Ok(ControlResponse::err_with_code(
            ControlErrorCode::Cancelled,
            msg,
        )),
        tieline::ErrorCode::Timeout => Ok(ControlResponse::err_with_code(
            ControlErrorCode::Timeout,
            msg,
        )),
        tieline::ErrorCode::InvalidRequest => Ok(ControlResponse::err_with_code(
            ControlErrorCode::InvalidRequest,
            msg,
        )),
        tieline::ErrorCode::Denied => {
            let code = if msg.contains("private") {
                ControlErrorCode::PrivatePane
            } else {
                ControlErrorCode::ProtectedDenied
            };
            Ok(ControlResponse::err_with_code(code, msg))
        }
        tieline::ErrorCode::Busy => Ok(ControlResponse::err_with_code(ControlErrorCode::Busy, msg)),
        tieline::ErrorCode::Internal => Ok(ControlResponse::err(msg)),
    }
}
