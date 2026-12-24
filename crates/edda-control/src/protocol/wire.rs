use super::*;

pub(crate) fn tieline_to_control_request(req: &tieline::Request) -> Result<ControlRequest, String> {
    validate_no_forged_approval(req.op.as_str(), &req.params)?;
    let p = &req.params;
    match req.op.as_str() {
        "describe" => Ok(ControlRequest::Describe),
        "whoami" => Ok(ControlRequest::Whoami),
        "list" => Ok(ControlRequest::List),
        "read" => Ok(ControlRequest::Read {
            pane_id: p.get("pane_id").and_then(Value::as_u64),
            lines: p
                .get("lines")
                .and_then(Value::as_u64)
                .map_or(120, |n| n.clamp(1, 500) as usize),
            redact: p.get("redact").and_then(Value::as_bool).unwrap_or(true),
            cursor: req
                .cursor
                .or_else(|| p.get("cursor").and_then(Value::as_u64)),
            forward: match p.get("direction").map(Value::as_str) {
                None | Some(Some("tail")) => false,
                Some(Some("forward")) => true,
                _ => return Err("direction must be tail or forward".into()),
            },
            max_bytes: req.max_bytes.or_else(|| {
                p.get("max_bytes")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize)
            }),
        }),
        "status" => Ok(ControlRequest::Status {
            pane_id: p.get("pane_id").and_then(Value::as_u64),
        }),
        "wait" => decode_wait(p),
        "send" => {
            let pane_id = p
                .get("pane_id")
                .and_then(Value::as_u64)
                .ok_or_else(|| "missing integer pane_id".to_owned())?;
            let text = p
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing string text".to_owned())?
                .to_owned();
            Ok(ControlRequest::Send { pane_id, text })
        }
        "propose_send" => {
            let pane_id = p
                .get("pane_id")
                .and_then(Value::as_u64)
                .ok_or_else(|| "missing integer pane_id".to_owned())?;
            let text = p
                .get("text")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing string text".to_owned())?
                .to_owned();
            let reason = p.get("reason").and_then(Value::as_str).map(str::to_owned);
            Ok(ControlRequest::ProposeSend {
                pane_id,
                text,
                reason,
            })
        }
        "spawn_tab" => Ok(ControlRequest::SpawnTab {
            group: p.get("group").and_then(Value::as_str).map(str::to_owned),
            color: p.get("color").and_then(Value::as_u64).map(|c| c as u8),
            cwd: p.get("cwd").and_then(Value::as_str).map(str::to_owned),
            cmd: p.get("cmd").and_then(Value::as_str).map(str::to_owned),
            share: p.get("share").and_then(Value::as_bool).unwrap_or(true),
        }),
        "spawn_split" => Ok(ControlRequest::SpawnSplit {
            axis: p
                .get("axis")
                .and_then(Value::as_str)
                .unwrap_or("right")
                .to_owned(),
            pane_id: p.get("pane_id").and_then(Value::as_u64),
            cwd: p.get("cwd").and_then(Value::as_str).map(str::to_owned),
            cmd: p.get("cmd").and_then(Value::as_str).map(str::to_owned),
            share: p.get("share").and_then(Value::as_bool).unwrap_or(true),
        }),
        "notify" => {
            let message = p
                .get("message")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing string message".to_owned())?
                .to_owned();
            Ok(ControlRequest::Notify {
                pane_id: p.get("pane_id").and_then(Value::as_u64),
                message,
            })
        }
        other => Err(format!("unknown tieline op: {other}")),
    }
}

pub(crate) fn tieline_to_control_envelope(
    req: &tieline::Request,
    peer_pid: Option<u32>,
    peer_identity: Option<&edda_security_core::identity::ExecutionIdentity>,
    origin: edda_security_core::execution::ExecutionOrigin,
) -> Result<ControlExecutionEnvelope, String> {
    let request = tieline_to_control_request(req)?;
    let clean_params = strip_metadata_from_params(&req.params);
    let wire_meta: Option<ControlExecutionMetadata> = req
        .params
        .get(CONTROL_EXEC_METADATA_KEY)
        .and_then(|v| serde_json::from_value(v.clone()).ok());

    let same_process_mcp = peer_pid == Some(std::process::id())
        && wire_meta.as_ref().and_then(|m| m.origin.as_deref()) == Some("mcp");
    let authoritative_origin =
        if origin == edda_security_core::execution::ExecutionOrigin::McpStdio || same_process_mcp {
            "mcp"
        } else {
            match wire_meta.as_ref().and_then(|m| m.origin.as_deref()) {
                Some("cli") => "cli",
                Some("acp") => "acp",
                _ => "control_api",
            }
        };

    let mut metadata = build_control_metadata_from_request(
        &request,
        Some(&clean_params),
        authoritative_origin,
        wire_meta.as_ref().and_then(|m| m.tool_name.as_deref()),
        wire_meta.as_ref().and_then(|m| m.provider.as_deref()),
        wire_meta.as_ref().and_then(|m| m.client_id.as_deref()),
        wire_meta.as_ref().and_then(|m| m.correlation_id.as_deref()),
    );

    let bare_shell_spawn = request_is_bare_shell_spawn(&request);
    if let Some(wm) = wire_meta {
        if !bare_shell_spawn && metadata.adapter_id.is_none() {
            metadata.adapter_id = wm
                .adapter_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| sanitize_and_bound_preview(s, 128).0);
        }
        // Sticky upstream truncation flag: client can report truncation, but NEVER overwrite
        // server-computed `args_preview`, `payload_sha256`, `payload_bytes`, or `risk_hint`.
        metadata.args_truncated |= wm.args_truncated;
        for pid in wm.target_panes {
            push_unique_u64(&mut metadata.target_panes, pid);
        }
        for grp in wm.target_groups {
            push_unique_nonempty_str(&mut metadata.target_groups, &grp);
        }
        if metadata.target_profile.is_none() {
            metadata.target_profile = wm
                .target_profile
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
        if metadata.target_tab.is_none() {
            metadata.target_tab = wm.target_tab;
        }
    }

    if metadata.correlation_id.is_none() {
        metadata.correlation_id = Some(match req.id {
            Some(id) => format!("{authoritative_origin}:req:{id}"),
            None => format!("{authoritative_origin}:pid:{}", peer_pid.unwrap_or(0)),
        });
    }

    // Security invariant: verified_caller_identity is ALWAYS derived server-side from verified OS peer.
    metadata.verified_caller_identity = peer_identity.map(|ident| {
        if ident.trust.is_verified() {
            format!(
                "{} (trust={:?}, pid={:?})",
                ident.actor_id, ident.trust, ident.os_pid
            )
        } else {
            format!("{} (unverified)", ident.actor_id)
        }
    });
    if bare_shell_spawn {
        metadata.adapter_id = None;
    } else if metadata.adapter_id.is_none() {
        metadata.adapter_id = peer_identity.and_then(|ident| ident.adapter_id.clone());
    }

    // Deduplicate target panes/groups cleanly preserving order.
    let mut seen_panes = BTreeSet::new();
    metadata.target_panes.retain(|p| seen_panes.insert(*p));

    if KEYED.contains(&request.op_name()) {
        metadata.retry_key = req.idempotency_key.clone();
    }
    Ok(ControlExecutionEnvelope { request, metadata })
}

pub(crate) fn control_request_to_tieline_with_metadata(
    req: &ControlRequest,
    meta: &ControlExecutionMetadata,
) -> tieline::Request {
    let mut tl = control_request_to_tieline(req);
    let mut clean_meta = meta.clone();
    // Never send verified_caller_identity from client side; server derives it.
    clean_meta.verified_caller_identity = None;
    if let Some(obj) = tl.params.as_object_mut()
        && let Ok(meta_val) = serde_json::to_value(&clean_meta)
    {
        obj.insert(CONTROL_EXEC_METADATA_KEY.to_owned(), meta_val);
    }
    tl
}

pub(crate) fn control_request_to_tieline(req: &ControlRequest) -> tieline::Request {
    match req {
        ControlRequest::Describe => tieline::Request::new("describe", json!({})),
        ControlRequest::Whoami => tieline::Request::new("whoami", json!({})),
        ControlRequest::List => tieline::Request::new("list", json!({})),
        ControlRequest::Read {
            pane_id,
            lines,
            redact,
            cursor,
            max_bytes,
            forward,
        } => {
            let mut r = tieline::Request::new(
                "read",
                json!({
                    "pane_id": pane_id,
                    "lines": lines,
                    "redact": redact,
                }),
            );
            if *forward {
                r.params["direction"] = "forward".into();
            }
            r.cursor = *cursor;
            r.max_bytes = *max_bytes;
            r
        }
        ControlRequest::Status { pane_id } => {
            tieline::Request::new("status", json!({ "pane_id": pane_id }))
        }
        ControlRequest::Wait {
            pane_id,
            until,
            after_turn,
            timeout_secs,
        } => encode_wait(*pane_id, until, *after_turn, *timeout_secs),
        ControlRequest::Send { pane_id, text } => {
            tieline::Request::new("send", json!({ "pane_id": pane_id, "text": text }))
        }
        ControlRequest::ProposeSend {
            pane_id,
            text,
            reason,
        } => tieline::Request::new(
            "propose_send",
            json!({ "pane_id": pane_id, "text": text, "reason": reason }),
        ),
        ControlRequest::SpawnTab {
            group,
            color,
            cwd,
            cmd,
            share,
        } => tieline::Request::new(
            "spawn_tab",
            json!({
                "group": group,
                "color": color,
                "cwd": cwd,
                "cmd": cmd,
                "share": share,
            }),
        ),
        ControlRequest::SpawnSplit {
            axis,
            pane_id,
            cwd,
            cmd,
            share,
        } => tieline::Request::new(
            "spawn_split",
            json!({
                "axis": axis,
                "pane_id": pane_id,
                "cwd": cwd,
                "cmd": cmd,
                "share": share,
            }),
        ),
        ControlRequest::Notify { pane_id, message } => {
            tieline::Request::new("notify", json!({ "pane_id": pane_id, "message": message }))
        }
    }
}

pub(crate) fn control_to_tieline_response(
    resp: ControlResponse,
    req_id: Option<u64>,
) -> tieline::Response {
    match resp {
        ControlResponse::Ok { data, .. } => {
            let cursor = data.get("cursor").and_then(Value::as_u64);
            let truncated = data.get("truncated").and_then(Value::as_bool);
            let mut out = tieline::Response::ok(data).with_id(req_id);
            out.cursor = cursor;
            out.truncated = truncated;
            out
        }
        ControlResponse::Error {
            error,
            code,
            pending_id,
            ..
        } => {
            let (tieline_code, wire_msg) = match code {
                Some(ControlErrorCode::ProtectedDenied) => (
                    tieline::ErrorCode::Denied,
                    if error.starts_with("[protected_denied]") {
                        error
                    } else {
                        format!("[protected_denied] {error}")
                    },
                ),
                Some(ControlErrorCode::RequiresConfirmation) => (
                    tieline::ErrorCode::Denied,
                    if error.starts_with("[requires_confirmation]") {
                        error
                    } else {
                        format!("[requires_confirmation] {error}")
                    },
                ),
                Some(ControlErrorCode::PrivatePane) => (tieline::ErrorCode::Denied, error),
                Some(ControlErrorCode::NotFound) => (tieline::ErrorCode::NotFound, error),
                Some(ControlErrorCode::Cancelled) => (tieline::ErrorCode::Cancelled, error),
                Some(ControlErrorCode::Timeout) => (tieline::ErrorCode::Timeout, error),
                Some(ControlErrorCode::Busy) => (tieline::ErrorCode::Busy, error),
                Some(ControlErrorCode::InvalidRequest) => {
                    (tieline::ErrorCode::InvalidRequest, error)
                }
                None => {
                    let inferred = if error.contains("private") || error.contains("disabled") {
                        tieline::ErrorCode::Denied
                    } else if error.contains("not found") {
                        tieline::ErrorCode::NotFound
                    } else if error.contains("cancelled") {
                        tieline::ErrorCode::Cancelled
                    } else if error.contains("timed out") {
                        tieline::ErrorCode::Timeout
                    } else {
                        tieline::ErrorCode::InvalidRequest
                    };
                    (inferred, error)
                }
            };
            let mut out = tieline::Response::err(tieline_code, wire_msg).with_id(req_id);
            if let Some(pid) = pending_id {
                out.data = Some(json!({ "pending_id": pid }));
            }
            out
        }
    }
}

fn decode_wait(p: &Value) -> Result<ControlRequest, String> {
    Ok(ControlRequest::Wait {
        after_turn: p
            .get("after_turn")
            .map(|v| v.as_u64().ok_or("invalid after_turn"))
            .transpose()?,
        pane_id: p.get("pane_id").and_then(Value::as_u64),
        until: p
            .get("until")
            .and_then(Value::as_str)
            .unwrap_or("idle")
            .to_owned(),
        timeout_secs: p
            .get("timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or(30)
            .clamp(1, 300),
    })
}
fn encode_wait(
    pane_id: Option<u64>,
    until: &str,
    after_turn: Option<u64>,
    timeout_secs: u64,
) -> tieline::Request {
    let mut params = json!({
        "pane_id": pane_id,
        "until": until,
        "timeout_secs": timeout_secs,
    });
    if let Some(turn) = after_turn {
        params["after_turn"] = json!(turn);
    }
    tieline::Request::new("wait", params)
}
