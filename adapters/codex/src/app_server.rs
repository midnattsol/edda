//! `codex app-server` JSON-RPC 2.0 Bidirectional Approval Bridge

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppServerDecision {
    Accept,
    Decline,
    Cancel,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppServerApprovalResponse {
    pub decision: AppServerDecision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct IncomingAppServerFrame {
    #[serde(default)]
    pub jsonrpc: Option<String>,
    #[serde(default)]
    pub id: Option<RpcId>,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

fn extract_command_preview(params: &serde_json::Value) -> String {
    if let Some(cmd_str) = params.get("command").and_then(|v| v.as_str()) {
        return cmd_str.to_owned();
    }
    if let Some(arr) = params.get("command").and_then(|v| v.as_array()) {
        let joined: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
        if !joined.is_empty() {
            return joined.join(" ");
        }
    }
    if let Some(parsed) = params.get("parsedCmd").and_then(|v| v.as_str()) {
        return parsed.to_owned();
    }
    params.to_string()
}

fn extract_file_paths(params: &serde_json::Value) -> Vec<String> {
    let mut paths = Vec::new();
    if let Some(p) = params.get("path").and_then(|v| v.as_str()) {
        paths.push(p.to_owned());
    }
    if let Some(root) = params.get("grantRoot").and_then(|v| v.as_str())
        && paths.is_empty()
    {
        paths.push(root.to_owned());
    }
    if let Some(arr) = params.get("changes").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(p) = item
                .get("path")
                .or_else(|| item.get("file"))
                .and_then(|v| v.as_str())
            {
                paths.push(p.to_owned());
            }
        }
    }
    if let Some(arr) = params.get("files").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(p) = item.as_str() {
                paths.push(p.to_owned());
            }
        }
    }
    paths
}

pub(super) fn build_codex_execution_request(
    hook: ExecutionHookKind,
    action: ExecutionAction,
    domain: CoverageDomain,
    session_id_raw: &str,
    preview: String,
    file_paths: &[String],
    opts: &CodexBridgeOptions,
) -> ExecutionRequest {
    let req_id = ExecutionRequestId(REQUEST_SEQ.fetch_add(1, Ordering::Relaxed));
    let session_id = effective_session_id(if session_id_raw.trim().is_empty() {
        None
    } else {
        Some(session_id_raw)
    });
    let agent_scope = ScopeRef::agent(ADAPTER_SHORT_ID);
    let protection = EffectiveProtection {
        protected: opts.protected_scope,
        origin: if opts.protected_scope {
            ProtectionOrigin::WorkspaceRule
        } else {
            ProtectionOrigin::None
        },
        override_mode: if opts.protected_scope {
            ProtectionOverride::Protected
        } else {
            ProtectionOverride::Inherit
        },
    };

    let mut targets = Vec::new();
    let mut resources = Vec::new();
    for path in file_paths {
        targets.push(ExecutionTarget::FilePath {
            path: path.clone(),
            resolved: None,
        });
        resources.push(ExecutionResource {
            kind: ResourceKind::File,
            uri_or_id: path.clone(),
            scope: agent_scope.clone(),
            sensitivity: SensitivityTier::Confidential,
        });
    }
    targets.push(ExecutionTarget::Scope {
        scope: agent_scope.clone(),
        protection,
    });
    if resources.is_empty() {
        resources.push(ExecutionResource {
            kind: ResourceKind::Tool,
            uri_or_id: format!("codex://{}", hook.as_str()),
            scope: agent_scope.clone(),
            sensitivity: SensitivityTier::Internal,
        });
    }

    let mut identity = ExecutionIdentity::declared(
        format!("adapter:{ADAPTER_SHORT_ID}"),
        ExecutionActorKind::AgentAdapter,
    );
    identity.os_pid = Some(std::process::id());
    identity.adapter_id = Some(ADAPTER_ID.to_owned());
    identity.channel_id = Some("codex_bridge".to_owned());

    let scopes = vec![ScopeRef::session(session_id.as_str()), agent_scope.clone()];
    let digest = ScopeTargetDigest::compute(
        1,
        &[
            (ScopeRef::session(session_id.as_str()), protection),
            (agent_scope.clone(), protection),
        ],
    );

    let payload_bytes = preview.len();
    let payload_hash = ExecutionRequest::hash_payload(preview.as_bytes());
    let required_capability = match action {
        ExecutionAction::FileWrite | ExecutionAction::FileRead | ExecutionAction::FileDelete => {
            Some(ExecutionCapability::AccessFile)
        }
        _ => Some(ExecutionCapability::InvokeTool),
    };

    ExecutionRequest {
        request_id: req_id,
        hook,
        action,
        session_id,
        actor: ExecutionActor::new(
            format!("adapter:{ADAPTER_SHORT_ID}"),
            ExecutionActorKind::AgentAdapter,
        )
        .with_display_name(AGENT_NAME),
        identity,
        context: ExecutionContext {
            host_app_id: HostApplicationId::new(opts.host_app_id.as_str()),
            host_capabilities: opts.host_capabilities.clone(),
            origin: ExecutionOrigin::AgentHook,
            scopes,
            active_scope: Some(agent_scope),
            scope_target_digest: digest,
            policy_epoch: 1,
            snapshot: None,
        },
        targets,
        resources,
        required_capability,
        payload_hash,
        payload_bytes,
        preview: Some(preview),
        coverage_domain: domain,
        observed_coverage: opts.effective_pre_exec_coverage(),
        policy_hash: sha256_hex(b"codex-adapter-v1"),
        any_protected: opts.protected_scope,
        shell_capable_preexec: opts.directory_trusted,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    }
}

/// Handles a single `codex app-server` JSON-RPC 2.0 request or notification line,
/// returning an optional JSON-RPC response frame to write back to `codex app-server`.
pub fn handle_app_server_line<B: BridgeRpcCaller>(
    bridge: &mut B,
    line: &[u8],
    opts: &CodexBridgeOptions,
) -> Result<Option<RpcResponse>, RpcErrorObject> {
    let raw_str = std::str::from_utf8(line)
        .map_err(|e| RpcErrorObject::new(-32700, format!("invalid UTF-8: {e}")))?;
    let frame: IncomingAppServerFrame = serde_json::from_str(raw_str)
        .map_err(|e| RpcErrorObject::new(-32700, format!("invalid JSON: {e}")))?;

    if let Some(ver) = &frame.jsonrpc
        && ver != JSONRPC_VERSION
    {
        return Err(RpcErrorObject::new(
            -32600,
            format!("unsupported jsonrpc version '{ver}'"),
        ));
    }

    let Some(id) = frame.id else {
        let sid = frame
            .params
            .get("threadId")
            .or_else(|| frame.params.get("sessionId"))
            .and_then(|v| v.as_str())
            .unwrap_or("codex-app-server");
        let turn = match frame.method.as_str() {
            "turn/started" => Some("working"),
            "turn/completed" if frame.params["turn"]["status"] == "failed" => Some("blocked"),
            "turn/completed" => Some("completed"),
            "turn/aborted" => Some("ready"),
            _ => None,
        };
        if let Some(state) = turn
            && std::env::var_os("EDDA_EXECUTION_SESSION_ID").is_some()
        {
            let _ = bridge.call_bridge(edda_plugin_sdk::turn::METHOD_AGENT_TURN, serde_json::json!({
                "adapter_id":ADAPTER_ID, "session_id":effective_session_id(Some(sid)), "state":state,
            }));
        }
        if matches!(frame.method.as_str(), "turn/aborted" | "item/cancelled") {
            let pending_id = frame
                .params
                .get("itemId")
                .or_else(|| frame.params.get("pending_id"))
                .and_then(|v| v.as_str());
            if send_cancel(bridge, sid, pending_id, Some(frame.method.as_str())).is_err() {
                let obs = AgentObserveParams {
                    session_id: ExecutionSessionId::new(sid),
                    adapter_id: ADAPTER_ID.to_owned(),
                    hook: ExecutionHookKind::AfterAction,
                    action: ExecutionAction::AgentAction,
                    summary: format!("codex app-server cancelled {}", frame.method),
                    outcome_code: "cancelled".to_owned(),
                    duration_ms: 0,
                    coverage: ExecutionCoverage::Observed,
                };
                if let Ok(val) = serde_json::to_value(&obs) {
                    let _ = bridge.call_bridge(METHOD_AGENT_OBSERVE, val);
                }
            }
            return Ok(None);
        }
        // Notification path (`item/completed`, `turn/completed`, etc.) -> Observed telemetry.
        if matches!(
            frame.method.as_str(),
            "item/completed" | "turn/completed" | "execCommand/completed"
        ) {
            let effective_sid = effective_session_id(Some(sid));
            let native_suffix = if effective_sid.as_str() == sid {
                String::new()
            } else {
                format!(" (native_session={sid})")
            };
            let obs = AgentObserveParams {
                session_id: effective_sid,
                adapter_id: ADAPTER_ID.to_owned(),
                hook: ExecutionHookKind::AfterAction,
                action: ExecutionAction::ToolCall,
                summary: format!(
                    "codex app-server notification {}{native_suffix}",
                    frame.method
                ),
                outcome_code: "observed".to_owned(),
                duration_ms: 0,
                coverage: ExecutionCoverage::Observed,
            };
            if let Ok(val) = serde_json::to_value(&obs) {
                match bridge.call_bridge(METHOD_AGENT_OBSERVE, val.clone()) {
                    Ok(_) => {}
                    Err(err) if is_not_registered_error(&err) => {
                        if register_adapter_with_bridge(bridge, opts.effective_pre_exec_coverage())
                            .is_ok()
                        {
                            let _ = bridge.call_bridge(METHOD_AGENT_OBSERVE, val);
                        }
                    }
                    Err(_) => {}
                }
            }
        }
        return Ok(None);
    };

    let session_raw = frame
        .params
        .get("threadId")
        .or_else(|| frame.params.get("sessionId"))
        .and_then(|v| v.as_str())
        .unwrap_or("codex-app-server");

    let req = match frame.method.as_str() {
        "item/commandExecution/requestApproval" | "execCommandApproval" => {
            let preview = extract_command_preview(&frame.params);
            build_codex_execution_request(
                ExecutionHookKind::BeforeCommand,
                ExecutionAction::ShellCommand,
                CoverageDomain::CommandExec,
                session_raw,
                preview,
                &[],
                opts,
            )
        }
        "item/fileChange/requestApproval" | "applyPatchApproval" => {
            let files = extract_file_paths(&frame.params);
            let preview = if files.is_empty() {
                format!("fileChange {}", frame.params)
            } else {
                format!("fileChange {}", files.join(", "))
            };
            build_codex_execution_request(
                ExecutionHookKind::BeforeFileWrite,
                ExecutionAction::FileWrite,
                CoverageDomain::FileSystem,
                session_raw,
                preview,
                &files,
                opts,
            )
        }
        "item/tool/requestApproval" | "item/mcpToolCall/requestApproval" | "tool/call" => {
            let tool = frame
                .params
                .get("toolName")
                .or_else(|| frame.params.get("tool"))
                .and_then(|v| v.as_str())
                .unwrap_or("tool");
            let (hook, action, domain) = classify_codex_tool(tool);
            let files = extract_file_paths(&frame.params);
            let preview = format!("{tool} {}", frame.params);
            build_codex_execution_request(hook, action, domain, session_raw, preview, &files, opts)
        }
        other => {
            return Ok(Some(RpcResponse::err(
                id,
                RpcErrorObject::method_not_found(other),
            )));
        }
    };

    let resp_payload = evaluate_app_server_approval(bridge, req, opts);
    let val =
        serde_json::to_value(&resp_payload).map_err(|e| RpcErrorObject::internal(e.to_string()))?;
    Ok(Some(RpcResponse::ok(id, val)))
}

fn evaluate_app_server_approval<B: BridgeRpcCaller>(
    bridge: &mut B,
    req: ExecutionRequest,
    opts: &CodexBridgeOptions,
) -> AppServerApprovalResponse {
    if opts.approval_policy == CodexApprovalPolicy::Never {
        return AppServerApprovalResponse {
            decision: AppServerDecision::Cancel,
            reason: Some(
                "codex approval_policy=\"never\" cancels unhandled interactive approvals (failing closed)"
                    .to_owned(),
            ),
        };
    }

    let auth_params = AgentAuthorizeParams {
        request: req,
        require_human_confirm: true,
    };
    let Ok(params_val) = serde_json::to_value(&auth_params) else {
        return AppServerApprovalResponse {
            decision: AppServerDecision::Cancel,
            reason: Some("serialization error (failing closed)".to_owned()),
        };
    };

    let raw = match bridge.call_bridge(METHOD_AGENT_AUTHORIZE, params_val) {
        Ok(v) => v,
        Err(err) => {
            return AppServerApprovalResponse {
                decision: AppServerDecision::Cancel,
                reason: Some(format!("Edda security bridge failed closed ({err})")),
            };
        }
    };

    let Ok(auth) = serde_json::from_value::<AgentAuthorizeResult>(raw) else {
        return AppServerApprovalResponse {
            decision: AppServerDecision::Cancel,
            reason: Some("malformed authorization payload from Edda bridge".to_owned()),
        };
    };

    match auth.decision {
        ExecutionDecision::Allow => AppServerApprovalResponse {
            decision: AppServerDecision::Accept,
            reason: auth.reason,
        },
        ExecutionDecision::Confirm if auth.authorized => AppServerApprovalResponse {
            decision: AppServerDecision::Accept,
            reason: auth.reason,
        },
        ExecutionDecision::Confirm => AppServerApprovalResponse {
            decision: AppServerDecision::Decline,
            reason: auth
                .reason
                .or_else(|| Some("Requires explicit human confirmation".to_owned())),
        },
        ExecutionDecision::Deny => AppServerApprovalResponse {
            decision: AppServerDecision::Decline,
            reason: auth
                .reason
                .or_else(|| Some("Blocked by Edda execution policy".to_owned())),
        },
    }
}

/// Runs the bidirectional `codex app-server` NDJSON bridge loop over `reader`/`writer`.
pub fn run_app_server_bridge_io<R: Read, W: Write, B: BridgeRpcCaller>(
    reader: R,
    mut writer: W,
    bridge: &mut B,
    opts: &CodexBridgeOptions,
) -> Result<(), String> {
    let mut buf = BufReader::new(reader);
    loop {
        let line = match read_ndjson_line_bounded(&mut buf) {
            Ok(Some(l)) => l,
            Ok(None) => return Ok(()),
            Err(err) => return Err(format!("app-server read error: {err}")),
        };
        if line.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        match handle_app_server_line(bridge, &line, opts) {
            Ok(Some(resp)) => {
                let encoded = encode_ndjson_frame(&resp).map_err(|e| e.to_string())?;
                if encoded.len() > MAX_FRAME_BYTES {
                    return Err("app-server response exceeded 1 MiB frame limit".to_owned());
                }
                writer
                    .write_all(&encoded)
                    .and_then(|()| writer.flush())
                    .map_err(|e| format!("app-server write error: {e}"))?;
            }
            Ok(None) => {}
            Err(rpc_err) => {
                let resp = RpcResponse::err(RpcId::Number(0), rpc_err);
                let encoded = encode_ndjson_frame(&resp).map_err(|e| e.to_string())?;
                writer
                    .write_all(&encoded)
                    .and_then(|()| writer.flush())
                    .map_err(|e| format!("app-server write error: {e}"))?;
            }
        }
    }
}
