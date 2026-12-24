//! `hooks.json` (`SessionStart`, `PreToolUse`, `PostToolUse`, `Stop`)

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CodexHookEventKind {
    SessionStart,
    PreToolUse,
    PostToolUse,
    Stop,
}

impl CodexHookEventKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "SessionStart" => Some(Self::SessionStart),
            "PreToolUse" => Some(Self::PreToolUse),
            "PostToolUse" => Some(Self::PostToolUse),
            "Stop" => Some(Self::Stop),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SessionStart => "SessionStart",
            Self::PreToolUse => "PreToolUse",
            Self::PostToolUse => "PostToolUse",
            Self::Stop => "Stop",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CodexHookInput {
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    pub hook_event_name: String,
    #[serde(default)]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub tool_input: serde_json::Value,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub directory_trusted: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodexHookOutcome {
    pub exit_code: i32,
    pub stdout_json: serde_json::Value,
    pub stderr_message: Option<String>,
    pub coverage: ExecutionCoverage,
}

/// Returns `Some(json)` only when `input.hook_event_name` is `SessionStart`.
/// Used when bridge env is absent so `SessionStart` emits `additionalContext` iff
/// `EDDA_SOCKET` or `EDDA_PANE_ID` is set, while `PreToolUse` stays fail-closed.
pub fn unbridged_session_start_output_with_env(
    input: &CodexHookInput,
    session_env: &EddaSessionEnv,
) -> Option<serde_json::Value> {
    if CodexHookEventKind::parse(&input.hook_event_name) != Some(CodexHookEventKind::SessionStart) {
        return None;
    }
    Some(
        build_session_start_hook_output(session_env)
            .unwrap_or_else(|| serde_json::json!({ "continue": true })),
    )
}

pub fn unbridged_session_start_output(input: &CodexHookInput) -> Option<serde_json::Value> {
    unbridged_session_start_output_with_env(input, &EddaSessionEnv::from_env())
}

pub fn process_codex_hook<B: BridgeRpcCaller>(
    bridge: &mut B,
    input: &CodexHookInput,
    base_opts: &CodexBridgeOptions,
) -> CodexHookOutcome {
    process_codex_hook_with_env(bridge, input, base_opts, &EddaSessionEnv::from_env())
}

/// Processes a Codex `hooks.json` payload with an explicit [`EddaSessionEnv`]
/// (emitting `hookSpecificOutput.additionalContext` on `SessionStart` iff
/// `EDDA_SOCKET` or `EDDA_PANE_ID` is defined).
pub fn process_codex_hook_with_env<B: BridgeRpcCaller>(
    bridge: &mut B,
    input: &CodexHookInput,
    base_opts: &CodexBridgeOptions,
    session_env: &EddaSessionEnv,
) -> CodexHookOutcome {
    let mut opts = base_opts.clone();
    if let Some(trusted) = input.directory_trusted {
        opts.directory_trusted = trusted;
    }

    let Some(kind) = CodexHookEventKind::parse(&input.hook_event_name) else {
        let reason = format!(
            "unsupported Codex hook_event_name '{}'",
            input.hook_event_name
        );
        return CodexHookOutcome {
            exit_code: 2,
            stdout_json: serde_json::json!({ "decision": "deny", "reason": reason }),
            stderr_message: Some(reason),
            coverage: ExecutionCoverage::Unsupported,
        };
    };

    let session_id = effective_session_id(input.session_id.as_deref());
    let session_raw = session_id.as_str();

    match kind {
        CodexHookEventKind::SessionStart => {
            let mut cov = opts.effective_pre_exec_coverage();
            let mut identity = ExecutionIdentity::declared(
                format!("adapter:{ADAPTER_SHORT_ID}"),
                ExecutionActorKind::AgentAdapter,
            );
            identity.os_pid = Some(std::process::id());
            identity.adapter_id = Some(ADAPTER_ID.to_owned());
            let mut scopes = vec![
                ScopeRef::session(session_raw),
                ScopeRef::agent(ADAPTER_SHORT_ID),
            ];
            if let Some(native) = input
                .session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != session_raw)
            {
                scopes.push(ScopeRef::session(native));
            }
            let params = AgentSessionParams {
                session_id: session_id.clone(),
                adapter_id: ADAPTER_ID.to_owned(),
                action: AgentSessionAction::Start,
                primary_scope: ScopeRef::agent(ADAPTER_SHORT_ID),
                scopes,
                identity,
                coverage: SessionCoverageSnapshot::with_uniform(cov),
            };
            let mut warn = None;
            if let Err(err) = register_adapter_with_bridge(bridge, cov) {
                cov = ExecutionCoverage::Degraded;
                warn = Some(format!("[codex] SessionStart register notice: {err}"));
            } else if let Ok(val) = serde_json::to_value(&params) {
                match bridge.call_bridge(METHOD_AGENT_SESSION, val) {
                    Ok(raw) => {
                        if let Ok(parsed) = serde_json::from_value::<AgentSessionResult>(raw)
                            && parsed.aggregate_coverage == ExecutionCoverage::Degraded
                        {
                            cov = ExecutionCoverage::Degraded;
                        }
                    }
                    Err(err) => {
                        cov = ExecutionCoverage::Degraded;
                        warn = Some(format!("[codex] SessionStart bridge notice: {err}"));
                    }
                }
            }
            let mut stdout_json = serde_json::json!({
                "continue": true,
                "coverage": cov,
                "directory_trusted": opts.directory_trusted,
            });
            if let Some(ctx) = build_session_start_additional_context(session_env)
                && let Some(obj) = stdout_json.as_object_mut()
            {
                obj.insert(
                    "hookSpecificOutput".to_owned(),
                    serde_json::json!({
                        "hookEventName": "SessionStart",
                        "additionalContext": ctx,
                    }),
                );
            }
            CodexHookOutcome {
                exit_code: 0,
                stdout_json,
                stderr_message: warn,
                coverage: cov,
            }
        }
        CodexHookEventKind::PreToolUse => {
            if !opts.directory_trusted {
                let reason = "Codex project directory is untrusted: .codex/hooks.json cannot guarantee pre-execution enforcement (failing closed)".to_owned();
                return CodexHookOutcome {
                    exit_code: 2,
                    stdout_json: serde_json::json!({ "decision": "deny", "reason": reason }),
                    stderr_message: Some(reason),
                    coverage: ExecutionCoverage::Unavailable,
                };
            }

            let tool = input.tool_name.as_deref().unwrap_or("shell");
            let (hook, action, domain) = classify_codex_tool(tool);

            let preview = input
                .command
                .clone()
                .or_else(|| {
                    input
                        .tool_input
                        .get("command")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| format!("{tool} {}", input.tool_input));

            let mut file_paths = Vec::new();
            if let Some(p) = input
                .path
                .as_deref()
                .or_else(|| input.tool_input.get("path").and_then(|v| v.as_str()))
                .or_else(|| input.tool_input.get("file_path").and_then(|v| v.as_str()))
            {
                file_paths.push(p.to_owned());
            }

            let req = app_server::build_codex_execution_request(
                hook,
                action,
                domain,
                session_raw,
                preview,
                &file_paths,
                &opts,
            );
            let auth_params = AgentAuthorizeParams {
                request: req,
                require_human_confirm: true,
            };
            let Ok(val) = serde_json::to_value(&auth_params) else {
                let reason = "Codex hook serialization error (failing closed)".to_owned();
                return CodexHookOutcome {
                    exit_code: 2,
                    stdout_json: serde_json::json!({ "decision": "deny", "reason": reason }),
                    stderr_message: Some(reason),
                    coverage: ExecutionCoverage::Degraded,
                };
            };

            let raw = match bridge.call_bridge(METHOD_AGENT_AUTHORIZE, val) {
                Ok(v) => v,
                Err(err) => {
                    let coverage = match err {
                        ClientError::Timeout | ClientError::TransportClosed => {
                            ExecutionCoverage::Degraded
                        }
                        _ => ExecutionCoverage::Unavailable,
                    };
                    let reason = format!("Edda bridge failed closed during PreToolUse: {err}");
                    return CodexHookOutcome {
                        exit_code: 2,
                        stdout_json: serde_json::json!({ "decision": "deny", "reason": reason }),
                        stderr_message: Some(reason),
                        coverage,
                    };
                }
            };

            let Ok(auth) = serde_json::from_value::<AgentAuthorizeResult>(raw) else {
                let reason = "Malformed authorization payload from Edda bridge".to_owned();
                return CodexHookOutcome {
                    exit_code: 2,
                    stdout_json: serde_json::json!({ "decision": "deny", "reason": reason }),
                    stderr_message: Some(reason),
                    coverage: ExecutionCoverage::Degraded,
                };
            };

            match auth.decision {
                ExecutionDecision::Allow => CodexHookOutcome {
                    exit_code: 0,
                    stdout_json: serde_json::json!({
                        "decision": "allow",
                        "reason": auth.reason.unwrap_or_else(|| "Allowed by Edda execution policy".to_owned()),
                    }),
                    stderr_message: None,
                    coverage: auth.coverage,
                },
                ExecutionDecision::Confirm if auth.authorized => CodexHookOutcome {
                    exit_code: 0,
                    stdout_json: serde_json::json!({
                        "decision": "allow",
                        "reason": auth.reason.unwrap_or_else(|| "Approved via host authorization".to_owned()),
                    }),
                    stderr_message: None,
                    coverage: auth.coverage,
                },
                ExecutionDecision::Confirm => {
                    let reason = auth
                        .reason
                        .unwrap_or_else(|| "Requires explicit human confirmation".to_owned());
                    CodexHookOutcome {
                        exit_code: 0,
                        stdout_json: serde_json::json!({
                            "decision": "ask",
                            "reason": reason,
                        }),
                        stderr_message: None,
                        coverage: auth.coverage,
                    }
                }
                ExecutionDecision::Deny => {
                    let reason = auth
                        .reason
                        .unwrap_or_else(|| "Blocked by Edda execution policy".to_owned());
                    CodexHookOutcome {
                        exit_code: 2,
                        stdout_json: serde_json::json!({
                            "decision": "deny",
                            "reason": reason,
                        }),
                        stderr_message: Some(reason),
                        coverage: auth.coverage,
                    }
                }
            }
        }
        CodexHookEventKind::PostToolUse | CodexHookEventKind::Stop => {
            let tool = input.tool_name.as_deref().unwrap_or(kind.as_str());
            let native_suffix = input
                .session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != session_id.as_str())
                .map(|native| format!(" (native_session={native})"))
                .unwrap_or_default();
            let obs = AgentObserveParams {
                session_id: session_id.clone(),
                adapter_id: ADAPTER_ID.to_owned(),
                hook: ExecutionHookKind::AfterAction,
                action: if kind == CodexHookEventKind::PostToolUse {
                    classify_codex_tool(tool).1
                } else {
                    ExecutionAction::AgentAction
                },
                summary: format!("codex {}: {tool}{native_suffix}", kind.as_str()),
                outcome_code: "observed".to_owned(),
                duration_ms: 0,
                coverage: ExecutionCoverage::Observed,
            };
            let mut warn = None;
            if let Ok(val) = serde_json::to_value(&obs) {
                match bridge.call_bridge(METHOD_AGENT_OBSERVE, val.clone()) {
                    Ok(raw) => {
                        let _parsed: Result<AgentObserveResult, _> = serde_json::from_value(raw);
                    }
                    Err(err) if is_not_registered_error(&err) => {
                        if let Err(reg_err) =
                            register_adapter_with_bridge(bridge, opts.effective_pre_exec_coverage())
                        {
                            warn = Some(format!("[codex] post-hoc register warning: {reg_err}"));
                        } else if let Err(retry_err) = bridge.call_bridge(METHOD_AGENT_OBSERVE, val)
                        {
                            warn = Some(format!("[codex] post-hoc observe warning: {retry_err}"));
                        }
                    }
                    Err(err) => {
                        warn = Some(format!("[codex] post-hoc observe warning: {err}"));
                    }
                }
            }
            CodexHookOutcome {
                exit_code: 0,
                stdout_json: serde_json::json!({
                    "continue": true,
                    "coverage": ExecutionCoverage::Observed,
                }),
                stderr_message: warn,
                coverage: ExecutionCoverage::Observed,
            }
        }
    }
}
