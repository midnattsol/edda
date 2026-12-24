use super::*;

fn build_pre_hook_output(
    event_name: &str,
    decision: ClaudePermissionDecision,
    reason: Option<String>,
) -> serde_json::Value {
    let perm_req_decision = if event_name == "PermissionRequest" {
        let behavior = match decision {
            ClaudePermissionDecision::Allow => "allow",
            ClaudePermissionDecision::Deny => "deny",
            ClaudePermissionDecision::Ask | ClaudePermissionDecision::Defer => "ask",
        };
        Some(ClaudePermissionRequestDecision {
            behavior: behavior.to_owned(),
            message: reason.clone(),
        })
    } else {
        None
    };

    let output = ClaudePreHookOutput {
        hook_specific_output: ClaudeHookSpecificOutput {
            hook_event_name: event_name.to_owned(),
            permission_decision: decision,
            permission_decision_reason: reason,
            decision: perm_req_decision,
        },
    };
    serde_json::to_value(output).unwrap_or_else(|_| {
        serde_json::json!({
            "hookSpecificOutput": {
                "hookEventName": event_name,
                "permissionDecision": decision.as_str()
            }
        })
    })
}

/// Returns `Some(json)` only when `stdin_raw` parses as a valid `SessionStart` payload.
/// Used for unbridged `SessionStart` when `EDDA_ADAPTER_TOKEN` is absent; `PreToolUse`,
/// `PermissionRequest`, and malformed JSON always return `None` (fail closed).
pub fn unbridged_session_start_output_with_env(
    stdin_raw: &str,
    session_env: &EddaSessionEnv,
) -> Option<serde_json::Value> {
    let input: ClaudeHookInput = serde_json::from_str(stdin_raw).ok()?;
    if ClaudeHookEventKind::parse(&input.hook_event_name) != Some(ClaudeHookEventKind::SessionStart)
    {
        return None;
    }
    Some(
        build_session_start_hook_output(session_env)
            .unwrap_or_else(|| serde_json::json!({ "continue": true })),
    )
}

/// Returns `Some(json)` only when `stdin_raw` parses as a valid `SessionStart` payload,
/// reading `EDDA_SOCKET` and `EDDA_PANE_ID` from the current process environment.
pub fn unbridged_session_start_output(stdin_raw: &str) -> Option<serde_json::Value> {
    unbridged_session_start_output_with_env(stdin_raw, &EddaSessionEnv::from_env())
}

/// Processes a single Claude Code hook payload against an authenticated Edda bridge,
/// reading `EDDA_SOCKET` and `EDDA_PANE_ID` from the process environment.
///
/// Security invariant:
/// - `PreToolUse` / `PermissionRequest` fail closed (exit `2` + `stderr` + `deny`) if the bridge
///   is unreachable, times out, returns an auth/protocol error, or rejects execution.
/// - `PostToolUse` / `Stop` emit `agent/observe` with `ExecutionCoverage::Observed` and never
///   claim pre-execution enforcement.
pub fn process_claude_hook<B: BridgeRpcCaller>(
    bridge: &mut B,
    input: &ClaudeHookInput,
    opts: &HookOptions,
) -> HookProcessingOutcome {
    process_claude_hook_with_env(bridge, input, opts, &EddaSessionEnv::from_env())
}

/// Processes a single Claude Code hook payload with an explicit [`EddaSessionEnv`]
/// (emitting `hookSpecificOutput.additionalContext` on `SessionStart` iff
/// `EDDA_SOCKET` or `EDDA_PANE_ID` is defined).
pub fn process_claude_hook_with_env<B: BridgeRpcCaller>(
    bridge: &mut B,
    input: &ClaudeHookInput,
    opts: &HookOptions,
    session_env: &EddaSessionEnv,
) -> HookProcessingOutcome {
    let Some(kind) = ClaudeHookEventKind::parse(&input.hook_event_name) else {
        let reason = format!(
            "unsupported Claude Code hook_event_name '{}'",
            input.hook_event_name
        );
        return HookProcessingOutcome {
            exit_code: 2,
            stdout_json: build_pre_hook_output(
                &input.hook_event_name,
                ClaudePermissionDecision::Deny,
                Some(reason.clone()),
            ),
            stderr_message: Some(reason),
            coverage: ExecutionCoverage::Unsupported,
        };
    };

    if kind.is_pre_execution() {
        let req = build_execution_request(input, opts);
        let auth_params = AgentAuthorizeParams {
            request: req,
            require_human_confirm: !opts.defer_on_confirm,
        };
        let params_val = match serde_json::to_value(&auth_params) {
            Ok(v) => v,
            Err(err) => {
                let reason = format!("edda-adapter-claude-code serialization error: {err}");
                return HookProcessingOutcome {
                    exit_code: 2,
                    stdout_json: build_pre_hook_output(
                        kind.as_str(),
                        ClaudePermissionDecision::Deny,
                        Some(reason.clone()),
                    ),
                    stderr_message: Some(reason),
                    coverage: ExecutionCoverage::Degraded,
                };
            }
        };

        let resp = match bridge.call_bridge(METHOD_AGENT_AUTHORIZE, params_val.clone()) {
            Ok(val) => val,
            Err(err) if is_not_registered_error(&err) => {
                if let Err(reg_err) = register_adapter_with_bridge(bridge) {
                    let reason = format!(
                        "Edda security bridge failed closed for {} during registration: {reg_err}",
                        kind.as_str()
                    );
                    return HookProcessingOutcome {
                        exit_code: 2,
                        stdout_json: build_pre_hook_output(
                            kind.as_str(),
                            ClaudePermissionDecision::Deny,
                            Some(reason.clone()),
                        ),
                        stderr_message: Some(reason),
                        coverage: ExecutionCoverage::Degraded,
                    };
                }
                match bridge.call_bridge(METHOD_AGENT_AUTHORIZE, params_val) {
                    Ok(val) => val,
                    Err(retry_err) => {
                        let reason = format!(
                            "Edda security bridge failed closed for {}: {retry_err}",
                            kind.as_str()
                        );
                        return HookProcessingOutcome {
                            exit_code: 2,
                            stdout_json: build_pre_hook_output(
                                kind.as_str(),
                                ClaudePermissionDecision::Deny,
                                Some(reason.clone()),
                            ),
                            stderr_message: Some(reason),
                            coverage: ExecutionCoverage::Degraded,
                        };
                    }
                }
            }
            Err(err) => {
                let coverage = match err {
                    ClientError::Timeout | ClientError::TransportClosed => {
                        ExecutionCoverage::Degraded
                    }
                    _ => ExecutionCoverage::Unavailable,
                };
                let reason = format!(
                    "Edda security bridge failed closed for {}: {err}",
                    kind.as_str()
                );
                return HookProcessingOutcome {
                    exit_code: 2,
                    stdout_json: build_pre_hook_output(
                        kind.as_str(),
                        ClaudePermissionDecision::Deny,
                        Some(reason.clone()),
                    ),
                    stderr_message: Some(reason),
                    coverage,
                };
            }
        };

        let auth_res: AgentAuthorizeResult = match serde_json::from_value(resp) {
            Ok(parsed) => parsed,
            Err(err) => {
                let reason = format!(
                    "Edda bridge returned malformed authorization payload (failing closed): {err}"
                );
                return HookProcessingOutcome {
                    exit_code: 2,
                    stdout_json: build_pre_hook_output(
                        kind.as_str(),
                        ClaudePermissionDecision::Deny,
                        Some(reason.clone()),
                    ),
                    stderr_message: Some(reason),
                    coverage: ExecutionCoverage::Degraded,
                };
            }
        };

        match auth_res.decision {
            ExecutionDecision::Allow => HookProcessingOutcome {
                exit_code: 0,
                stdout_json: build_pre_hook_output(
                    kind.as_str(),
                    ClaudePermissionDecision::Allow,
                    auth_res
                        .reason
                        .or_else(|| Some("Allowed by Edda execution policy".to_owned())),
                ),
                stderr_message: None,
                coverage: auth_res.coverage,
            },
            ExecutionDecision::Confirm if auth_res.authorized => HookProcessingOutcome {
                exit_code: 0,
                stdout_json: build_pre_hook_output(
                    kind.as_str(),
                    ClaudePermissionDecision::Allow,
                    auth_res
                        .reason
                        .or_else(|| Some("Approved via host human authorization token".to_owned())),
                ),
                stderr_message: None,
                coverage: auth_res.coverage,
            },
            ExecutionDecision::Confirm => {
                let decision = if opts.defer_on_confirm {
                    ClaudePermissionDecision::Defer
                } else {
                    ClaudePermissionDecision::Ask
                };
                let reason = auth_res
                    .reason
                    .unwrap_or_else(|| "Requires explicit user confirmation".to_owned());
                HookProcessingOutcome {
                    exit_code: 0,
                    stdout_json: build_pre_hook_output(kind.as_str(), decision, Some(reason)),
                    stderr_message: None,
                    coverage: auth_res.coverage,
                }
            }
            ExecutionDecision::Deny => {
                let reason = auth_res
                    .reason
                    .unwrap_or_else(|| "Blocked by Edda execution security policy".to_owned());
                HookProcessingOutcome {
                    exit_code: 2,
                    stdout_json: build_pre_hook_output(
                        kind.as_str(),
                        ClaudePermissionDecision::Deny,
                        Some(reason.clone()),
                    ),
                    stderr_message: Some(reason),
                    coverage: auth_res.coverage,
                }
            }
        }
    } else if matches!(
        kind,
        ClaudeHookEventKind::SessionStart | ClaudeHookEventKind::SessionEnd
    ) {
        let session_id = effective_session_id(input.session_id.as_deref());
        let mut identity = ExecutionIdentity::declared(
            format!("adapter:{ADAPTER_SHORT_ID}"),
            ExecutionActorKind::AgentAdapter,
        );
        identity.os_pid = Some(std::process::id());
        identity.adapter_id = Some(ADAPTER_ID.to_owned());
        identity.channel_id = Some("claude_code_hook".to_owned());
        let action = if kind == ClaudeHookEventKind::SessionStart {
            AgentSessionAction::Start
        } else {
            AgentSessionAction::Close
        };
        let mut scopes = vec![
            ScopeRef::session(session_id.as_str()),
            ScopeRef::agent(ADAPTER_SHORT_ID),
        ];
        if let Some(native) = input
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != session_id.as_str())
        {
            scopes.push(ScopeRef::session(native));
        }
        let params = AgentSessionParams {
            session_id: session_id.clone(),
            adapter_id: ADAPTER_ID.to_owned(),
            action,
            primary_scope: ScopeRef::agent(ADAPTER_SHORT_ID),
            scopes,
            identity,
            coverage: SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Cooperative),
        };
        let mut warn = None;
        let mut coverage = ExecutionCoverage::Cooperative;
        let reg_ok = if kind == ClaudeHookEventKind::SessionStart {
            match register_adapter_with_bridge(bridge) {
                Ok(()) => true,
                Err(err) => {
                    coverage = ExecutionCoverage::Degraded;
                    warn = Some(format!(
                        "[claude-code] {} register notice: {err}",
                        kind.as_str()
                    ));
                    false
                }
            }
        } else {
            true
        };
        if reg_ok && let Ok(val) = serde_json::to_value(&params) {
            match bridge.call_bridge(METHOD_AGENT_SESSION, val.clone()) {
                Ok(raw) => {
                    if let Ok(parsed) = serde_json::from_value::<AgentSessionResult>(raw)
                        && parsed.aggregate_coverage == ExecutionCoverage::Degraded
                    {
                        coverage = ExecutionCoverage::Degraded;
                    }
                }
                Err(err) if is_not_registered_error(&err) => {
                    if let Err(reg_err) = register_adapter_with_bridge(bridge) {
                        coverage = ExecutionCoverage::Degraded;
                        warn = Some(format!(
                            "[claude-code] {} register notice: {reg_err}",
                            kind.as_str()
                        ));
                    } else if let Err(retry_err) = bridge.call_bridge(METHOD_AGENT_SESSION, val) {
                        coverage = ExecutionCoverage::Degraded;
                        warn = Some(format!(
                            "[claude-code] {} bridge notice: {retry_err}",
                            kind.as_str()
                        ));
                    }
                }
                Err(err) => {
                    coverage = ExecutionCoverage::Degraded;
                    warn = Some(format!(
                        "[claude-code] {} bridge notice: {err}",
                        kind.as_str()
                    ));
                }
            }
        }
        let mut stdout_json = serde_json::json!({
            "continue": true,
            "coverage": coverage,
        });
        if kind == ClaudeHookEventKind::SessionStart
            && let Some(ctx) = build_session_start_additional_context(session_env)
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
        HookProcessingOutcome {
            exit_code: 0,
            stdout_json,
            stderr_message: warn,
            coverage,
        }
    } else {
        // PostToolUse / Stop / Notification / UserPromptSubmit -> strictly Observed telemetry.
        let session_id = effective_session_id(input.session_id.as_deref());
        let tool = input.tool_name.as_deref().unwrap_or(kind.as_str());
        let action = if kind == ClaudeHookEventKind::PostToolUse {
            request::classify_claude_tool(tool, &input.tool_input).action
        } else {
            ExecutionAction::AgentAction
        };
        let native_suffix = input
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != session_id.as_str())
            .map(|native| format!(" (native_session={native})"))
            .unwrap_or_default();
        let obs = AgentObserveParams {
            session_id,
            adapter_id: ADAPTER_ID.to_owned(),
            hook: ExecutionHookKind::AfterAction,
            action,
            summary: format!("claude-code {}: {tool}{native_suffix}", kind.as_str()),
            outcome_code: "observed".to_owned(),
            duration_ms: 0,
            coverage: ExecutionCoverage::Observed,
        };
        let mut warn = None;
        if let Ok(obs_val) = serde_json::to_value(&obs) {
            match bridge.call_bridge(METHOD_AGENT_OBSERVE, obs_val.clone()) {
                Ok(val) => {
                    let _parsed: Result<AgentObserveResult, _> = serde_json::from_value(val);
                }
                Err(err) if is_not_registered_error(&err) => {
                    if let Err(reg_err) = register_adapter_with_bridge(bridge) {
                        warn = Some(format!(
                            "[claude-code] post-hoc register warning ({}): {reg_err}",
                            kind.as_str()
                        ));
                    } else if let Err(retry_err) = bridge.call_bridge(METHOD_AGENT_OBSERVE, obs_val)
                    {
                        warn = Some(format!(
                            "[claude-code] post-hoc observe warning ({}): {retry_err}",
                            kind.as_str()
                        ));
                    }
                }
                Err(err) => {
                    warn = Some(format!(
                        "[claude-code] post-hoc observe warning ({}): {err}",
                        kind.as_str()
                    ));
                }
            }
        }
        HookProcessingOutcome {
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
