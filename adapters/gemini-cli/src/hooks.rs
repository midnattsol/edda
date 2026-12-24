use super::*;

fn decision_json(decision: GeminiDecision, reason: impl Into<String>) -> serde_json::Value {
    let out = GeminiToolDecisionOutput {
        decision,
        reason: reason.into(),
    };
    serde_json::to_value(out).unwrap_or_else(|_| {
        serde_json::json!({
            "decision": "deny",
            "reason": "serialization failure"
        })
    })
}

/// Processes a single Gemini CLI hook payload against an authenticated Edda bridge.
pub fn process_gemini_hook<B: BridgeRpcCaller>(
    bridge: &mut B,
    input: &GeminiHookInput,
    opts: &GeminiHookOptions,
) -> GeminiHookOutcome {
    let Some(kind) = GeminiHookEventKind::parse(&input.hook_event_name) else {
        let reason = format!(
            "unsupported Gemini CLI hook_event_name '{}'",
            input.hook_event_name
        );
        return GeminiHookOutcome {
            exit_code: 2,
            stdout_json: decision_json(GeminiDecision::Deny, reason.clone()),
            stderr_message: Some(reason),
            coverage: ExecutionCoverage::Unsupported,
        };
    };

    let session_id = effective_session_id(input.session_id.as_deref());
    let session_raw = session_id.as_str();

    match kind {
        GeminiHookEventKind::BeforeTool => {
            let req = build_execution_request(input, opts);
            let auth_params = AgentAuthorizeParams {
                request: req,
                require_human_confirm: true,
            };
            let Ok(params_val) = serde_json::to_value(&auth_params) else {
                let reason = "Gemini CLI hook serialization error (failing closed)".to_owned();
                return GeminiHookOutcome {
                    exit_code: 2,
                    stdout_json: decision_json(GeminiDecision::Deny, reason.clone()),
                    stderr_message: Some(reason),
                    coverage: ExecutionCoverage::Degraded,
                };
            };

            let raw = match bridge.call_bridge(METHOD_AGENT_AUTHORIZE, params_val.clone()) {
                Ok(v) => v,
                Err(err) if is_not_registered_error(&err) => {
                    if let Err(reg_err) = register_adapter_with_bridge(bridge) {
                        let reason = format!(
                            "Edda bridge failed closed during BeforeTool registration: {reg_err}"
                        );
                        return GeminiHookOutcome {
                            exit_code: 2,
                            stdout_json: decision_json(GeminiDecision::Deny, reason.clone()),
                            stderr_message: Some(reason),
                            coverage: ExecutionCoverage::Degraded,
                        };
                    }
                    match bridge.call_bridge(METHOD_AGENT_AUTHORIZE, params_val) {
                        Ok(v) => v,
                        Err(retry_err) => {
                            let reason =
                                format!("Edda bridge failed closed during BeforeTool: {retry_err}");
                            return GeminiHookOutcome {
                                exit_code: 2,
                                stdout_json: decision_json(GeminiDecision::Deny, reason.clone()),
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
                    let reason = format!("Edda bridge failed closed during BeforeTool: {err}");
                    return GeminiHookOutcome {
                        exit_code: 2,
                        stdout_json: decision_json(GeminiDecision::Deny, reason.clone()),
                        stderr_message: Some(reason),
                        coverage,
                    };
                }
            };

            let Ok(auth) = serde_json::from_value::<AgentAuthorizeResult>(raw) else {
                let reason = "Malformed authorization payload from Edda bridge".to_owned();
                return GeminiHookOutcome {
                    exit_code: 2,
                    stdout_json: decision_json(GeminiDecision::Deny, reason.clone()),
                    stderr_message: Some(reason),
                    coverage: ExecutionCoverage::Degraded,
                };
            };

            match auth.decision {
                ExecutionDecision::Allow => GeminiHookOutcome {
                    exit_code: 0,
                    stdout_json: decision_json(
                        GeminiDecision::Allow,
                        auth.reason
                            .unwrap_or_else(|| "Allowed by Edda execution policy".to_owned()),
                    ),
                    stderr_message: None,
                    coverage: auth.coverage,
                },
                ExecutionDecision::Confirm if auth.authorized => GeminiHookOutcome {
                    exit_code: 0,
                    stdout_json: decision_json(
                        GeminiDecision::Allow,
                        auth.reason
                            .unwrap_or_else(|| "Approved via host authorization".to_owned()),
                    ),
                    stderr_message: None,
                    coverage: auth.coverage,
                },
                ExecutionDecision::Confirm => GeminiHookOutcome {
                    exit_code: 0,
                    stdout_json: decision_json(
                        GeminiDecision::Ask,
                        auth.reason
                            .unwrap_or_else(|| "Requires explicit user confirmation".to_owned()),
                    ),
                    stderr_message: None,
                    coverage: auth.coverage,
                },
                ExecutionDecision::Deny => {
                    let reason = auth
                        .reason
                        .unwrap_or_else(|| "Blocked by Edda execution policy".to_owned());
                    GeminiHookOutcome {
                        exit_code: 2,
                        stdout_json: decision_json(GeminiDecision::Deny, reason.clone()),
                        stderr_message: Some(reason),
                        coverage: auth.coverage,
                    }
                }
            }
        }
        GeminiHookEventKind::BeforeAgent
        | GeminiHookEventKind::SessionStart
        | GeminiHookEventKind::SessionEnd => {
            let mut identity = ExecutionIdentity::declared(
                format!("adapter:{ADAPTER_SHORT_ID}"),
                ExecutionActorKind::AgentAdapter,
            );
            identity.os_pid = Some(std::process::id());
            identity.adapter_id = Some(ADAPTER_ID.to_owned());
            let action = if kind == GeminiHookEventKind::SessionEnd {
                AgentSessionAction::Close
            } else {
                AgentSessionAction::Start
            };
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
                action,
                primary_scope: ScopeRef::agent(ADAPTER_SHORT_ID),
                scopes,
                identity,
                coverage: SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Cooperative),
            };
            let mut warn = None;
            let mut coverage = ExecutionCoverage::Cooperative;
            let reg_ok = if matches!(
                kind,
                GeminiHookEventKind::BeforeAgent | GeminiHookEventKind::SessionStart
            ) {
                match register_adapter_with_bridge(bridge) {
                    Ok(()) => true,
                    Err(err) => {
                        coverage = ExecutionCoverage::Degraded;
                        warn = Some(format!(
                            "[gemini-cli] {} register notice: {err}",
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
                                "[gemini-cli] {} register notice: {reg_err}",
                                kind.as_str()
                            ));
                        } else if let Err(retry_err) = bridge.call_bridge(METHOD_AGENT_SESSION, val)
                        {
                            coverage = ExecutionCoverage::Degraded;
                            warn = Some(format!(
                                "[gemini-cli] {} bridge notice: {retry_err}",
                                kind.as_str()
                            ));
                        }
                    }
                    Err(err) => {
                        coverage = ExecutionCoverage::Degraded;
                        warn = Some(format!(
                            "[gemini-cli] {} bridge notice: {err}",
                            kind.as_str()
                        ));
                    }
                }
            }
            GeminiHookOutcome {
                exit_code: 0,
                stdout_json: serde_json::json!({ "coverage": coverage }),
                stderr_message: warn,
                coverage,
            }
        }
        GeminiHookEventKind::AfterTool
        | GeminiHookEventKind::AfterAgent
        | GeminiHookEventKind::Notification => {
            let tool = input.tool_name.as_deref().unwrap_or(kind.as_str());
            let action = if kind == GeminiHookEventKind::AfterTool {
                classify_gemini_tool(tool, &input.effective_tool_args()).action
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
                session_id: session_id.clone(),
                adapter_id: ADAPTER_ID.to_owned(),
                hook: ExecutionHookKind::AfterAction,
                action,
                summary: format!("gemini-cli {}: {tool}{native_suffix}", kind.as_str()),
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
                        if let Err(reg_err) = register_adapter_with_bridge(bridge) {
                            warn = Some(format!(
                                "[gemini-cli] post-hoc register warning ({}): {reg_err}",
                                kind.as_str()
                            ));
                        } else if let Err(retry_err) = bridge.call_bridge(METHOD_AGENT_OBSERVE, val)
                        {
                            warn = Some(format!(
                                "[gemini-cli] post-hoc observe warning ({}): {retry_err}",
                                kind.as_str()
                            ));
                        }
                    }
                    Err(err) => {
                        warn = Some(format!(
                            "[gemini-cli] post-hoc observe warning ({}): {err}",
                            kind.as_str()
                        ));
                    }
                }
            }
            // Note: on exit 0 Gemini CLI requires pure JSON on stdout (diagnostics go to stderr).
            GeminiHookOutcome {
                exit_code: 0,
                stdout_json: serde_json::json!({}),
                stderr_message: warn,
                coverage: ExecutionCoverage::Observed,
            }
        }
    }
}
