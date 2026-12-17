mod agent;
use super::*;

impl HostRpcBridge {
    pub(super) fn evaluate_execution_with_host(
        &self,
        req: &ExecutionRequest,
    ) -> ExecutionEvaluationVerdict {
        let coord = {
            let guard = self
                .shared
                .coordinator
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(&guard)
        };
        let evaluator = HostSharedEvaluator(&self.shared);
        let mut primary = coord.evaluate(req, &[], &[], Some(&evaluator));
        let check_tool_call = req.hook == ExecutionHookKind::BeforeCommand
            || (req.hook != ExecutionHookKind::BeforeToolCall
                && coord.is_hook_interested(ExecutionHookKind::BeforeToolCall));
        if check_tool_call {
            let mut sec_req = req.clone();
            sec_req.request_id = ExecutionRequestId::next();
            sec_req.hook = ExecutionHookKind::BeforeToolCall;
            sec_req.action = ExecutionAction::ToolCall;
            sec_req.coverage_domain = CoverageDomain::ToolCall;
            let secondary = coord.evaluate(&sec_req, &[], &[], Some(&evaluator));
            primary.decision = primary.decision.max(secondary.decision);
            primary.host_decision = primary.host_decision.max(secondary.host_decision);
            primary.blocked_by_host_mandatory |= secondary.blocked_by_host_mandatory;
            primary.coverage_deficit |= secondary.coverage_deficit;
            if secondary.coverage_at_eval.strength_rank() < primary.coverage_at_eval.strength_rank()
            {
                primary.coverage_at_eval = secondary.coverage_at_eval;
            }
            primary.reasons.extend(secondary.reasons);
        }
        primary
    }
}

impl RpcHostHandler for HostRpcBridge {
    fn handle_request(
        &self,
        plugin_id: &str,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        let (granted, plugin_name, plugin_kind) = {
            let guard = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(plugin) = guard.plugins.get(plugin_id) else {
                return Err(RpcErrorObject::new(
                    ERR_CAPABILITY_DENIED,
                    format!("unknown plugin '{plugin_id}'"),
                ));
            };
            if !plugin.enabled
                || !matches!(plugin.state, PluginState::Active | PluginState::Available)
            {
                return Err(RpcErrorObject::new(
                    ERR_CAPABILITY_DENIED,
                    format!(
                        "plugin '{plugin_id}' is not enabled or consented (state={:?})",
                        plugin.state.kind()
                    ),
                ));
            }
            let Some(validated) = plugin.validated.as_ref() else {
                return Err(RpcErrorObject::new(
                    ERR_CAPABILITY_DENIED,
                    format!("plugin '{plugin_id}' manifest is invalid"),
                ));
            };
            let Some(consent) = guard.config.consented_plugins.get(plugin_id) else {
                return Err(RpcErrorObject::new(
                    ERR_CAPABILITY_DENIED,
                    format!("plugin '{plugin_id}' lacks persisted consent"),
                ));
            };
            (
                consented_capabilities(validated, consent),
                plugin.name.clone(),
                validated.manifest.kind,
            )
        };

        if let Err(denied) = authorize_host_method(&granted, method) {
            return Err(RpcErrorObject::new(
                ERR_CAPABILITY_DENIED,
                denied.to_string(),
            ));
        }

        let provider = {
            let guard = self
                .shared
                .context_provider
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(&guard)
        };
        let host_provider = {
            let guard = self
                .shared
                .host_context_provider
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(&guard)
        };

        match method.trim() {
            "context.get_active" | "context.get_snapshot" | "context/get_snapshot" => {
                let snap = provider.snapshot();
                serde_json::to_value(&snap)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            "context/get_host_snapshot" => {
                let snap = host_provider.host_snapshot();
                serde_json::to_value(&snap)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            "terminal.read_buffer" => {
                let pane_id = params
                    .get("pane_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        RpcErrorObject::new(ERR_INVALID_PARAMS, "pane_id string required")
                    })?;
                let max_lines = params
                    .get("max_lines")
                    .and_then(|v| v.as_u64())
                    .map(|n| (n as usize).clamp(1, MAX_READ_BUFFER_LINES))
                    .unwrap_or(DEFAULT_READ_BUFFER_LINES);
                let raw = provider
                    .read_terminal_buffer(pane_id, max_lines)
                    .map_err(map_host_action_error)?;
                let redacted = redact_terminal_buffer_for_plugin(&raw);
                Ok(serde_json::json!({
                    "pane_id": pane_id,
                    "text": redacted.text,
                    "redaction_count": redacted.redaction_count,
                }))
            }
            "terminal.send" | "terminal.propose_send" => {
                let pane_id = params
                    .get("pane_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        RpcErrorObject::new(ERR_INVALID_PARAMS, "pane_id string required")
                    })?;
                let text = params.get("text").and_then(|v| v.as_str()).ok_or_else(|| {
                    RpcErrorObject::new(ERR_INVALID_PARAMS, "text string required")
                })?;
                if text.is_empty() {
                    return Err(RpcErrorObject::new(
                        ERR_INVALID_PARAMS,
                        "text cannot be empty",
                    ));
                }
                let propose_only = method.trim() == "terminal.propose_send";
                let outcome = provider
                    .send_terminal_input(plugin_id, pane_id, text, propose_only)
                    .map_err(map_host_action_error)?;
                Ok(serde_json::json!({
                    "pane_id": pane_id,
                    "outcome": outcome,
                }))
            }
            "ui.notify" => {
                let level = match params
                    .get("level")
                    .and_then(|v| v.as_str())
                    .unwrap_or("info")
                {
                    "warn" | "warning" => NotificationLevel::Warn,
                    "danger" | "error" => NotificationLevel::Danger,
                    _ => NotificationLevel::Info,
                };
                let title = params
                    .get("title")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        RpcErrorObject::new(ERR_INVALID_PARAMS, "title string required")
                    })?
                    .to_owned();
                let body = params
                    .get("body")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                let notif = PluginNotification {
                    plugin_id: plugin_id.to_owned(),
                    plugin_name,
                    level,
                    title,
                    body,
                };
                {
                    let mut guard = self
                        .shared
                        .inner
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if guard.notifications.len() >= MAX_NOTIFICATION_QUEUE {
                        guard.notifications.pop_front();
                    }
                    guard.notifications.push_back(notif.clone());
                }
                provider.notify_ui(notif.clone());
                host_provider.notify_ui(notif);
                Ok(serde_json::json!({ "ok": true }))
            }
            METHOD_AGENT_REGISTER | "agent.register" => {
                self.agent_register(params, plugin_kind, host_provider.as_ref())
            }
            METHOD_AGENT_SESSION | "agent.session" => self.agent_session(params),
            METHOD_AGENT_OBSERVE | "agent.observe" => self.agent_observe(params),
            METHOD_AGENT_AUTHORIZE | "agent.authorize" => {
                self.agent_authorize(params, plugin_kind, host_provider.as_ref())
            }
            METHOD_AGENT_TOOL_CALL | "agent.tool_call" => {
                self.agent_tool_call(params, plugin_kind, host_provider.as_ref())
            }
            METHOD_EXECUTION_EVALUATE | "execution.evaluate" => {
                let req: ExecutionEvaluateParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                let verdict = self.evaluate_execution_with_host(&req.request);
                let res = ExecutionVerdictResult {
                    decision: verdict.decision,
                    reason: verdict.reasons.first().map(|r| r.reason.clone()),
                    code: verdict.reasons.first().and_then(|r| r.code.clone()),
                    coverage_at_eval: Some(verdict.coverage_at_eval),
                };
                serde_json::to_value(&res)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            METHOD_EXECUTION_COVERAGE | "execution.coverage" => {
                let req: ExecutionCoverageParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                let coord = {
                    let guard = self
                        .shared
                        .coordinator
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    Arc::clone(&guard)
                };
                let cov_reg = coord.coverage_registry();
                if let (Some(sid), Some(domain), Some(new_cov)) =
                    (&req.session_id, req.domain, req.coverage)
                {
                    let reason = req.reason.as_deref().unwrap_or("adapter coverage update");
                    if let Ok(Some(ev)) = self
                        .shared
                        .adapters
                        .update_session_coverage(sid, domain, new_cov, reason, cov_reg)
                    {
                        let host_app_id = self.shared.app_config.app_id.as_str().to_owned();
                        self.shared.bus.publish_with(
                            PluginEventKind::ExecutionCoverageChanged,
                            || PluginEventPayload::ExecutionCoverageChanged {
                                schema_version: 1,
                                host_app_id,
                                session_id: ev.session_id.as_str().to_owned(),
                                domain: ev.transition.domain,
                                previous: ev.transition.previous,
                                current: ev.transition.current,
                                is_downgrade: ev.transition.is_downgrade,
                                reason: ev.transition.reason,
                            },
                        );
                    }
                }
                let (snapshot, aggregate_coverage) = if let Some(sid) = &req.session_id {
                    let snap = cov_reg.snapshot(sid);
                    let min = snap.minimum_coverage();
                    (Some(snap), min)
                } else {
                    (None, ExecutionCoverage::Unknown)
                };
                let res = ExecutionCoverageResult {
                    session_id: req.session_id,
                    snapshot,
                    aggregate_coverage,
                };
                serde_json::to_value(&res)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            _ => Err(RpcErrorObject::new(
                ERR_METHOD_NOT_FOUND,
                format!("unknown host method '{method}'"),
            )),
        }
    }

    fn on_transport_closed(&self, plugin_id: &str, generation: u64) {
        if self.shared.shutting_down.load(Ordering::Acquire) {
            return;
        }
        let guard = self
            .shared
            .supervisor_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(tx) = guard.as_ref() {
            let _ = tx.send(SupervisorEvent::TransportClosed {
                plugin_id: plugin_id.to_owned(),
                generation,
            });
        }
    }
}

pub(super) fn map_host_action_error(err: HostActionError) -> RpcErrorObject {
    match err {
        HostActionError::ProtectedDenied(msg) | HostActionError::RequiresConfirmation(msg) => {
            RpcErrorObject::new(ERR_PROTECTED_REJECTED, msg)
        }
        HostActionError::NotFound(msg) | HostActionError::InvalidTarget(msg) => {
            RpcErrorObject::new(ERR_INVALID_PARAMS, msg)
        }
        HostActionError::Internal(msg) => RpcErrorObject::new(ERR_INTERNAL, msg),
    }
}
