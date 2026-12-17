use super::*;

impl EddaApp {
    pub(super) fn finish_control_after_eval(
        &mut self,
        req: ControlRequest,
        exec_ctx: &ControlExecCtx<'_>,
        outcome: ControlEvalOutcome,
        cx: &mut Context<Self>,
    ) -> ControlResponse {
        self.record_control_audit(
            edda::audit::AuditEventKind::ExecutionEvaluated,
            (
                Some(outcome.hook),
                Some(outcome.action),
                Some(outcome.decision),
                Some(outcome.coverage),
            ),
            exec_ctx,
            outcome.reason.clone(),
        );

        match outcome.decision {
            edda::execution::ExecutionDecision::Deny => {
                let default_msg = match outcome.hook {
                    edda::execution::ExecutionHookKind::BeforeToolCall => {
                        "MCP tool call denied by policy"
                    }
                    edda::execution::ExecutionHookKind::BeforeAdapterActivation => {
                        "adapter activation blocked by execution policy"
                    }
                    edda::execution::ExecutionHookKind::BeforeAgentAction => {
                        "agent proposal blocked by execution policy"
                    }
                    edda::execution::ExecutionHookKind::BeforeProcessSpawn => {
                        "process spawn blocked by execution policy"
                    }
                    _ => "external write blocked by execution policy",
                };
                return ControlResponse::protected_denied(
                    outcome.reason.unwrap_or_else(|| default_msg.to_owned()),
                );
            }
            edda::execution::ExecutionDecision::Confirm => {
                let default_msg = match outcome.hook {
                    edda::execution::ExecutionHookKind::BeforeToolCall => {
                        "MCP tool call requires human confirmation"
                    }
                    edda::execution::ExecutionHookKind::BeforeAdapterActivation => {
                        "adapter activation requires human confirmation"
                    }
                    edda::execution::ExecutionHookKind::BeforeAgentAction => {
                        "agent proposal requires human confirmation"
                    }
                    edda::execution::ExecutionHookKind::BeforeProcessSpawn => {
                        "process spawn requires human confirmation"
                    }
                    _ => "external write requires human confirmation",
                };
                let reason = outcome.reason.unwrap_or_else(|| default_msg.to_owned());
                let pending_id = self.control_server.as_ref().map(|srv| {
                    let pid = srv.register_pending_confirmation(
                        &reason,
                        std::time::Duration::from_secs(120),
                    );
                    let _ = srv.pending_confirmation_status(&pid);
                    pid
                });
                if let Some(ref pid_str) = pending_id
                    && let (Some(eval_req), Some(eval_verdict)) =
                        (outcome.exec_request, outcome.exec_verdict)
                {
                    let target_panes = exec_ctx.targets.panes.clone();
                    let source = crate::app::ControlOperationSource {
                        peer_pid: exec_ctx.peer_pid,
                        identity: exec_ctx.identity.clone(),
                        origin: exec_ctx.origin,
                        meta: exec_ctx.meta.clone(),
                    };
                    self.enqueue_pending_operation(
                        eval_req,
                        eval_verdict,
                        (
                            format!(
                                "Confirm {} ({})",
                                exec_ctx.meta.operation, exec_ctx.meta.origin_label
                            ),
                            reason.clone(),
                            exec_ctx
                                .meta
                                .args_preview
                                .clone()
                                .unwrap_or_else(|| req.op_name().to_owned()),
                            target_panes,
                        ),
                        crate::app::PendingOperationKind::ControlOperation {
                            pending_id: pid_str.clone(),
                            request: Box::new(req),
                            source: Box::new(source),
                        },
                        cx,
                    );
                }
                let resp =
                    self.control_requires_confirmation_response(reason, pending_id.as_deref());
                let _ = resp.pending_id();
                return resp;
            }
            edda::execution::ExecutionDecision::Allow => {}
        }

        let after_action = match &req {
            ControlRequest::Read { .. } => edda::execution::ExecutionAction::ToolCall,
            ControlRequest::Send { .. } => edda::execution::ExecutionAction::ExternalWrite,
            ControlRequest::ProposeSend { .. } => edda::execution::ExecutionAction::AgentAction,
            ControlRequest::SpawnTab { .. } | ControlRequest::SpawnSplit { .. } => {
                edda::execution::ExecutionAction::ProcessSpawn
            }
            _ => edda::execution::ExecutionAction::ToolCall,
        };
        let req_snapshot = self
            .execution_coordinator
            .is_hook_interested(edda::execution::ExecutionHookKind::AfterAction)
            .then(|| req.clone());
        let resp = self.handle_control_request(req, exec_ctx, cx);
        if matches!(resp, ControlResponse::Ok { .. })
            && let Some(ref snap) = req_snapshot
        {
            self.emit_control_after_action(after_action, exec_ctx, snap, cx);
        }
        resp
    }

    pub(super) fn finish_control_send(
        &mut self,
        target: PaneId,
        text: &str,
        peer_pid: Option<u32>,
    ) -> ControlResponse {
        let Some(session) = self.panes.get(&target) else {
            return ControlResponse::err(format!("pane {} not found", target.0));
        };
        if let Err(error) = session.try_write_input(text.as_bytes()) {
            return ControlResponse::err(format!("pane {}: {error}", target.0));
        }
        self.record_agent_audit(
            peer_pid,
            "send",
            format!("pane #{} ({}B)", target.0, text.len()),
        );
        ControlResponse::ok(json!({ "pane_id": target.0, "bytes": text.len() }))
    }

    pub(crate) fn resolve_control_confirm_status(
        srv: &ControlServer,
        pending_id: &str,
        res: crate::app::state::ControlConfirmResolution,
        detail: Option<String>,
    ) -> bool {
        let tag = match res {
            crate::app::state::ControlConfirmResolution::Approved => "\"approved\"",
            crate::app::state::ControlConfirmResolution::Cancelled => "\"cancelled\"",
            crate::app::state::ControlConfirmResolution::Denied => "\"denied\"",
            crate::app::state::ControlConfirmResolution::Expired => "\"expired\"",
            crate::app::state::ControlConfirmResolution::Invalidated => "\"invalidated\"",
        };
        if let Ok(status) = serde_json::from_str(tag) {
            srv.resolve_pending_confirmation(pending_id, status, detail)
        } else {
            false
        }
    }

    pub(crate) fn execute_confirmed_control_operation(
        &mut self,
        pending_id: String,
        req: ControlRequest,
        source: crate::app::ControlOperationSource,
        _token: edda::execution::HumanAuthorizationToken,
        cx: &mut Context<Self>,
    ) {
        let targets = self.resolve_control_targets(&req, &source.meta);
        let exec_ctx = ControlExecCtx {
            peer_pid: source.peer_pid,
            identity: &source.identity,
            origin: source.origin,
            meta: &source.meta,
            targets: &targets,
        };
        let after_action = match &req {
            ControlRequest::Read { .. } => edda::execution::ExecutionAction::ToolCall,
            ControlRequest::Send { .. } => edda::execution::ExecutionAction::ExternalWrite,
            ControlRequest::ProposeSend { .. } => edda::execution::ExecutionAction::AgentAction,
            ControlRequest::SpawnTab { .. } | ControlRequest::SpawnSplit { .. } => {
                edda::execution::ExecutionAction::ProcessSpawn
            }
            _ => edda::execution::ExecutionAction::ToolCall,
        };
        let req_snapshot = self
            .execution_coordinator
            .is_hook_interested(edda::execution::ExecutionHookKind::AfterAction)
            .then(|| req.clone());
        let resp = self.handle_control_request(req, &exec_ctx, cx);
        let ok = matches!(resp, ControlResponse::Ok { .. });
        if ok && let Some(ref snap) = req_snapshot {
            self.emit_control_after_action(after_action, &exec_ctx, snap, cx);
        }
        if let Some(srv) = &self.control_server {
            let (status, detail) = match resp {
                ControlResponse::Ok { .. } => (
                    crate::app::state::ControlConfirmResolution::Approved,
                    Some("confirmed and executed by host user".to_owned()),
                ),
                ControlResponse::Error { error, .. } => (
                    crate::app::state::ControlConfirmResolution::Denied,
                    Some(error),
                ),
            };
            Self::resolve_control_confirm_status(srv, &pending_id, status, detail);
        }
    }

    pub(super) fn finish_control_propose_send(
        &mut self,
        target: PaneId,
        text: String,
        reason: Option<String>,
        peer_pid: Option<u32>,
        cx: &mut Context<Self>,
    ) -> ControlResponse {
        let eff = self.pane_protection(target);
        let target_digest = self.current_target_digest(&[target]);
        let payload_hash = crate::app::grants::proposal_payload_hash(&text);
        let agent_name = peer_pid.and_then(crate::control::resolve_peer_name);
        let (redacted_text, redacted_reason) = redact_proposal_payload(&text, reason.as_deref());
        let preview = redacted_text.trim().to_owned();
        self.pending_proposals.insert(
            target,
            PaneProposal {
                text,
                reason,
                agent_name: agent_name.clone(),
                is_protected: eff.protected,
                protection_origin: eff.origin,
                target_digest,
                payload_hash,
            },
        );
        if let Some((tab_idx, tab)) = self
            .tabs
            .iter_mut()
            .enumerate()
            .find(|(_, t)| t.root.contains(target))
            && tab_idx != self.active_tab
        {
            tab.needs_attention = true;
        }
        if let Some(srv) = &self.control_server {
            srv.publish_event(
                "pane.proposal",
                json!({
                    "pane_id": target.0,
                    "text": redacted_text,
                    "reason": redacted_reason,
                    "agent": agent_name,
                    "protected": eff.protected,
                    "protection_origin": eff.origin,
                }),
            );
        }
        let s = crate::i18n::strings(self.language());
        let who = agent_name.as_deref().unwrap_or(s.agent_fallback);
        let audit_detail = match redacted_reason.as_deref() {
            Some(r) if !r.trim().is_empty() => {
                format!("pane #{}: {preview} ({})", target.0, r.trim())
            }
            _ => format!("pane #{}: {preview}", target.0),
        };
        self.record_agent_audit(peer_pid, "propose", audit_detail);
        self.show_toast(format!("⚡ {} ({who}): {preview}", s.proposal_prefix), cx);
        ControlResponse::ok(json!({
            "pane_id": target.0,
            "proposed": true,
            "pending_approval": true,
            "protected": eff.protected,
            "protection_origin": eff.origin,
        }))
    }
}
