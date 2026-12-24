use super::*;

impl EddaApp {
    pub fn approve_pane_proposal(&mut self, pane_id: PaneId, cx: &mut Context<Self>) {
        let Some(proposal) = self.pending_proposals.get(&pane_id).cloned() else {
            return;
        };
        let current_digest = self.current_target_digest(&[pane_id]);
        let current_hash = proposal_payload_hash(&proposal.text);
        if proposal.target_digest != current_digest || proposal.payload_hash != current_hash {
            self.pending_proposals.remove(&pane_id);
            if let Some(srv) = &self.control_server {
                srv.publish_event(
                    "pane.proposal_rejected",
                    serde_json::json!({
                        "pane_id": pane_id.0,
                        "reason": "target protection state changed",
                        "protected": proposal.is_protected,
                        "protection_origin": proposal.protection_origin,
                    }),
                );
                srv.notify_state_changed();
            }
            let msg = if self.language() == crate::i18n::Language::Es {
                "La protección del panel cambió; propuesta expirada"
            } else {
                "Pane protection state changed; proposal expired"
            };
            self.show_toast(msg.to_owned(), cx);
            return;
        }
        let req = edda::policy::PolicyEvaluationRequest {
            hook: edda::policy::PolicyHookKind::BeforeAgentWrite,
            source: edda::policy::WriteSource::AgentProposal,
            target_digest: current_digest,
            targets: self.build_protection_targets(&[pane_id]),
            payload_hash: edda::policy::PolicyEvaluationRequest::hash_payload(
                proposal.text.as_bytes(),
            ),
            payload_bytes: proposal.text.len(),
            paste_scan: Some(edda::policy::scan_and_format_paste_preview(&proposal.text)),
            has_running_process: false,
            explicit_broadcast_opt_in: false,
            has_protected_grant: false,
            protection_change: None,
            command_preview: None,
            shell_capable_preexec: false,
            plugin_id_actor: proposal.agent_name.clone(),
        };
        let settings = self.policy_host_settings();
        if self.has_consented_policy_plugin(edda::policy::PolicyHookKind::BeforeAgentWrite) {
            let sync_verdict = edda::policy::PolicyEngine::evaluate_sync(&req, &settings);
            if sync_verdict.decision == edda::policy::PolicyDecisionKind::Deny {
                self.finish_approve_pane_proposal(pane_id, proposal, sync_verdict, cx);
                return;
            }
            cx.spawn(async move |this, cx| {
                let verdict = cx
                    .background_executor()
                    .spawn(async move {
                        edda::policy::PolicyEngine::evaluate_with_plugins(
                            &req,
                            &settings,
                            Some(edda::plugin_host::global_plugin_host()),
                        )
                    })
                    .await;
                let _ = this.update(cx, |app, cx| {
                    app.finish_approve_pane_proposal(pane_id, proposal, verdict, cx);
                });
            })
            .detach();
            return;
        }
        let verdict = edda::policy::PolicyEngine::evaluate_sync(&req, &settings);
        self.finish_approve_pane_proposal(pane_id, proposal, verdict, cx);
    }

    fn finish_approve_pane_proposal(
        &mut self,
        pane_id: PaneId,
        expected: crate::app::PaneProposal,
        verdict: edda::policy::PolicyVerdict,
        cx: &mut Context<Self>,
    ) {
        let current_digest = self.current_target_digest(&[pane_id]);
        if current_digest != expected.target_digest {
            self.pending_proposals.remove(&pane_id);
            let msg = if self.language() == crate::i18n::Language::Es {
                "La protección del panel cambió; propuesta expirada"
            } else {
                "Pane protection state changed; proposal expired"
            };
            self.show_toast(msg.to_owned(), cx);
            return;
        }
        if verdict.decision == edda::policy::PolicyDecisionKind::Deny {
            let reason = verdict
                .reasons
                .first()
                .map(|r| r.reason.clone())
                .unwrap_or_else(|| "Proposal execution blocked by policy".to_owned());
            self.pending_proposals.remove(&pane_id);
            if let Some(srv) = &self.control_server {
                srv.publish_event(
                    "pane.proposal_rejected",
                    serde_json::json!({
                        "pane_id": pane_id.0,
                        "text": expected.text,
                        "reason": reason,
                        "protected": expected.is_protected,
                        "protection_origin": expected.protection_origin,
                    }),
                );
                srv.notify_state_changed();
            }
            self.show_toast(reason, cx);
            return;
        }
        let Some(proposal) = self.pending_proposals.remove(&pane_id) else {
            return;
        };
        if proposal.target_digest != expected.target_digest
            || proposal.payload_hash != expected.payload_hash
        {
            return;
        }
        if self.panes.contains_key(&pane_id) {
            let mut payload = proposal.text.clone();
            if !payload.ends_with('\n') && !payload.ends_with('\r') {
                payload.push('\r');
            }
            if verdict.decision == edda::policy::PolicyDecisionKind::Confirm
                && verdict.reasons.iter().any(|r| {
                    r.decision == edda::policy::PolicyDecisionKind::Confirm
                        && r.source_label != "host"
                })
            {
                let reason = verdict
                    .reasons
                    .first()
                    .map(|r| r.reason.clone())
                    .unwrap_or_else(|| "Agent action requires confirmation by policy".to_owned());
                match self.build_host_confirm_eval(
                    (
                        edda::execution::ExecutionHookKind::BeforeAgentAction,
                        edda::execution::ExecutionAction::AgentAction,
                    ),
                    &[pane_id],
                    payload.as_bytes(),
                    Some(proposal.text.trim()),
                    "plugin:before_agent_write_confirm",
                    &reason,
                ) {
                    Ok((exec_req, exec_verdict)) => {
                        self.enqueue_pending_operation(
                            exec_req,
                            exec_verdict,
                            (
                                "Confirm agent proposal execution".to_owned(),
                                reason,
                                proposal.text.trim().to_owned(),
                                vec![pane_id],
                            ),
                            crate::app::PendingOperationKind::AgentProposalApprove {
                                pane_id,
                                raw_text: proposal.text,
                                payload,
                                is_protected: proposal.is_protected,
                                protection_origin: proposal.protection_origin,
                            },
                            cx,
                        );
                    }
                    Err(err) => {
                        self.show_toast(err, cx);
                    }
                }
                return;
            }
            let actor = (
                edda::identity::ExecutionIdentity::declared(
                    "agent:proposal",
                    edda::identity::ExecutionActorKind::AgentAdapter,
                ),
                edda::execution::ExecutionOrigin::InteractiveUi,
            );
            let preview_str = proposal.text.trim().to_owned();
            if self
                .execution_coordinator
                .is_hook_interested(edda::execution::ExecutionHookKind::BeforeAgentAction)
            {
                self.evaluate_execution_hook_async(
                    (
                        edda::execution::ExecutionHookKind::BeforeAgentAction,
                        edda::execution::ExecutionAction::AgentAction,
                        Some(pane_id),
                        actor,
                    ),
                    (payload.as_bytes().to_vec(), Some(preview_str.clone())),
                    cx,
                    move |app, exec_req, verdict, cx| match verdict.decision {
                        edda::execution::ExecutionDecision::Allow => {
                            app.execute_confirmed_proposal_approve(
                                pane_id,
                                proposal.text,
                                payload,
                                proposal.is_protected,
                                proposal.protection_origin,
                                cx,
                            );
                        }
                        edda::execution::ExecutionDecision::Confirm => {
                            app.enqueue_pending_operation(
                                exec_req,
                                verdict,
                                (
                                    "Confirm agent proposal execution".to_owned(),
                                    "Agent action requires confirmation by policy".to_owned(),
                                    preview_str,
                                    vec![pane_id],
                                ),
                                crate::app::PendingOperationKind::AgentProposalApprove {
                                    pane_id,
                                    raw_text: proposal.text,
                                    payload,
                                    is_protected: proposal.is_protected,
                                    protection_origin: proposal.protection_origin,
                                },
                                cx,
                            );
                        }
                        edda::execution::ExecutionDecision::Deny => {
                            app.show_toast("Agent action blocked by policy".to_owned(), cx);
                        }
                    },
                );
                return;
            }
            let (exec_req, verdict) = self.evaluate_execution_hook_full(
                edda::execution::ExecutionHookKind::BeforeAgentAction,
                edda::execution::ExecutionAction::AgentAction,
                Some(pane_id),
                actor,
                payload.as_bytes(),
                Some(&preview_str),
            );
            match verdict.decision {
                edda::execution::ExecutionDecision::Allow => {}
                edda::execution::ExecutionDecision::Confirm => {
                    self.enqueue_pending_operation(
                        exec_req,
                        verdict,
                        (
                            "Confirm agent proposal execution".to_owned(),
                            "Agent action requires confirmation by policy".to_owned(),
                            preview_str,
                            vec![pane_id],
                        ),
                        crate::app::PendingOperationKind::AgentProposalApprove {
                            pane_id,
                            raw_text: proposal.text,
                            payload,
                            is_protected: proposal.is_protected,
                            protection_origin: proposal.protection_origin,
                        },
                        cx,
                    );
                    return;
                }
                edda::execution::ExecutionDecision::Deny => {
                    self.show_toast("Agent action blocked by policy".to_owned(), cx);
                    return;
                }
            }
            self.execute_confirmed_proposal_approve(
                pane_id,
                proposal.text,
                payload,
                proposal.is_protected,
                proposal.protection_origin,
                cx,
            );
        }
    }

    pub(crate) fn execute_confirmed_proposal_approve(
        &mut self,
        pane_id: PaneId,
        raw_text: String,
        payload: String,
        is_protected: bool,
        protection_origin: edda::protection::ProtectionOrigin,
        cx: &mut Context<Self>,
    ) {
        if let Some(session) = self.panes.get(&pane_id) {
            session.write_input(payload.as_bytes());
            self.emit_after_action(
                edda::execution::ExecutionAction::AgentAction,
                Some(pane_id),
                raw_text.trim(),
            );
        }
        if let Some(srv) = &self.control_server {
            srv.publish_event(
                "pane.proposal_approved",
                serde_json::json!({
                    "pane_id": pane_id.0,
                    "text": raw_text,
                    "protected": is_protected,
                    "protection_origin": protection_origin,
                }),
            );
            srv.notify_state_changed();
        }
        let s = crate::i18n::strings(self.language());
        self.show_toast(
            format!("{}: {}", s.grant_executed_prefix, raw_text.trim()),
            cx,
        );
    }

    pub fn reject_pane_proposal(&mut self, pane_id: PaneId, cx: &mut Context<Self>) {
        let Some(proposal) = self.pending_proposals.remove(&pane_id) else {
            return;
        };
        if let Some(srv) = &self.control_server {
            srv.publish_event(
                "pane.proposal_rejected",
                serde_json::json!({
                    "pane_id": pane_id.0,
                    "text": proposal.text,
                    "protected": proposal.is_protected,
                    "protection_origin": proposal.protection_origin,
                }),
            );
            srv.notify_state_changed();
        }
        let s = crate::i18n::strings(self.language());
        self.show_toast(s.grant_proposal_rejected.to_owned(), cx);
    }
}
