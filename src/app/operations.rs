use super::*;

impl EddaApp {
    pub(crate) fn current_policy_epoch(&self) -> edda::execution::PolicyEpoch {
        edda::execution::PolicyEpoch::new(self.protection_epoch)
    }

    pub(crate) fn enqueue_pending_operation(
        &mut self,
        request: edda::execution::ExecutionRequest,
        verdict: edda::execution::ExecutionEvaluationVerdict,
        display_ctx: (String, String, String, Vec<PaneId>),
        kind: PendingOperationKind,
        cx: &mut Context<Self>,
    ) -> edda::security_runtime::PendingOperationId {
        let (title, summary, preview, target_panes) = display_ctx;
        let is_es = self.language() == Language::Es;

        self.dismiss_pending_protection(cx);

        let now = Instant::now();
        let expires_at = now + PendingProtectionConfirm::default_ttl();
        let coverage_breakdown = target_panes.first().copied().map(|pid| {
            self.session_coverage_snapshot(Some(pid))
                .aggregate_coverage_headline()
        });
        let op = PendingOperation::new(request, verdict, kind, expires_at, coverage_breakdown);
        let op_id = op.id;

        let protected_targets: Vec<_> = target_panes
            .iter()
            .filter_map(|&pid| {
                let prot = self.pane_protection(pid);
                prot.protected.then_some((pid, prot.origin))
            })
            .collect();
        let target_digest = self.current_target_digest(&target_panes);
        let reasons: Vec<String> = op
            .verdict
            .reasons
            .iter()
            .map(|r| r.localized_reason(is_es).to_owned())
            .collect();
        let pending = PendingProtectionConfirm {
            kind: PendingProtectionKind::PolicyConfirm,
            title,
            summary,
            reasons,
            policy_reasons: op.verdict.reasons.clone(),
            line_count: preview
                .lines()
                .count()
                .max(usize::from(!preview.is_empty())),
            byte_len: op.request.payload_bytes,
            has_control_chars: preview
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\t'),
            preview,
            target_panes: target_panes.clone(),
            protected_targets,
            target_digest,
            token: None,
            action: PendingProtectionAction::WriteBytes {
                panes: target_panes,
                payload: Vec::new(),
                as_paste: false,
                send_cr: false,
                source: edda::policy::WriteSource::InteractiveKeyboard,
                on_success_toast: None,
                on_success_audit: None,
                focus_tab_pane: None,
            },
            session_id: Some(op.request.session_id.clone()),
            actor_display: op.display.actor_display.clone(),
            coverage: op.display.coverage,
            expires_at,
            opened_at: now,
            confirm_focused: false,
            human_token: None,
            daemon_confirm_key: None,
        };
        self.pending_operations.insert(op_id, op);
        self.active_pending_op_id = Some(op_id);
        self.present_protection_confirm(pending, cx);
        op_id
    }

    pub(crate) fn cancel_pending_operation_entry(
        &mut self,
        kind: PendingOperationKind,
        status: state::ControlConfirmResolution,
        reason: &str,
    ) {
        match kind {
            PendingOperationKind::ControlOperation { pending_id, .. } => {
                if let Some(srv) = &self.control_server {
                    Self::resolve_control_confirm_status(
                        srv,
                        &pending_id,
                        status,
                        Some(reason.to_owned()),
                    );
                }
            }
            PendingOperationKind::AdapterToolCall { pending_id, .. } => {
                let code = match status {
                    state::ControlConfirmResolution::Expired => "confirmation_expired",
                    state::ControlConfirmResolution::Invalidated => "revalidation_failed",
                    _ => "user_denied",
                };
                set_adapter_confirm_status(
                    &pending_id,
                    edda::plugin_host::adapters::BridgeConfirmResolution::Denied {
                        reason: reason.to_owned(),
                        code: Some(code.to_owned()),
                    },
                );
            }
            _ => {}
        }
    }

    pub(crate) fn invalidate_stale_pending_operations(&mut self, cx: &mut Context<Self>) {
        let current_epoch = self.current_policy_epoch();
        let current_policy_rev = self.execution_coordinator.policy_revision();
        let live_adapter_snap = self
            .pending_operations
            .values()
            .any(|op| matches!(op.kind, PendingOperationKind::AdapterToolCall { .. }))
            .then(current_adapter_host_snapshot);
        let now = Instant::now();
        let stale_ids: Vec<_> = self
            .pending_operations
            .iter()
            .filter_map(|(id, op)| {
                let expired = now > op.expires_at;
                let stale = match &op.kind {
                    PendingOperationKind::AdapterToolCall {
                        eval_policy_rev, ..
                    } => {
                        let snap = live_adapter_snap
                            .as_ref()
                            .expect("live_adapter_snap computed for AdapterToolCall");
                        op.policy_epoch_at_eval.as_u64() != snap.policy_epoch
                            || *eval_policy_rev != current_policy_rev
                            || snap.scope_digest() != op.revalidation.scope_target_digest
                            || snap.any_protected() != op.revalidation.protection_protected
                    }
                    PendingOperationKind::ControlOperation {
                        request, source, ..
                    } => {
                        let (scope_digest, any_protected) =
                            self.current_control_revalidation_state(request, &source.meta);
                        op.policy_epoch_at_eval != current_epoch
                            || scope_digest != op.revalidation.scope_target_digest
                            || any_protected != op.revalidation.protection_protected
                    }
                    _ => op.policy_epoch_at_eval != current_epoch,
                };
                (expired || stale).then_some(*id)
            })
            .collect();
        let mut cleared_active = false;
        for id in stale_ids {
            if let Some(op) = self.pending_operations.remove(&id) {
                let status = if now > op.expires_at {
                    state::ControlConfirmResolution::Expired
                } else {
                    state::ControlConfirmResolution::Invalidated
                };
                self.cancel_pending_operation_entry(
                    op.kind,
                    status,
                    "pending operation expired or invalidated by policy/protection change",
                );
            }
            if self.active_pending_op_id == Some(id) {
                self.active_pending_op_id = None;
                self.pending_protection_confirm = None;
                cleared_active = true;
            }
        }
        if cleared_active {
            cx.notify();
        }
    }

    pub(super) fn execute_confirmed_pending_operation(
        &mut self,
        kind: PendingOperationKind,
        token: edda::execution::HumanAuthorizationToken,
        cx: &mut Context<Self>,
    ) {
        match kind {
            PendingOperationKind::ProcessSpawn { spawn, placement } => {
                self.execute_confirmed_spawn(*spawn, placement, token, cx);
            }
            PendingOperationKind::SecretAccess {
                launch,
                secret_ids,
                continuation,
            } => {
                self.execute_confirmed_secret_access(*launch, secret_ids, *continuation, token, cx);
            }
            PendingOperationKind::PolicyReload => {
                let _ = token.is_consumed();
                self.apply_reloaded_config(cx);
            }
            PendingOperationKind::PolicyMutation { summary, apply } => {
                let _ = token.is_consumed();
                apply(self, cx);
                self.emit_after_action(
                    edda::execution::ExecutionAction::PolicyChange,
                    None,
                    &summary,
                );
            }
            PendingOperationKind::LegacyConfirm => {}
            PendingOperationKind::AgentProposalApprove {
                pane_id,
                raw_text,
                payload,
                is_protected,
                protection_origin,
            } => {
                let _ = token.is_consumed();
                self.execute_confirmed_proposal_approve(
                    pane_id,
                    raw_text,
                    payload,
                    is_protected,
                    protection_origin,
                    cx,
                );
            }
            PendingOperationKind::PrivilegeGrantChange {
                pane_id,
                scope,
                access,
                revision,
                allow_protected,
            } => {
                let _ = token.is_consumed();
                self.execute_confirmed_privilege_grant(
                    pane_id,
                    scope,
                    access,
                    revision,
                    allow_protected,
                    cx,
                );
            }
            PendingOperationKind::NetworkConnect { target } => {
                let _ = token.is_consumed();
                self.execute_confirmed_network_connect(target, cx);
            }
            PendingOperationKind::AuditExport {
                export_path,
                filter,
            } => {
                let _ = token.is_consumed();
                self.execute_confirmed_audit_export(export_path, *filter, cx);
            }
            PendingOperationKind::AuditClear => {
                let _ = token.is_consumed();
                self.execute_confirmed_audit_clear(cx);
            }
            PendingOperationKind::SessionRestore { state_path } => {
                let _ = token.is_consumed();
                self.execute_confirmed_session_restore(state_path, cx);
            }
            PendingOperationKind::ControlOperation {
                pending_id,
                request,
                source,
            } => {
                self.execute_confirmed_control_operation(pending_id, *request, *source, token, cx);
            }
            PendingOperationKind::AdapterToolCall { pending_id, .. } => {
                set_adapter_confirm_status(
                    &pending_id,
                    edda::plugin_host::adapters::BridgeConfirmResolution::Approved {
                        authorization_id: Some(token.authorization_id),
                        reason: Some("confirmed by host user".to_owned()),
                    },
                );
            }
        }
    }
}
