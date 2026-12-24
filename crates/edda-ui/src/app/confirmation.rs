use super::*;

impl EddaApp {
    pub fn confirm_pending_protection(&mut self, cx: &mut Context<Self>) {
        let Some(pending) = self.pending_protection_confirm.take() else {
            return;
        };
        let is_es = self.language() == Language::Es;
        let first_pane = pending.target_panes.first().copied();
        if let Some(op_id) = self.active_pending_op_id.take()
            && let Some(op) = self.pending_operations.remove(&op_id)
        {
            let now = Instant::now();
            if now > pending.expires_at || now > op.expires_at {
                let action = op.request.action;
                self.cancel_pending_operation_entry(
                    op.kind,
                    crate::control::ControlConfirmResolution::Expired,
                    "confirmation expired",
                );
                self.release_daemon_confirm_key(pending.daemon_confirm_key.as_deref());
                self.record_audit_event(
                    edda::audit::AuditEventKind::AuthorizationRejected,
                    (
                        None,
                        Some(action),
                        Some(edda::execution::ExecutionDecision::Deny),
                    ),
                    first_pane,
                    Some(pending.coverage),
                    Some(pending.title.clone()),
                    Some("authorization expired".to_owned()),
                );
                self.show_toast(
                    if is_es {
                        "La confirmación ha expirado; acción cancelada".to_owned()
                    } else {
                        "Confirmation expired; action cancelled".to_owned()
                    },
                    cx,
                );
                cx.notify();
                return;
            }
            let current_digest_legacy = self.current_target_digest(&pending.target_panes);
            let (current_epoch, current_scope_digest, current_policy_hash, current_protected) =
                match &op.kind {
                    PendingOperationKind::AdapterToolCall {
                        eval_policy_rev, ..
                    } => {
                        let live_snap = current_adapter_host_snapshot();
                        let policy_hash =
                            if self.execution_coordinator.policy_revision() != *eval_policy_rev {
                                "policy_revision_changed".to_owned()
                            } else {
                                op.revalidation.policy_hash.clone()
                            };
                        let protected = live_snap.any_protected()
                            || pending
                                .target_panes
                                .iter()
                                .any(|&pid| self.pane_protection(pid).protected);
                        (
                            edda::execution::PolicyEpoch::new(live_snap.policy_epoch),
                            live_snap.scope_digest(),
                            policy_hash,
                            protected,
                        )
                    }
                    PendingOperationKind::ControlOperation {
                        request, source, ..
                    } => {
                        let (scope_digest, any_protected) =
                            self.current_control_revalidation_state(request, &source.meta);
                        (
                            self.current_policy_epoch(),
                            scope_digest,
                            self.resolved_config_policy_hash(),
                            any_protected,
                        )
                    }
                    _ => {
                        let scope_digest = if pending.target_panes.is_empty()
                            && op.request.context.scope_target_digest.scope_count == 0
                        {
                            edda::protection::ScopeTargetDigest {
                                epoch: self.protection_epoch,
                                scope_count: 0,
                                sha256_hex: current_digest_legacy.sha256_hex.clone(),
                            }
                        } else {
                            edda::protection::ScopeTargetDigest {
                                epoch: current_digest_legacy.epoch,
                                scope_count: current_digest_legacy.target_count,
                                sha256_hex: current_digest_legacy.sha256_hex.clone(),
                            }
                        };
                        let protected = if pending.target_panes.is_empty() {
                            op.revalidation.protection_protected
                        } else {
                            pending
                                .target_panes
                                .iter()
                                .any(|&pid| self.pane_protection(pid).protected)
                        };
                        (
                            self.current_policy_epoch(),
                            scope_digest,
                            self.resolved_config_policy_hash(),
                            protected,
                        )
                    }
                };
            let reval_ctx = edda::security_runtime::RevalidationContext {
                current_epoch,
                current_target_digest: &current_scope_digest,
                current_payload_hash: &op.revalidation.payload_hash,
                current_policy_hash: &current_policy_hash,
                current_protected,
                token_ttl: PendingProtectionConfirm::default_ttl(),
                now,
            };
            let token =
                match op.revalidate_and_issue_token_at(&self.execution_coordinator, &reval_ctx) {
                    Ok(t) => t,
                    Err(err) => {
                        let action = op.request.action;
                        self.cancel_pending_operation_entry(
                            op.kind,
                            crate::control::ControlConfirmResolution::Invalidated,
                            &err,
                        );
                        self.release_daemon_confirm_key(pending.daemon_confirm_key.as_deref());
                        self.record_audit_event(
                            edda::audit::AuditEventKind::AuthorizationRejected,
                            (
                                None,
                                Some(action),
                                Some(edda::execution::ExecutionDecision::Deny),
                            ),
                            first_pane,
                            Some(pending.coverage),
                            Some(pending.title.clone()),
                            Some(err.clone()),
                        );
                        self.show_toast(
                            if is_es {
                                format!("Confirmación invalidada: {err}")
                            } else {
                                format!("Confirmation invalidated: {err}")
                            },
                            cx,
                        );
                        cx.notify();
                        return;
                    }
                };
            let defer_consume_to_callee =
                matches!(op.kind, PendingOperationKind::SecretAccess { .. });
            if !defer_consume_to_callee {
                let host_id = edda::execution::HostApplicationId::new("edda");
                let binding = edda::execution::AuthorizationBinding {
                    host_app_id: &host_id,
                    action: op.request.action,
                    session_id: &op.request.session_id,
                    actor_id: &op.request.actor.id,
                    scope_target_digest: &current_scope_digest,
                    payload_hash: &op.revalidation.payload_hash,
                    policy_hash: &current_policy_hash,
                    protection_protected: current_protected,
                };
                if let Err(err) = token.consume(&binding) {
                    token.revoke();
                    let action = op.request.action;
                    self.cancel_pending_operation_entry(
                        op.kind,
                        crate::control::ControlConfirmResolution::Invalidated,
                        &err.to_string(),
                    );
                    self.release_daemon_confirm_key(pending.daemon_confirm_key.as_deref());
                    self.record_audit_event(
                        edda::audit::AuditEventKind::AuthorizationRejected,
                        (
                            None,
                            Some(action),
                            Some(edda::execution::ExecutionDecision::Deny),
                        ),
                        first_pane,
                        Some(pending.coverage),
                        Some(pending.title.clone()),
                        Some(err.to_string()),
                    );
                    self.show_toast(
                        if is_es {
                            format!("Confirmación invalidada: {err}")
                        } else {
                            format!("Confirmation invalidated: {err}")
                        },
                        cx,
                    );
                    cx.notify();
                    return;
                }
            }
            let is_legacy_confirm = matches!(op.kind, PendingOperationKind::LegacyConfirm);
            if !is_legacy_confirm {
                self.release_daemon_confirm_key(pending.daemon_confirm_key.as_deref());
                self.record_audit_event(
                    edda::audit::AuditEventKind::AuthorizationConsumed,
                    (
                        Some(op.request.hook),
                        Some(op.request.action),
                        Some(edda::execution::ExecutionDecision::Allow),
                    ),
                    first_pane,
                    Some(pending.coverage),
                    Some(pending.title.clone()),
                    None,
                );
                self.emit_after_action(op.request.action, first_pane, &pending.title);
                self.execute_confirmed_pending_operation(op.kind, token, cx);
                cx.notify();
                return;
            }
        }
        let current_digest = self.current_target_digest(&pending.target_panes);
        let (exec_action, payload_slice): (edda::execution::ExecutionAction, &[u8]) =
            match &pending.action {
                PendingProtectionAction::WriteBytes {
                    payload, send_cr, ..
                } => {
                    let act = if matches!(pending.kind, PendingProtectionKind::BroadcastWrite) {
                        edda::execution::ExecutionAction::Broadcast
                    } else if *send_cr {
                        edda::execution::ExecutionAction::ShellCommand
                    } else {
                        edda::execution::ExecutionAction::Paste
                    };
                    (act, payload.as_slice())
                }
                PendingProtectionAction::EnableBroadcastProtected { .. }
                | PendingProtectionAction::EnableMcBroadcastProtected { .. } => {
                    (edda::execution::ExecutionAction::Broadcast, b"")
                }
                PendingProtectionAction::ApplyProtectionChange { .. } => {
                    (edda::execution::ExecutionAction::ProtectionChange, b"")
                }
                PendingProtectionAction::MissionControlStop { .. } => {
                    (edda::execution::ExecutionAction::ShellCommand, b"\x03")
                }
            };
        let payload_hash = edda::policy::PolicyEvaluationRequest::hash_payload(payload_slice);
        let exec_payload_hash = edda::execution::ExecutionRequest::hash_payload(payload_slice);
        if Instant::now() > pending.expires_at {
            if let Some(ht) = pending.human_token.as_ref() {
                ht.revoke();
            }
            self.release_daemon_confirm_key(pending.daemon_confirm_key.as_deref());
            self.record_audit_event(
                edda::audit::AuditEventKind::AuthorizationRejected,
                (
                    None,
                    Some(exec_action),
                    Some(edda::execution::ExecutionDecision::Deny),
                ),
                first_pane,
                Some(pending.coverage),
                Some(pending.title.clone()),
                Some("authorization expired".to_owned()),
            );
            self.show_toast(
                if is_es {
                    "La confirmación ha expirado; acción cancelada".to_owned()
                } else {
                    "Confirmation expired; action cancelled".to_owned()
                },
                cx,
            );
            cx.notify();
            return;
        }
        if let Some(ht) = pending.human_token.as_ref() {
            let host_id = edda::execution::HostApplicationId::new("edda");
            let session_id = pending
                .session_id
                .clone()
                .unwrap_or_else(|| self.pane_execution_session_id(first_pane));
            let actor_id = edda::identity::ExecutionIdentity::human_user().actor_id;
            let scope_digest = edda::protection::ScopeTargetDigest {
                epoch: current_digest.epoch,
                scope_count: current_digest.target_count,
                sha256_hex: current_digest.sha256_hex.clone(),
            };
            let policy_hash = self.resolved_config_policy_hash();
            let protection_protected = pending
                .target_panes
                .iter()
                .any(|&pid| self.pane_protection(pid).protected);
            let binding = edda::execution::AuthorizationBinding {
                host_app_id: &host_id,
                action: exec_action,
                session_id: &session_id,
                actor_id: &actor_id,
                scope_target_digest: &scope_digest,
                payload_hash: &exec_payload_hash,
                policy_hash: &policy_hash,
                protection_protected,
            };
            if let Err(err) = ht.consume(&binding) {
                ht.revoke();
                self.release_daemon_confirm_key(pending.daemon_confirm_key.as_deref());
                self.record_audit_event(
                    edda::audit::AuditEventKind::AuthorizationRejected,
                    (
                        None,
                        Some(exec_action),
                        Some(edda::execution::ExecutionDecision::Deny),
                    ),
                    first_pane,
                    Some(pending.coverage),
                    Some(pending.title.clone()),
                    Some(err.to_string()),
                );
                self.show_toast(
                    if is_es {
                        format!("Confirmación invalidada: {err}")
                    } else {
                        format!("Confirmation invalidated: {err}")
                    },
                    cx,
                );
                cx.notify();
                return;
            }
        }
        if let Some(token) = pending.token.as_ref()
            && let Err(err) = token.consume(&current_digest, &payload_hash)
        {
            self.release_daemon_confirm_key(pending.daemon_confirm_key.as_deref());
            self.show_toast(
                if is_es {
                    format!("Confirmación invalidada: {err}")
                } else {
                    format!("Confirmation invalidated: {err}")
                },
                cx,
            );
            cx.notify();
            return;
        }
        if current_digest != pending.target_digest {
            self.release_daemon_confirm_key(pending.daemon_confirm_key.as_deref());
            self.show_toast(
                if is_es {
                    "La protección o topología de destino cambió; acción cancelada".to_owned()
                } else {
                    "Target protection or topology changed; action cancelled".to_owned()
                },
                cx,
            );
            cx.notify();
            return;
        }
        self.release_daemon_confirm_key(pending.daemon_confirm_key.as_deref());
        self.record_audit_event(
            edda::audit::AuditEventKind::AuthorizationConsumed,
            (
                None,
                Some(exec_action),
                Some(edda::execution::ExecutionDecision::Allow),
            ),
            first_pane,
            Some(pending.coverage),
            Some(pending.title.clone()),
            None,
        );
        self.emit_after_action(exec_action, first_pane, &pending.title);
        match pending.action {
            PendingProtectionAction::WriteBytes {
                panes,
                payload,
                as_paste,
                send_cr,
                source,
                on_success_toast,
                on_success_audit,
                focus_tab_pane,
            } => {
                let effective_as_paste =
                    as_paste && !matches!(source, edda::policy::WriteSource::MissionControlQuick);
                self.execute_verified_paste_or_bytes(&panes, &payload, effective_as_paste, send_cr);
                self.apply_write_followup(
                    WriteFollowUp {
                        toast: on_success_toast,
                        audit: on_success_audit,
                        focus_tab_pane,
                    },
                    cx,
                );
                return;
            }
            PendingProtectionAction::EnableBroadcastProtected {
                mode,
                protected_panes,
            } => {
                self.broadcast_protected_opt_in =
                    Some(self.current_broadcast_protected_digest(mode));
                self.broadcast = mode;
                self.show_toast(
                    if is_es {
                        format!(
                            "Difusión activa (incluyendo {} panel(es) protegido(s))",
                            protected_panes.len()
                        )
                    } else {
                        format!(
                            "Broadcast active (including {} protected pane(s))",
                            protected_panes.len()
                        )
                    },
                    cx,
                );
                self.sync_titlebar(cx);
            }
            PendingProtectionAction::EnableMcBroadcastProtected {
                mut protected_panes,
            } => {
                protected_panes.sort_by_key(|p| p.0);
                let digest = self.current_target_digest(&protected_panes);
                let count = protected_panes.len();
                self.mc_broadcast_protected_opt_in = Some((protected_panes, digest));
                if self.mission_control.is_some() {
                    let cards = self.mission_control.as_ref().map(|mc| {
                        crate::ui::mission_control::collect_mission_cards_with_counts(
                            self,
                            mc,
                            self.theme(),
                        )
                        .0
                    });
                    if let Some(cards) = cards {
                        let all_panes: Vec<PaneId> = cards.iter().map(|c| c.pane_id).collect();
                        let updated_targets: Vec<PaneId> = all_panes
                            .iter()
                            .copied()
                            .filter(|&id| self.is_mc_broadcast_pane_eligible(id, &all_panes))
                            .collect();
                        if let Some(mc) = self.mission_control.as_mut() {
                            mc.broadcast_targets = updated_targets;
                        }
                    }
                }
                self.show_toast(
                    if is_es {
                        format!(
                            "Difusión de Mission Control incluye {count} panel(es) protegido(s)"
                        )
                    } else {
                        format!("Mission Control broadcast includes {count} protected pane(s)")
                    },
                    cx,
                );
                self.sync_titlebar(cx);
            }
            PendingProtectionAction::MissionControlStop {
                panes,
                include_protected,
            } => {
                for id in panes {
                    if !include_protected && self.pane_protection(id).protected {
                        continue;
                    }
                    if let Some(session) = self.panes.get(&id) {
                        session.write_input(b"\x03");
                    }
                }
            }
            PendingProtectionAction::ApplyProtectionChange { change } => {
                self.apply_protection_change_action(change, cx);
                return;
            }
        }
        cx.notify();
    }

    pub fn dismiss_pending_protection(&mut self, cx: &mut Context<Self>) {
        if let Some(op_id) = self.active_pending_op_id.take()
            && let Some(op) = self.pending_operations.remove(&op_id)
        {
            self.cancel_pending_operation_entry(
                op.kind,
                crate::control::ControlConfirmResolution::Cancelled,
                "dismissed by user or policy change",
            );
        }
        if let Some(pending) = self.pending_protection_confirm.take() {
            if let Some(ht) = pending.human_token.as_ref() {
                ht.revoke();
            }
            self.release_daemon_confirm_key(pending.daemon_confirm_key.as_deref());
            self.record_audit_event(
                edda::audit::AuditEventKind::AuthorizationRejected,
                (None, None, Some(edda::execution::ExecutionDecision::Deny)),
                pending.target_panes.first().copied(),
                Some(pending.coverage),
                Some(pending.title),
                Some("dismissed by user or policy change".to_owned()),
            );
            cx.notify();
        }
    }
}
