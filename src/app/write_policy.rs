use super::*;

impl EddaApp {
    pub(crate) fn gate_write_operation(
        &mut self,
        panes: Vec<PaneId>,
        text: String,
        send_cr: bool,
        source: edda::policy::WriteSource,
        is_broadcast: bool,
        cx: &mut Context<Self>,
    ) {
        let _ = self.gate_write_operation_with_followup(
            panes,
            text,
            WriteGateOptions {
                send_cr,
                as_paste: true,
                source,
                is_broadcast,
            },
            WriteFollowUp::default(),
            cx,
        );
    }

    pub(crate) fn gate_write_operation_with_followup(
        &mut self,
        panes: Vec<PaneId>,
        text: String,
        opts: WriteGateOptions,
        follow_up: WriteFollowUp,
        cx: &mut Context<Self>,
    ) -> bool {
        let WriteGateOptions {
            send_cr,
            as_paste,
            source,
            is_broadcast,
        } = opts;
        if panes.is_empty() || (text.is_empty() && !send_cr) {
            return false;
        }
        let hook = if is_broadcast {
            edda::policy::PolicyHookKind::BeforeBroadcast
        } else {
            edda::policy::PolicyHookKind::BeforePaste
        };
        let exec_hook = edda::execution::ExecutionHookKind::from(hook);
        let simple_singleline_unprotected = !is_broadcast
            && !send_cr
            && !matches!(
                source,
                edda::policy::WriteSource::MissionControlQuick
                    | edda::policy::WriteSource::AgentGrant
                    | edda::policy::WriteSource::AgentProposal
                    | edda::policy::WriteSource::ControlApi
                    | edda::policy::WriteSource::Mcp
                    | edda::policy::WriteSource::Plugin
            )
            && !text.contains(['\n', '\r'])
            && !text.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
            && !panes.iter().any(|&pid| self.pane_protection(pid).protected)
            && !self.has_consented_policy_plugin(hook)
            && self
                .collect_scoped_policy_rules(exec_hook, &panes)
                .is_empty()
            && self.coverage_for_panes(&panes).is_empty();
        if simple_singleline_unprotected
            && matches!(
                self.execution_coordinator
                    .evaluate_fast_or_skip(exec_hook, true),
                edda::execution::FastPathOutcome::AllowNoAlloc
            )
        {
            self.execute_verified_paste_or_bytes(&panes, text.as_bytes(), as_paste, send_cr);
            self.apply_write_followup(follow_up, cx);
            return true;
        }
        let scan = edda::policy::scan_and_format_paste_preview(&text);
        let payload_hash = edda::policy::PolicyEvaluationRequest::hash_payload(text.as_bytes());
        let target_digest = self.current_target_digest(&panes);
        let explicit_broadcast_opt_in = is_broadcast && {
            if self.mission_control.is_some() || self.broadcast == BroadcastMode::Off {
                let mut prot: Vec<PaneId> = panes
                    .iter()
                    .copied()
                    .filter(|&id| self.pane_protection(id).protected)
                    .collect();
                prot.sort_by_key(|p| p.0);
                !prot.is_empty()
                    && self.mc_broadcast_protected_opt_in.as_ref().is_some_and(
                        |(saved_panes, saved)| {
                            *saved_panes == prot
                                && *saved == self.current_target_digest(saved_panes)
                        },
                    )
            } else {
                self.broadcast_protected_opt_in
                    .as_ref()
                    .is_some_and(|d| *d == self.current_broadcast_protected_digest(self.broadcast))
            }
        };
        let targets = self.build_protection_targets(&panes);
        let has_running_process = panes.iter().any(|pid| {
            self.panes
                .get(pid)
                .is_some_and(|s| s.has_running_job_with(crate::platform::close_child_check()))
        });
        let req = edda::policy::PolicyEvaluationRequest {
            hook,
            source,
            target_digest: target_digest.clone(),
            targets: targets.clone(),
            payload_hash: payload_hash.clone(),
            payload_bytes: text.len(),
            paste_scan: Some(scan.clone()),
            has_running_process,
            explicit_broadcast_opt_in,
            has_protected_grant: false,
            protection_change: None,
            command_preview: None,
            shell_capable_preexec: false,
            plugin_id_actor: None,
        };
        let cmd_req = (send_cr && !text.trim().is_empty()).then(|| {
            let shell_capable_preexec = !panes.is_empty()
                && panes.iter().all(|&pid| {
                    self.shell_capability_for_pane(pid)
                        .is_some_and(|m| m.can_prevent_command_exec)
                });
            edda::policy::PolicyEvaluationRequest {
                hook: edda::policy::PolicyHookKind::BeforeCommand,
                source,
                target_digest,
                targets,
                payload_hash,
                payload_bytes: text.len(),
                paste_scan: Some(scan.clone()),
                has_running_process,
                explicit_broadcast_opt_in,
                has_protected_grant: false,
                protection_change: None,
                command_preview: Some(scan.preview.clone()),
                shell_capable_preexec,
                plugin_id_actor: None,
            }
        });
        let settings = self.policy_host_settings();
        let has_policy_plugin = self.has_consented_policy_plugin(hook)
            || (cmd_req.is_some()
                && self.has_consented_policy_plugin(edda::policy::PolicyHookKind::BeforeCommand));
        let action = if is_broadcast {
            edda::execution::ExecutionAction::Broadcast
        } else {
            edda::execution::ExecutionAction::Paste
        };
        let mut sync_verdict = self.apply_scoped_gate(
            edda::policy::PolicyEngine::evaluate_sync(&req, &settings),
            &panes,
            exec_hook,
            action,
        );
        if let Some(ref creq) = cmd_req {
            let cmd_sync = self.apply_scoped_gate(
                edda::policy::PolicyEngine::evaluate_sync(creq, &settings),
                &panes,
                edda::execution::ExecutionHookKind::BeforeCommand,
                edda::execution::ExecutionAction::ShellCommand,
            );
            sync_verdict = merge_write_verdicts(sync_verdict, cmd_sync);
        }
        if has_policy_plugin {
            if sync_verdict.decision == edda::policy::PolicyDecisionKind::Deny {
                self.apply_write_policy_verdict(
                    sync_verdict,
                    WriteGateContext {
                        panes,
                        text,
                        send_cr,
                        as_paste,
                        source,
                        scan,
                        is_broadcast,
                        follow_up,
                    },
                    cx,
                );
                return false;
            }
            cx.spawn(async move |this, cx| {
                let verdict = cx
                    .background_executor()
                    .spawn(async move {
                        let host = edda::plugin_host::global_plugin_host();
                        let mut v = edda::policy::PolicyEngine::evaluate_with_plugins(
                            &req,
                            &settings,
                            Some(host),
                        );
                        if let Some(ref creq) = cmd_req {
                            let cv = edda::policy::PolicyEngine::evaluate_with_plugins(
                                creq,
                                &settings,
                                Some(host),
                            );
                            v = merge_write_verdicts(v, cv);
                        }
                        v
                    })
                    .await;
                let _ = this.update(cx, |app, cx| {
                    if app.current_target_digest(&panes) != verdict.target_digest {
                        let msg = if app.language() == Language::Es {
                            "La protección o los destinatarios cambiaron; escritura cancelada"
                                .to_owned()
                        } else {
                            "Target protection or panes changed; write cancelled".to_owned()
                        };
                        app.show_toast(msg, cx);
                        return;
                    }
                    app.apply_write_policy_verdict(
                        merge_write_verdicts(sync_verdict, verdict),
                        WriteGateContext {
                            panes,
                            text,
                            send_cr,
                            as_paste,
                            source,
                            scan,
                            is_broadcast,
                            follow_up,
                        },
                        cx,
                    );
                });
            })
            .detach();
            return false;
        }
        let verdict = sync_verdict;
        let dispatched_immediately = verdict.decision == edda::policy::PolicyDecisionKind::Allow
            && !(matches!(source, edda::policy::WriteSource::MissionControlQuick)
                && panes.iter().any(|&pid| self.pane_protection(pid).protected));
        self.apply_write_policy_verdict(
            verdict,
            WriteGateContext {
                panes,
                text,
                send_cr,
                as_paste,
                source,
                scan,
                is_broadcast,
                follow_up,
            },
            cx,
        );
        dispatched_immediately
    }

    pub(super) fn apply_write_policy_verdict(
        &mut self,
        verdict: edda::policy::PolicyVerdict,
        ctx: WriteGateContext,
        cx: &mut Context<Self>,
    ) {
        let WriteGateContext {
            panes,
            text,
            send_cr,
            as_paste,
            source,
            scan,
            is_broadcast,
            follow_up,
        } = ctx;
        let is_es = self.language() == Language::Es;
        let effective_decision = if matches!(source, edda::policy::WriteSource::MissionControlQuick)
            && verdict.decision == edda::policy::PolicyDecisionKind::Allow
            && panes.iter().any(|&pid| self.pane_protection(pid).protected)
        {
            edda::policy::PolicyDecisionKind::Confirm
        } else {
            verdict.decision
        };
        match effective_decision {
            edda::policy::PolicyDecisionKind::Allow => {
                if self.current_target_digest(&panes) != verdict.target_digest {
                    let msg = if is_es {
                        "La protección o los destinatarios cambiaron; escritura cancelada"
                            .to_owned()
                    } else {
                        "Target protection or panes changed; write cancelled".to_owned()
                    };
                    self.show_toast(msg, cx);
                    return;
                }
                self.execute_verified_paste_or_bytes(&panes, text.as_bytes(), as_paste, send_cr);
                self.apply_write_followup(follow_up, cx);
            }
            edda::policy::PolicyDecisionKind::Deny => {
                let msg = verdict
                    .reasons
                    .first()
                    .map(|r| r.localized_reason(is_es).to_owned())
                    .unwrap_or_else(|| {
                        if is_es {
                            "Escritura denegada por la política de Modo Protegido".to_owned()
                        } else {
                            "Write denied by Protected Mode policy".to_owned()
                        }
                    });
                self.show_toast(msg, cx);
            }
            edda::policy::PolicyDecisionKind::Confirm => {
                let protected_targets: Vec<_> = panes
                    .iter()
                    .filter_map(|&pid| {
                        let prot = self.pane_protection(pid);
                        prot.protected.then_some((pid, prot.origin))
                    })
                    .collect();
                let target_digest = verdict.target_digest;
                let token = edda::policy::ConfirmationToken::issue(
                    target_digest.clone(),
                    verdict.payload_hash,
                    Duration::from_secs(120),
                );
                let kind = if is_broadcast {
                    PendingProtectionKind::BroadcastWrite
                } else if protected_targets.is_empty() {
                    PendingProtectionKind::PolicyConfirm
                } else {
                    PendingProtectionKind::PasteConfirm
                };
                let title = if is_es {
                    if is_broadcast {
                        "Confirmar difusión a terminales".to_owned()
                    } else if matches!(source, edda::policy::WriteSource::MissionControlQuick) {
                        "Confirmar acción rápida en terminal protegida".to_owned()
                    } else if !protected_targets.is_empty() {
                        "Confirmar escritura en terminal protegida".to_owned()
                    } else {
                        "Confirmar pegado multilínea".to_owned()
                    }
                } else if is_broadcast {
                    "Confirm broadcast write".to_owned()
                } else if matches!(source, edda::policy::WriteSource::MissionControlQuick) {
                    "Confirm quick action on Protected Terminal".to_owned()
                } else if !protected_targets.is_empty() {
                    "Confirm write to Protected Terminal".to_owned()
                } else {
                    "Confirm multiline paste".to_owned()
                };
                let summary = if is_es {
                    if send_cr {
                        format!(
                            "{} línea(s), {} byte(s) — se ejecutará con Enter",
                            scan.line_count, scan.total_bytes
                        )
                    } else {
                        format!("{} línea(s), {} byte(s)", scan.line_count, scan.total_bytes)
                    }
                } else if send_cr {
                    format!(
                        "{} line(s), {} byte(s) — will execute with Enter",
                        scan.line_count, scan.total_bytes
                    )
                } else {
                    format!("{} line(s), {} byte(s)", scan.line_count, scan.total_bytes)
                };
                let mut reasons: Vec<String> = verdict
                    .reasons
                    .iter()
                    .map(|r| r.localized_reason(is_es).to_owned())
                    .collect();
                if reasons.is_empty() && !protected_targets.is_empty() {
                    reasons.push(if is_es {
                        "La terminal de destino está en Modo Protegido".to_owned()
                    } else {
                        "Target terminal is in Protected Mode".to_owned()
                    });
                }
                let Ok(daemon_confirm_key) = self.try_claim_daemon_confirm(&panes) else {
                    self.show_toast("Confirmation already open in another window".to_owned(), cx);
                    return;
                };
                let now = Instant::now();
                let exec_hook = if is_broadcast {
                    edda::execution::ExecutionHookKind::BeforeBroadcast
                } else if send_cr {
                    edda::execution::ExecutionHookKind::BeforeCommand
                } else {
                    edda::execution::ExecutionHookKind::BeforePaste
                };
                let exec_action = if is_broadcast {
                    edda::execution::ExecutionAction::Broadcast
                } else if send_cr {
                    edda::execution::ExecutionAction::ShellCommand
                } else {
                    edda::execution::ExecutionAction::Paste
                };
                let preview = if scan.truncated_preview {
                    let note = if is_es {
                        "Vista previa incompleta"
                    } else {
                        "Partial preview"
                    };
                    format!("[{note}]\n{}", scan.preview)
                } else {
                    scan.preview
                };
                let payload_bytes = text.into_bytes();
                let (exec_req, exec_verdict) = match self.build_host_confirm_eval(
                    (exec_hook, exec_action),
                    &panes,
                    &payload_bytes,
                    Some(&preview),
                    "host:write_confirm",
                    &summary,
                ) {
                    Ok(pair) => pair,
                    Err(reason) => {
                        self.release_daemon_confirm_key(daemon_confirm_key.as_deref());
                        self.show_toast(reason, cx);
                        return;
                    }
                };
                let first_pane = panes.first().copied();
                let coverage = self.pane_execution_coverage(
                    first_pane,
                    edda::execution::CoverageDomain::CommandExec,
                );
                let actor_display = match source {
                    edda::policy::WriteSource::AgentGrant
                    | edda::policy::WriteSource::AgentProposal => "Agent".to_owned(),
                    edda::policy::WriteSource::ControlApi => "Control CLI".to_owned(),
                    edda::policy::WriteSource::Mcp => "MCP Client".to_owned(),
                    edda::policy::WriteSource::Plugin => "Plugin".to_owned(),
                    _ => "Human User (UI)".to_owned(),
                };
                let pending = PendingProtectionConfirm {
                    kind,
                    title,
                    summary,
                    reasons,
                    policy_reasons: verdict.reasons,
                    line_count: scan.line_count,
                    byte_len: scan.total_bytes,
                    has_control_chars: scan.has_dangerous_control,
                    preview,
                    target_panes: panes.clone(),
                    protected_targets,
                    target_digest,
                    token: Some(token),
                    action: PendingProtectionAction::WriteBytes {
                        panes,
                        payload: payload_bytes,
                        as_paste,
                        send_cr,
                        source,
                        on_success_toast: follow_up.toast,
                        on_success_audit: follow_up.audit,
                        focus_tab_pane: follow_up.focus_tab_pane,
                    },
                    session_id: first_pane.map(|p| self.pane_execution_session_id(Some(p))),
                    actor_display,
                    coverage,
                    expires_at: now + PendingProtectionConfirm::default_ttl(),
                    opened_at: now,
                    confirm_focused: false,
                    human_token: None,
                    daemon_confirm_key,
                };
                self.open_legacy_protection_confirm(pending, exec_req, exec_verdict, cx);
            }
        }
    }
}
