use super::*;

impl EddaApp {
    pub(super) fn apply_write_followup(
        &mut self,
        follow_up: WriteFollowUp,
        cx: &mut Context<Self>,
    ) {
        if let Some((tab_idx, pane_id)) = follow_up.focus_tab_pane
            && tab_idx < self.tabs.len()
        {
            self.active_tab = tab_idx;
            if let Some(tab) = self.tabs.get_mut(tab_idx) {
                tab.zoomed = false;
                if tab.root.contains(pane_id) {
                    tab.focused_pane = pane_id;
                }
            }
            self.needs_focus_on_render = true;
            self.refresh_visible_snapshots();
            self.notify_tab_focused_plugin_event();
            self.sync_titlebar(cx);
        }
        if let Some((action, detail)) = follow_up.audit {
            self.record_agent_audit(None, action, detail);
        }
        if let Some(msg) = follow_up.toast {
            self.show_toast(msg, cx);
        }
        cx.notify();
    }

    pub(super) fn execute_verified_paste_or_bytes(
        &self,
        panes: &[PaneId],
        payload: &[u8],
        as_paste: bool,
        send_cr: bool,
    ) {
        if as_paste && let Ok(text) = std::str::from_utf8(payload) {
            if let [single] = panes {
                if let Some(session) = self.panes.get(single) {
                    session.write_paste(text);
                    if send_cr {
                        session.write_input(b"\r");
                    }
                }
                return;
            }
            let sessions = panes.iter().filter_map(|id| self.panes.get(id));
            PtySession::paste_to(sessions, text);
            if send_cr {
                for id in panes {
                    if let Some(session) = self.panes.get(id) {
                        session.write_input(b"\r");
                    }
                }
            }
            return;
        }
        for id in panes {
            if let Some(session) = self.panes.get(id) {
                if !payload.is_empty() {
                    session.write_input(payload);
                }
                if send_cr {
                    session.write_input(b"\r");
                }
            }
        }
    }

    pub fn mc_quick_write(&mut self, pane_id: PaneId, bytes: &[u8], cx: &mut Context<Self>) {
        if bytes.is_empty() || !self.panes.contains_key(&pane_id) {
            return;
        }
        let text = String::from_utf8_lossy(bytes).into_owned();
        let _ = self.gate_write_operation_with_followup(
            vec![pane_id],
            text,
            WriteGateOptions {
                send_cr: false,
                as_paste: false,
                source: edda::policy::WriteSource::MissionControlQuick,
                is_broadcast: false,
            },
            WriteFollowUp::default(),
            cx,
        );
    }

    pub fn mc_broadcast_write(
        &mut self,
        all_targets: Vec<PaneId>,
        text: String,
        cx: &mut Context<Self>,
    ) -> usize {
        let targets: Vec<PaneId> = all_targets
            .iter()
            .copied()
            .filter(|&id| self.is_mc_broadcast_pane_eligible(id, &all_targets))
            .collect();
        if targets.is_empty() {
            let msg = if self.language() == Language::Es {
                "Las pestañas protegidas están excluidas de la difusión".to_owned()
            } else {
                "Protected tabs are excluded from broadcast".to_owned()
            };
            self.show_toast(msg, cx);
            return 0;
        }
        let sent_count = targets.len();
        let s = strings(self.language());
        let follow_up = WriteFollowUp {
            toast: Some(format!(
                "{} {sent_count} {}",
                s.mc_toast_broadcast_sent, s.mc_pane_unit
            )),
            ..Default::default()
        };
        if self.gate_write_operation_with_followup(
            targets,
            text,
            WriteGateOptions {
                send_cr: true,
                as_paste: false,
                source: edda::policy::WriteSource::Broadcast,
                is_broadcast: true,
            },
            follow_up,
            cx,
        ) {
            sent_count
        } else {
            0
        }
    }

    pub fn mc_stop_panes(
        &mut self,
        panes: Vec<PaneId>,
        include_protected: bool,
        cx: &mut Context<Self>,
    ) {
        let is_es = self.language() == Language::Es;
        let targets: Vec<PaneId> = panes
            .into_iter()
            .filter(|&id| include_protected || !self.pane_protection(id).protected)
            .collect();
        if targets.is_empty() {
            let msg = if is_es {
                "No hay destinos sin protección para interrumpir".to_owned()
            } else {
                "No unprotected targets to interrupt".to_owned()
            };
            self.show_toast(msg, cx);
            return;
        }
        let first_pane = targets.first().copied();
        let actor = (
            edda::identity::ExecutionIdentity::human_user(),
            edda::execution::ExecutionOrigin::InteractiveUi,
        );
        self.evaluate_execution_hook_async(
            (
                edda::execution::ExecutionHookKind::BeforeCommand,
                edda::execution::ExecutionAction::ShellCommand,
                first_pane,
                actor,
            ),
            (b"\x03".to_vec(), Some("<CTRL-C>".to_owned())),
            cx,
            move |app, _req, verdict, cx| {
                app.finish_mc_stop_panes(targets, include_protected, verdict, cx);
            },
        );
    }

    pub(super) fn finish_mc_stop_panes(
        &mut self,
        targets: Vec<PaneId>,
        include_protected: bool,
        verdict: edda::execution::ExecutionEvaluationVerdict,
        cx: &mut Context<Self>,
    ) {
        let is_es = self.language() == Language::Es;
        if verdict.decision == edda::execution::ExecutionDecision::Deny {
            let msg = verdict
                .reasons
                .first()
                .map(|r| r.localized_reason(is_es).to_owned())
                .unwrap_or_else(|| "Interrupt denied by execution policy".to_owned());
            self.show_toast(msg, cx);
            return;
        }
        let protected_targets: Vec<_> = targets
            .iter()
            .filter_map(|&pid| {
                let prot = self.pane_protection(pid);
                prot.protected.then_some((pid, prot.origin))
            })
            .collect();
        if !protected_targets.is_empty()
            || verdict.decision == edda::execution::ExecutionDecision::Confirm
        {
            let target_digest = self.current_target_digest(&targets);
            let payload_hash = edda::policy::PolicyEvaluationRequest::hash_payload(b"\x03");
            let token = edda::policy::ConfirmationToken::issue(
                target_digest.clone(),
                payload_hash,
                Duration::from_secs(120),
            );
            let Ok(daemon_confirm_key) = self.try_claim_daemon_confirm(&targets) else {
                self.show_toast("Confirmation already open in another window".to_owned(), cx);
                return;
            };
            let now = Instant::now();
            let reason = if is_es {
                "Incluye terminales protegidas".to_owned()
            } else {
                "Includes protected terminals".to_owned()
            };
            let (exec_req, exec_verdict) = match self.build_host_confirm_eval(
                (
                    edda::execution::ExecutionHookKind::BeforeCommand,
                    edda::execution::ExecutionAction::ShellCommand,
                ),
                &targets,
                b"\x03",
                Some("<CTRL-C>"),
                "host:mc_stop_confirm",
                &reason,
            ) {
                Ok(pair) => pair,
                Err(err) => {
                    self.release_daemon_confirm_key(daemon_confirm_key.as_deref());
                    self.show_toast(err, cx);
                    return;
                }
            };
            let first_pane = targets.first().copied();
            let coverage = self
                .pane_execution_coverage(first_pane, edda::execution::CoverageDomain::CommandExec);
            let reasons = if verdict.reasons.is_empty() {
                vec![reason]
            } else {
                verdict
                    .reasons
                    .iter()
                    .map(|r| r.localized_reason(is_es).to_owned())
                    .collect()
            };
            let pending = PendingProtectionConfirm {
                kind: PendingProtectionKind::MissionControlStop,
                title: if is_es {
                    "Confirmar interrupción Ctrl+C en terminales protegidas".to_owned()
                } else {
                    "Confirm Ctrl+C interrupt on Protected Terminals".to_owned()
                },
                summary: if is_es {
                    format!("Enviar Ctrl+C a {} panel(es)", targets.len())
                } else {
                    format!("Send Ctrl+C to {} pane(s)", targets.len())
                },
                reasons,
                policy_reasons: verdict.reasons,
                line_count: 1,
                byte_len: 1,
                has_control_chars: true,
                preview: "<CTRL-C>".to_owned(),
                target_panes: targets.clone(),
                protected_targets,
                target_digest,
                token: Some(token),
                action: PendingProtectionAction::MissionControlStop {
                    panes: targets,
                    include_protected,
                },
                session_id: first_pane.map(|p| self.pane_execution_session_id(Some(p))),
                actor_display: "Human User (Mission Control)".to_owned(),
                coverage,
                expires_at: now + PendingProtectionConfirm::default_ttl(),
                opened_at: now,
                confirm_focused: false,
                human_token: None,
                daemon_confirm_key,
            };
            self.open_legacy_protection_confirm(pending, exec_req, exec_verdict, cx);
            return;
        }
        for id in targets {
            if let Some(session) = self.panes.get(&id) {
                session.write_input(b"\x03");
            }
        }
    }
}
