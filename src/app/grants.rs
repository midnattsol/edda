//! Pane capability grants (RO/RW/TTL), command proposals, and broadcast targeting.

use gpui::Context;

use crate::control::ControlServer;
use crate::pane::PaneId;

use super::pane_access::{InputAccess, PaneAccess};
use super::{BroadcastMode, EddaApp};

#[derive(Default)]
pub(super) struct BroadcastGuard {
    pub(super) pending: Option<(Option<BroadcastMode>, Vec<PaneId>, std::time::Instant)>,
    confirmed: Vec<PaneId>,
}

impl BroadcastGuard {
    fn check(
        &mut self,
        mode: Option<BroadcastMode>,
        mut targets: Vec<PaneId>,
        mixed: bool,
    ) -> bool {
        targets.sort_unstable_by_key(|id| id.0);
        let repeat = self.pending.take().is_some_and(|(m, ids, time)| {
            m == mode && ids == targets && time.elapsed().as_secs() < 5
        });
        if mixed && !repeat {
            self.pending = Some((mode, targets, std::time::Instant::now()));
            return false;
        }
        if mode.is_some() {
            self.confirmed = if mixed { targets } else { Vec::new() };
        }
        true
    }
}

struct BroadcastEnableCtx {
    mode: BroadcastMode,
    targets: Vec<PaneId>,
    protected_panes: Vec<PaneId>,
    skipped_protected: usize,
    is_protected_opt_in: bool,
}

impl EddaApp {
    pub(super) fn confirm_broadcast(
        &mut self,
        mode: Option<BroadcastMode>,
        targets: Vec<PaneId>,
        cx: &mut Context<Self>,
    ) -> bool {
        let mut profiles = targets.iter().map(|&id| self.profile_of(id));
        let mixed = profiles
            .next()
            .is_some_and(|first| profiles.any(|p| p != first));
        if self.broadcast_guard.check(mode, targets, mixed) {
            return true;
        }
        self.show_toast(self.profile_warning(), cx);
        false
    }

    fn set_broadcast(&mut self, mode: BroadcastMode, cx: &mut Context<Self>) {
        self.broadcast_protected_opt_in = None;
        let all_mode_panes: Vec<PaneId> = self
            .panes
            .keys()
            .copied()
            .filter(|&id| self.broadcast_matches(mode, id))
            .collect();
        let skipped_protected = if self.config.security.exclude_protected_from_broadcast {
            all_mode_panes
                .iter()
                .filter(|&&id| self.pane_protection(id).protected)
                .count()
        } else {
            0
        };
        let targets: Vec<PaneId> = all_mode_panes
            .into_iter()
            .filter(|&id| {
                !(self.config.security.exclude_protected_from_broadcast
                    && self.pane_protection(id).protected)
            })
            .collect();
        if mode != BroadcastMode::Off && targets.is_empty() && skipped_protected > 0 {
            self.request_broadcast_protected_opt_in(mode, cx);
            return;
        }
        if mode != BroadcastMode::Off
            && (targets.iter().any(|&id| self.pane_protection(id).protected)
                || self.has_consented_policy_plugin(edda::policy::PolicyHookKind::BeforeBroadcast))
        {
            self.gate_broadcast_mode_enable(mode, targets, skipped_protected, false, cx);
            return;
        }
        self.apply_confirmed_broadcast_mode(mode, targets, skipped_protected, cx);
    }

    pub(crate) fn apply_confirmed_broadcast_mode(
        &mut self,
        mode: BroadcastMode,
        targets: Vec<PaneId>,
        skipped_protected: usize,
        cx: &mut Context<Self>,
    ) {
        if self.confirm_broadcast(Some(mode), targets, cx) {
            self.broadcast = mode;
            if skipped_protected > 0 && mode != BroadcastMode::Off {
                let msg = if self.language() == crate::i18n::Language::Es {
                    format!("Difusión activa · {skipped_protected} protegidas excluidas")
                } else {
                    format!("Broadcast active · {skipped_protected} protected excluded")
                };
                self.show_toast(msg, cx);
            }
            self.sync_titlebar(cx);
            cx.notify();
        }
    }

    fn gate_broadcast_mode_enable(
        &mut self,
        mode: BroadcastMode,
        targets: Vec<PaneId>,
        skipped_protected: usize,
        is_protected_opt_in: bool,
        cx: &mut Context<Self>,
    ) {
        let protected_panes: Vec<PaneId> = targets
            .iter()
            .copied()
            .filter(|&id| self.pane_protection(id).protected)
            .collect();
        let target_digest = self.current_target_digest(&targets);
        let payload_hash = edda::policy::PolicyEvaluationRequest::hash_payload(b"");
        let req = edda::policy::PolicyEvaluationRequest {
            hook: edda::policy::PolicyHookKind::BeforeBroadcast,
            source: edda::policy::WriteSource::Broadcast,
            target_digest: target_digest.clone(),
            targets: self.build_protection_targets(&targets),
            payload_hash: payload_hash.clone(),
            payload_bytes: 0,
            paste_scan: None,
            has_running_process: false,
            explicit_broadcast_opt_in: is_protected_opt_in,
            has_protected_grant: false,
            protection_change: None,
            command_preview: None,
            shell_capable_preexec: false,
            plugin_id_actor: None,
        };
        let settings = self.policy_host_settings();
        if self.has_consented_policy_plugin(edda::policy::PolicyHookKind::BeforeBroadcast) {
            let sync_verdict = edda::policy::PolicyEngine::evaluate_sync(&req, &settings);
            if sync_verdict.decision == edda::policy::PolicyDecisionKind::Deny {
                self.apply_broadcast_enable_verdict(
                    sync_verdict,
                    BroadcastEnableCtx {
                        mode,
                        targets,
                        protected_panes,
                        skipped_protected,
                        is_protected_opt_in,
                    },
                    cx,
                );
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
                    if app.current_target_digest(&targets) != verdict.target_digest {
                        let msg = if app.language() == crate::i18n::Language::Es {
                            "Los destinatarios protegidos cambiaron; difusión cancelada"
                        } else {
                            "Protected targets changed; broadcast cancelled"
                        };
                        app.show_toast(msg.to_owned(), cx);
                        return;
                    }
                    app.apply_broadcast_enable_verdict(
                        verdict,
                        BroadcastEnableCtx {
                            mode,
                            targets,
                            protected_panes,
                            skipped_protected,
                            is_protected_opt_in,
                        },
                        cx,
                    );
                });
            })
            .detach();
            return;
        }
        let verdict = edda::policy::PolicyEngine::evaluate_sync(&req, &settings);
        self.apply_broadcast_enable_verdict(
            verdict,
            BroadcastEnableCtx {
                mode,
                targets,
                protected_panes,
                skipped_protected,
                is_protected_opt_in,
            },
            cx,
        );
    }

    fn apply_broadcast_enable_verdict(
        &mut self,
        verdict: edda::policy::PolicyVerdict,
        ctx: BroadcastEnableCtx,
        cx: &mut Context<Self>,
    ) {
        let BroadcastEnableCtx {
            mode,
            targets,
            protected_panes,
            skipped_protected,
            is_protected_opt_in,
        } = ctx;
        if verdict.decision == edda::policy::PolicyDecisionKind::Deny && !is_protected_opt_in {
            self.show_toast(
                verdict
                    .reasons
                    .first()
                    .map(|r| r.reason.clone())
                    .unwrap_or_else(|| "Broadcast denied by policy".to_owned()),
                cx,
            );
            return;
        }
        let plugin_denied = verdict.reasons.iter().any(|r| {
            r.decision == edda::policy::PolicyDecisionKind::Deny && r.source_label != "host"
        });
        if plugin_denied
            || (!is_protected_opt_in && verdict.decision == edda::policy::PolicyDecisionKind::Deny)
        {
            self.show_toast(
                verdict
                    .reasons
                    .first()
                    .map(|r| r.reason.clone())
                    .unwrap_or_else(|| "Broadcast to protected targets denied".to_owned()),
                cx,
            );
            return;
        }
        let needs_confirm = !protected_panes.is_empty()
            && (is_protected_opt_in
                || self.config.security.require_broadcast_reconfirm
                || verdict.decision == edda::policy::PolicyDecisionKind::Confirm);
        if needs_confirm || verdict.decision == edda::policy::PolicyDecisionKind::Confirm {
            let protected_targets: Vec<_> = protected_panes
                .iter()
                .map(|&id| (id, self.pane_protection(id).origin))
                .collect();
            let target_digest = self.current_target_digest(&protected_panes);
            let token = edda::policy::ConfirmationToken::issue(
                target_digest.clone(),
                verdict.payload_hash,
                std::time::Duration::from_secs(120),
            );
            let Ok(daemon_confirm_key) = self.try_claim_daemon_confirm(&protected_panes) else {
                self.show_toast("Confirmation already open in another window".to_owned(), cx);
                return;
            };
            let now = std::time::Instant::now();
            let first_pane = protected_panes.first().copied();
            let coverage = self
                .pane_execution_coverage(first_pane, edda::execution::CoverageDomain::CommandExec);
            let pending = super::PendingProtectionConfirm {
                kind: super::PendingProtectionKind::BroadcastOptIn,
                title: if self.language() == crate::i18n::Language::Es {
                    "Incluir pestañas protegidas en difusión".to_owned()
                } else {
                    "Include protected tabs in broadcast".to_owned()
                },
                summary: if self.language() == crate::i18n::Language::Es {
                    format!(
                        "{} panel(es) protegido(s) recibirán la difusión.",
                        protected_panes.len()
                    )
                } else {
                    format!(
                        "{} protected pane(s) will receive broadcast input.",
                        protected_panes.len()
                    )
                },
                reasons: verdict.reasons.iter().map(|r| r.reason.clone()).collect(),
                policy_reasons: verdict.reasons,
                line_count: 0,
                byte_len: 0,
                has_control_chars: false,
                preview: String::new(),
                target_panes: protected_panes.clone(),
                protected_targets,
                target_digest,
                token: Some(token),
                action: super::PendingProtectionAction::EnableBroadcastProtected {
                    mode,
                    protected_panes: protected_panes.clone(),
                },
                session_id: first_pane.map(|p| self.pane_execution_session_id(Some(p))),
                actor_display: "Human User (Broadcast)".to_owned(),
                coverage,
                expires_at: now + super::PendingProtectionConfirm::default_ttl(),
                opened_at: now,
                confirm_focused: false,
                human_token: None,
                daemon_confirm_key: daemon_confirm_key.clone(),
            };
            if self
                .execution_coordinator
                .is_hook_interested(edda::execution::ExecutionHookKind::BeforeBroadcast)
            {
                let first_pane_id = first_pane;
                let panes_for_eval = protected_panes.clone();
                self.evaluate_execution_hook_async(
                    (
                        edda::execution::ExecutionHookKind::BeforeBroadcast,
                        edda::execution::ExecutionAction::Broadcast,
                        first_pane_id,
                        (
                            edda::identity::ExecutionIdentity::human_user(),
                            edda::execution::ExecutionOrigin::InteractiveUi,
                        ),
                    ),
                    (
                        Vec::new(),
                        Some("Include protected tabs in broadcast".to_owned()),
                    ),
                    cx,
                    move |app, exec_req, exec_verdict, cx| {
                        if exec_verdict.decision == edda::execution::ExecutionDecision::Deny {
                            app.release_daemon_confirm_key(daemon_confirm_key.as_deref());
                            app.show_toast("Broadcast denied by execution policy".to_owned(), cx);
                            return;
                        }
                        let (exec_req, exec_verdict) = if exec_verdict.decision
                            == edda::execution::ExecutionDecision::Confirm
                        {
                            (exec_req, exec_verdict)
                        } else {
                            match app.build_host_confirm_eval(
                                (
                                    edda::execution::ExecutionHookKind::BeforeBroadcast,
                                    edda::execution::ExecutionAction::Broadcast,
                                ),
                                &panes_for_eval,
                                b"",
                                Some("Include protected tabs in broadcast"),
                                "host:broadcast_protected_opt_in",
                                "Confirm including protected panes in broadcast",
                            ) {
                                Ok(pair) => pair,
                                Err(err) => {
                                    app.release_daemon_confirm_key(daemon_confirm_key.as_deref());
                                    app.show_toast(err, cx);
                                    return;
                                }
                            }
                        };
                        app.open_legacy_protection_confirm(pending, exec_req, exec_verdict, cx);
                    },
                );
                return;
            }
            let (exec_req, exec_verdict) = match self.build_host_confirm_eval(
                (
                    edda::execution::ExecutionHookKind::BeforeBroadcast,
                    edda::execution::ExecutionAction::Broadcast,
                ),
                &protected_panes,
                b"",
                Some("Include protected tabs in broadcast"),
                "host:broadcast_protected_opt_in",
                "Confirm including protected panes in broadcast",
            ) {
                Ok(pair) => pair,
                Err(err) => {
                    self.release_daemon_confirm_key(daemon_confirm_key.as_deref());
                    self.show_toast(err, cx);
                    return;
                }
            };
            self.open_legacy_protection_confirm(pending, exec_req, exec_verdict, cx);
            return;
        }
        self.apply_confirmed_broadcast_mode(mode, targets, skipped_protected, cx);
    }

    pub fn request_broadcast_protected_opt_in(
        &mut self,
        mode: BroadcastMode,
        cx: &mut Context<Self>,
    ) {
        if mode == BroadcastMode::Off {
            self.disable_broadcast(cx);
            return;
        }
        let protected_panes: Vec<PaneId> = self
            .panes
            .keys()
            .copied()
            .filter(|&id| self.broadcast_matches(mode, id) && self.pane_protection(id).protected)
            .collect();
        if protected_panes.is_empty() {
            self.set_broadcast(mode, cx);
            return;
        }
        self.gate_broadcast_mode_enable(mode, protected_panes, 0, true, cx);
    }

    pub fn request_mc_broadcast_protected_opt_in(&mut self, cx: &mut Context<Self>) {
        let Some(mc) = self.mission_control.as_ref() else {
            return;
        };
        let (cards, _) =
            crate::ui::mission_control::collect_mission_cards_with_counts(self, mc, self.theme());
        let all_panes: Vec<PaneId> = cards.iter().map(|c| c.pane_id).collect();
        let protected_panes: Vec<PaneId> = all_panes
            .into_iter()
            .filter(|&id| self.pane_protection(id).protected)
            .collect();
        if protected_panes.is_empty() {
            return;
        }
        let target_digest = self.current_target_digest(&protected_panes);
        let payload_hash = edda::policy::PolicyEvaluationRequest::hash_payload(b"");
        let req = edda::policy::PolicyEvaluationRequest {
            hook: edda::policy::PolicyHookKind::BeforeBroadcast,
            source: edda::policy::WriteSource::Broadcast,
            target_digest: target_digest.clone(),
            targets: self.build_protection_targets(&protected_panes),
            payload_hash: payload_hash.clone(),
            payload_bytes: 0,
            paste_scan: None,
            has_running_process: false,
            explicit_broadcast_opt_in: true,
            has_protected_grant: false,
            protection_change: None,
            command_preview: None,
            shell_capable_preexec: false,
            plugin_id_actor: None,
        };
        let settings = self.policy_host_settings();
        if self.has_consented_policy_plugin(edda::policy::PolicyHookKind::BeforeBroadcast) {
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
                    if app.current_target_digest(&protected_panes) != verdict.target_digest {
                        return;
                    }
                    app.finish_mc_broadcast_opt_in(verdict, protected_panes, cx);
                });
            })
            .detach();
            return;
        }
        let verdict = edda::policy::PolicyEngine::evaluate_sync(&req, &settings);
        self.finish_mc_broadcast_opt_in(verdict, protected_panes, cx);
    }

    fn finish_mc_broadcast_opt_in(
        &mut self,
        verdict: edda::policy::PolicyVerdict,
        protected_panes: Vec<PaneId>,
        cx: &mut Context<Self>,
    ) {
        let is_es = self.language() == crate::i18n::Language::Es;
        if verdict.decision == edda::policy::PolicyDecisionKind::Deny {
            self.show_toast(
                verdict
                    .reasons
                    .first()
                    .map(|r| r.localized_reason(is_es).to_owned())
                    .unwrap_or_else(|| {
                        if is_es {
                            "Difusión a destinos protegidos denegada".to_owned()
                        } else {
                            "Broadcast to protected targets denied".to_owned()
                        }
                    }),
                cx,
            );
            return;
        }
        let protected_targets: Vec<_> = protected_panes
            .iter()
            .map(|&id| (id, self.pane_protection(id).origin))
            .collect();
        let target_digest = self.current_target_digest(&protected_panes);
        let token = edda::policy::ConfirmationToken::issue(
            target_digest.clone(),
            verdict.payload_hash,
            std::time::Duration::from_secs(120),
        );
        let Ok(daemon_confirm_key) = self.try_claim_daemon_confirm(&protected_panes) else {
            self.show_toast("Confirmation already open in another window".to_owned(), cx);
            return;
        };
        let now = std::time::Instant::now();
        let first_pane = protected_panes.first().copied();
        let coverage =
            self.pane_execution_coverage(first_pane, edda::execution::CoverageDomain::CommandExec);
        let pending = super::PendingProtectionConfirm {
            kind: super::PendingProtectionKind::BroadcastOptIn,
            title: if is_es {
                "Incluir pestañas protegidas en difusión de Mission Control".to_owned()
            } else {
                "Include protected tabs in Mission Control broadcast".to_owned()
            },
            summary: if is_es {
                format!(
                    "{} panel(es) protegido(s) recibirán la difusión.",
                    protected_panes.len()
                )
            } else {
                format!(
                    "{} protected pane(s) will receive Mission Control broadcast.",
                    protected_panes.len()
                )
            },
            reasons: verdict
                .reasons
                .iter()
                .map(|r| r.localized_reason(is_es).to_owned())
                .collect(),
            policy_reasons: verdict.reasons,
            line_count: 0,
            byte_len: 0,
            has_control_chars: false,
            preview: String::new(),
            target_panes: protected_panes.clone(),
            protected_targets,
            target_digest,
            token: Some(token),
            action: super::PendingProtectionAction::EnableMcBroadcastProtected {
                protected_panes: protected_panes.clone(),
            },
            session_id: first_pane.map(|p| self.pane_execution_session_id(Some(p))),
            actor_display: "Human User (Mission Control)".to_owned(),
            coverage,
            expires_at: now + super::PendingProtectionConfirm::default_ttl(),
            opened_at: now,
            confirm_focused: false,
            human_token: None,
            daemon_confirm_key: daemon_confirm_key.clone(),
        };
        if self
            .execution_coordinator
            .is_hook_interested(edda::execution::ExecutionHookKind::BeforeBroadcast)
        {
            let panes_for_eval = protected_panes.clone();
            self.evaluate_execution_hook_async(
                (
                    edda::execution::ExecutionHookKind::BeforeBroadcast,
                    edda::execution::ExecutionAction::Broadcast,
                    first_pane,
                    (
                        edda::identity::ExecutionIdentity::human_user(),
                        edda::execution::ExecutionOrigin::InteractiveUi,
                    ),
                ),
                (
                    Vec::new(),
                    Some("Include protected tabs in Mission Control broadcast".to_owned()),
                ),
                cx,
                move |app, exec_req, exec_verdict, cx| {
                    if exec_verdict.decision == edda::execution::ExecutionDecision::Deny {
                        app.release_daemon_confirm_key(daemon_confirm_key.as_deref());
                        app.show_toast("Broadcast denied by execution policy".to_owned(), cx);
                        return;
                    }
                    let (exec_req, exec_verdict) =
                        if exec_verdict.decision == edda::execution::ExecutionDecision::Confirm {
                            (exec_req, exec_verdict)
                        } else {
                            match app.build_host_confirm_eval(
                                (
                                    edda::execution::ExecutionHookKind::BeforeBroadcast,
                                    edda::execution::ExecutionAction::Broadcast,
                                ),
                                &panes_for_eval,
                                b"",
                                Some("Include protected tabs in Mission Control broadcast"),
                                "host:mc_broadcast_protected_opt_in",
                                "Confirm including protected panes in Mission Control broadcast",
                            ) {
                                Ok(pair) => pair,
                                Err(err) => {
                                    app.release_daemon_confirm_key(daemon_confirm_key.as_deref());
                                    app.show_toast(err, cx);
                                    return;
                                }
                            }
                        };
                    app.open_legacy_protection_confirm(pending, exec_req, exec_verdict, cx);
                },
            );
            return;
        }
        let (exec_req, exec_verdict) = match self.build_host_confirm_eval(
            (
                edda::execution::ExecutionHookKind::BeforeBroadcast,
                edda::execution::ExecutionAction::Broadcast,
            ),
            &protected_panes,
            b"",
            Some("Include protected tabs in Mission Control broadcast"),
            "host:mc_broadcast_protected_opt_in",
            "Confirm including protected panes in Mission Control broadcast",
        ) {
            Ok(pair) => pair,
            Err(err) => {
                self.release_daemon_confirm_key(daemon_confirm_key.as_deref());
                self.show_toast(err, cx);
                return;
            }
        };
        self.open_legacy_protection_confirm(pending, exec_req, exec_verdict, cx);
    }

    pub fn revoke_mc_broadcast_protected_opt_in(&mut self, cx: &mut Context<Self>) {
        self.mc_broadcast_protected_opt_in = None;
        if let Some(mc) = self.mission_control.as_mut() {
            let protected: std::collections::HashSet<PaneId> = mc
                .broadcast_targets
                .iter()
                .copied()
                .filter(|&id| {
                    self.config.security.exclude_protected_from_broadcast
                        && self.tabs.iter().any(|t| {
                            t.root.contains(id) && {
                                let group_default = t
                                    .group_id
                                    .and_then(|gid| self.tab_groups.iter().find(|g| g.id == gid))
                                    .is_some_and(|g| g.default_protected);
                                edda::protection::resolve_protection(
                                    t.protection_override,
                                    t.protection_origin_hint,
                                    group_default,
                                )
                                .protected
                            }
                        })
                })
                .collect();
            mc.broadcast_targets.retain(|id| !protected.contains(id));
        }
        cx.notify();
    }

    pub fn toggle_broadcast(&mut self, cx: &mut Context<Self>) {
        let mode = if self.broadcast != BroadcastMode::Off {
            BroadcastMode::Off
        } else if let Some(group) = self
            .active_pane_id()
            .and_then(|id| self.pane_groups.get(&id))
        {
            BroadcastMode::Group(*group)
        } else {
            BroadcastMode::Tab
        };
        self.set_broadcast(mode, cx);
    }

    pub fn toggle_broadcast_all(&mut self, cx: &mut Context<Self>) {
        self.set_broadcast(
            if self.broadcast == BroadcastMode::All {
                BroadcastMode::Off
            } else {
                BroadcastMode::All
            },
            cx,
        );
    }

    pub fn disable_broadcast(&mut self, cx: &mut Context<Self>) {
        self.broadcast_guard = Default::default();
        self.broadcast_protected_opt_in = None;
        if self.broadcast != BroadcastMode::Off {
            self.broadcast = BroadcastMode::Off;
            self.sync_titlebar(cx);
            cx.notify();
        }
    }

    pub fn pane_grant_scope(&self, pane_id: PaneId) -> tieline::CapabilityScope {
        use crate::config::ControlScope;
        if self.config.control.enabled
            && !self.pane_policies.contains_key(&pane_id)
            && !self.pane_owners.contains_key(&pane_id)
        {
            if self.config.control.allow_send == ControlScope::All {
                return tieline::CapabilityScope::ReadWrite;
            }
            if self.config.control.allow_read == ControlScope::All
                && !self
                    .pane_grants
                    .scope_for(&pane_id.0.to_string())
                    .allows_write()
            {
                return tieline::CapabilityScope::ReadOnly;
            }
        }
        if !self.has_pane_grants && self.pane_owners.is_empty() {
            return tieline::CapabilityScope::None;
        }
        let owner_pid = self
            .pane_policies
            .get(&pane_id)
            .and_then(|p| p.access.agent.map(|fp| fp.pid))
            .or_else(|| self.pane_owners.get(&pane_id).map(|(pid, _)| *pid));
        self.pane_grants.scope_for_full(
            &pane_id.0.to_string(),
            tieline::unix_now_secs(),
            None,
            owner_pid,
        )
    }

    pub fn pane_owner_name(&self, pane_id: PaneId) -> Option<&str> {
        self.pane_owners
            .get(&pane_id)
            .map(|(_, name)| name.as_str())
    }

    pub fn control_subscriber_count(&self) -> usize {
        self.control_server
            .as_ref()
            .map_or(0, ControlServer::subscriber_count)
    }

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
        expected: super::PaneProposal,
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
                            super::PendingOperationKind::AgentProposalApprove {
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
                                super::PendingOperationKind::AgentProposalApprove {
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
                        super::PendingOperationKind::AgentProposalApprove {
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

    pub fn set_pane_grant(
        &mut self,
        pane_id: PaneId,
        scope: tieline::CapabilityScope,
        ttl_secs: Option<u64>,
        cx: &mut Context<Self>,
    ) {
        let mut access = self.access_options(pane_id);
        access.ttl = ttl_secs.or(Some(900));
        access.read = super::pane_access::ReadAccess::History;
        access.input = if scope.allows_write() {
            InputAccess::Full
        } else {
            InputAccess::None
        };
        access.split = false;
        access.confirm &= scope.allows_write();
        self.set_pane_access(pane_id, scope, access, cx);
    }

    pub(crate) fn set_pane_access(
        &mut self,
        pane_id: PaneId,
        scope: tieline::CapabilityScope,
        mut access: PaneAccess,
        cx: &mut Context<Self>,
    ) {
        if !self.panes.contains_key(&pane_id) {
            return;
        }
        if scope != tieline::CapabilityScope::None && !access.matches(access.agent.map(|fp| fp.pid))
        {
            self.show_toast(
                crate::i18n::strings(self.language())
                    .access_expired
                    .to_owned(),
                cx,
            );
            return;
        }
        let allow_protected = false;
        let s = crate::i18n::strings(self.language());
        let seq = self.access_revisions.entry(pane_id).or_default();
        *seq += 1;
        let revision = *seq;
        let ttl_secs = access.ttl;
        match scope {
            tieline::CapabilityScope::None => {
                access = PaneAccess::default();
                self.install_access(pane_id, access, access.grant(scope), cx);
                self.protected_write_grants.remove(&pane_id);
                self.show_toast(s.grant_pane_private.to_owned(), cx);
            }
            tieline::CapabilityScope::ReadOnly => {
                self.install_access(pane_id, access, access.grant(scope), cx);
                self.protected_write_grants.remove(&pane_id);
                self.has_pane_grants = true;
                let msg = match ttl_secs {
                    Some(secs) => format!("{} ({} min)", s.grant_shared_ro, secs / 60),
                    None => s.grant_shared_ro.to_owned(),
                };
                self.show_toast(msg, cx);
            }
            tieline::CapabilityScope::ReadWrite => {
                if allow_protected || self.pane_protection(pane_id).protected {
                    let actor = (
                        edda::identity::ExecutionIdentity::human_user(),
                        edda::execution::ExecutionOrigin::InteractiveUi,
                    );
                    if self.execution_coordinator.is_hook_interested(
                        edda::execution::ExecutionHookKind::BeforePrivilegeChange,
                    ) {
                        self.evaluate_execution_hook_async(
                            (
                                edda::execution::ExecutionHookKind::BeforePrivilegeChange,
                                edda::execution::ExecutionAction::PrivilegeChange,
                                Some(pane_id),
                                actor,
                            ),
                            (
                                b"grant:read_write".to_vec(),
                                Some("grant read-write pane capability".to_owned()),
                            ),
                            cx,
                            move |app, exec_req, verdict, cx| match verdict.decision {
                                edda::execution::ExecutionDecision::Allow => {
                                    app.execute_confirmed_privilege_grant(
                                        pane_id,
                                        scope,
                                        access,
                                        revision,
                                        allow_protected,
                                        cx,
                                    );
                                }
                                edda::execution::ExecutionDecision::Confirm => {
                                    app.enqueue_pending_operation(
                                        exec_req,
                                        verdict,
                                        (
                                            "Confirm privilege grant change".to_owned(),
                                            "Privilege grant requires confirmation by policy"
                                                .to_owned(),
                                            format!("pane:{}:read_write", pane_id.0),
                                            vec![pane_id],
                                        ),
                                        super::PendingOperationKind::PrivilegeGrantChange {
                                            pane_id,
                                            scope,
                                            access,
                                            revision,
                                            allow_protected,
                                        },
                                        cx,
                                    );
                                }
                                edda::execution::ExecutionDecision::Deny => {
                                    app.show_toast(
                                        "Privilege grant blocked by policy".to_owned(),
                                        cx,
                                    );
                                }
                            },
                        );
                        return;
                    }
                    let (exec_req, verdict) = self.evaluate_execution_hook_full(
                        edda::execution::ExecutionHookKind::BeforePrivilegeChange,
                        edda::execution::ExecutionAction::PrivilegeChange,
                        Some(pane_id),
                        actor,
                        b"grant:read_write",
                        Some("grant read-write pane capability"),
                    );
                    match verdict.decision {
                        edda::execution::ExecutionDecision::Allow => {}
                        edda::execution::ExecutionDecision::Confirm => {
                            self.enqueue_pending_operation(
                                exec_req,
                                verdict,
                                (
                                    "Confirm privilege grant change".to_owned(),
                                    "Privilege grant requires confirmation by policy".to_owned(),
                                    format!("pane:{}:read_write", pane_id.0),
                                    vec![pane_id],
                                ),
                                super::PendingOperationKind::PrivilegeGrantChange {
                                    pane_id,
                                    scope,
                                    access,
                                    revision,
                                    allow_protected,
                                },
                                cx,
                            );
                            return;
                        }
                        edda::execution::ExecutionDecision::Deny => {
                            self.show_toast("Privilege grant blocked by policy".to_owned(), cx);
                            return;
                        }
                    }
                }
                self.execute_confirmed_privilege_grant(
                    pane_id,
                    scope,
                    access,
                    revision,
                    allow_protected,
                    cx,
                );
                return;
            }
        }
        self.bump_protection_epoch();
    }

    pub(crate) fn execute_confirmed_privilege_grant(
        &mut self,
        pane_id: PaneId,
        scope: tieline::CapabilityScope,
        access: crate::app::pane_access::PaneAccess,
        revision: u64,
        allow_protected: bool,
        cx: &mut Context<Self>,
    ) {
        let s = crate::i18n::strings(self.language());
        if self.access_revisions.get(&pane_id) != Some(&revision) {
            return;
        }
        let grant = access.grant(scope);
        if allow_protected {
            self.protected_write_grants.insert(pane_id, grant.clone());
        } else {
            self.protected_write_grants.remove(&pane_id);
        }
        self.install_access(pane_id, access, grant, cx);
        self.has_pane_grants = true;
        self.emit_after_action(
            edda::execution::ExecutionAction::PrivilegeChange,
            Some(pane_id),
            "grant:read_write",
        );
        self.show_toast(
            access.ttl.map_or_else(
                || s.grant_shared_rw.to_owned(),
                |ttl| format!("{} ({} min)", s.grant_shared_rw, ttl / 60),
            ),
            cx,
        );
        self.bump_protection_epoch();
    }

    pub fn pane_allows_protected_write(&self, pane_id: PaneId) -> bool {
        self.protected_write_grants
            .get(&pane_id)
            .is_some_and(|grant| grant.is_active_at(tieline::unix_now_secs()))
            && self.pane_grant_scope(pane_id).allows_write()
    }

    pub fn set_pane_group(&mut self, pane_id: PaneId, group: Option<u8>) {
        self.terminal_keys.clear();
        match group {
            Some(g) => {
                self.pane_groups.insert(pane_id, g.clamp(1, 4));
            }
            None => {
                self.pane_groups.remove(&pane_id);
            }
        }
    }

    /// Single source of truth: returns `true` if `pane_id` will receive broadcast input right now.
    pub fn is_pane_broadcast_target(&self, pane_id: PaneId) -> bool {
        if !self.broadcast_matches(self.broadcast, pane_id) {
            return false;
        }
        if self.config.security.exclude_protected_from_broadcast
            && self.pane_protection(pane_id).protected
        {
            let opt_in_valid = self
                .broadcast_protected_opt_in
                .as_ref()
                .is_some_and(|d| *d == self.current_broadcast_protected_digest(self.broadcast));
            if !opt_in_valid {
                return false;
            }
        }
        self.active_pane_id().is_some_and(|active| {
            self.profile_of(active) == self.profile_of(pane_id)
                || (self.broadcast_guard.confirmed.contains(&active)
                    && self.broadcast_guard.confirmed.contains(&pane_id))
        })
    }

    pub(crate) fn current_broadcast_protected_digest(
        &self,
        mode: BroadcastMode,
    ) -> edda::protection::ProtectionTargetDigest {
        let protected_panes: Vec<PaneId> = self
            .panes
            .keys()
            .copied()
            .filter(|&id| self.broadcast_matches(mode, id) && self.pane_protection(id).protected)
            .collect();
        self.current_target_digest(&protected_panes)
    }

    fn broadcast_matches(&self, mode: BroadcastMode, pane_id: PaneId) -> bool {
        match mode {
            BroadcastMode::Off => false,
            BroadcastMode::All => true,
            BroadcastMode::Tab => self
                .tabs
                .get(self.active_tab)
                .is_some_and(|t| t.root.contains(pane_id)),
            BroadcastMode::Group(g) => self.pane_groups.get(&pane_id) == Some(&g),
        }
    }
}

pub(crate) fn proposal_payload_hash(text: &str) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    text.hash(&mut h);
    format!("{:016x}", h.finish())
}

#[test]
fn cross_profile_confirmation_is_bound_to_targets_and_mode() {
    let mut guard = BroadcastGuard::default();
    let mode = Some(BroadcastMode::All);
    let ids = vec![PaneId(1), PaneId(2)];
    assert!(!guard.check(mode, ids.clone(), true));
    assert!(!guard.check(None, ids.clone(), true));
    assert!(!guard.check(mode, vec![PaneId(1), PaneId(3)], true));
    assert!(!guard.check(mode, ids.clone(), true));
    assert!(guard.check(mode, ids.clone(), true));
    assert_eq!(guard.confirmed, ids);
    assert!(guard.check(Some(BroadcastMode::Tab), ids, false));
    assert!(guard.confirmed.is_empty());
}
