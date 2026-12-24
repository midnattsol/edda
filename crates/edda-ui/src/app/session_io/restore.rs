use super::*;

impl EddaApp {
    /// Restores the last saved workspace if available. Returns `true` if at least one tab was restored
    /// or a confirmation prompt was queued.
    pub(in crate::app) fn try_restore_workspace_session_interactive(
        &mut self,
        win: SavedWindow,
        prepared: &crate::app::profiles::Prepared,
        fallback: &Path,
        cx: &mut gpui::Context<Self>,
    ) -> bool {
        let actor = (
            edda::identity::ExecutionIdentity::human_user(),
            edda::execution::ExecutionOrigin::InteractiveUi,
        );
        let fallback_str = fallback.to_string_lossy().into_owned();
        if self
            .execution_coordinator
            .is_hook_interested(edda::execution::ExecutionHookKind::BeforeFileRead)
        {
            let fallback_buf = fallback.to_path_buf();
            let prepared_owned = prepared.clone();
            self.evaluate_execution_hook_async(
                (
                    edda::execution::ExecutionHookKind::BeforeFileRead,
                    edda::execution::ExecutionAction::FileRead,
                    None,
                    actor,
                ),
                (
                    fallback_str.into_bytes(),
                    Some("session restore".to_owned()),
                ),
                cx,
                move |app, req, verdict, cx| match verdict.decision {
                    edda::execution::ExecutionDecision::Allow => {
                        if !app.restore_workspace_session_verified(
                            win,
                            &prepared_owned,
                            &fallback_buf,
                            cx,
                        ) && app.tabs.is_empty()
                        {
                            app.spawn_tab_with_command(&fallback_buf, None, cx);
                        }
                        app.bump_layout_version();
                        app.ensure_cursor_blink_task(cx);
                        app.sync_titlebar(cx);
                        cx.notify();
                    }
                    edda::execution::ExecutionDecision::Confirm => {
                        app.enqueue_pending_operation(
                            req,
                            verdict,
                            (
                                "Confirm workspace session restore".to_owned(),
                                "Restoring saved session requires confirmation by policy"
                                    .to_owned(),
                                fallback_buf.display().to_string(),
                                Vec::new(),
                            ),
                            crate::app::PendingOperationKind::SessionRestore {
                                state_path: fallback_buf,
                            },
                            cx,
                        );
                    }
                    edda::execution::ExecutionDecision::Deny => {
                        app.record_audit_event(
                            edda::audit::AuditEventKind::ExecutionEvaluated,
                            (
                                Some(edda::execution::ExecutionHookKind::BeforeFileRead),
                                Some(edda::execution::ExecutionAction::FileRead),
                                Some(edda::execution::ExecutionDecision::Deny),
                            ),
                            None,
                            Some(verdict.coverage_at_eval),
                            Some(fallback_buf.display().to_string()),
                            verdict.reasons.first().map(|r| r.reason.clone()),
                        );
                        if app.tabs.is_empty() {
                            app.spawn_tab_with_command(&fallback_buf, None, cx);
                        }
                    }
                },
            );
            return true;
        }
        let (req, verdict) = self.evaluate_execution_hook_full(
            edda::execution::ExecutionHookKind::BeforeFileRead,
            edda::execution::ExecutionAction::FileRead,
            None,
            actor,
            fallback_str.as_bytes(),
            Some("session restore"),
        );
        match verdict.decision {
            edda::execution::ExecutionDecision::Allow => {
                self.restore_workspace_session_verified(win, prepared, fallback, cx)
            }
            edda::execution::ExecutionDecision::Confirm => {
                self.enqueue_pending_operation(
                    req,
                    verdict,
                    (
                        "Confirm workspace session restore".to_owned(),
                        "Restoring saved session requires confirmation by policy".to_owned(),
                        fallback.display().to_string(),
                        Vec::new(),
                    ),
                    crate::app::PendingOperationKind::SessionRestore {
                        state_path: fallback.to_path_buf(),
                    },
                    cx,
                );
                true
            }
            edda::execution::ExecutionDecision::Deny => {
                self.record_audit_event(
                    edda::audit::AuditEventKind::ExecutionEvaluated,
                    (
                        Some(edda::execution::ExecutionHookKind::BeforeFileRead),
                        Some(edda::execution::ExecutionAction::FileRead),
                        Some(edda::execution::ExecutionDecision::Deny),
                    ),
                    None,
                    Some(verdict.coverage_at_eval),
                    Some(fallback.display().to_string()),
                    verdict.reasons.first().map(|r| r.reason.clone()),
                );
                false
            }
        }
    }

    pub(crate) fn execute_confirmed_session_restore(
        &mut self,
        fallback: PathBuf,
        cx: &mut gpui::Context<Self>,
    ) {
        let Some(saved) = crate::session::load_session() else {
            return;
        };
        let Some(win) = saved.effective_windows().into_iter().next() else {
            return;
        };
        let mut ids = Vec::new();
        for tab in &win.tabs {
            tab.root.collect_profiles(&mut ids);
        }
        let requested: std::collections::BTreeMap<_, _> = ids
            .into_iter()
            .filter_map(|id| {
                let profile = self.config.profiles.get(&id)?;
                (!profile.secrets.is_empty()).then(|| (id, profile.clone()))
            })
            .collect();
        if requested.is_empty() {
            let empty = crate::app::profiles::Prepared::new();
            let _ = self.restore_workspace_session_verified(win, &empty, &fallback, cx);
            self.sync_titlebar(cx);
            cx.notify();
            return;
        }
        let input = self.build_prepare_profile_secrets_input(requested, None);
        let broker = crate::app::profiles::app_credential_broker(self);
        let coordinator = Arc::clone(&self.execution_coordinator);
        cx.spawn(async move |this, cx| {
            let (input, outcome, challenge) = cx
                .background_executor()
                .spawn(async move {
                    let evaluator: Option<&dyn edda::execution::ExecutionPluginEvaluator> =
                        if coordinator.is_hook_interested(
                            edda::execution::ExecutionHookKind::BeforeSecretAccess,
                        ) {
                            Some(edda::plugin_host::global_plugin_host())
                        } else {
                            None
                        };
                    let (outcome, challenge) =
                        crate::app::profiles::prepare_profile_secrets_with_challenge(
                            &input,
                            &broker,
                            evaluator,
                            &[],
                        );
                    (input, outcome, challenge)
                })
                .await;
            let ready_bundle = match this.update(cx, |app, cx| match outcome {
                crate::app::profiles::PreparedProfileSecrets::Ready(bundle) => Some(bundle),
                crate::app::profiles::PreparedProfileSecrets::NeedsConfirmation(pending) => {
                    if let Some(ch) = challenge {
                        let target_panes = input.target_pane_id.into_iter().collect();
                        let title = format!(
                            "Confirm secret access ({})",
                            ch.launch.profile_ids.join(", ")
                        );
                        let preview = ch.ref_id.to_string();
                        app.enqueue_pending_operation(
                            ch.request,
                            ch.verdict,
                            (title, ch.reason, preview, target_panes),
                            crate::app::PendingOperationKind::SecretAccess {
                                launch: Box::new(ch.launch),
                                secret_ids: vec![ch.ref_id],
                                continuation: Box::new(
                                    crate::app::ProfileLaunchContinuation::Workspace,
                                ),
                            },
                            cx,
                        );
                    } else {
                        let _ = pending;
                        app.show_toast(
                            "Secret access requires confirmation by policy.".to_owned(),
                            cx,
                        );
                    }
                    None
                }
                crate::app::profiles::PreparedProfileSecrets::Denied { reason } => {
                    app.show_toast(reason, cx);
                    None
                }
            }) {
                Ok(Some(bundle)) => bundle,
                _ => return,
            };
            let Ok(broker_consume) = this.update(cx, |app, _| {
                crate::app::profiles::app_credential_broker(app)
            }) else {
                return;
            };
            let Ok(coord_consume) =
                this.update(cx, |app, _| Arc::clone(&app.execution_coordinator))
            else {
                return;
            };
            let mut prepared = cx
                .background_executor()
                .spawn(async move {
                    let evaluator: Option<&dyn edda::execution::ExecutionPluginEvaluator> =
                        if coord_consume.is_hook_interested(
                            edda::execution::ExecutionHookKind::BeforeSecretAccess,
                        ) {
                            Some(edda::plugin_host::global_plugin_host())
                        } else {
                            None
                        };
                    ready_bundle.consume_into_prepared(&broker_consume, evaluator, true)
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                let _ = app.restore_workspace_session_verified(win, &prepared, &fallback, cx);
                for ov in prepared.values_mut().flatten() {
                    ov.env.clear();
                }
                prepared.clear();
                app.bump_layout_version();
                app.ensure_cursor_blink_task(cx);
                app.sync_titlebar(cx);
                cx.notify();
            });
        })
        .detach();
    }

    fn restore_workspace_session_verified(
        &mut self,
        win: SavedWindow,
        prepared: &crate::app::profiles::Prepared,
        fallback: &Path,
        cx: &mut gpui::Context<Self>,
    ) -> bool {
        if let Err(reason) =
            self.check_fs_mediation(fallback, edda::fs_mediation::FsAccessKind::Read)
        {
            self.record_audit_event(
                edda::audit::AuditEventKind::ExecutionEvaluated,
                (
                    Some(edda::execution::ExecutionHookKind::BeforeFileRead),
                    Some(edda::execution::ExecutionAction::FileRead),
                    Some(edda::execution::ExecutionDecision::Deny),
                ),
                None,
                None,
                Some(fallback.display().to_string()),
                Some(reason),
            );
            return false;
        }
        let (vp_w, vp_h) = self.config.load_window_size();
        let avail_w = (vp_w - 2.0).max(200.0);
        let avail_h = (vp_h - TITLEBAR_HEIGHT - 2.0).max(100.0);

        let mut group_id_map: HashMap<u64, u64> = HashMap::new();
        for g in &win.tab_groups {
            let new_id = self.alloc_id();
            group_id_map.insert(g.id, new_id);
            let (valid_profile, missing) =
                resolve_existing_profile(g.profile.as_deref(), &self.config.profiles);
            if let Some(pid) = missing {
                eprintln!("edda: profile '{pid}' no longer exists; clearing group profile");
            }
            self.tab_groups.push(TabGroup {
                profile: valid_profile.map(str::to_owned),
                id: new_id,
                name: g.name.clone(),
                color_idx: g.color_idx,
                collapsed: g.collapsed,
                default_protected: g.default_protected,
            });
        }

        let mut tabs = Vec::new();
        let mut launches = Vec::new();
        for saved_tab in &win.tabs {
            let restored_group_id = saved_tab
                .group_id
                .and_then(|old| group_id_map.get(&old).copied());

            let mut focused_pane: Option<PaneId> = None;
            let Some(root) = self.restore_pane_node(
                &saved_tab.root,
                fallback,
                &mut focused_pane,
                (avail_w, avail_h),
                prepared,
                (restored_group_id, &mut launches),
            ) else {
                continue;
            };
            let focused = focused_pane.unwrap_or_else(|| root.first_leaf());
            let tab_id = self.alloc_id();
            let protection_override = saved_tab.protection_override;
            let protection_origin_hint = saved_tab
                .protection_origin
                .unwrap_or(edda::protection::ProtectionOrigin::None);
            tabs.push(Tab {
                keep_alive: saved_tab.keep_alive,
                id: tab_id,
                root,
                focused_pane: focused,
                zoomed: saved_tab.zoomed,
                is_working: false,
                title_activity: Default::default(),
                needs_attention: false,
                progress: None,
                custom_title: saved_tab.custom_title.clone(),
                active_process: None,
                group_id: restored_group_id,
                protection_override,
                protection_origin_hint,
            });
        }
        self.launch_planned_tabs(tabs, launches, cx, move |app, _| {
            app.active_tab = win.active_tab.min(app.tabs.len() - 1);
            app.restored_session = Some(win);
        })
    }
}
