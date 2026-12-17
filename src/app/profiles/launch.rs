use super::*;

impl EddaApp {
    pub(crate) fn prepare_profiles_with_tokens(
        &mut self,
        ids: impl IntoIterator<Item = String>,
        auth_tokens: Vec<(SecretRefId, HumanAuthorizationToken)>,
        window: &Window,
        cx: &mut Context<Self>,
        action: impl FnOnce(&mut Self, &Window, &mut Context<Self>, &Prepared) + 'static,
    ) {
        let requested: BTreeMap<_, _> = ids
            .into_iter()
            .filter_map(|id| {
                let profile = self.config.profiles.get(&id)?;
                (!profile.secrets.is_empty()).then(|| (id, profile.clone()))
            })
            .collect();
        if requested.is_empty() {
            action(self, window, cx, &Prepared::new());
            return;
        }

        let input = self.build_prepare_profile_secrets_input(requested, None);
        if auth_tokens.is_empty() {
            clear_batch_tokens(&SecretBatchKey::from_input(&input));
        }
        let start_pane_protected = input
            .target_pane_id
            .is_some_and(|pid| self.pane_protection(pid).protected);
        let start_runtime_policy_epoch = global_security_runtime().map(|rt| rt.policy_epoch());
        let broker = app_credential_broker(self);
        let coordinator = Arc::clone(&self.execution_coordinator);
        let coordinator_bg = Arc::clone(&coordinator);
        let shell_config = self.config.terminal.shell.clone();

        cx.spawn_in(window, async move |this, cx| {
            let (input, outcome, challenge) = cx
                .background_executor()
                .spawn(async move {
                    let evaluator: Option<&dyn ExecutionPluginEvaluator> = if coordinator_bg
                        .is_hook_interested(ExecutionHookKind::BeforeSecretAccess)
                    {
                        Some(edda::plugin_host::global_plugin_host())
                    } else {
                        None
                    };
                    let (outcome, challenge) = if auth_tokens.is_empty() {
                        prepare_profile_secrets_with_challenge(&input, &broker, evaluator, &[])
                    } else {
                        (
                            prepare_profile_secrets(&input, &broker, evaluator, &auth_tokens),
                            None,
                        )
                    };
                    (input, outcome, challenge)
                })
                .await;

            let ready_bundle = match this.update_in(cx, |app, _window, cx| {
                if app.check_secret_launch_drift(
                    &input,
                    shell_config.as_deref(),
                    start_pane_protected,
                    start_runtime_policy_epoch,
                ) {
                    drop(outcome);
                    app.show_toast(
                        match app.language() {
                            Language::Es => {
                                "La política, perfil o protección ha cambiado. Vuelve a intentarlo."
                            }
                            Language::En => {
                                "Profile, policy, or protection changed. Please try again."
                            }
                        }
                        .to_owned(),
                        cx,
                    );
                    return None;
                }
                match outcome {
                    PreparedProfileSecrets::Ready(bundle) => Some(bundle),
                    PreparedProfileSecrets::NeedsConfirmation(pending) => {
                        app.handle_profile_secret_confirmation(&input, pending, challenge, cx);
                        None
                    }
                    PreparedProfileSecrets::Denied { reason } => {
                        app.show_toast(reason, cx);
                        None
                    }
                }
            }) {
                Ok(Some(bundle)) => bundle,
                _ => return,
            };

            let lease_count = ready_bundle.total_leases();
            let broker_for_consume =
                match this.update_in(cx, |app, _, _| app_credential_broker(app)) {
                    Ok(b) => b,
                    Err(_) => return,
                };
            let mut prepared =
                if coordinator.is_hook_interested(ExecutionHookKind::BeforeSecretAccess) {
                    cx.background_executor()
                        .spawn(async move {
                            let evaluator: Option<&dyn ExecutionPluginEvaluator> =
                                Some(edda::plugin_host::global_plugin_host());
                            ready_bundle.consume_into_prepared(&broker_for_consume, evaluator, true)
                        })
                        .await
                } else {
                    ready_bundle.consume_into_prepared(&broker_for_consume, None, true)
                };

            let _ = this.update_in(cx, |app, window, cx| {
                if app.check_secret_launch_drift(
                    &input,
                    shell_config.as_deref(),
                    start_pane_protected,
                    start_runtime_policy_epoch,
                ) {
                    scrub_prepared(&mut prepared);
                    app.show_toast(
                        match app.language() {
                            Language::Es => {
                                "La política, perfil o protección ha cambiado. Vuelve a intentarlo."
                            }
                            Language::En => {
                                "Profile, policy, or protection changed. Please try again."
                            }
                        }
                        .to_owned(),
                        cx,
                    );
                    return;
                }
                action(app, window, cx, &prepared);
                scrub_prepared(&mut prepared);
                if lease_count > 0 {
                    app.emit_after_action(
                        ExecutionAction::SecretAccess,
                        input.target_pane_id,
                        &format!("profile_secrets_consumed:{lease_count}"),
                    );
                }
            });
        })
        .detach();
    }

    pub(in crate::app) fn spawn_profile_tab(
        &mut self,
        prepared: &Prepared,
        id: &str,
        base: &Path,
        group: Option<TabGroupId>,
        cx: &mut Context<Self>,
    ) -> bool {
        let wsl_cwd = self.active_wsl_cwd();
        let mut req = match self.build_configured_launch_request(
            base,
            wsl_cwd.clone(),
            None,
            Some((id, prepared)),
            true,
        ) {
            Ok(req) => req,
            Err(e) => {
                self.show_toast(e.into_message(), cx);
                return false;
            }
        };
        let group = group.or_else(|| self.profile_group(id));
        req.group_name = group
            .and_then(|gid| self.tab_group(gid))
            .map(|g| g.name.clone());
        let target = req.target.clone();
        let base = base.to_owned();
        let id = id.to_owned();
        self.launch_supervised_pty_interactive(req, cx, move |app, result, cx| match result {
            Ok(pane) => {
                app.push_pane_tab(pane);
                if app.is_migrated_protected_profile(&id) {
                    app.set_tab_protection_override(
                        app.active_tab,
                        edda::protection::ProtectionOverride::Protected,
                        edda::protection::ProtectionOrigin::MigratedProfile,
                        cx,
                    );
                }
                if let Some(gid) = group {
                    app.assign_tab_to_group(app.active_tab, Some(gid), cx);
                }
                app.bump_layout_version();
                app.sync_bridge_snapshot();
                app.sync_titlebar(cx);
                app.ensure_cursor_blink_task(cx);
                cx.notify();
            }
            Err(crate::app::panes::LaunchPtyError::NeedsConfirmation {
                request,
                verdict,
                program,
            }) => {
                let placement = group.map_or(
                    crate::app::SpawnPlacement::NewTab,
                    crate::app::SpawnPlacement::TabInGroup,
                );
                app.enqueue_spawn_confirmation(
                    *request,
                    *verdict,
                    program,
                    edda::security_runtime::PendingSpawnRequest {
                        cwd: base,
                        wsl_cwd,
                        command: None,
                        profile: Some(id),
                        group_id: group,
                        use_profile_dir: true,
                        target,
                        title: None,
                    },
                    placement,
                    cx,
                );
            }
            Err(crate::app::panes::LaunchPtyError::Failed(error)) => {
                app.prune_empty_tab_groups();
                app.show_toast(error, cx);
            }
        });
        true
    }

    pub fn open_profile(&mut self, id: &str, window: &Window, cx: &mut Context<Self>) {
        if self.settings_overlay.is_some() {
            return;
        }
        let dir = crate::platform::home_dir().unwrap_or_else(|| self.active_cwd());
        let id = id.to_owned();
        self.prepare_profiles(
            Some(id.clone()),
            window,
            cx,
            move |app, window, cx, prepared| {
                if app.spawn_profile_tab(prepared, &id, &dir, None, cx) {
                    app.close_overlays(cx);
                    app.commit_layout_change(window, cx);
                }
            },
        );
    }

    pub fn open_profile_picker(&mut self, cx: &mut Context<Self>) {
        self.close_overlays(cx);
        self.palette = Some(crate::ui::palette::PaletteState::profiles(
            &self.config,
            self.language(),
        ));
        cx.notify();
    }

    pub fn manage_profiles(&mut self, cx: &mut Context<Self>) {
        if self.settings_overlay.is_none() {
            self.toggle_settings(cx)
        }
        if let Some(s) = self.settings_overlay.as_mut() {
            s.active_tab = crate::ui::settings::SettingsTab::Profiles;
        }
        self.sync_titlebar(cx);
        cx.notify();
    }

    pub fn profile_label(&self, id: &str) -> String {
        let Some(p) = self.config.profiles.get(id) else {
            return if self.language() == Language::Es {
                format!("⚠ {id} (eliminado)")
            } else {
                format!("⚠ {id} (removed)")
            };
        };
        let name = p.label(id);
        name.to_owned()
    }

    pub(in crate::app) fn profile_warning(&self) -> String {
        if self.language() == Language::Es {
            "Hay varios perfiles. Repite la acción para confirmar la difusión entre perfiles."
        } else {
            "Multiple profiles. Repeat to confirm cross-profile broadcast."
        }
        .into()
    }
}
