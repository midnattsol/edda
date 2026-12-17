use super::*;

impl EddaApp {
    pub(super) fn handle_profile_secret_confirmation(
        &mut self,
        input: &PrepareProfileSecretsInput,
        pending: PendingSecretLaunchRequest,
        challenge: Option<PendingSecretConfirmChallenge>,
        cx: &mut Context<Self>,
    ) {
        if let Some(ch) = challenge {
            self.record_audit_event(
                edda::audit::AuditEventKind::ExecutionEvaluated,
                (
                    Some(ch.request.hook),
                    Some(ch.request.action),
                    Some(ch.verdict.decision),
                ),
                input.target_pane_id,
                Some(ch.verdict.coverage_at_eval),
                Some(format!(
                    "profiles={};ref={}",
                    ch.launch.profile_ids.join(","),
                    ch.ref_id
                )),
                Some(ch.reason.clone()),
            );
            let continuation = if let Some(gid) = ch.launch.group_id
                && let Some(pid) = ch.launch.profile_ids.first()
                && ch.launch.profile_ids.len() == 1
            {
                crate::app::ProfileLaunchContinuation::NewTabInGroup {
                    profile_id: pid.clone(),
                    group_id: gid,
                }
            } else if let Some(pid) = ch.launch.profile_ids.first()
                && ch.launch.profile_ids.len() == 1
            {
                crate::app::ProfileLaunchContinuation::NewTab {
                    profile_id: pid.clone(),
                }
            } else {
                crate::app::ProfileLaunchContinuation::Workspace
            };
            let target_panes = input.target_pane_id.into_iter().collect();
            let title = format!(
                "Confirm secret access ({})",
                ch.launch.profile_ids.join(", ")
            );
            let preview = ch.ref_id.to_string();
            let secret_id = ch.ref_id;
            let launch = ch.launch;
            self.enqueue_pending_operation(
                ch.request,
                ch.verdict,
                (title, ch.reason, preview, target_panes),
                crate::app::PendingOperationKind::SecretAccess {
                    launch: Box::new(launch),
                    secret_ids: vec![secret_id],
                    continuation: Box::new(continuation),
                },
                cx,
            );
        } else {
            self.record_audit_event(
                edda::audit::AuditEventKind::ExecutionEvaluated,
                (
                    Some(ExecutionHookKind::BeforeSecretAccess),
                    Some(ExecutionAction::SecretAccess),
                    Some(ExecutionDecision::Confirm),
                ),
                input.target_pane_id,
                Some(input.observed_coverage),
                Some(format!("profiles={}", pending.profile_ids.join(","))),
                Some("Secret access requires confirmation by policy".to_owned()),
            );
            self.show_toast(
                match self.language() {
                    Language::Es => "El acceso a secretos requiere confirmación de política.",
                    Language::En => "Secret access requires confirmation by policy.",
                }
                .to_owned(),
                cx,
            );
        }
    }

    pub(crate) fn execute_confirmed_secret_access(
        &mut self,
        launch: PendingSecretLaunchRequest,
        secret_ids: Vec<SecretRefId>,
        continuation: crate::app::ProfileLaunchContinuation,
        token: HumanAuthorizationToken,
        cx: &mut Context<Self>,
    ) {
        let Some(secret_id) = secret_ids.into_iter().next() else {
            token.revoke();
            return;
        };
        let batch_key = SecretBatchKey::from_launch(&launch);
        let auth_tokens = take_and_merge_batch_tokens(&batch_key, (secret_id, token));
        let requested: BTreeMap<_, _> = launch
            .profile_ids
            .iter()
            .filter_map(|id| {
                let profile = self.config.profiles.get(id)?;
                (!profile.secrets.is_empty()).then(|| (id.clone(), profile.clone()))
            })
            .collect();
        if requested.is_empty() {
            revoke_token_slice(&auth_tokens);
            return;
        }
        let target_pane = launch.target_pane_id.map(PaneId);
        let input = self.build_prepare_profile_secrets_input_for(
            requested,
            None,
            target_pane,
            Some(launch.session_id.clone()),
            launch.base_cwd.clone(),
            launch.group_id,
        );
        let start_pane_protected =
            target_pane.is_some_and(|pid| self.pane_protection(pid).protected);
        let start_runtime_policy_epoch = global_security_runtime().map(|rt| rt.policy_epoch());
        let broker = app_credential_broker(self);
        let coordinator = Arc::clone(&self.execution_coordinator);
        let coordinator_bg = Arc::clone(&coordinator);
        let shell_config = self.config.terminal.shell.clone();

        cx.spawn(async move |this, cx| {
            let (input, outcome, challenge, auth_tokens) = cx
                .background_executor()
                .spawn(async move {
                    let evaluator: Option<&dyn ExecutionPluginEvaluator> = if coordinator_bg
                        .is_hook_interested(ExecutionHookKind::BeforeSecretAccess)
                    {
                        Some(edda::plugin_host::global_plugin_host())
                    } else {
                        None
                    };
                    let (outcome, challenge) = prepare_profile_secrets_with_challenge(
                        &input,
                        &broker,
                        evaluator,
                        &auth_tokens,
                    );
                    (input, outcome, challenge, auth_tokens)
                })
                .await;

            let ready_bundle = match this.update(cx, |app, cx| {
                if app.check_secret_launch_drift(
                    &input,
                    shell_config.as_deref(),
                    start_pane_protected,
                    start_runtime_policy_epoch,
                ) {
                    revoke_token_slice(&auth_tokens);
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
                    PreparedProfileSecrets::NeedsConfirmation(next_pending) => {
                        stash_batch_tokens(batch_key, auth_tokens);
                        app.handle_profile_secret_confirmation(&input, next_pending, challenge, cx);
                        None
                    }
                    PreparedProfileSecrets::Denied { reason } => {
                        revoke_token_slice(&auth_tokens);
                        app.show_toast(reason, cx);
                        None
                    }
                }
            }) {
                Ok(Some(bundle)) => bundle,
                _ => return,
            };

            let lease_count = ready_bundle.total_leases();
            let broker_for_consume = match this.update(cx, |app, _| app_credential_broker(app)) {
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

            let _ = this.update(cx, |app, cx| {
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
                match continuation {
                    crate::app::ProfileLaunchContinuation::NewTab { profile_id } => {
                        if app.spawn_profile_tab(
                            &prepared,
                            &profile_id,
                            &launch.base_cwd,
                            launch.group_id,
                            cx,
                        ) {
                            app.close_overlays(cx);
                            app.sync_titlebar(cx);
                            cx.notify();
                        }
                    }
                    crate::app::ProfileLaunchContinuation::NewTabInGroup {
                        profile_id,
                        group_id,
                    } => {
                        if app.tab_group(group_id).and_then(|g| g.profile.as_ref())
                            == Some(&profile_id)
                            && app.spawn_profile_tab(
                                &prepared,
                                &profile_id,
                                &launch.base_cwd,
                                Some(group_id),
                                cx,
                            )
                        {
                            app.sync_titlebar(cx);
                            cx.notify();
                        }
                    }
                    crate::app::ProfileLaunchContinuation::Workspace => {
                        for profile_id in &launch.profile_ids {
                            let _ = app.spawn_profile_tab(
                                &prepared,
                                profile_id,
                                &launch.base_cwd,
                                launch.group_id,
                                cx,
                            );
                        }
                        app.close_overlays(cx);
                        app.sync_titlebar(cx);
                        cx.notify();
                    }
                }
                scrub_prepared(&mut prepared);
                if lease_count > 0 {
                    app.emit_after_action(
                        ExecutionAction::SecretAccess,
                        target_pane,
                        &format!("profile_secrets_consumed:{lease_count}"),
                    );
                }
            });
        })
        .detach();
    }
}
