use super::*;

impl EddaApp {
    pub(crate) fn launch_supervised_pty_interactive(
        &mut self,
        mut req: LaunchPtyRequest,
        cx: &mut Context<Self>,
        on_result: impl FnOnce(&mut Self, Result<PaneId, LaunchPtyError>, &mut Context<Self>) + 'static,
    ) {
        // Even a denial can complete a batch of previously started splits.
        let on_result = move |app: &mut Self, result, cx: &mut Context<Self>| {
            on_result(app, result, cx);
            app.activate_placed_adapters();
        };
        let spawn_interested = !req.skip_process_spawn_hook
            && self
                .execution_coordinator
                .is_hook_interested(edda::execution::ExecutionHookKind::BeforeProcessSpawn);
        let adapter_id_interested = match &req.target {
            edda::sandbox::LaunchTarget::AgentAdapter { adapter_id }
                if self.execution_coordinator.is_hook_interested(
                    edda::execution::ExecutionHookKind::BeforeAdapterActivation,
                ) =>
            {
                Some(crate::plugins::canonical_adapter_id(adapter_id).to_owned())
            }
            _ => None,
        };
        if !spawn_interested && adapter_id_interested.is_none() {
            let res = self.launch_supervised_pty(req);
            on_result(self, res, cx);
            return;
        }
        let pane_id = req.pane_id.unwrap_or_else(|| PaneId(self.alloc_id()));
        req.pane_id = Some(pane_id);
        let (spawn_program, spawn_preview) = match &req.command {
            Some((prog, args)) if !args.is_empty() => {
                (prog.clone(), format!("{prog} {}", args.join(" ")))
            }
            Some((prog, _)) => (prog.clone(), prog.clone()),
            None => {
                let prog = req
                    .shell_override
                    .clone()
                    .unwrap_or_else(|| "shell".to_owned());
                (prog.clone(), prog)
            }
        };
        let coord = Arc::clone(&self.execution_coordinator);
        let spawn_eval = (!req.skip_process_spawn_hook)
            .then(|| self.launch_evaluation(&req, pane_id, &spawn_preview, None));
        let adapter_eval = adapter_id_interested.map(|id| {
            let (request, policies, rules) = self.launch_evaluation(&req, pane_id, &id, Some(&id));
            (id, request, policies, rules)
        });
        let revision = self.resolved_config_policy_hash();
        cx.spawn(async move |this, cx| {
            let (spawn_out, adapter_out) = cx
                .background_executor()
                .spawn(async move {
                    let host = edda::plugin_host::global_plugin_host();
                    let s_out = spawn_eval.map(|(exec_req, policies, rules)| {
                        let verdict = coord.evaluate(&exec_req, &policies, &rules, Some(host));
                        (exec_req, verdict)
                    });
                    if s_out.as_ref().is_some_and(|(_, v)| {
                        v.decision != edda::execution::ExecutionDecision::Allow
                    }) {
                        return (s_out, None);
                    }
                    let a_out = adapter_eval.map(|(aid, exec_req, policies, rules)| {
                        let verdict = coord.evaluate(&exec_req, &policies, &rules, Some(host));
                        (aid, exec_req, verdict)
                    });
                    (s_out, a_out)
                })
                .await;
            let _ = this.update(cx, move |app, cx| {
                if app.resolved_config_policy_hash() != revision {
                    on_result(
                        app,
                        Err(LaunchPtyError::Failed(
                            "Launch policies changed during evaluation".into(),
                        )),
                        cx,
                    );
                    return;
                }
                if let Some((exec_req, verdict)) = spawn_out {
                    match verdict.decision {
                        edda::execution::ExecutionDecision::Allow => {
                            req.skip_process_spawn_hook = true;
                        }
                        edda::execution::ExecutionDecision::Confirm => {
                            app.record_audit_event(
                                edda::audit::AuditEventKind::ExecutionEvaluated,
                                (
                                    Some(edda::execution::ExecutionHookKind::BeforeProcessSpawn),
                                    Some(edda::execution::ExecutionAction::ProcessSpawn),
                                    Some(edda::execution::ExecutionDecision::Confirm),
                                ),
                                Some(pane_id),
                                Some(verdict.coverage_at_eval),
                                Some(spawn_preview),
                                verdict.reasons.first().map(|r| r.reason.clone()),
                            );
                            on_result(
                                app,
                                Err(LaunchPtyError::NeedsConfirmation {
                                    request: Box::new(exec_req),
                                    verdict: Box::new(verdict),
                                    program: spawn_program,
                                }),
                                cx,
                            );
                            return;
                        }
                        edda::execution::ExecutionDecision::Deny => {
                            let reason = verdict
                                .reasons
                                .first()
                                .map(|r| r.reason.clone())
                                .unwrap_or_else(|| {
                                    format!("Process spawn '{spawn_program}' blocked by policy")
                                });
                            app.record_audit_event(
                                edda::audit::AuditEventKind::ExecutionEvaluated,
                                (
                                    Some(edda::execution::ExecutionHookKind::BeforeProcessSpawn),
                                    Some(edda::execution::ExecutionAction::ProcessSpawn),
                                    Some(edda::execution::ExecutionDecision::Deny),
                                ),
                                Some(pane_id),
                                Some(verdict.coverage_at_eval),
                                Some(spawn_preview),
                                Some(reason.clone()),
                            );
                            on_result(app, Err(LaunchPtyError::Failed(reason)), cx);
                            return;
                        }
                    }
                }
                let adapter_approved = adapter_out.is_some();
                if let Some((aid, adapter_req, adapter_verdict)) = adapter_out {
                    match adapter_verdict.decision {
                        edda::execution::ExecutionDecision::Allow => {}
                        edda::execution::ExecutionDecision::Confirm => {
                            app.record_audit_event(
                                edda::audit::AuditEventKind::ExecutionEvaluated,
                                (
                                    Some(
                                        edda::execution::ExecutionHookKind::BeforeAdapterActivation,
                                    ),
                                    Some(edda::execution::ExecutionAction::AdapterActivation),
                                    Some(edda::execution::ExecutionDecision::Confirm),
                                ),
                                Some(pane_id),
                                Some(adapter_verdict.coverage_at_eval),
                                Some(aid.clone()),
                                adapter_verdict.reasons.first().map(|r| r.reason.clone()),
                            );
                            on_result(
                                app,
                                Err(LaunchPtyError::NeedsConfirmation {
                                    request: Box::new(adapter_req),
                                    verdict: Box::new(adapter_verdict),
                                    program: format!("adapter:{aid}"),
                                }),
                                cx,
                            );
                            return;
                        }
                        edda::execution::ExecutionDecision::Deny => {
                            let reason = adapter_verdict
                                .reasons
                                .first()
                                .map(|r| r.reason.clone())
                                .unwrap_or_else(|| {
                                    format!("Adapter '{aid}' activation blocked by policy")
                                });
                            app.record_audit_event(
                                edda::audit::AuditEventKind::ExecutionEvaluated,
                                (
                                    Some(
                                        edda::execution::ExecutionHookKind::BeforeAdapterActivation,
                                    ),
                                    Some(edda::execution::ExecutionAction::AdapterActivation),
                                    Some(edda::execution::ExecutionDecision::Deny),
                                ),
                                Some(pane_id),
                                Some(adapter_verdict.coverage_at_eval),
                                Some(aid),
                                Some(reason.clone()),
                            );
                            on_result(app, Err(LaunchPtyError::Failed(reason)), cx);
                            return;
                        }
                    }
                }
                let res = app.launch_checked_pty(req, adapter_approved);
                on_result(app, res, cx);
            });
        })
        .detach();
    }

    pub(crate) fn enqueue_spawn_confirmation(
        &mut self,
        request: edda::execution::ExecutionRequest,
        verdict: edda::execution::ExecutionEvaluationVerdict,
        program: String,
        spawn: edda::security_runtime::PendingSpawnRequest,
        placement: SpawnPlacement,
        cx: &mut Context<Self>,
    ) {
        let panes = crate::app::pane_session_owner(&request.session_id)
            .map(|(_, pid)| pid)
            .into_iter()
            .collect();
        self.enqueue_pending_operation(
            request,
            verdict,
            (
                format!("Confirm process launch ({program})"),
                format!("Launching '{program}' requires confirmation by policy"),
                program,
                panes,
            ),
            PendingOperationKind::ProcessSpawn {
                spawn: Box::new(spawn),
                placement,
            },
            cx,
        );
    }

    pub(crate) fn execute_confirmed_spawn(
        &mut self,
        spawn: edda::security_runtime::PendingSpawnRequest,
        placement: SpawnPlacement,
        token: edda::execution::HumanAuthorizationToken,
        cx: &mut Context<Self>,
    ) {
        if let Some(ref prof_id) = spawn.profile
            && let Some(prof) = self.config.profiles.get(prof_id)
            && !prof.secrets.is_empty()
        {
            let mut requested = std::collections::BTreeMap::new();
            requested.insert(prof_id.clone(), prof.clone());
            let target_pane = match placement {
                SpawnPlacement::SshReconnect { pane_id } => Some(pane_id),
                SpawnPlacement::Plugin { pane_id } => pane_id,
                _ => None,
            };
            let input = self.build_prepare_profile_secrets_input(requested, None);
            let _ = target_pane;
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
                            let continuation = if let Some(gid) = ch.launch.group_id
                                && let Some(pid) = ch.launch.profile_ids.first()
                            {
                                crate::app::ProfileLaunchContinuation::NewTabInGroup {
                                    profile_id: pid.clone(),
                                    group_id: gid,
                                }
                            } else if let Some(pid) = ch.launch.profile_ids.first() {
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
                            app.enqueue_pending_operation(
                                ch.request,
                                ch.verdict,
                                (title, ch.reason, preview, target_panes),
                                PendingOperationKind::SecretAccess {
                                    launch: Box::new(ch.launch),
                                    secret_ids: vec![ch.ref_id],
                                    continuation: Box::new(continuation),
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
                    app.finish_execute_confirmed_spawn(spawn, placement, &prepared, token, cx);
                    for ov in prepared.values_mut().flatten() {
                        ov.env.clear();
                    }
                    prepared.clear();
                });
            })
            .detach();
            return;
        }
        self.finish_execute_confirmed_spawn(
            spawn,
            placement,
            &crate::app::profiles::Prepared::new(),
            token,
            cx,
        );
    }

    pub(super) fn finish_execute_confirmed_spawn(
        &mut self,
        spawn: edda::security_runtime::PendingSpawnRequest,
        placement: SpawnPlacement,
        prepared: &crate::app::profiles::Prepared,
        token: edda::execution::HumanAuthorizationToken,
        cx: &mut Context<Self>,
    ) {
        let Some((owner, pid)) = crate::app::pane_session_owner(&token.session_id) else {
            return;
        };
        if owner != self.window_id
            || !token.is_consumed()
            || token.is_revoked()
            || std::time::Instant::now() >= token.expires_at
            || token.policy_hash != self.resolved_config_policy_hash()
        {
            self.show_toast("Launch authorization expired".into(), cx);
            return;
        }
        let allow_daemon = !matches!(placement, SpawnPlacement::Plugin { .. });
        let shell_integration = !matches!(placement, SpawnPlacement::SshReconnect { .. })
            && self.config.terminal.shell_integration;
        let cmd_ref = spawn
            .command
            .as_ref()
            .map(|(prog, args)| (prog.as_str(), args.as_slice()));
        let mut req = match self.build_configured_launch_request(
            &spawn.cwd,
            spawn.wsl_cwd.clone(),
            cmd_ref,
            spawn.profile.as_deref().map(|id| (id, prepared)),
            spawn.use_profile_dir,
        ) {
            Ok(req) => req,
            Err(err) => {
                self.show_toast(err.into_message(), cx);
                return;
            }
        };
        req.pane_id = Some(pid);
        req.allow_daemon = allow_daemon;
        req.shell_integration = shell_integration;
        req.group_name = spawn
            .group_id
            .and_then(|gid| self.tab_group(gid))
            .map(|g| g.name.clone());
        // The profile or adapter consent may have changed during confirmation.
        // Never reuse a previous adapter approval for a newly resolved shell.
        if req.target != spawn.target
            && (req.target.allows_adapter_bridge_env() || spawn.target.allows_adapter_bridge_env())
        {
            self.show_toast(
                "Adapter launch changed. Please open the profile again.".to_owned(),
                cx,
            );
            return;
        }
        req.target = spawn.target.clone();
        req.skip_process_spawn_hook = true;
        if token.action == edda::execution::ExecutionAction::AdapterActivation {
            match self.launch_checked_pty(req, true) {
                Ok(pane) => {
                    self.place_confirmed_pane(pane, spawn, placement, cx);
                    self.activate_placed_adapters();
                }
                Err(err) => self.show_toast(err.into_message(), cx),
            }
        } else {
            // A spawn approval cannot also approve a separate activation hook.
            self.launch_supervised_pty_interactive(req, cx, move |app, result, cx| match result {
                Ok(pane) => app.place_confirmed_pane(pane, spawn, placement, cx),
                Err(LaunchPtyError::NeedsConfirmation {
                    request,
                    verdict,
                    program,
                }) => app
                    .enqueue_spawn_confirmation(*request, *verdict, program, spawn, placement, cx),
                Err(LaunchPtyError::Failed(error)) => app.show_toast(error, cx),
            });
        }
    }
}
