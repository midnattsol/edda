use super::*;

impl EddaApp {
    pub(in crate::app) fn dispatch_control_request(
        &mut self,
        pending: PendingControlRequest,
        cx: &mut Context<Self>,
    ) {
        let meta = ControlMetaContext::from_pending(&pending);
        let PendingControlRequest {
            request: req,
            peer_pid,
            peer_identity,
            origin,
            reply,
            ..
        } = pending;

        if let Some(pid) = peer_pid
            && let Some(ident) = peer_identity.as_ref()
            && ident.process_start_time.is_some()
        {
            let observed = edda::process_supervision::ProcessSupervisor::read_fingerprint(pid);
            if !ident.verify_process_fingerprint(observed).is_verified() {
                let _ = reply.send(ControlResponse::err(
                    "peer process identity verification failed (PID reused or exited)",
                ));
                return;
            }
        }

        if let Some(fp) = peer_identity.as_ref().and_then(|i| i.process_fingerprint())
            && !self.control_peers.iter().any(|(peer, _)| *peer == fp)
        {
            let name = peer_identity
                .as_ref()
                .and_then(|i| i.executable_path.clone())
                .unwrap_or_else(|| "PID".into());
            self.control_peers.retain(|(old, _)| old.pid != fp.pid);
            self.control_peers.insert(0, (fp, name));
            self.control_peers.truncate(32);
        }

        let mut resolved_identity = peer_identity.unwrap_or_else(|| {
            edda::identity::ExecutionIdentity::declared(
                format!("ctl:pid:{}", peer_pid.unwrap_or(0)),
                if origin == edda::execution::ExecutionOrigin::McpStdio {
                    edda::identity::ExecutionActorKind::McpClient
                } else {
                    edda::identity::ExecutionActorKind::ControlClient
                },
            )
        });
        if resolved_identity.adapter_id.is_none() {
            resolved_identity.adapter_id = meta.adapter_id.clone();
        }

        // Fast pass-through for discovery/status/wait polling when no evaluation hooks apply.
        // `Read` requires policy/access checks; `Whoami` runs `ProcessTreeSnapshot::capture_containing` off the GPUI thread.
        if req.is_read_only()
            && !matches!(req, ControlRequest::Read { .. } | ControlRequest::Whoami)
        {
            let targets = self.resolve_control_targets(&req, &meta);
            let exec_ctx = ControlExecCtx {
                peer_pid,
                identity: &resolved_identity,
                origin,
                meta: &meta,
                targets: &targets,
            };
            let resp = self.handle_control_request(req, &exec_ctx, cx);
            let _ = reply.send(resp);
            return;
        }

        if matches!(req, ControlRequest::Whoami) {
            if let Some(pid) = peer_pid {
                cx.spawn(async move |this, cx| {
                    let tree = cx
                        .background_executor()
                        .spawn(async move {
                            crate::platform::ProcessTreeSnapshot::capture_containing(pid)
                        })
                        .await;
                    let resp = this
                        .update(cx, |app, _| app.build_whoami_response(Some(pid), &tree))
                        .unwrap_or_else(|_| ControlResponse::err("edda window closed"));
                    let _ = reply.send(resp);
                })
                .detach();
            } else {
                let empty = crate::platform::ProcessTreeSnapshot::empty();
                let _ = reply.send(self.build_whoami_response(None, &empty));
            }
            return;
        }

        // Pre-validate ownership, privacy, and control enablement before running any policy hooks.
        let targets = self.resolve_control_targets(&req, &meta);
        if let Err(early_resp) = self.preflight_control_access(&req, peer_pid, &targets) {
            let _ = reply.send(early_resp);
            return;
        }

        let evaluate_tool_call =
            origin == edda::execution::ExecutionOrigin::McpStdio || meta.tool_name.is_some();

        let base_exec_ctx = ControlExecCtx {
            peer_pid,
            identity: &resolved_identity,
            origin,
            meta: &meta,
            targets: &targets,
        };

        let tool_call_req = evaluate_tool_call.then(|| {
            self.build_control_execution_request(
                &req,
                &base_exec_ctx,
                edda::execution::ExecutionHookKind::BeforeToolCall,
                edda::execution::ExecutionAction::ToolCall,
                None,
                None,
            )
        });
        let tool_policies = if tool_call_req.is_some() {
            self.effective_control_minimum_coverage_policies(&targets)
        } else {
            Vec::new()
        };
        let tool_rules = if tool_call_req.is_some() {
            self.collect_control_scoped_policy_rules(
                edda::execution::ExecutionHookKind::BeforeToolCall,
                &targets,
            )
        } else {
            Vec::new()
        };

        let adapter_req = (origin == edda::execution::ExecutionOrigin::McpStdio
            && matches!(req, ControlRequest::Send { .. }))
        .then(|| {
            let adapter_label = meta
                .adapter_id
                .clone()
                .unwrap_or_else(|| resolved_identity.actor_id.to_string());
            let mut adapter_ident = edda::identity::ExecutionIdentity::declared(
                format!("adapter:{adapter_label}"),
                edda::identity::ExecutionActorKind::AgentAdapter,
            );
            adapter_ident.adapter_id = Some(adapter_label);
            self.build_control_execution_request(
                &req,
                &base_exec_ctx,
                edda::execution::ExecutionHookKind::BeforeAdapterActivation,
                edda::execution::ExecutionAction::AdapterActivation,
                Some(adapter_ident),
                Some(edda::execution::ExecutionOrigin::AgentHook),
            )
        });
        let adapter_policies = if adapter_req.is_some() {
            self.effective_control_minimum_coverage_policies(&targets)
        } else {
            Vec::new()
        };
        let adapter_rules = if adapter_req.is_some() {
            self.collect_control_scoped_policy_rules(
                edda::execution::ExecutionHookKind::BeforeAdapterActivation,
                &targets,
            )
        } else {
            Vec::new()
        };

        let (op_exec_req, legacy_policy_req, is_propose) = match &req {
            ControlRequest::Send { pane_id, text } => {
                let target = PaneId(*pane_id);
                let exec_req = self.build_control_execution_request(
                    &req,
                    &base_exec_ctx,
                    edda::execution::ExecutionHookKind::BeforeExternalWrite,
                    edda::execution::ExecutionAction::ExternalWrite,
                    None,
                    None,
                );
                let legacy_req = edda::policy::PolicyEvaluationRequest {
                    hook: edda::policy::PolicyHookKind::BeforeExternalWrite,
                    source: if origin == edda::execution::ExecutionOrigin::McpStdio {
                        edda::policy::WriteSource::Mcp
                    } else {
                        edda::policy::WriteSource::ControlApi
                    },
                    target_digest: self.current_target_digest(&[target]),
                    targets: self.build_protection_targets(&[target]),
                    payload_hash: edda::policy::PolicyEvaluationRequest::hash_payload(
                        text.as_bytes(),
                    ),
                    payload_bytes: text.len(),
                    paste_scan: Some(edda::policy::scan_and_format_paste_preview(text)),
                    has_running_process: false,
                    explicit_broadcast_opt_in: false,
                    has_protected_grant: self.pane_allows_protected_write(target),
                    protection_change: None,
                    command_preview: None,
                    shell_capable_preexec: false,
                    plugin_id_actor: meta.adapter_id.clone(),
                };
                (Some(exec_req), Some(legacy_req), false)
            }
            ControlRequest::ProposeSend { pane_id, text, .. } => {
                let target = PaneId(*pane_id);
                let exec_req = self.build_control_execution_request(
                    &req,
                    &base_exec_ctx,
                    edda::execution::ExecutionHookKind::BeforeAgentAction,
                    edda::execution::ExecutionAction::AgentAction,
                    None,
                    None,
                );
                let legacy_req = edda::policy::PolicyEvaluationRequest {
                    hook: edda::policy::PolicyHookKind::BeforeAgentWrite,
                    source: edda::policy::WriteSource::AgentProposal,
                    target_digest: self.current_target_digest(&[target]),
                    targets: self.build_protection_targets(&[target]),
                    payload_hash: edda::policy::PolicyEvaluationRequest::hash_payload(
                        text.as_bytes(),
                    ),
                    payload_bytes: text.len(),
                    paste_scan: Some(edda::policy::scan_and_format_paste_preview(text)),
                    has_running_process: false,
                    explicit_broadcast_opt_in: false,
                    has_protected_grant: false,
                    protection_change: None,
                    command_preview: None,
                    shell_capable_preexec: false,
                    plugin_id_actor: meta.adapter_id.clone(),
                };
                (Some(exec_req), Some(legacy_req), true)
            }
            ControlRequest::SpawnTab { group, cmd, .. } => {
                let group_name = group.as_deref().map(str::trim).filter(|s| !s.is_empty());
                let target_group_protected = targets.any_protected
                    || group_name.is_some_and(|name| {
                        self.tab_groups
                            .iter()
                            .find(|g| g.name == name)
                            .is_some_and(|g| g.default_protected)
                            || self
                                .config
                                .groups
                                .get(name)
                                .and_then(|g| g.default_protected)
                                .unwrap_or(false)
                    });
                let prot_origin = if target_group_protected {
                    edda::protection::ProtectionOrigin::GroupDefault
                } else {
                    edda::protection::ProtectionOrigin::None
                };
                let cmd_trimmed = cmd.as_deref().map(str::trim).filter(|s| !s.is_empty());
                let exec_req = self.build_control_execution_request(
                    &req,
                    &base_exec_ctx,
                    edda::execution::ExecutionHookKind::BeforeProcessSpawn,
                    edda::execution::ExecutionAction::ProcessSpawn,
                    None,
                    None,
                );
                let legacy_req = cmd_trimmed.map(|cmd_str| {
                    build_spawn_cmd_policy_req(
                        target_group_protected,
                        prot_origin,
                        self.window_id,
                        self.protection_epoch,
                        cmd_str,
                    )
                });
                (Some(exec_req), legacy_req, false)
            }
            ControlRequest::SpawnSplit { cmd, .. } => {
                let cmd_trimmed = cmd.as_deref().map(str::trim).filter(|s| !s.is_empty());
                let exec_req = self.build_control_execution_request(
                    &req,
                    &base_exec_ctx,
                    edda::execution::ExecutionHookKind::BeforeProcessSpawn,
                    edda::execution::ExecutionAction::ProcessSpawn,
                    None,
                    None,
                );
                let legacy_req = cmd_trimmed.map(|cmd_str| {
                    let target_eff = targets
                        .panes
                        .first()
                        .and_then(|pid| self.tabs.iter().find(|t| t.root.contains(*pid)))
                        .map(|t| self.tab_protection_for(t))
                        .unwrap_or(targets.primary_protection);
                    build_spawn_cmd_policy_req(
                        target_eff.protected,
                        target_eff.origin,
                        self.window_id,
                        self.protection_epoch,
                        cmd_str,
                    )
                });
                (Some(exec_req), legacy_req, false)
            }
            _ => (None, None, false),
        };

        let op_policies = if op_exec_req.is_some() {
            self.effective_control_minimum_coverage_policies(&targets)
        } else {
            Vec::new()
        };
        let mut op_rules = op_exec_req
            .as_ref()
            .map(|r| self.collect_control_scoped_policy_rules(r.hook, &targets))
            .unwrap_or_default();

        if matches!(
            req,
            ControlRequest::Send { .. } | ControlRequest::SpawnSplit { .. }
        ) && targets
            .panes
            .first()
            .and_then(|id| self.pane_policies.get(id))
            .is_some_and(|p| p.access.confirm)
        {
            op_rules.push(edda::policy::ScopedPolicyRule {
                rule_id: "host:pane_access_confirm".into(),
                scope_level: edda::policy::PolicyScopeLevel::Global,
                scope_id: None,
                enforcement: edda::policy::PolicyEnforcement::Mandatory,
                decision: edda::policy::PolicyDecisionKind::Confirm,
                reason: crate::i18n::strings(self.language()).access_confirm.into(),
                reason_es: None,
                code: Some("pane_access_confirm".into()),
            });
        }
        let prepared = PreparedControlEval {
            tool_call_req,
            tool_policies,
            tool_rules,
            op_exec_req,
            op_policies,
            op_rules,
            adapter_req,
            adapter_policies,
            adapter_rules,
            legacy_policy_req,
            policy_settings: self.policy_host_settings(),
            is_propose,
        };

        let needs_plugin_eval = (prepared.tool_call_req.is_some()
            && self
                .execution_coordinator
                .is_hook_interested(edda::execution::ExecutionHookKind::BeforeToolCall))
            || (prepared.adapter_req.is_some()
                && self.execution_coordinator.is_hook_interested(
                    edda::execution::ExecutionHookKind::BeforeAdapterActivation,
                ))
            || prepared
                .op_exec_req
                .as_ref()
                .is_some_and(|r| self.execution_coordinator.is_hook_interested(r.hook))
            || prepared
                .legacy_policy_req
                .as_ref()
                .is_some_and(|r| self.has_consented_policy_plugin(r.hook));

        // Fast local-only evaluation first (never touches PluginHost on GPUI thread).
        let local_outcome = run_prepared_control_eval(&self.execution_coordinator, &prepared, None);
        if local_outcome.decision == edda::execution::ExecutionDecision::Deny
            || (!needs_plugin_eval
                && local_outcome.decision != edda::execution::ExecutionDecision::Allow)
        {
            let exec_ctx = ControlExecCtx {
                peer_pid,
                identity: &resolved_identity,
                origin,
                meta: &meta,
                targets: &targets,
            };
            let resp = self.finish_control_after_eval(req, &exec_ctx, local_outcome, cx);
            let _ = reply.send(resp);
            return;
        }

        if !needs_plugin_eval {
            let exec_ctx = ControlExecCtx {
                peer_pid,
                identity: &resolved_identity,
                origin,
                meta: &meta,
                targets: &targets,
            };
            let resp = self.finish_control_after_eval(req, &exec_ctx, local_outcome, cx);
            let _ = reply.send(resp);
            return;
        }

        // Offload all PluginHost RPCs off the GPUI thread cleanly, then revalidate TOCTOU on return.
        let expected_epoch = self.protection_epoch;
        let expected_policy_rev = self.execution_coordinator.policy_revision();
        let expected_digest = self.current_target_digest(&targets.panes);
        let coordinator = Arc::clone(&self.execution_coordinator);

        cx.spawn(async move |this, cx| {
            let outcome = cx
                .background_executor()
                .spawn(async move {
                    run_prepared_control_eval(
                        &coordinator,
                        &prepared,
                        Some(edda::plugin_host::global_plugin_host()),
                    )
                })
                .await;

            let resp = this
                .update(cx, |app, cx| {
                    let live_targets = app.resolve_control_targets(&req, &meta);
                    if app.protection_epoch != expected_epoch
                        || app.execution_coordinator.policy_revision() != expected_policy_rev
                        || app.current_target_digest(&live_targets.panes) != expected_digest
                    {
                        return app.control_requires_confirmation_response(
                            "target protection or policy changed during evaluation",
                            None,
                        );
                    }
                    if let Err(early_resp) =
                        app.preflight_control_access(&req, peer_pid, &live_targets)
                    {
                        return early_resp;
                    }
                    let exec_ctx = ControlExecCtx {
                        peer_pid,
                        identity: &resolved_identity,
                        origin,
                        meta: &meta,
                        targets: &live_targets,
                    };
                    app.finish_control_after_eval(req, &exec_ctx, outcome, cx)
                })
                .unwrap_or_else(|_| ControlResponse::err("edda window closed"));
            let _ = reply.send(resp);
        })
        .detach();
    }

    pub(super) fn preflight_control_access(
        &self,
        req: &ControlRequest,
        peer_pid: Option<u32>,
        targets: &ResolvedControlTargets,
    ) -> Result<(), ControlResponse> {
        match req {
            ControlRequest::Send { pane_id, text } => {
                let target = PaneId(*pane_id);
                check_pane_ownership_then_access(
                    self.panes.contains_key(&target),
                    self.can_send_pane_for(target, peer_pid),
                    target.0,
                    || {
                        let hint = crate::i18n::strings(self.language()).ctl_mcp_disabled_hint;
                        format!("pane {} is private ({hint})", target.0)
                    },
                )?;
                if let Some(policy) = self.pane_policies.get(&target)
                    && !policy.access.input.accepts(text)
                {
                    return Err(ControlResponse::protected_denied(
                        if policy.access.input == crate::app::pane_access::InputAccess::Text {
                            "pane allows text only, control keys including Enter are disabled"
                        } else {
                            "direct input disabled for this pane"
                        },
                    ));
                }
            }
            ControlRequest::ProposeSend { pane_id, .. } => {
                let target = PaneId(*pane_id);
                check_pane_ownership_then_access(
                    self.panes.contains_key(&target),
                    self.can_read_pane_for(target, peer_pid)
                        || self.can_send_pane_for(target, peer_pid),
                    target.0,
                    || {
                        format!(
                            "pane {} is private (share pane as ReadOnly or ReadWrite to propose commands)",
                            target.0
                        )
                    },
                )?;
            }
            ControlRequest::Read { .. } => {
                let Some(&target) = targets.panes.first() else {
                    return Err(ControlResponse::err("no active pane"));
                };
                check_pane_ownership_then_access(
                    self.panes.contains_key(&target),
                    self.can_read_pane_for(target, peer_pid),
                    target.0,
                    || {
                        let hint = crate::i18n::strings(self.language()).ctl_mcp_disabled_hint;
                        format!("pane {} is private ({hint})", target.0)
                    },
                )?;
            }
            ControlRequest::SpawnTab { .. } => {
                if !self.config.control.allow_spawn {
                    return Err(ControlResponse::err(
                        "spawning tabs is disabled in [control]",
                    ));
                }
            }
            ControlRequest::SpawnSplit { .. } => {
                if !self.config.control.allow_spawn {
                    return Err(ControlResponse::err(
                        "spawning splits is disabled in [control]",
                    ));
                }
                let Some(&target) = targets.panes.first() else {
                    return Err(ControlResponse::err("no active pane to split"));
                };
                if let Some(policy) = self.pane_policies.get(&target)
                    && (!policy.access.split || !self.can_send_pane_for(target, peer_pid))
                {
                    return Err(ControlResponse::protected_denied(
                        "split denied by pane access",
                    ));
                }
                if !self.tabs.iter().any(|t| t.root.contains(target)) {
                    return Err(ControlResponse::err(format!("pane {} not found", target.0)));
                }
            }
            _ => {}
        }
        Ok(())
    }
}
