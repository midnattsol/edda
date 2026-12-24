use super::*;

impl HostContextProvider for HeadlessSpaceContextProvider {
    fn host_snapshot(&self) -> HostContextSnapshot {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let space_scope = ScopeRef::custom("space", &guard.space_id);
        let mut snap = HostContextSnapshot::new(
            guard.app_id.clone(),
            guard.host_capabilities.clone(),
            guard.policy_epoch,
        );
        snap.active_scope = guard
            .active_workspace_id
            .as_ref()
            .map(ScopeRef::workspace)
            .or_else(|| Some(space_scope.clone()));

        let any_ws_prot = guard
            .workspaces
            .values()
            .any(|w| w.workspace.protection.protected);
        snap.scopes.push(HostScopeNode {
            scope: space_scope.clone(),
            parent: None,
            label: guard.space_name.clone(),
            is_active: true,
            protection: resolve_protection(
                if any_ws_prot {
                    ProtectionOverride::Protected
                } else {
                    ProtectionOverride::Inherit
                },
                ProtectionOrigin::WorkspaceRule,
                false,
            ),
            metadata: BTreeMap::from([("kind".to_owned(), "cynamon_space".to_owned())]),
        });

        for entry in guard.workspaces.values() {
            let ws = &entry.workspace;
            let ws_scope = ws.workspace_scope();
            snap.scopes.push(HostScopeNode {
                scope: ws_scope.clone(),
                parent: Some(space_scope.clone()),
                label: ws.name.clone(),
                is_active: guard.active_workspace_id.as_deref() == Some(ws.workspace_id.as_str()),
                protection: ws.protection,
                metadata: BTreeMap::from([(
                    "root_dir".to_owned(),
                    ws.root_dir.display().to_string(),
                )]),
            });
            for agent in ws.agents.values() {
                snap.scopes.push(HostScopeNode {
                    scope: ScopeRef::agent(&agent.agent_id),
                    parent: Some(ws_scope.clone()),
                    label: agent.display_name.clone(),
                    is_active: ws.active_agent_id.as_deref() == Some(agent.agent_id.as_str()),
                    protection: agent.protection,
                    metadata: BTreeMap::from([(
                        "mode".to_owned(),
                        match agent.mode {
                            AgentExecutionMode::Interactive => "interactive".to_owned(),
                            AgentExecutionMode::Autonomous => "autonomous".to_owned(),
                        },
                    )]),
                });
            }
            for ses in ws.sessions.values() {
                snap.scopes.push(HostScopeNode {
                    scope: ScopeRef::session(ses.session_id.as_str()),
                    parent: Some(ScopeRef::agent(&ses.agent_id)),
                    label: ses.session_id.as_str().to_owned(),
                    is_active: true,
                    protection: ses.protection,
                    metadata: BTreeMap::from([(
                        "coverage".to_owned(),
                        ses.coverage.minimum_coverage().as_str().to_owned(),
                    )]),
                });
            }
            for proc_rec in ws.processes.values() {
                snap.scopes.push(HostScopeNode {
                    scope: ScopeRef::process(proc_rec.pid),
                    parent: Some(ScopeRef::session(proc_rec.session_id.as_str())),
                    label: proc_rec.program.clone(),
                    is_active: true,
                    protection: proc_rec.protection,
                    metadata: BTreeMap::new(),
                });
            }
        }
        snap
    }

    fn read_scope_buffer(
        &self,
        scope: &ScopeRef,
        max_lines: usize,
    ) -> Result<String, HostActionError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for entry in guard.workspaces.values() {
            if let Some(agent) = entry.workspace.agents.get(&scope.id) {
                let lines: Vec<&str> = agent.output_buffer.lines().collect();
                let start = lines.len().saturating_sub(max_lines);
                return Ok(lines[start..].join("\n"));
            }
        }
        Err(HostActionError::NotFound(format!(
            "unknown scope '{scope}'"
        )))
    }

    fn send_scope_input(
        &self,
        _plugin_id: &str,
        scope: &ScopeRef,
        text: &str,
        propose_only: bool,
    ) -> Result<TerminalWriteOutcome, HostActionError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut protected = None;
        for entry in guard.workspaces.values() {
            if let Some(agent) = entry.workspace.agents.get(&scope.id) {
                protected =
                    Some(agent.protection.protected || entry.workspace.protection.protected);
                break;
            }
        }
        let Some(is_protected) = protected else {
            return Err(HostActionError::NotFound(format!(
                "unknown scope '{scope}'"
            )));
        };
        if is_protected && !propose_only {
            return Err(HostActionError::ProtectedDenied(format!(
                "scope '{scope}' is protected against direct plugin input"
            )));
        }
        if propose_only {
            guard.proposed_inputs.push((scope.clone(), text.to_owned()));
            Ok(TerminalWriteOutcome::ProposalQueued)
        } else {
            guard.sent_inputs.push((scope.clone(), text.to_owned()));
            Ok(TerminalWriteOutcome::Sent)
        }
    }

    fn notify_ui(&self, notification: PluginNotification) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.notifications.push(notification);
    }
}

impl BridgeHostBackend for SpaceBridgeBackend {
    fn host_app_config(&self) -> &HostAppConfig {
        &self.app_config
    }

    fn coordinator(&self) -> Arc<ExecutionCoordinator> {
        Arc::clone(&self.coordinator)
    }

    fn adapter_registry(&self) -> &AdapterRegistry {
        self.plugin_host.adapters()
    }

    fn event_bus(&self) -> &PluginEventBus {
        PluginHost::event_bus(self.plugin_host.as_ref())
    }

    fn host_snapshot(&self) -> HostContextSnapshot {
        self.context_provider.host_snapshot()
    }

    fn plugin_evaluator(&self) -> Option<&dyn ExecutionPluginEvaluator> {
        Some(self.plugin_host.as_ref() as &dyn ExecutionPluginEvaluator)
    }

    fn collect_policies_and_rules(
        &self,
        req: &ExecutionRequest,
    ) -> (Vec<ExecutionPolicy>, Vec<ScopedPolicyRule>) {
        let mut policies = self
            .global_policies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let mut rules = self
            .global_rules
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(ws_id) = guard.session_to_workspace.get(&req.session_id)
            && let Some(entry) = guard.workspaces.get(ws_id)
        {
            policies.extend(entry.policies.clone());
            rules.extend(entry.scoped_rules.clone());
        }
        (policies, rules)
    }

    fn is_adapter_consented(&self, adapter_id: &str) -> bool {
        self.consented_adapters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(adapter_id.trim())
    }

    fn handle_confirm(
        &self,
        _req: &ExecutionRequest,
        _verdict: &ExecutionEvaluationVerdict,
    ) -> BridgeConfirmResolution {
        // Headless / autonomous Cynamon Space adapter bridge never self-approves Confirm.
        BridgeConfirmResolution::FailClosed {
            reason: Some("headless space requires explicit human confirmation".to_owned()),
        }
    }

    fn on_bridge_audit(&self, event: BridgeAuditEvent<'_>) {
        let app_id = self.app_config.app_id.clone();
        let rec = match event {
            BridgeAuditEvent::AdapterRegistered {
                adapter_id,
                decision,
                coverage,
                reason,
                ..
            } => {
                let mut r = AuditRecord::new(
                    app_id,
                    if decision == ExecutionDecision::Allow {
                        AuditEventKind::Custom("space_adapter_registered".to_owned())
                    } else {
                        AuditEventKind::AuthorizationRejected
                    },
                );
                r.actor_id = Some(ActorId::new(format!("adapter:{adapter_id}")));
                r.decision = Some(decision);
                r.coverage = Some(coverage);
                r.reason = reason.map(str::to_owned);
                r
            }
            BridgeAuditEvent::ExecutionEvaluated {
                request,
                decision,
                coverage,
                reason,
                outcome_code,
                ..
            } => {
                let mut r = AuditRecord::new(app_id, AuditEventKind::ExecutionEvaluated);
                r.session_id = Some(request.session_id.clone());
                r.actor_id = Some(request.actor.id.clone());
                r.hook = Some(request.hook);
                r.action = Some(request.action);
                r.decision = Some(decision);
                r.coverage = Some(coverage);
                r.target_summary = request.preview.clone();
                r.reason = reason.map(str::to_owned);
                r.outcome_code = outcome_code.map(str::to_owned);
                r
            }
            BridgeAuditEvent::AuthRejected {
                adapter_id,
                session_id,
                method,
                reason,
                ..
            } => {
                let mut r = AuditRecord::new(app_id, AuditEventKind::AuthorizationRejected);
                r.session_id = session_id.cloned();
                r.actor_id = adapter_id.map(|id| ActorId::new(format!("adapter:{id}")));
                r.decision = Some(ExecutionDecision::Deny);
                r.outcome_code = Some(method.to_owned());
                r.reason = Some(reason.to_owned());
                r
            }
            _ => return,
        };
        let _ = self.audit_log.record(rec.redacted());
    }
}
