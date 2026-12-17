use super::*;

#[cfg(unix)]
#[test]
fn host_adapter_bridge_handler_enforces_r3_lifecycle_confirm_vs_deny_and_stale_cleanup() {
    use edda_security_core::policy::{PolicyDecisionKind, PolicyEnforcement, PolicyScopeLevel};
    use edda_security_core::protection::{
        ProtectionOrigin, ProtectionOverride, resolve_protection,
    };
    use edda_security_core::scopes::HostScopeNode;
    use std::sync::Mutex as StdMutex;

    struct TestBackend {
        host: Arc<PluginHost>,
        confirm_mode: StdMutex<bool>,
        cancellations: StdMutex<Vec<String>>,
        audits: StdMutex<Vec<String>>,
    }

    impl BridgeHostBackend for TestBackend {
        fn host_app_config(&self) -> &HostAppConfig {
            self.host.app_config()
        }
        fn coordinator(&self) -> Arc<ExecutionCoordinator> {
            self.host.execution_coordinator()
        }
        fn adapter_registry(&self) -> &AdapterRegistry {
            self.host.adapters()
        }
        fn event_bus(&self) -> &PluginEventBus {
            self.host.event_bus()
        }
        fn host_snapshot(&self) -> HostContextSnapshot {
            let mut snap = HostContextSnapshot::new(
                self.host.app_config().app_id.clone(),
                self.host.app_config().host_capabilities.clone(),
                1,
            );
            snap.scopes.push(HostScopeNode {
                scope: ScopeRef::workspace("ws-test"),
                parent: None,
                label: "ws-test".to_owned(),
                is_active: true,
                protection: resolve_protection(
                    ProtectionOverride::Protected,
                    ProtectionOrigin::WorkspaceRule,
                    false,
                ),
                metadata: BTreeMap::new(),
            });
            snap
        }
        fn plugin_evaluator(&self) -> Option<&dyn ExecutionPluginEvaluator> {
            Some(self.host.as_ref() as &dyn ExecutionPluginEvaluator)
        }
        fn collect_policies_and_rules(
            &self,
            req: &ExecutionRequest,
        ) -> (Vec<ExecutionPolicy>, Vec<ScopedPolicyRule>) {
            let preview = req.preview.as_deref().unwrap_or("");
            if preview.contains("rm -rf") {
                return (
                    vec![],
                    vec![ScopedPolicyRule {
                        rule_id: "deny-rm".to_owned(),
                        scope_level: PolicyScopeLevel::Global,
                        scope_id: None,
                        enforcement: PolicyEnforcement::Mandatory,
                        decision: PolicyDecisionKind::Deny,
                        reason: "destructive rm blocked".to_owned(),
                        reason_es: None,
                        code: Some("destructive_cmd".to_owned()),
                    }],
                );
            }
            if req.any_protected {
                return (
                    vec![],
                    vec![ScopedPolicyRule {
                        rule_id: "confirm-prot".to_owned(),
                        scope_level: PolicyScopeLevel::Workspace,
                        scope_id: Some("ws-test".to_owned()),
                        enforcement: PolicyEnforcement::Mandatory,
                        decision: PolicyDecisionKind::Confirm,
                        reason: "protected workspace requires confirmation".to_owned(),
                        reason_es: None,
                        code: None,
                    }],
                );
            }
            (vec![], vec![])
        }
        fn handle_confirm(
            &self,
            _req: &ExecutionRequest,
            _verdict: &ExecutionEvaluationVerdict,
        ) -> BridgeConfirmResolution {
            if *self.confirm_mode.lock().unwrap() {
                BridgeConfirmResolution::Pending {
                    pending_id: "pending:42".to_owned(),
                    reason: Some("queued for user confirmation".to_owned()),
                }
            } else {
                BridgeConfirmResolution::FailClosed { reason: None }
            }
        }
        fn on_cancel_operation(
            &self,
            adapter_id: &str,
            session_id: &ExecutionSessionId,
            pending_id: Option<&str>,
            _reason: Option<&str>,
        ) {
            self.cancellations.lock().unwrap().push(format!(
                "{adapter_id}:{}:{}",
                session_id.as_str(),
                pending_id.unwrap_or("")
            ));
        }
        fn on_bridge_audit(&self, event: BridgeAuditEvent<'_>) {
            let tag = match event {
                BridgeAuditEvent::AdapterRegistered { adapter_id, .. } => {
                    format!("reg:{adapter_id}")
                }
                BridgeAuditEvent::SessionLifecycle { action, .. } => format!("ses:{action:?}"),
                BridgeAuditEvent::ExecutionEvaluated {
                    decision,
                    outcome_code,
                    ..
                } => format!("eval:{decision:?}:{}", outcome_code.unwrap_or("")),
                BridgeAuditEvent::OperationCancelled { .. } => "cancel".to_owned(),
                BridgeAuditEvent::ObservationRecorded { outcome_code, .. } => {
                    format!("obs:{outcome_code}")
                }
                BridgeAuditEvent::AuthRejected { method, .. } => format!("auth_rej:{method}"),
            };
            self.audits.lock().unwrap().push(tag);
        }
    }

    let root = fresh_temp_dir("scoped-handler");
    let cfg = HostAppConfig::isolated_in(
        &root,
        "edda",
        "Edda",
        vec![HostCapability::WORKSPACE.to_owned()],
    );
    cfg.ensure_dirs().unwrap();
    // Plant a stale dead socket file to verify cleanup_stale_sockets removes it safely.
    let stale_sock = cfg.adapter_socket_path(999_999, 1);
    {
        let _dead = std::os::unix::net::UnixListener::bind(&stale_sock).unwrap();
    }
    assert!(stale_sock.exists());

    let host = Arc::new(PluginHost::with_app_config(cfg.clone()));
    let backend = Arc::new(TestBackend {
        host: Arc::clone(&host),
        confirm_mode: StdMutex::new(true),
        cancellations: StdMutex::new(Vec::new()),
        audits: StdMutex::new(Vec::new()),
    });
    let token_registry = Arc::new(ScopedAdapterTokenRegistry::new());

    struct ArcBackend(Arc<TestBackend>);
    impl BridgeHostBackend for ArcBackend {
        fn host_app_config(&self) -> &HostAppConfig {
            self.0.host_app_config()
        }
        fn coordinator(&self) -> Arc<ExecutionCoordinator> {
            self.0.coordinator()
        }
        fn adapter_registry(&self) -> &AdapterRegistry {
            self.0.adapter_registry()
        }
        fn event_bus(&self) -> &PluginEventBus {
            self.0.event_bus()
        }
        fn host_snapshot(&self) -> HostContextSnapshot {
            self.0.host_snapshot()
        }
        fn plugin_evaluator(&self) -> Option<&dyn ExecutionPluginEvaluator> {
            self.0.plugin_evaluator()
        }
        fn collect_policies_and_rules(
            &self,
            req: &ExecutionRequest,
        ) -> (Vec<ExecutionPolicy>, Vec<ScopedPolicyRule>) {
            self.0.collect_policies_and_rules(req)
        }
        fn handle_confirm(
            &self,
            req: &ExecutionRequest,
            verdict: &ExecutionEvaluationVerdict,
        ) -> BridgeConfirmResolution {
            self.0.handle_confirm(req, verdict)
        }
        fn on_cancel_operation(
            &self,
            adapter_id: &str,
            session_id: &ExecutionSessionId,
            pending_id: Option<&str>,
            reason: Option<&str>,
        ) {
            self.0
                .on_cancel_operation(adapter_id, session_id, pending_id, reason);
        }
        fn on_bridge_audit(&self, event: BridgeAuditEvent<'_>) {
            self.0.on_bridge_audit(event);
        }
    }

    let handler = Arc::new(HostAdapterBridgeHandler::with_scoped_tokens(
        ArcBackend(Arc::clone(&backend)),
        Arc::clone(&token_registry),
    ));
    let bridge = AdapterBridge::start_scoped(&cfg, Arc::clone(&token_registry), handler).unwrap();
    assert!(bridge.is_scoped_only());
    assert!(!stale_sock.exists(), "stale dead socket must be cleaned up");

    let ses_id = ExecutionSessionId::new("ses-scoped-1");
    let issued = token_registry
        .issue_token(ScopedTokenSpec::for_session(
            "claude-code",
            ses_id.clone(),
            vec![
                PluginCapability::AgentRegister,
                PluginCapability::AgentSession,
                PluginCapability::AgentToolCall,
                PluginCapability::AgentObserve,
            ],
        ))
        .unwrap();

    // Register + Start session.
    let reg_res = AdapterBridgeClient::call(
        bridge.endpoint(),
        issued.expose_token(),
        METHOD_AGENT_REGISTER,
        serde_json::to_value(AgentRegisterParams {
            adapter_id: "claude-code".to_owned(),
            agent_name: "Claude Code".to_owned(),
            agent_version: "2.1".to_owned(),
            supported_hooks: vec![ExecutionHookKind::BeforeCommand],
            reported_coverage: ExecutionCoverage::Enforced, // clamped!
            capabilities: vec!["agent.tool_call".to_owned()],
            os_pid: None,
            executable_path: None,
        })
        .unwrap(),
        ADAPTER_BRIDGE_TIMEOUT,
    )
    .unwrap();
    assert_eq!(reg_res["coverage"], "cooperative");

    let _ = AdapterBridgeClient::call(
        bridge.endpoint(),
        issued.expose_token(),
        METHOD_AGENT_SESSION,
        serde_json::to_value(AgentSessionParams {
            session_id: ses_id.clone(),
            adapter_id: "claude-code".to_owned(),
            action: AgentSessionAction::Start,
            primary_scope: ScopeRef::agent("claude-code"),
            scopes: vec![],
            identity: ExecutionIdentity::declared(
                "adapter:claude-code",
                ExecutionActorKind::AgentAdapter,
            ),
            coverage: SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Cooperative),
        })
        .unwrap(),
        ADAPTER_BRIDGE_TIMEOUT,
    )
    .unwrap();

    // Policy-mutating methods are rejected fail-closed.
    let mut_err = AdapterBridgeClient::call(
        bridge.endpoint(),
        issued.expose_token(),
        "policy.set",
        serde_json::json!({}),
        ADAPTER_BRIDGE_TIMEOUT,
    )
    .unwrap_err();
    assert!(matches!(
        mut_err,
        AdapterBridgeError::RemoteError(e) if e.code == ERR_CAPABILITY_DENIED
    ));

    // Confirm tool call preserves Confirm + confirmation_required + pending_id.
    let confirm_res = AdapterBridgeClient::call(
        bridge.endpoint(),
        issued.expose_token(),
        METHOD_AGENT_TOOL_CALL,
        serde_json::to_value(AgentToolCallParams {
            session_id: ses_id.clone(),
            adapter_id: "claude-code".to_owned(),
            tool_name: "Bash".to_owned(),
            arguments_preview: "ls -la".to_owned(),
            payload_hash: sha256_hex(b"ls -la"),
            payload_bytes: 6,
            targets: vec![],
            resources: vec![],
            coverage: ExecutionCoverage::Cooperative,
        })
        .unwrap(),
        ADAPTER_BRIDGE_TIMEOUT,
    )
    .unwrap();
    assert_eq!(confirm_res["decision"], "confirm");
    assert_eq!(confirm_res["allowed"], false);
    assert_eq!(confirm_res["code"], "confirmation_required");
    assert_eq!(confirm_res["pending_id"], "pending:42");

    // Non-blocking confirm status check works immediately without holding a bridge socket open.
    let status_res = AdapterBridgeClient::call(
        bridge.endpoint(),
        issued.expose_token(),
        METHOD_AGENT_CONFIRM_STATUS,
        serde_json::to_value(AgentConfirmStatusParams {
            adapter_id: "claude-code".to_owned(),
            session_id: ses_id.clone(),
            pending_id: "pending:42".to_owned(),
        })
        .unwrap(),
        ADAPTER_BRIDGE_TIMEOUT,
    )
    .unwrap();
    assert_eq!(status_res["status"], "pending");
    assert_eq!(status_res["authorized"], false);

    // Adapter cannot promote OS domains via execution.coverage.
    let spoof_err = AdapterBridgeClient::call(
        bridge.endpoint(),
        issued.expose_token(),
        METHOD_EXECUTION_COVERAGE,
        serde_json::to_value(ExecutionCoverageParams {
            session_id: Some(ses_id.clone()),
            adapter_id: Some("claude-code".to_owned()),
            domain: Some(CoverageDomain::ProcessTree),
            coverage: Some(ExecutionCoverage::Enforced),
            reason: Some("spoof".to_owned()),
        })
        .unwrap(),
        ADAPTER_BRIDGE_TIMEOUT,
    )
    .unwrap_err();
    assert!(matches!(
        spoof_err,
        AdapterBridgeError::RemoteError(e) if e.code == ERR_CAPABILITY_DENIED
    ));
    assert_eq!(
        host.execution_coordinator()
            .coverage_registry()
            .snapshot(&ses_id)
            .get(CoverageDomain::ProcessTree),
        ExecutionCoverage::Unknown
    );

    // Deny tool call preserves Deny + destructive_cmd code.
    let deny_res = AdapterBridgeClient::call(
        bridge.endpoint(),
        issued.expose_token(),
        METHOD_AGENT_TOOL_CALL,
        serde_json::to_value(AgentToolCallParams {
            session_id: ses_id.clone(),
            adapter_id: "claude-code".to_owned(),
            tool_name: "Bash".to_owned(),
            arguments_preview: "rm -rf /".to_owned(),
            payload_hash: sha256_hex(b"rm -rf /"),
            payload_bytes: 8,
            targets: vec![],
            resources: vec![],
            coverage: ExecutionCoverage::Cooperative,
        })
        .unwrap(),
        ADAPTER_BRIDGE_TIMEOUT,
    )
    .unwrap();
    assert_eq!(deny_res["decision"], "deny");
    assert_eq!(deny_res["allowed"], false);
    assert_eq!(deny_res["code"], "destructive_cmd");

    // Cancel + Complete with close_session + revoke_token.
    let cancel_res = AdapterBridgeClient::call(
        bridge.endpoint(),
        issued.expose_token(),
        METHOD_AGENT_CANCEL,
        serde_json::to_value(AgentCancelParams {
            adapter_id: "claude-code".to_owned(),
            session_id: ses_id.clone(),
            pending_id: Some("pending:42".to_owned()),
            request_id: None,
            reason: Some("user pressed Esc".to_owned()),
        })
        .unwrap(),
        ADAPTER_BRIDGE_TIMEOUT,
    )
    .unwrap();
    assert_eq!(cancel_res["cancelled"], true);
    assert_eq!(
        backend.cancellations.lock().unwrap().as_slice(),
        &["claude-code:ses-scoped-1:pending:42".to_owned()]
    );

    let comp_res = AdapterBridgeClient::call(
        bridge.endpoint(),
        issued.expose_token(),
        METHOD_AGENT_COMPLETE,
        serde_json::to_value(AgentCompleteParams {
            adapter_id: "claude-code".to_owned(),
            session_id: ses_id.clone(),
            outcome_code: "completed".to_owned(),
            summary: "turn done".to_owned(),
            duration_ms: 10,
            close_session: true,
            revoke_token: true,
        })
        .unwrap(),
        ADAPTER_BRIDGE_TIMEOUT,
    )
    .unwrap();
    assert_eq!(comp_res["completed"], true);
    assert_eq!(comp_res["session_closed"], true);
    assert_eq!(comp_res["token_revoked"], true);

    // Revoked token must fail on subsequent calls.
    let after_revoke = AdapterBridgeClient::call(
        bridge.endpoint(),
        issued.expose_token(),
        METHOD_AGENT_OBSERVE,
        serde_json::to_value(AgentObserveParams {
            session_id: ses_id,
            adapter_id: "claude-code".to_owned(),
            hook: ExecutionHookKind::AfterAction,
            action: ExecutionAction::AgentAction,
            summary: "late".to_owned(),
            outcome_code: "observed".to_owned(),
            duration_ms: 0,
            coverage: ExecutionCoverage::Observed,
        })
        .unwrap(),
        ADAPTER_BRIDGE_TIMEOUT,
    );
    assert!(matches!(
        after_revoke,
        Err(AdapterBridgeError::RemoteError(e)) if e.code == ERR_CAPABILITY_DENIED
    ));

    bridge.shutdown();
    host.shutdown_all();
    let _ = std::fs::remove_dir_all(&root);
}
