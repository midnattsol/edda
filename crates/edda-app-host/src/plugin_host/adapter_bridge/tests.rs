use super::*;
use crate::audit::AuditConfig;
use crate::credential_broker::InMemorySecretStore;
use crate::fs_mediation::FsPolicyConfig;
use edda_security_core::scopes::HostApplicationId;

fn isolated_runtime(root: &std::path::Path) -> (ProductionSecurityRuntime, Arc<PluginHost>) {
    let host_cfg = HostAppConfig::isolated_in(
        root,
        HostApplicationId::new("edda-bridge-test"),
        "Edda Bridge Test",
        vec!["terminal".to_owned(), "agent".to_owned()],
    );
    let plugin_host = Arc::new(PluginHost::with_app_config(host_cfg.clone()));
    let audit_cfg = AuditConfig::new(host_cfg.audit_dir(), host_cfg.app_id.clone());
    let rt = ProductionSecurityRuntime::new_isolated(
        plugin_host.execution_coordinator(),
        host_cfg,
        audit_cfg,
        FsPolicyConfig {
            allowed_roots: vec![root.to_path_buf()],
            ..FsPolicyConfig::default()
        },
        Arc::new(InMemorySecretStore::new()),
    )
    .expect("isolated runtime");
    (rt, plugin_host)
}

#[test]
fn mint_scoped_adapter_env_emits_only_for_consented_agent_adapter_and_never_user_shell() {
    let root = tempfile::Builder::new().prefix("b").tempdir().unwrap();
    let (rt, plugin_host) = isolated_runtime(root.path());
    let ctx = Arc::new(EddaBridgeContext::for_runtime_with_plugin_host(
        &rt,
        plugin_host,
    ));
    bind_bridge_context_for_runtime(&rt, Arc::clone(&ctx));

    let sid = ExecutionSessionId::new("ses-mint-1");

    // Arbitrary UserShell NEVER receives adapter credentials even if adapter is consented.
    register_consented_adapter_for_runtime(&rt, "claude-code");
    let shell_env = mint_scoped_adapter_env(&rt, "claude-code", &sid, &LaunchTarget::UserShell)
        .expect("user shell returns empty env");
    assert!(shell_env.is_empty());

    // Unconsented adapter NEVER receives adapter credentials.
    let unconsented_env = mint_scoped_adapter_env(
        &rt,
        "codex",
        &sid,
        &LaunchTarget::AgentAdapter {
            adapter_id: "codex".to_owned(),
        },
    )
    .expect("unconsented returns empty env");
    assert!(unconsented_env.is_empty());

    // Consented AgentAdapter receives exactly the 4 scoped variables.
    let adapter_env = mint_scoped_adapter_env(
        &rt,
        "claude-code",
        &sid,
        &LaunchTarget::AgentAdapter {
            adapter_id: "claude-code".to_owned(),
        },
    )
    .expect("consented agent adapter mints scoped env");
    assert_eq!(adapter_env.len(), 4);
    let keys: HashSet<&str> = adapter_env.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        HashSet::from([
            "EDDA_ADAPTER_BRIDGE",
            "EDDA_ADAPTER_TOKEN",
            "EDDA_EXECUTION_SESSION_ID",
            "EDDA_HOST_APP_ID",
        ])
    );

    stop_adapter_bridge_for_runtime(&rt);
    rt.shutdown();
}

#[cfg(unix)]
#[test]
fn edda_adapter_bridge_enforces_activation_confirm_callback_and_revocation() {
    use crate::execution::{CoverageDomain, ExecutionCoverage, ExecutionHookKind};
    use crate::identity::{ExecutionActorKind, ExecutionIdentity};
    use crate::plugin_host::{ADAPTER_BRIDGE_TIMEOUT, AdapterBridgeClient};
    use edda_plugin_host::rpc::{
        AgentRegisterParams, AgentSessionAction, AgentSessionParams, AgentToolCallParams,
        METHOD_AGENT_REGISTER, METHOD_AGENT_SESSION, METHOD_AGENT_TOOL_CALL,
    };
    use edda_security_core::execution::SessionCoverageSnapshot;
    use edda_security_core::policy::{PolicyDecisionKind, PolicyEnforcement, PolicyScopeLevel};
    use edda_security_core::scopes::ScopeRef;

    let root = tempfile::Builder::new().prefix("b").tempdir().unwrap();
    let (rt, plugin_host) = isolated_runtime(root.path());
    let ctx = Arc::new(EddaBridgeContext::for_runtime_with_plugin_host(
        &rt,
        plugin_host,
    ));
    ctx.add_consented_adapter("claude-code");
    let (observed, policies) = std::sync::mpsc::channel();
    ctx.set_policy_provider(Some(Arc::new(move |req| {
        let _ = observed.send(req.hook);
        if req.hook == ExecutionHookKind::BeforeCommand {
            (
                vec![],
                vec![ScopedPolicyRule {
                    rule_id: "confirm-bash".to_owned(),
                    scope_level: PolicyScopeLevel::Global,
                    scope_id: None,
                    enforcement: PolicyEnforcement::Mandatory,
                    decision: PolicyDecisionKind::Confirm,
                    reason: "Confirm Bash command".to_owned(),
                    reason_es: None,
                    code: None,
                }],
            )
        } else {
            (vec![], vec![])
        }
    })));
    ctx.set_confirm_callback(Some(Arc::new(|req| {
        assert_eq!(req.request.hook, ExecutionHookKind::BeforeCommand);
        BridgeConfirmResolution::Pending {
            pending_id: "pend-wave2-42".to_owned(),
            reason: Some("awaiting human approval".to_owned()),
        }
    })));
    bind_bridge_context_for_runtime(&rt, Arc::clone(&ctx));

    let sid = ExecutionSessionId::new("ses-e2e-1");
    let prepared = prepare_adapter_env(
        &rt,
        "claude-code",
        &sid,
        &LaunchTarget::AgentAdapter {
            adapter_id: "claude-code".to_owned(),
        },
        None,
    )
    .expect("prepare env")
    .expect("consented adapter");
    let env = prepared.variables;
    let endpoint = env
        .iter()
        .find(|(k, _)| k == "EDDA_ADAPTER_BRIDGE")
        .unwrap()
        .1
        .clone();
    let token = env
        .iter()
        .find(|(k, _)| k == "EDDA_ADAPTER_TOKEN")
        .unwrap()
        .1
        .clone();

    let state = rt.adapter_bridge_state().expect("bridge running");
    assert_eq!(state.endpoint.to_string(), endpoint);

    let register = || {
        AdapterBridgeClient::call(
            &state.endpoint,
            &token,
            METHOD_AGENT_REGISTER,
            serde_json::to_value(&AgentRegisterParams {
                adapter_id: "claude-code".to_owned(),
                agent_name: "Claude Code".to_owned(),
                agent_version: "1.0.0".to_owned(),
                supported_hooks: vec![
                    ExecutionHookKind::BeforeCommand,
                    ExecutionHookKind::BeforeToolCall,
                ],
                reported_coverage: ExecutionCoverage::Enforced,
                capabilities: vec!["PreToolUse".to_owned()],
                os_pid: Some(std::process::id()),
                executable_path: None,
            })
            .unwrap(),
            ADAPTER_BRIDGE_TIMEOUT,
        )
    };
    let reg_res = std::thread::scope(|scope| {
        let registration = scope.spawn(register);
        assert!(matches!(
            policies.recv_timeout(std::time::Duration::from_millis(30)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        ));
        prepared.activation.activate();
        let reply = registration.join().unwrap().expect("register succeeds");
        assert_eq!(
            policies.try_recv().unwrap(),
            ExecutionHookKind::BeforeAdapterActivation
        );
        reply
    });
    assert_eq!(reg_res["coverage"], serde_json::json!("cooperative"));

    AdapterBridgeClient::call(
        &state.endpoint,
        &token,
        METHOD_AGENT_SESSION,
        serde_json::to_value(&AgentSessionParams {
            adapter_id: "claude-code".to_owned(),
            session_id: sid.clone(),
            action: AgentSessionAction::Start,
            primary_scope: ScopeRef::session(sid.as_str()),
            scopes: vec![ScopeRef::session(sid.as_str())],
            identity: ExecutionIdentity::declared(
                "adapter:claude-code",
                ExecutionActorKind::AgentAdapter,
            ),
            coverage: SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Cooperative),
        })
        .unwrap(),
        ADAPTER_BRIDGE_TIMEOUT,
    )
    .expect("session start");

    let tool_res = AdapterBridgeClient::call(
        &state.endpoint,
        &token,
        METHOD_AGENT_TOOL_CALL,
        serde_json::to_value(&AgentToolCallParams {
            adapter_id: "claude-code".to_owned(),
            session_id: sid.clone(),
            tool_name: "Bash".to_owned(),
            arguments_preview: "ls -la".to_owned(),
            targets: vec![],
            resources: vec![],
            payload_hash: "h".to_owned(),
            payload_bytes: 6,
            coverage: ExecutionCoverage::Cooperative,
        })
        .unwrap(),
        ADAPTER_BRIDGE_TIMEOUT,
    )
    .expect("tool_call evaluates");
    assert_eq!(tool_res["decision"], serde_json::json!("confirm"));
    assert_eq!(tool_res["allowed"], serde_json::json!(false));
    assert_eq!(tool_res["code"], serde_json::json!("confirmation_required"));
    assert_eq!(tool_res["pending_id"], serde_json::json!("pend-wave2-42"));

    // Ensure raw bearer token was NEVER persisted in AuditLog.
    let _ = rt.audit_log.flush();
    let audit_raw =
        std::fs::read_to_string(rt.host_config.audit_dir().join("audit.ndjson")).unwrap();
    assert!(!audit_raw.contains(&token));

    // Revocation rejects subsequent calls with the old token.
    assert!(revoke_adapter_session_tokens(&rt, &sid) >= 1);
    let revoked_err = AdapterBridgeClient::call(
        &state.endpoint,
        &token,
        METHOD_AGENT_TOOL_CALL,
        serde_json::to_value(&AgentToolCallParams {
            adapter_id: "claude-code".to_owned(),
            session_id: sid.clone(),
            tool_name: "Bash".to_owned(),
            arguments_preview: "ls".to_owned(),
            targets: vec![],
            resources: vec![],
            payload_hash: "h2".to_owned(),
            payload_bytes: 2,
            coverage: ExecutionCoverage::Cooperative,
        })
        .unwrap(),
        ADAPTER_BRIDGE_TIMEOUT,
    )
    .unwrap_err();
    assert!(matches!(
        revoked_err,
        crate::plugin_host::AdapterBridgeError::RemoteError(_)
    ));

    // Check `ExecutionAction` import used in test assertion on audit coverage.
    assert_eq!(
        rt.coordinator
            .coverage_registry()
            .snapshot(&sid)
            .get(CoverageDomain::ToolCall),
        ExecutionCoverage::Cooperative
    );
    // OS domains remain unpromoted (Unknown) even after adapter session registration.
    assert_eq!(
        rt.coordinator
            .coverage_registry()
            .snapshot(&sid)
            .get(CoverageDomain::ProcessTree),
        ExecutionCoverage::Unknown
    );
    // Scoped adapter capability set must exclude ExecutionCoverage.
    assert!(!default_scoped_adapter_capabilities().contains(&PluginCapability::ExecutionCoverage));

    stop_adapter_bridge_for_runtime(&rt);
    rt.shutdown();
}
