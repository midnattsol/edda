use super::*;
use edda_security_core::identity::ExecutionActorKind;

#[test]
fn adapter_registry_enforces_roles_coverage_downgrade_and_backpressure() {
    let cov_reg = CoverageRegistry::new();
    let reg = AdapterRegistry::new(
        "headless-workspace-host",
        AdapterRegistryConfig {
            max_concurrent_requests: 2,
            request_deadline: Duration::from_millis(200),
            crash_loop_window: Duration::from_secs(30),
            max_crashes: 3,
        },
    );

    assert!(matches!(
        reg.register_adapter(
            PluginKind::PolicyPlugin,
            &AgentRegisterParams {
                adapter_id: "bad".into(),
                agent_name: "Bad".into(),
                agent_version: "1.0".into(),
                supported_hooks: vec![],
                reported_coverage: ExecutionCoverage::Cooperative,
                capabilities: vec![],
                os_pid: None,
                executable_path: None,
            },
        ),
        Err(AdapterRegistryError::RoleNotAllowed(
            PluginKind::PolicyPlugin
        ))
    ));

    let res = reg
        .register_adapter(
            PluginKind::Adapter,
            &AgentRegisterParams {
                adapter_id: "claude-code".into(),
                agent_name: "Claude Code".into(),
                agent_version: "2.1.63".into(),
                supported_hooks: vec![ExecutionHookKind::BeforeToolCall],
                reported_coverage: ExecutionCoverage::Cooperative,
                capabilities: vec!["agent.tool_call".into()],
                os_pid: Some(4242),
                executable_path: None,
            },
        )
        .unwrap();
    assert!(res.registered);
    assert_eq!(res.host_app_id, "headless-workspace-host");

    let ses_id = ExecutionSessionId::new("ses-claude-1");
    let (ses_res, _) = reg
        .handle_session(
            &AgentSessionParams {
                session_id: ses_id.clone(),
                adapter_id: "claude-code".into(),
                action: AgentSessionAction::Start,
                primary_scope: ScopeRef::agent("claude-code"),
                scopes: vec![ScopeRef::workspace("ws-1"), ScopeRef::agent("claude-code")],
                identity: ExecutionIdentity::declared(
                    "adapter:claude-code",
                    ExecutionActorKind::AgentAdapter,
                ),
                coverage: SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Cooperative),
            },
            &cov_reg,
        )
        .unwrap();
    assert_eq!(
        cov_reg.snapshot(&ses_id).get(CoverageDomain::ToolCall),
        ExecutionCoverage::Cooperative
    );
    // OS domains are never promoted to Cooperative/Enforced by a plain adapter.
    assert_eq!(
        cov_reg.snapshot(&ses_id).get(CoverageDomain::ProcessTree),
        ExecutionCoverage::Unknown
    );
    assert_eq!(ses_res.aggregate_coverage, ExecutionCoverage::Unknown);
    assert!(matches!(
        reg.update_session_coverage(
            &ses_id,
            CoverageDomain::ProcessTree,
            ExecutionCoverage::Cooperative,
            "spoof",
            &cov_reg,
        ),
        Err(AdapterRegistryError::CoveragePromotionForbidden {
            domain: CoverageDomain::ProcessTree,
            requested: ExecutionCoverage::Cooperative,
        })
    ));

    // Backpressure cap = 2.
    let p1 = reg.try_acquire_request_slot("claude-code").unwrap();
    let p2 = reg.try_acquire_request_slot("claude-code").unwrap();
    assert!(matches!(
        reg.try_acquire_request_slot("claude-code"),
        Err(AdapterRegistryError::BackpressureLimitReached { limit: 2, .. })
    ));
    drop(p1);
    drop(p2);
    assert!(reg.try_acquire_request_slot("claude-code").is_ok());

    // Degrading adapter emits downgrade transitions for adapter-mediated domains only.
    let downgrade_events = reg.mark_degraded("claude-code", "disconnect", &cov_reg);
    assert!(!downgrade_events.is_empty());
    assert!(downgrade_events.iter().all(|e| e.transition.is_downgrade));
    assert_eq!(
        cov_reg.snapshot(&ses_id).get(CoverageDomain::ToolCall),
        ExecutionCoverage::Degraded
    );
    assert_eq!(
        cov_reg.snapshot(&ses_id).get(CoverageDomain::ProcessTree),
        ExecutionCoverage::Unknown
    );
    assert!(matches!(
        reg.try_acquire_request_slot("claude-code"),
        Err(AdapterRegistryError::AdapterDegraded { .. })
    ));
}

#[test]
fn observation_advances_tool_call_to_observed_without_promoting_os_domains() {
    let cov_reg = CoverageRegistry::new();
    let reg = AdapterRegistry::new("edda", AdapterRegistryConfig::default());

    // Plain Adapter claiming Enforced is clamped to Cooperative.
    let reg_res = reg
        .register_adapter(
            PluginKind::Adapter,
            &AgentRegisterParams {
                adapter_id: "claude-code".into(),
                agent_name: "Claude Code".into(),
                agent_version: "2.1".into(),
                supported_hooks: vec![ExecutionHookKind::BeforeToolCall],
                reported_coverage: ExecutionCoverage::Enforced,
                capabilities: vec!["agent.observe".into()],
                os_pid: None,
                executable_path: None,
            },
        )
        .unwrap();
    assert_eq!(reg_res.coverage, ExecutionCoverage::Cooperative);

    let ses_id = ExecutionSessionId::new("ses-obs-1");
    // Seed OS-enforced sandbox domains before adapter attaches.
    cov_reg.update_domain(
        &ses_id,
        CoverageDomain::ProcessTree,
        ExecutionCoverage::Enforced,
        "sandbox",
    );
    cov_reg.update_domain(
        &ses_id,
        CoverageDomain::FileSystem,
        ExecutionCoverage::Enforced,
        "sandbox",
    );

    let (start_res, _) = reg
        .handle_session(
            &AgentSessionParams {
                session_id: ses_id.clone(),
                adapter_id: "claude-code".into(),
                action: AgentSessionAction::Start,
                primary_scope: ScopeRef::agent("claude-code"),
                scopes: vec![],
                identity: ExecutionIdentity::declared(
                    "adapter:claude-code",
                    ExecutionActorKind::AgentAdapter,
                ),
                coverage: SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Cooperative),
            },
            &cov_reg,
        )
        .unwrap();
    assert!(start_res.ok);
    // Existing OS-enforced domains must remain Enforced.
    assert_eq!(
        cov_reg.snapshot(&ses_id).get(CoverageDomain::ProcessTree),
        ExecutionCoverage::Enforced
    );
    assert_eq!(
        cov_reg.snapshot(&ses_id).get(CoverageDomain::ToolCall),
        ExecutionCoverage::Cooperative
    );

    // Close preserves OS-enforced domains while marking ToolCall Unavailable.
    reg.handle_session(
        &AgentSessionParams {
            session_id: ses_id.clone(),
            adapter_id: "claude-code".into(),
            action: AgentSessionAction::Close,
            primary_scope: ScopeRef::agent("claude-code"),
            scopes: vec![],
            identity: ExecutionIdentity::declared(
                "adapter:claude-code",
                ExecutionActorKind::AgentAdapter,
            ),
            coverage: SessionCoverageSnapshot::default(),
        },
        &cov_reg,
    )
    .unwrap();
    assert_eq!(
        cov_reg.snapshot(&ses_id).get(CoverageDomain::ProcessTree),
        ExecutionCoverage::Enforced
    );
    assert_eq!(
        cov_reg.snapshot(&ses_id).get(CoverageDomain::ToolCall),
        ExecutionCoverage::Unavailable
    );

    // Fresh session with Unknown/Unavailable domains: observe advances ToolCall -> Observed
    // and NEVER promotes ProcessTree or CommandExec to Cooperative/Enforced.
    let ses_obs = ExecutionSessionId::new("ses-obs-only");
    let ev = reg
        .record_observation_with_coverage("claude-code", &ses_obs, &cov_reg)
        .unwrap()
        .expect("ToolCall should advance Unknown -> Observed");
    assert_eq!(ev.transition.domain, CoverageDomain::ToolCall);
    assert_eq!(ev.transition.current, ExecutionCoverage::Observed);
    assert_eq!(
        cov_reg.snapshot(&ses_obs).get(CoverageDomain::ProcessTree),
        ExecutionCoverage::Unknown
    );
    assert_eq!(
        cov_reg.snapshot(&ses_obs).get(CoverageDomain::CommandExec),
        ExecutionCoverage::Unknown
    );
}
