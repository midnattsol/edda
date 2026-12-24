use super::*;

#[test]
fn never_claims_retroactive_isolation_on_running_session() {
    assert!(!ExecutionSandbox::retroactive_isolation_possible());

    let sb = ExecutionSandbox::new("edda");
    let caps = sb.probe_capabilities();
    assert!(!caps.retroactive_isolation_possible);

    let err = sb
        .request_upgrade_on_running_session(
            Some(ExecutionSessionId::new("ses-running")),
            SandboxLevel::Observe,
            SandboxLevel::Strict,
            SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Observed),
            &SandboxPolicy::strict_offline_workspace(std::env::temp_dir()),
        )
        .unwrap_err();

    match err {
        SandboxError::RetroactiveIsolationUnsupported(consent) => {
            assert!(!consent.retroactive_isolation_possible);
            assert_eq!(consent.current_level, SandboxLevel::Observe);
            assert_eq!(consent.requested_level, SandboxLevel::Strict);
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let host_caps = ExecutionSandbox::probe_host_capabilities();
    let summary = sandbox_capabilities_summary(&host_caps);
    assert!(summary.contains("retroactive=false"));
    let _ = is_running_in_wsl();
}

#[test]
fn sandbox_launch_plan_scrubs_adapter_env_for_non_adapter_targets_and_records_report() {
    let reg = Arc::new(CoverageRegistry::new());
    let mut sb = ExecutionSandbox::new("edda");
    sb.attach_coverage_registry(Arc::clone(&reg));
    assert!(sb.coverage_registry().is_some());
    assert!(sb.audit_log().is_none());

    let policy = SandboxPolicy {
        level: SandboxLevel::Observe,
        ..SandboxPolicy::default()
    };
    let sid_shell = ExecutionSessionId::new("ses-shell");
    let shell_plan = sb
        .prepare_launch_plan(sid_shell.clone(), LaunchTarget::UserShell, policy.clone())
        .expect("observe shell plan");
    assert!(shell_plan.can_launch());
    assert!(!shell_plan.target.allows_adapter_bridge_env());
    assert!(
        shell_plan
            .scrub_env_keys
            .iter()
            .any(|k| k == "EDDA_ADAPTER_TOKEN")
    );

    let sid_adapter = ExecutionSessionId::new("ses-adapter");
    let adapter_plan = sb
        .prepare_launch_plan(
            sid_adapter,
            LaunchTarget::AgentAdapter {
                adapter_id: "claude".to_owned(),
            },
            policy,
        )
        .expect("observe adapter plan");
    assert!(adapter_plan.target.allows_adapter_bridge_env());
    assert!(adapter_plan.scrub_env_keys.is_empty());
    let adapter_with_env = adapter_plan.with_extra_env("EDDA_ADAPTER_TOKEN", "allowed-secret");
    assert_eq!(
        adapter_with_env
            .extra_env
            .get("EDDA_ADAPTER_TOKEN")
            .map(String::as_str),
        Some("allowed-secret")
    );

    let proxy = net::LocalBrokerProxy::start(net::NetMediator::new(net::NetworkMode::LoopbackOnly))
        .expect("loopback proxy");
    let ep = LocalBrokerProxyEndpoint::from_proxy(&proxy, net::NetworkMode::LoopbackOnly);
    let with_ep = shell_plan
        .with_extra_env("EDDA_ADAPTER_TOKEN", "should-be-blocked")
        .with_broker_endpoint(ep.clone());
    assert!(!with_ep.extra_env.contains_key("EDDA_ADAPTER_TOKEN"));
    assert_eq!(
        with_ep.extra_env.get(EDDA_NET_BROKER_ENV),
        Some(&ep.env_value())
    );

    let ws_brokered = SandboxPolicy::for_workspace(
        std::env::temp_dir(),
        SandboxLevel::Strict,
        net::NetworkMode::BrokeredEndpoints {
            allow_loopback: true,
            allowed_endpoints: Vec::new(),
        },
    );
    assert!(!ws_brokered.require_net_enforcement);
    let ws_offline = SandboxPolicy::for_workspace(
        std::env::temp_dir(),
        SandboxLevel::Strict,
        net::NetworkMode::Disabled,
    );
    assert!(ws_offline.require_net_enforcement);

    let report = with_ep.into_applied_report(
        vec!["setpgid".to_owned()],
        Vec::new(),
        SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Observed),
    );
    assert!(!report.is_os_enforced());
    sb.record_applied_report(&report);
    assert_eq!(
        reg.snapshot(&sid_shell).get(CoverageDomain::CommandExec),
        ExecutionCoverage::Observed
    );
}
