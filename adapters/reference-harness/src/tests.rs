use super::*;

#[test]
fn reference_harness_supports_before_command_and_honest_cooperative_coverage() {
    let profile = HostProfile::edda_preset(false, SandboxPosture::ObserveOrOff);
    assert_eq!(profile.reported_coverage(), ExecutionCoverage::Cooperative);
    let step = HarnessStep {
        step_id: "cmd-1".to_owned(),
        hook: ExecutionHookKind::BeforeCommand,
        tool_name: "bash".to_owned(),
        preview: "echo hello".to_owned(),
        path: None,
        host: None,
        port: None,
        scheme: None,
        program: Some("bash".to_owned()),
        pid: None,
        secret_ref_id: None,
        args: serde_json::json!({"command": "echo hello"}),
        human_confirmed: false,
    };
    let req = build_execution_request(&step, &profile);
    assert_eq!(req.hook, ExecutionHookKind::BeforeCommand);
    assert_eq!(req.action, ExecutionAction::ShellCommand);
    assert_eq!(req.coverage_domain, CoverageDomain::CommandExec);
    assert_eq!(req.observed_coverage, ExecutionCoverage::Cooperative);
    assert_eq!(
        effective_session_id_with(Some("edda-exec-harness"), "ses-harness-edda-1"),
        ExecutionSessionId::new("edda-exec-harness")
    );
}
