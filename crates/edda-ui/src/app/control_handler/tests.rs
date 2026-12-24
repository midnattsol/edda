use super::{check_pane_ownership_then_access, redact_proposal_payload};
use crate::control::ControlResponse;

#[test]
fn propose_send_redacts_secrets_from_text_and_reason() {
    let (text, reason) = redact_proposal_payload(
        "export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        Some("Using SECRET_KEY=supersecretvalue123"),
    );
    assert!(!text.contains("wJalrXUtnFEMI"));
    assert!(text.contains("AWS_SECRET_ACCESS_KEY=[REDACTED]"));
    let reason = reason.unwrap();
    assert!(!reason.contains("supersecretvalue123"));
    assert!(reason.contains("SECRET_KEY=[REDACTED]"));
}

#[test]
fn foreign_pane_returns_not_found_before_private_check() {
    // Window 1 does not own pane 2 -> must report `not found`, never `is private`,
    // even when ControlScope::Shared denies access to ungranted pane 2.
    let err = check_pane_ownership_then_access(false, false, 2, || "pane 2 is private".to_owned())
        .unwrap_err();
    assert!(matches!(
        err,
        ControlResponse::Error { ref error, .. } if error == "pane 2 not found"
    ));

    // Owned ungranted pane 1 still reports `is private`.
    let err = check_pane_ownership_then_access(true, false, 1, || "pane 1 is private".to_owned())
        .unwrap_err();
    assert!(matches!(
        err,
        ControlResponse::Error { ref error, .. } if error == "pane 1 is private"
    ));

    // Owned granted pane 2 passes.
    assert!(
        check_pane_ownership_then_access(true, true, 2, || "pane 2 is private".to_owned()).is_ok()
    );
}

#[test]
fn control_write_and_spawn_cmd_gating_enforces_protected_mode_codes() {
    use edda::policy::{
        ExternalWritePolicy, PolicyEvaluationRequest, PolicyHookKind, PolicyHostSettings,
        WriteSource,
    };
    use edda::protection::{
        EffectiveProtection, ProtectionOrigin, ProtectionOverride, ProtectionTarget,
        ProtectionTargetDigest,
    };

    let prot = EffectiveProtection {
        protected: true,
        origin: ProtectionOrigin::TabOverride,
        override_mode: ProtectionOverride::Protected,
    };
    let target = ProtectionTarget {
        window_id: 1,
        tab_id: 2,
        pane_id: 9,
        protection: prot,
    };
    let req = |has_protected_grant: bool| PolicyEvaluationRequest {
        hook: PolicyHookKind::BeforeAgentWrite,
        source: WriteSource::ControlApi,
        target_digest: ProtectionTargetDigest::compute(1, &[target]),
        targets: vec![target],
        payload_hash: PolicyEvaluationRequest::hash_payload(b"ls\r"),
        payload_bytes: 3,
        paste_scan: None,
        has_running_process: false,
        explicit_broadcast_opt_in: false,
        has_protected_grant,
        protection_change: None,
        command_preview: None,
        shell_capable_preexec: false,
        plugin_id_actor: None,
    };

    // 1. Confirm policy blocks standard RW grant (`has_protected_grant = false`) with RequiresConfirmation.
    let confirm_settings = PolicyHostSettings {
        external_write_policy: ExternalWritePolicy::Confirm,
        ..PolicyHostSettings::default()
    };
    let err = super::evaluate_control_write_policy(&req(false), &confirm_settings).unwrap_err();
    assert_eq!(err.error_code_str(), Some("requires_confirmation"));
    // Explicit allow_protected grant succeeds under Confirm policy.
    assert!(super::evaluate_control_write_policy(&req(true), &confirm_settings).is_ok());

    // 2. Deny policy blocks even with allow_protected grant and returns ProtectedDenied.
    let deny_settings = PolicyHostSettings {
        external_write_policy: ExternalWritePolicy::Deny,
        ..PolicyHostSettings::default()
    };
    let err_deny = super::evaluate_control_write_policy(&req(true), &deny_settings).unwrap_err();
    assert_eq!(err_deny.error_code_str(), Some("protected_denied"));

    // 2b. Live ControlApi / SpawnCommand policy requests use BeforeExternalWrite while ProposeSend uses BeforeAgentWrite.
    let spawn_req =
        super::build_spawn_cmd_policy_req(true, ProtectionOrigin::GroupDefault, 1, 2, "whoami");
    assert_eq!(spawn_req.hook, PolicyHookKind::BeforeExternalWrite);

    // 3. SpawnTab / SpawnSplit with cmd: Some(_) gates protected targets cleanly without executing cmd.
    let spawn_err = super::evaluate_spawn_cmd_policy(
        true,
        ProtectionOrigin::GroupDefault,
        1,
        2,
        "whoami",
        &confirm_settings,
    )
    .unwrap_err();
    assert_eq!(spawn_err.error_code_str(), Some("requires_confirmation"));
    let spawn_deny = super::evaluate_spawn_cmd_policy(
        true,
        ProtectionOrigin::GroupDefault,
        1,
        2,
        "whoami",
        &deny_settings,
    )
    .unwrap_err();
    assert_eq!(spawn_deny.error_code_str(), Some("protected_denied"));
}

#[test]
fn control_eval_runner_propagates_real_payload_and_respects_propose_semantics() {
    use edda::execution::{
        CoverageDomain, ExecutionAction, ExecutionContext, ExecutionCoordinator, ExecutionCoverage,
        ExecutionDecision, ExecutionHookKind, ExecutionOrigin, ExecutionRequest,
        ExecutionRequestId, ExecutionSessionId, ExecutionTarget, HostApplicationId, ScopeRef,
    };
    use edda::identity::{ExecutionActor, ExecutionActorKind, ExecutionIdentity};
    use edda::policy::{
        ExternalWritePolicy, PolicyEvaluationRequest, PolicyHookKind, PolicyHostSettings,
        WriteSource,
    };
    use edda::protection::{
        EffectiveProtection, ProtectionOrigin, ProtectionOverride, ProtectionTarget,
        ProtectionTargetDigest, ScopeTargetDigest,
    };

    let coord = ExecutionCoordinator::new();
    let prot = EffectiveProtection {
        protected: true,
        origin: ProtectionOrigin::TabOverride,
        override_mode: ProtectionOverride::Protected,
    };
    let scope = ScopeRef::terminal("win:1:pane:9");
    let exec_req = ExecutionRequest {
        request_id: ExecutionRequestId::next(),
        hook: ExecutionHookKind::BeforeToolCall,
        action: ExecutionAction::ToolCall,
        session_id: ExecutionSessionId::new("edda:win:1:pane:9"),
        actor: ExecutionActor::new("mcp:test", ExecutionActorKind::McpClient),
        identity: ExecutionIdentity::declared("mcp:test", ExecutionActorKind::McpClient),
        context: ExecutionContext {
            host_app_id: HostApplicationId::new("edda"),
            host_capabilities: vec!["terminal".to_owned()],
            origin: ExecutionOrigin::McpStdio,
            scopes: vec![scope.clone()],
            active_scope: Some(scope),
            scope_target_digest: ScopeTargetDigest::compute(1, &[]),
            policy_epoch: 1,
            snapshot: None,
        },
        targets: vec![ExecutionTarget::Pane {
            window_id: 1,
            tab_id: 2,
            pane_id: 9,
            protection: prot,
        }],
        resources: Vec::new(),
        required_capability: None,
        payload_hash: ExecutionRequest::hash_payload(b"aws s3 rm s3://b --recursive"),
        payload_bytes: 28,
        preview: Some("[tieline_write op=send] aws s3 rm s3://b --recursive".to_owned()),
        coverage_domain: CoverageDomain::ToolCall,
        observed_coverage: ExecutionCoverage::Observed,
        policy_hash: "rev:1:epoch:1".to_owned(),
        any_protected: true,
        shell_capable_preexec: false,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    };
    let target = ProtectionTarget {
        window_id: 1,
        tab_id: 2,
        pane_id: 9,
        protection: prot,
    };
    let legacy_propose = PolicyEvaluationRequest {
        hook: PolicyHookKind::BeforeAgentWrite,
        source: WriteSource::AgentProposal,
        target_digest: ProtectionTargetDigest::compute(1, &[target]),
        targets: vec![target],
        payload_hash: PolicyEvaluationRequest::hash_payload(b"ls"),
        payload_bytes: 2,
        paste_scan: None,
        has_running_process: false,
        explicit_broadcast_opt_in: false,
        has_protected_grant: false,
        protection_change: None,
        command_preview: None,
        shell_capable_preexec: false,
        plugin_id_actor: None,
    };

    // ProposeSend under Confirm policy allows creating proposal (not blocked by Confirm on BeforeAgentWrite).
    let prepared_propose = super::PreparedControlEval {
        tool_call_req: Some(exec_req.clone()),
        tool_policies: Vec::new(),
        tool_rules: Vec::new(),
        op_exec_req: None,
        op_policies: Vec::new(),
        op_rules: Vec::new(),
        adapter_req: None,
        adapter_policies: Vec::new(),
        adapter_rules: Vec::new(),
        legacy_policy_req: Some(legacy_propose.clone()),
        policy_settings: PolicyHostSettings {
            external_write_policy: ExternalWritePolicy::Confirm,
            ..PolicyHostSettings::default()
        },
        is_propose: true,
    };
    let outcome = super::run_prepared_control_eval(&coord, &prepared_propose, None);
    assert_eq!(outcome.decision, ExecutionDecision::Allow);

    // ProposeSend under Deny policy is blocked with Deny.
    let mut prepared_deny = prepared_propose;
    prepared_deny.policy_settings.external_write_policy = ExternalWritePolicy::Deny;
    let deny_outcome = super::run_prepared_control_eval(&coord, &prepared_deny, None);
    assert_eq!(deny_outcome.decision, ExecutionDecision::Deny);
}

#[test]
fn whoami_payload_schema_reflects_process_tree_resolution_and_none_fallback() {
    use std::path::Path;

    let tree = crate::platform::ProcessTreeSnapshot::from_parent_edges(&[
        (2000, Some(1500)),
        (1500, Some(1000)),
    ]);
    let resolved_pane = crate::app::agent_tools::resolve_caller_pane_in_tree(
        2000,
        &tree,
        [(crate::pane::PaneId(7), 1000)],
    );
    assert_eq!(resolved_pane, Some(crate::pane::PaneId(7)));

    let sock = Path::new("/run/user/1000/tieline/edda-12345.sock");
    let ok_payload =
        super::commands::build_whoami_payload(12345, Some(sock), 1, Some(2000), resolved_pane);
    assert_eq!(ok_payload["instance_pid"], 12345);
    assert_eq!(
        ok_payload["socket_path"],
        "/run/user/1000/tieline/edda-12345.sock"
    );
    assert_eq!(ok_payload["service_id"], "edda@12345");
    assert_eq!(ok_payload["window_id"], 1);
    assert_eq!(ok_payload["caller_pane_id"], 7);
    assert_eq!(ok_payload["peer_pid"], 2000);
    assert_eq!(ok_payload["resolved_via"], "process_tree");

    let foreign_pane = crate::app::agent_tools::resolve_caller_pane_in_tree(
        9999,
        &tree,
        [(crate::pane::PaneId(7), 1000)],
    );
    assert_eq!(foreign_pane, None);
    let null_payload =
        super::commands::build_whoami_payload(12345, Some(sock), 1, Some(9999), foreign_pane);
    assert!(null_payload["caller_pane_id"].is_null());
    assert_eq!(null_payload["peer_pid"], 9999);
    assert_eq!(null_payload["resolved_via"], "none");

    let no_peer_payload = super::commands::build_whoami_payload(12345, None, 2, None, None);
    assert!(no_peer_payload["socket_path"].is_null());
    assert!(no_peer_payload["caller_pane_id"].is_null());
    assert!(no_peer_payload["peer_pid"].is_null());
    assert_eq!(no_peer_payload["resolved_via"], "none");
}
