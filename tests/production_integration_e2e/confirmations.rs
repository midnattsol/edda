use super::*;

/// Scenario D: `PendingOperation` interactive `Confirm` continuations & TOCTOU invalidation
/// across paste, spawn, secret, network, policy, privilege, agent action, and file hooks.
#[test]
fn scenario_d_confirm_continuations_and_toctou_invalidation() {
    let coord = ExecutionCoordinator::new();
    let ws = ScopeRef::workspace("ws-d");
    let prot_true = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::WorkspaceRule,
        false,
    );
    let prot_false = resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, false);
    let digest_1 = ScopeTargetDigest::compute(1, &[(ws.clone(), prot_true)]);
    let digest_2 = ScopeTargetDigest::compute(2, &[(ws.clone(), prot_false)]);
    let policy_hash_1 = sha256_hex(b"policy-d-v1");

    let confirm_hooks = [
        (ExecutionHookKind::BeforePaste, ExecutionAction::Paste),
        (
            ExecutionHookKind::BeforeProcessSpawn,
            ExecutionAction::ProcessSpawn,
        ),
        (
            ExecutionHookKind::BeforeSecretAccess,
            ExecutionAction::SecretAccess,
        ),
        (
            ExecutionHookKind::BeforeNetworkRequest,
            ExecutionAction::NetworkRequest,
        ),
        (
            ExecutionHookKind::BeforePolicyChange,
            ExecutionAction::PolicyChange,
        ),
        (
            ExecutionHookKind::BeforePrivilegeChange,
            ExecutionAction::PrivilegeChange,
        ),
        (
            ExecutionHookKind::BeforeAgentAction,
            ExecutionAction::AgentAction,
        ),
        (
            ExecutionHookKind::BeforeFileWrite,
            ExecutionAction::FileWrite,
        ),
        (
            ExecutionHookKind::BeforeFileDelete,
            ExecutionAction::FileDelete,
        ),
        (ExecutionHookKind::BeforeFileRead, ExecutionAction::FileRead),
    ];

    let confirm_rule = vec![ScopedPolicyRule {
        rule_id: "confirm-all-d".to_owned(),
        scope_level: PolicyScopeLevel::Workspace,
        scope_id: Some("ws-d".to_owned()),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Confirm,
        reason: "Confirm required".to_owned(),
        reason_es: None,
        code: Some("confirm_d".to_owned()),
    }];

    for (idx, (hook, action)) in confirm_hooks.into_iter().enumerate() {
        let payload = format!("op-payload-{idx}");
        let payload_hash = ExecutionRequest::hash_payload(payload.as_bytes());
        let ses = ExecutionSessionId::new(format!("ses-d-{idx}"));
        let req = ExecutionRequest {
            request_id: ExecutionRequestId::next(),
            hook,
            action,
            session_id: ses.clone(),
            actor: ExecutionActor::new("human:local", ExecutionActorKind::HumanUser),
            identity: ExecutionIdentity::human_user(),
            context: ExecutionContext {
                host_app_id: HostApplicationId::new("edda"),
                host_capabilities: vec!["workspace".into(), "terminal".into()],
                origin: ExecutionOrigin::InteractiveUi,
                scopes: vec![ws.clone()],
                active_scope: Some(ws.clone()),
                scope_target_digest: digest_1.clone(),
                policy_epoch: 1,
                snapshot: None,
            },
            targets: vec![ExecutionTarget::Scope {
                scope: ws.clone(),
                protection: prot_true,
            }],
            resources: Vec::new(),
            required_capability: None,
            payload_hash: payload_hash.clone(),
            payload_bytes: payload.len(),
            preview: Some(payload),
            coverage_domain: CoverageDomain::CommandExec,
            observed_coverage: ExecutionCoverage::Observed,
            policy_hash: policy_hash_1.clone(),
            any_protected: true,
            shell_capable_preexec: true,
            is_protection_downgrade: false,
            legacy_policy_request: None,
        };
        let verdict = coord.evaluate(&req, &[], &confirm_rule, None);
        assert_eq!(verdict.decision, ExecutionDecision::Confirm);

        let now = Instant::now();
        let op = PendingOperation::new(
            req.clone(),
            verdict,
            format!("kind-{idx}"),
            now + Duration::from_secs(30),
            None,
        );

        // TOCTOU drifts fail closed: epoch, digest, payload, policy, protection, expiry.
        assert!(
            op.revalidate_and_issue_token_at(
                &coord,
                &RevalidationContext {
                    current_epoch: PolicyEpoch::new(2),
                    current_target_digest: &digest_1,
                    current_payload_hash: &payload_hash,
                    current_policy_hash: &policy_hash_1,
                    current_protected: true,
                    token_ttl: Duration::from_secs(30),
                    now,
                },
            )
            .is_err()
        );
        assert!(
            op.revalidate_and_issue_token_at(
                &coord,
                &RevalidationContext {
                    current_epoch: PolicyEpoch::new(1),
                    current_target_digest: &digest_2,
                    current_payload_hash: &payload_hash,
                    current_policy_hash: &policy_hash_1,
                    current_protected: false,
                    token_ttl: Duration::from_secs(30),
                    now,
                },
            )
            .is_err()
        );
        assert!(
            op.revalidate_and_issue_token_at(
                &coord,
                &RevalidationContext {
                    current_epoch: PolicyEpoch::new(1),
                    current_target_digest: &digest_1,
                    current_payload_hash: &payload_hash,
                    current_policy_hash: &policy_hash_1,
                    current_protected: true,
                    token_ttl: Duration::from_secs(30),
                    now: now + Duration::from_secs(31),
                },
            )
            .is_err()
        );
        // Payload hash drift & policy hash drift fail closed.
        assert!(
            op.revalidate_and_issue_token_at(
                &coord,
                &RevalidationContext {
                    current_epoch: PolicyEpoch::new(1),
                    current_target_digest: &digest_1,
                    current_payload_hash: "drifted-payload-hash",
                    current_policy_hash: &policy_hash_1,
                    current_protected: true,
                    token_ttl: Duration::from_secs(30),
                    now,
                },
            )
            .is_err()
        );
        assert!(
            op.revalidate_and_issue_token_at(
                &coord,
                &RevalidationContext {
                    current_epoch: PolicyEpoch::new(1),
                    current_target_digest: &digest_1,
                    current_payload_hash: &payload_hash,
                    current_policy_hash: "drifted-policy-hash",
                    current_protected: true,
                    token_ttl: Duration::from_secs(30),
                    now,
                },
            )
            .is_err()
        );

        // Matching state issues token; explicit revocation fails consume; fresh issue consumes once.
        let cancel_tok = op
            .revalidate_and_issue_token_at(
                &coord,
                &RevalidationContext {
                    current_epoch: PolicyEpoch::new(1),
                    current_target_digest: &digest_1,
                    current_payload_hash: &payload_hash,
                    current_policy_hash: &policy_hash_1,
                    current_protected: true,
                    token_ttl: Duration::from_secs(30),
                    now,
                },
            )
            .expect("issue token before cancel");
        cancel_tok.revoke();
        let binding = AuthorizationBinding {
            host_app_id: &req.context.host_app_id,
            action,
            session_id: &ses,
            actor_id: &req.actor.id,
            scope_target_digest: &digest_1,
            payload_hash: &payload_hash,
            policy_hash: &policy_hash_1,
            protection_protected: true,
        };
        assert_eq!(
            cancel_tok.consume(&binding),
            Err(AuthorizationError::Revoked)
        );

        let token = op
            .revalidate_and_issue_token_at(
                &coord,
                &RevalidationContext {
                    current_epoch: PolicyEpoch::new(1),
                    current_target_digest: &digest_1,
                    current_payload_hash: &payload_hash,
                    current_policy_hash: &policy_hash_1,
                    current_protected: true,
                    token_ttl: Duration::from_secs(30),
                    now,
                },
            )
            .expect("valid revalidation");

        assert!(token.consume(&binding).is_ok());
        assert_eq!(
            token.consume(&binding),
            Err(AuthorizationError::AlreadyConsumed)
        );
    }

    // AdapterToolCall & ControlOperation TOCTOU revalidation check against ScopeTargetDigest::compute
    // when protection/epoch/policy_revision mutates between evaluation and confirmation.
    let ctrl_pane = ScopeRef::terminal("win:1:pane:99");
    let ctrl_digest_before = ScopeTargetDigest::compute(1, &[(ctrl_pane.clone(), prot_true)]);
    let ctrl_digest_after = ScopeTargetDigest::compute(2, &[(ctrl_pane.clone(), prot_false)]);
    let ctrl_payload_hash = ExecutionRequest::hash_payload(b"aws s3 ls");
    let ctrl_req = ExecutionRequest {
        request_id: ExecutionRequestId::next(),
        hook: ExecutionHookKind::BeforeExternalWrite,
        action: ExecutionAction::ExternalWrite,
        session_id: ExecutionSessionId::new("edda:win:1:pane:99"),
        actor: ExecutionActor::new("mcp:agent", ExecutionActorKind::McpClient),
        identity: ExecutionIdentity::declared("mcp:agent", ExecutionActorKind::McpClient),
        context: ExecutionContext {
            host_app_id: HostApplicationId::new("edda"),
            host_capabilities: vec!["terminal".into()],
            origin: ExecutionOrigin::ControlSocket,
            scopes: vec![ctrl_pane.clone()],
            active_scope: Some(ctrl_pane),
            scope_target_digest: ctrl_digest_before.clone(),
            policy_epoch: 1,
            snapshot: None,
        },
        targets: vec![ExecutionTarget::Pane {
            window_id: 1,
            tab_id: 1,
            pane_id: 99,
            protection: prot_true,
        }],
        resources: Vec::new(),
        required_capability: None,
        payload_hash: ctrl_payload_hash.clone(),
        payload_bytes: 9,
        preview: Some("aws s3 ls".to_owned()),
        coverage_domain: CoverageDomain::CommandExec,
        observed_coverage: ExecutionCoverage::Observed,
        policy_hash: policy_hash_1.clone(),
        any_protected: true,
        shell_capable_preexec: false,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    };
    let ctrl_verdict = coord.evaluate(&ctrl_req, &[], &confirm_rule, None);
    let now = Instant::now();
    let ctrl_op = PendingOperation::new(
        ctrl_req,
        ctrl_verdict,
        "ControlOperation".to_owned(),
        now + Duration::from_secs(30),
        None,
    );
    assert!(
        ctrl_op
            .revalidate_and_issue_token_at(
                &coord,
                &RevalidationContext {
                    current_epoch: PolicyEpoch::new(2),
                    current_target_digest: &ctrl_digest_after,
                    current_payload_hash: &ctrl_payload_hash,
                    current_policy_hash: &policy_hash_1,
                    current_protected: false,
                    token_ttl: Duration::from_secs(30),
                    now,
                },
            )
            .is_err(),
        "ControlOperation must fail TOCTOU revalidation on target digest/protection drift"
    );
}
