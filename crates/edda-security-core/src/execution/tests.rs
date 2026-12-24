use super::*;
use crate::identity::ExecutionActorKind;
use crate::protection::{ProtectionOrigin, ProtectionOverride, resolve_protection};

fn sample_request(
    hook: ExecutionHookKind,
    action: ExecutionAction,
    coverage: ExecutionCoverage,
    protected: bool,
) -> ExecutionRequest {
    let prot = if protected {
        resolve_protection(
            ProtectionOverride::Protected,
            ProtectionOrigin::WorkspaceRule,
            false,
        )
    } else {
        resolve_protection(ProtectionOverride::Inherit, ProtectionOrigin::None, false)
    };
    let ws = ScopeRef::workspace("prod");
    let digest = ScopeTargetDigest::compute(1, &[(ws.clone(), prot)]);
    ExecutionRequest {
        request_id: ExecutionRequestId::next(),
        hook,
        action,
        session_id: ExecutionSessionId::new("ses-1"),
        actor: ExecutionActor::new("agent:codex", ExecutionActorKind::AgentAdapter),
        identity: ExecutionIdentity::declared("agent:codex", ExecutionActorKind::AgentAdapter),
        context: ExecutionContext {
            host_app_id: HostApplicationId::new("headless-workspace-host"),
            host_capabilities: vec!["workspace".into(), "agent".into(), "session".into()],
            origin: ExecutionOrigin::HeadlessHost,
            scopes: vec![ws.clone()],
            active_scope: Some(ws),
            scope_target_digest: digest,
            policy_epoch: 1,
            snapshot: None,
        },
        targets: Vec::new(),
        resources: vec![ExecutionResource::sanitized(
            ResourceKind::Tool,
            "bash://sk-proj-1234567890abcdefghijklmnop",
            ScopeRef::agent("codex"),
            SensitivityTier::Protected,
        )],
        required_capability: Some(ExecutionCapability::InvokeTool),
        payload_hash: ExecutionRequest::hash_payload(b"aws s3 rm s3://bucket --recursive"),
        payload_bytes: 33,
        preview: Some("OPENAI_API_KEY=sk-proj-1234567890abcdefghijklmnop".to_owned()),
        coverage_domain: CoverageDomain::ToolCall,
        observed_coverage: coverage,
        policy_hash: sha256_hex(b"policy-v1"),
        any_protected: protected,
        shell_capable_preexec: true,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    }
}

#[test]
fn all_nineteen_execution_hooks_roundtrip_and_fit_bitmask() {
    assert_eq!(ExecutionHookKind::ALL.len(), 19);
    let mut combined_mask = 0usize;
    for hook in ExecutionHookKind::ALL {
        let s = hook.as_str();
        assert_eq!(ExecutionHookKind::from_str_name(s), Some(hook));
        let json = serde_json::to_string(&hook).unwrap();
        assert_eq!(
            serde_json::from_str::<ExecutionHookKind>(&json).unwrap(),
            hook
        );
        assert_eq!(combined_mask & hook.bit(), 0);
        combined_mask |= hook.bit();
    }
    assert_eq!(combined_mask.count_ones(), 19);
    assert!(ExecutionHookKind::AfterAction.is_post_hoc());
    assert!(!ExecutionHookKind::BeforeToolCall.is_post_hoc());
}

#[test]
fn coordinator_zero_allocation_fast_path_respects_bitmasks() {
    let coord = ExecutionCoordinator::new();
    assert_eq!(
        coord.evaluate_fast_or_skip(ExecutionHookKind::BeforeToolCall, true),
        FastPathOutcome::AllowNoAlloc
    );
    // Native rule requires evaluation even if no plugin is interested.
    assert_eq!(
        coord.evaluate_fast_or_skip(ExecutionHookKind::BeforeToolCall, false),
        FastPathOutcome::EvaluateFull
    );

    let rev = coord.set_interested_hooks_mask(ExecutionHookKind::BeforeToolCall.bit());
    assert_eq!(rev, 2);
    assert_eq!(
        coord.evaluate_fast_or_skip(ExecutionHookKind::BeforeToolCall, true),
        FastPathOutcome::EvaluateFull
    );
    assert_eq!(
        coord.evaluate_fast_or_skip(ExecutionHookKind::BeforeFileRead, true),
        FastPathOutcome::AllowNoAlloc
    );
}

#[test]
fn human_authorization_token_enforces_single_use_and_all_bindings() {
    let coord = ExecutionCoordinator::new();
    let req = sample_request(
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        ExecutionCoverage::Cooperative,
        true,
    );
    let policies = vec![ExecutionPolicy::new(
        "p1",
        ExecutionScope::Workspace("prod".into()),
        EnforcementLevel::Mandatory,
        Some(ExecutionCoverage::Cooperative),
    )];
    let rules = vec![ScopedPolicyRule {
        rule_id: "confirm-tool".into(),
        scope_level: PolicyScopeLevel::Workspace,
        scope_id: Some("prod".into()),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Confirm,
        reason: "Confirm tool call".into(),
        reason_es: None,
        code: None,
    }];

    let verdict = coord.evaluate(&req, &policies, &rules, None);
    assert_eq!(verdict.decision, ExecutionDecision::Confirm);
    let token = coord
        .issue_authorization_token(&req, &verdict, Duration::from_secs(30))
        .expect("confirm verdict issues token");

    let valid_binding = AuthorizationBinding {
        host_app_id: &req.context.host_app_id,
        action: req.action,
        session_id: &req.session_id,
        actor_id: &req.actor.id,
        scope_target_digest: &req.context.scope_target_digest,
        payload_hash: &req.payload_hash,
        policy_hash: &req.policy_hash,
        protection_protected: req.any_protected,
    };

    // 1. Wrong host_app_id fails without consuming.
    let other_host = HostApplicationId::new("edda");
    assert_eq!(
        token.consume(&AuthorizationBinding {
            host_app_id: &other_host,
            ..valid_binding
        }),
        Err(AuthorizationError::HostMismatch)
    );
    // 2. Wrong action fails without consuming.
    assert_eq!(
        token.consume(&AuthorizationBinding {
            action: ExecutionAction::FileWrite,
            ..valid_binding
        }),
        Err(AuthorizationError::ActionMismatch)
    );
    // 3. Wrong session fails without consuming.
    let other_ses = ExecutionSessionId::new("ses-2");
    assert_eq!(
        token.consume(&AuthorizationBinding {
            session_id: &other_ses,
            ..valid_binding
        }),
        Err(AuthorizationError::SessionMismatch)
    );
    // 4. Wrong actor fails without consuming.
    let other_actor = ActorId::new("agent:other");
    assert_eq!(
        token.consume(&AuthorizationBinding {
            actor_id: &other_actor,
            ..valid_binding
        }),
        Err(AuthorizationError::ActorMismatch)
    );
    // 5. Wrong scope_target_digest fails without consuming.
    let other_digest = ScopeTargetDigest::compute(2, &[]);
    assert_eq!(
        token.consume(&AuthorizationBinding {
            scope_target_digest: &other_digest,
            ..valid_binding
        }),
        Err(AuthorizationError::TargetDigestMismatch)
    );
    // 6. Wrong payload_hash fails without consuming.
    assert_eq!(
        token.consume(&AuthorizationBinding {
            payload_hash: "deadbeef",
            ..valid_binding
        }),
        Err(AuthorizationError::PayloadMismatch)
    );
    // 7. Wrong policy_hash fails without consuming.
    assert_eq!(
        token.consume(&AuthorizationBinding {
            policy_hash: "stale-policy",
            ..valid_binding
        }),
        Err(AuthorizationError::PolicyMismatch)
    );
    // 8. Protection state drift fails without consuming.
    assert_eq!(
        token.consume(&AuthorizationBinding {
            protection_protected: false,
            ..valid_binding
        }),
        Err(AuthorizationError::ProtectionChanged)
    );
    // 9. Expired fails without consuming.
    assert_eq!(
        token.consume_at(&valid_binding, token.expires_at + Duration::from_secs(1)),
        Err(AuthorizationError::Expired)
    );
    assert!(!token.is_consumed());

    // 10. Valid consume succeeds once; replay fails.
    assert_eq!(token.consume(&valid_binding), Ok(()));
    assert!(token.is_consumed());
    assert_eq!(
        token.consume(&valid_binding),
        Err(AuthorizationError::AlreadyConsumed)
    );

    // 11. Revoked token fails even if never consumed.
    let token2 = coord
        .issue_authorization_token(&req, &verdict, Duration::from_secs(30))
        .unwrap();
    token2.revoke();
    assert!(token2.is_revoked());
    assert_eq!(
        token2.consume(&valid_binding),
        Err(AuthorizationError::Revoked)
    );
}

#[test]
fn coverage_minimum_and_downgrade_detection_fail_closed() {
    let coord = ExecutionCoordinator::new();
    let ses_id = ExecutionSessionId::new("ses-cov");
    let reg = coord.coverage_registry();

    assert!(
        reg.update_domain(
            &ses_id,
            CoverageDomain::FileSystem,
            ExecutionCoverage::Enforced,
            "sandbox active"
        )
        .is_some()
    );
    let ev = reg
        .update_domain(
            &ses_id,
            CoverageDomain::FileSystem,
            ExecutionCoverage::Degraded,
            "process escaped",
        )
        .expect("downgrade emits event");
    assert!(ev.transition.is_downgrade);
    assert_eq!(ev.transition.previous, ExecutionCoverage::Enforced);
    assert_eq!(ev.transition.current, ExecutionCoverage::Degraded);
    assert_eq!(reg.drain_events().len(), 2);

    let req = sample_request(
        ExecutionHookKind::BeforeFileWrite,
        ExecutionAction::FileWrite,
        ExecutionCoverage::Degraded,
        true,
    );

    // Mandatory policy requiring Enforced fails closed (Confirm, never Allow).
    let mandatory_policy = vec![ExecutionPolicy::new(
        "fs-enforced",
        ExecutionScope::Session(ses_id.clone()),
        EnforcementLevel::Mandatory,
        Some(ExecutionCoverage::Enforced),
    )];
    let verdict = coord.evaluate(&req, &mandatory_policy, &[], None);
    assert_eq!(verdict.decision, ExecutionDecision::Confirm);
    assert!(verdict.coverage_deficit);

    // HostMandatory policy requiring Enforced denies immediately.
    let host_policy = vec![ExecutionPolicy::new(
        "fs-host-enforced",
        ExecutionScope::Session(ses_id),
        EnforcementLevel::HostMandatory,
        Some(ExecutionCoverage::Enforced),
    )];
    let host_verdict = coord.evaluate(&req, &host_policy, &[], None);
    assert_eq!(host_verdict.decision, ExecutionDecision::Deny);
    assert!(host_verdict.blocked_by_host_mandatory);
}

#[test]
fn after_action_never_blocks_and_external_requests_are_redacted() {
    struct DenyEvaluator;
    impl ExecutionPluginEvaluator for DenyEvaluator {
        fn evaluate_execution_hook(&self, req: &ExecutionRequest) -> Vec<PolicyPluginVerdict> {
            // Secret Shield must have redacted secrets before reaching the evaluator!
            assert!(!req.preview.as_deref().unwrap_or("").contains("1234567890"));
            assert!(!req.resources[0].uri_or_id.contains("1234567890"));
            vec![PolicyPluginVerdict {
                plugin_id: "p".into(),
                plugin_name: "P".into(),
                enforcement: PolicyEnforcement::Mandatory,
                decision: PolicyDecisionKind::Deny,
                reason: Some("cannot reverse".into()),
                code: None,
                timed_out: false,
                failed: false,
            }]
        }
    }

    let coord = ExecutionCoordinator::new();
    let req = sample_request(
        ExecutionHookKind::AfterAction,
        ExecutionAction::ToolCall,
        ExecutionCoverage::Observed,
        true,
    );
    let verdict = coord.evaluate(&req, &[], &[], Some(&DenyEvaluator));
    assert_eq!(verdict.decision, ExecutionDecision::Allow);
}

#[test]
fn issue_authorization_token_rejects_mismatched_verdict_bindings() {
    let coord = ExecutionCoordinator::new();
    let req = sample_request(
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        ExecutionCoverage::Cooperative,
        true,
    );
    let rules = vec![ScopedPolicyRule {
        rule_id: "confirm-tool".into(),
        scope_level: PolicyScopeLevel::Workspace,
        scope_id: Some("prod".into()),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Confirm,
        reason: "Confirm tool call".into(),
        reason_es: None,
        code: None,
    }];
    let verdict = coord.evaluate(&req, &[], &rules, None);
    assert_eq!(verdict.decision, ExecutionDecision::Confirm);

    // Mismatched request_id
    let mut bad_req_id = verdict.clone();
    bad_req_id.request_id = ExecutionRequestId::next();
    assert_eq!(
        coord
            .issue_authorization_token(&req, &bad_req_id, Duration::from_secs(30))
            .unwrap_err(),
        AuthorizationError::RequestMismatch
    );

    // Mismatched payload_hash
    let mut bad_payload = verdict.clone();
    bad_payload.payload_hash = sha256_hex(b"different-payload");
    assert_eq!(
        coord
            .issue_authorization_token(&req, &bad_payload, Duration::from_secs(30))
            .unwrap_err(),
        AuthorizationError::PayloadMismatch
    );

    // Mismatched policy_hash
    let mut bad_policy = verdict.clone();
    bad_policy.policy_hash = sha256_hex(b"different-policy");
    assert_eq!(
        coord
            .issue_authorization_token(&req, &bad_policy, Duration::from_secs(30))
            .unwrap_err(),
        AuthorizationError::PolicyMismatch
    );

    // Mismatched scope_target_digest
    let mut bad_digest = verdict.clone();
    bad_digest.scope_target_digest = ScopeTargetDigest::compute(99, &[]);
    assert_eq!(
        coord
            .issue_authorization_token(&req, &bad_digest, Duration::from_secs(30))
            .unwrap_err(),
        AuthorizationError::TargetDigestMismatch
    );

    // Matching verdict succeeds
    assert!(
        coord
            .issue_authorization_token(&req, &verdict, Duration::from_secs(30))
            .is_ok()
    );
}

#[test]
fn aggregate_coverage_headline_never_masks_degraded_or_unavailable_with_adapter() {
    // 1. Adapter active (ToolCall=Cooperative) but OS FileSystem/Network Unavailable => Unavailable (never Cooperative).
    let mut adapter_only = SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Observed);
    let _ = adapter_only.update(
        CoverageDomain::ToolCall,
        ExecutionCoverage::Cooperative,
        "adapter",
    );
    let _ = adapter_only.update(
        CoverageDomain::FileSystem,
        ExecutionCoverage::Unavailable,
        "no sandbox",
    );
    let _ = adapter_only.update(
        CoverageDomain::Network,
        ExecutionCoverage::Unavailable,
        "no sandbox",
    );
    let breakdown = aggregate_coverage_headline(&adapter_only);
    assert_eq!(breakdown.headline, ExecutionCoverage::Unavailable);
    assert!(breakdown.has_adapter_masking_risk);
    assert!(
        breakdown
            .unavailable_domains
            .contains(&CoverageDomain::FileSystem)
    );

    // 2. Degraded beats Unavailable, Cooperative, and Enforced.
    let mut degraded = SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Enforced);
    let _ = degraded.update(
        CoverageDomain::ToolCall,
        ExecutionCoverage::Cooperative,
        "adapter",
    );
    let _ = degraded.update(
        CoverageDomain::Network,
        ExecutionCoverage::Unavailable,
        "no netns",
    );
    let _ = degraded.update(
        CoverageDomain::ProcessTree,
        ExecutionCoverage::Degraded,
        "pid mismatch",
    );
    let degraded_breakdown = aggregate_coverage_headline(&degraded);
    assert_eq!(degraded_breakdown.headline, ExecutionCoverage::Degraded);
    assert!(degraded_breakdown.has_adapter_masking_risk);

    // 3. Full OS enforcement with Cooperative ToolCall => Enforced.
    let mut strict = SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Enforced);
    let _ = strict.update(
        CoverageDomain::ToolCall,
        ExecutionCoverage::Cooperative,
        "host+adapter",
    );
    let strict_breakdown = aggregate_coverage_headline(&strict);
    assert_eq!(strict_breakdown.headline, ExecutionCoverage::Enforced);
    assert!(!strict_breakdown.has_adapter_masking_risk);

    // 4. Cooperative network broker + Observed OS domains => Cooperative.
    let mut coop = SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Observed);
    let _ = coop.update(
        CoverageDomain::ToolCall,
        ExecutionCoverage::Cooperative,
        "adapter",
    );
    let coop_breakdown = aggregate_coverage_headline(&coop);
    assert_eq!(coop_breakdown.headline, ExecutionCoverage::Cooperative);
    assert!(!coop_breakdown.has_adapter_masking_risk);
}

#[test]
fn confirmation_revalidation_and_r6_display_metadata_enforce_toctou_and_deny_rules() {
    let coord = ExecutionCoordinator::new();
    let now = Instant::now();
    let req = sample_request(
        ExecutionHookKind::BeforeToolCall,
        ExecutionAction::ToolCall,
        ExecutionCoverage::Cooperative,
        true,
    );
    let rules = vec![ScopedPolicyRule {
        rule_id: "deny-prod".into(),
        scope_level: PolicyScopeLevel::Workspace,
        scope_id: Some("prod".into()),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Deny,
        reason: "Production blocked".into(),
        reason_es: None,
        code: Some("prod_deny".into()),
    }];
    let deny_verdict = coord.evaluate(&req, &[], &rules, None);
    let meta = ConfirmationDisplayMetadata::from_request_and_verdict(&req, &deny_verdict, None);
    assert_eq!(meta.decision, ExecutionDecision::Deny);
    assert!(!meta.can_authorize);
    assert!(
        !meta
            .redacted_preview
            .as_deref()
            .unwrap_or("")
            .contains("1234567890")
    );
    assert_eq!(meta.triggering_plugins, vec!["deny-prod".to_owned()]);

    let reval = ConfirmationRevalidationSnapshot::from_request(&req, now + Duration::from_secs(30));
    assert_eq!(
        reval.validate_at(
            PolicyEpoch::new(1),
            &req.context.scope_target_digest,
            &req.payload_hash,
            &req.policy_hash,
            req.any_protected,
            now,
        ),
        Ok(())
    );
    assert_eq!(
        reval.validate_at(
            PolicyEpoch::new(2),
            &req.context.scope_target_digest,
            &req.payload_hash,
            &req.policy_hash,
            req.any_protected,
            now,
        ),
        Err(RevalidationError::PolicyEpochChanged {
            expected: 1,
            actual: 2
        })
    );
    assert_eq!(
        reval.validate_at(
            PolicyEpoch::new(1),
            &ScopeTargetDigest::compute(9, &[]),
            &req.payload_hash,
            &req.policy_hash,
            req.any_protected,
            now,
        ),
        Err(RevalidationError::TargetDigestMismatch)
    );
    assert_eq!(
        reval.validate_at(
            PolicyEpoch::new(1),
            &req.context.scope_target_digest,
            &req.payload_hash,
            &req.policy_hash,
            req.any_protected,
            now + Duration::from_secs(31),
        ),
        Err(RevalidationError::Expired)
    );
}
