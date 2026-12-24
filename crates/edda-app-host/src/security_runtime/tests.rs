use super::*;
use crate::credential_broker::{InMemorySecretStore, SecretLeaseRequest, SecretRefId, SecretValue};
use crate::execution::{
    CoverageDomain, ExecutionAction, ExecutionContext, ExecutionCoverage, ExecutionDecision,
    ExecutionHookKind, ExecutionRequestId, ResourceKind, SensitivityTier,
};
use crate::identity::{ExecutionActor, ExecutionActorKind, ExecutionIdentity};
use crate::policy::{PolicyDecisionKind, PolicyEnforcement, PolicyScopeLevel, ScopedPolicyRule};
use crate::protection::sha256_hex;
use edda_security_core::scopes::{HostApplicationId, ScopeRef};
use std::path::PathBuf;

fn temp_runtime_root(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "edda-sec-runtime-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn runtime_shares_single_coverage_registry_and_preserves_leases_across_reload() {
    let root = temp_runtime_root("reload");
    let host_cfg = HostAppConfig::isolated_in(
        &root,
        HostApplicationId::new("edda-test"),
        "Edda Test",
        vec!["terminal".to_owned()],
    );
    let audit_cfg = AuditConfig::new(host_cfg.audit_dir(), host_cfg.app_id.clone());
    let store = Arc::new(InMemorySecretStore::new());
    let ref_id = SecretRefId::for_profile("prod", "API_KEY").unwrap();
    store
        .store_secret(
            &ref_id,
            SecretValue::new("super-secret-value-12345").unwrap(),
        )
        .unwrap();

    let coord = Arc::new(ExecutionCoordinator::new());
    let rt = ProductionSecurityRuntime::new_isolated(
        Arc::clone(&coord),
        host_cfg,
        audit_cfg,
        FsPolicyConfig {
            allowed_roots: vec![root.clone()],
            ..FsPolicyConfig::default()
        },
        store,
    )
    .expect("runtime init");

    let sid = ExecutionSessionId::new("ses-rt-1");
    let _ = rt.coordinator.coverage_registry().update_domain(
        &sid,
        CoverageDomain::CommandExec,
        ExecutionCoverage::Enforced,
        "initial sandbox",
    );
    assert_eq!(
        rt.sandbox
            .coverage_registry()
            .expect("sandbox shares coverage registry")
            .snapshot(&sid)
            .get(CoverageDomain::CommandExec),
        ExecutionCoverage::Enforced
    );

    let ws = ScopeRef::workspace("prod");
    let digest = ScopeTargetDigest::compute(1, &[]);
    let lease_req = SecretLeaseRequest {
        ref_id: ref_id.clone(),
        session_id: sid.clone(),
        actor: ExecutionActor::new("human:local", ExecutionActorKind::HumanUser),
        identity: ExecutionIdentity::human_user(),
        context: ExecutionContext {
            host_app_id: rt.host_config.app_id.clone(),
            host_capabilities: vec![],
            origin: crate::execution::ExecutionOrigin::InteractiveUi,
            scopes: vec![ws.clone()],
            active_scope: Some(ws.clone()),
            scope_target_digest: digest,
            policy_epoch: 1,
            snapshot: None,
        },
        scope: ws,
        sensitivity: SensitivityTier::Restricted,
        observed_coverage: ExecutionCoverage::Enforced,
        policy_hash: sha256_hex(b"p1"),
        any_protected: false,
        ttl: Duration::from_secs(60),
        single_use: true,
    };
    let allow_rule = ScopedPolicyRule {
        rule_id: "allow-prod-secret".to_owned(),
        scope_level: PolicyScopeLevel::Workspace,
        scope_id: Some("prod".to_owned()),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Allow,
        reason: "Allowed".to_owned(),
        reason_es: None,
        code: None,
    };
    let lease = {
        let broker = rt.credential_broker.read().unwrap();
        broker
            .request_secret_lease(&lease_req, &[], &[allow_rule], None, None)
            .expect("lease issued")
    };

    let next_epoch = rt.reload_policies_in_place(Some(FsPolicyConfig {
        allowed_roots: vec![root.join("next")],
        ..FsPolicyConfig::default()
    }));
    assert_eq!(next_epoch, PolicyEpoch::new(2));
    assert_eq!(
        rt.active_fs_mediator().config().allowed_roots,
        vec![root.join("next")]
    );
    // Coverage registry and active lease are preserved in-place across reload!
    assert_eq!(
        rt.coordinator
            .coverage_registry()
            .snapshot(&sid)
            .get(CoverageDomain::CommandExec),
        ExecutionCoverage::Enforced
    );
    assert!(!lease.is_revoked());
    let val = lease.take_secret().expect("lease still valid after reload");
    assert_eq!(
        val.expose_for_injection().unwrap(),
        "super-secret-value-12345"
    );

    rt.shutdown();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn pending_operation_revalidation_detects_drift_and_issues_token_when_unchanged() {
    let coord = ExecutionCoordinator::new();
    let digest = ScopeTargetDigest::compute(1, &[]);
    let payload_hash = ExecutionRequest::hash_payload(b"ls -la");
    let policy_hash = sha256_hex(b"pol");
    let req = ExecutionRequest {
        request_id: ExecutionRequestId::next(),
        hook: ExecutionHookKind::BeforeProcessSpawn,
        action: ExecutionAction::ProcessSpawn,
        session_id: ExecutionSessionId::new("ses-pending"),
        actor: ExecutionActor::new("human:local", ExecutionActorKind::HumanUser),
        identity: ExecutionIdentity::human_user(),
        context: ExecutionContext {
            host_app_id: HostApplicationId::new("edda"),
            host_capabilities: vec![],
            origin: crate::execution::ExecutionOrigin::InteractiveUi,
            scopes: vec![],
            active_scope: None,
            scope_target_digest: digest.clone(),
            policy_epoch: 1,
            snapshot: None,
        },
        targets: vec![],
        resources: vec![crate::execution::ExecutionResource::sanitized(
            ResourceKind::Process,
            "ls",
            ScopeRef::application("edda"),
            SensitivityTier::Internal,
        )],
        required_capability: None,
        payload_hash: payload_hash.clone(),
        payload_bytes: 6,
        preview: Some("ls -la".to_owned()),
        coverage_domain: CoverageDomain::ProcessTree,
        observed_coverage: ExecutionCoverage::Observed,
        policy_hash: policy_hash.clone(),
        any_protected: false,
        shell_capable_preexec: true,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    };
    let rule = ScopedPolicyRule {
        rule_id: "confirm-spawn".to_owned(),
        scope_level: PolicyScopeLevel::Global,
        scope_id: None,
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Confirm,
        reason: "Confirm spawn".to_owned(),
        reason_es: None,
        code: None,
    };
    let verdict = coord.evaluate(&req, &[], &[rule], None);
    assert_eq!(verdict.decision, ExecutionDecision::Confirm);

    let now = Instant::now();
    let op = PendingOperation::new(
        req,
        verdict,
        "spawn_op",
        now + Duration::from_secs(30),
        None,
    );
    assert!(op.display.can_authorize);

    // Epoch drift fails closed.
    assert!(
        op.revalidate_and_issue_token_at(
            &coord,
            &RevalidationContext {
                current_epoch: PolicyEpoch::new(2),
                current_target_digest: &digest,
                current_payload_hash: &payload_hash,
                current_policy_hash: &policy_hash,
                current_protected: false,
                token_ttl: Duration::from_secs(30),
                now,
            },
        )
        .is_err()
    );

    // Unchanged invariants issue valid token.
    let tok = op
        .revalidate_and_issue_token_at(
            &coord,
            &RevalidationContext {
                current_epoch: PolicyEpoch::new(1),
                current_target_digest: &digest,
                current_payload_hash: &payload_hash,
                current_policy_hash: &policy_hash,
                current_protected: false,
                token_ttl: Duration::from_secs(30),
                now,
            },
        )
        .expect("valid token");
    assert!(!tok.is_consumed());
    assert!(ConfirmOutcome::Approved.is_approved());
    assert!(!ConfirmOutcome::Cancelled.is_approved());

    let spawn_req = PendingSpawnRequest {
        cwd: PathBuf::from("/tmp"),
        wsl_cwd: None,
        command: Some(("echo".to_owned(), vec!["hi".to_owned()])),
        profile: Some("prod".to_owned()),
        group_id: Some(7),
        use_profile_dir: true,
        target: LaunchTarget::UserShell,
        title: Some("Prod".to_owned()),
    };
    let secret_req = PendingSecretLaunchRequest {
        profile_ids: vec!["prod".to_owned()],
        base_cwd: PathBuf::from("/tmp"),
        group_id: Some(7),
        target_pane_id: Some(1),
        session_id: ExecutionSessionId::new("ses-pending"),
    };
    assert_eq!(spawn_req.profile.as_deref(), Some("prod"));
    assert_eq!(secret_req.profile_ids, vec!["prod".to_owned()]);
    let _ = global_security_runtime();
}
