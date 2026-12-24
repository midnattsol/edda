use super::*;
use crate::audit::{AuditConfig, AuditFilter};
use edda_security_core::execution::{EnforcementLevel, ExecutionOrigin};
use edda_security_core::identity::{ExecutionActorKind, IdentityTrust};
use edda_security_core::policy::{
    PolicyDecisionKind, PolicyEnforcement, PolicyPluginVerdict, PolicyScopeLevel,
};
use edda_security_core::protection::{
    ProtectionOrigin, ProtectionOverride, ScopeTargetDigest, resolve_protection, sha256_hex,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

fn fresh_temp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "edda-cred-broker-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct SpyPlugin {
    seen_requests: Mutex<Vec<String>>,
    decision: PolicyDecisionKind,
}

impl ExecutionPluginEvaluator for SpyPlugin {
    fn evaluate_execution_hook(&self, req: &ExecutionRequest) -> Vec<PolicyPluginVerdict> {
        let json = serde_json::to_string(req).unwrap();
        self.seen_requests.lock().unwrap().push(json);
        vec![PolicyPluginVerdict {
            plugin_id: "spy-policy".to_owned(),
            plugin_name: "Spy Policy".to_owned(),
            enforcement: PolicyEnforcement::Mandatory,
            decision: self.decision,
            reason: Some("spy decision".to_owned()),
            code: Some("spy".to_owned()),
            timed_out: false,
            failed: false,
        }]
    }
}

fn sample_lease_req(ref_id: SecretRefId, trust: IdentityTrust) -> SecretLeaseRequest {
    let ws = ScopeRef::workspace("prod");
    let prot = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::WorkspaceRule,
        false,
    );
    let digest = ScopeTargetDigest::compute(1, &[(ws.clone(), prot)]);
    let mut identity = ExecutionIdentity::declared("agent:codex", ExecutionActorKind::AgentAdapter);
    identity.trust = trust;
    SecretLeaseRequest {
        ref_id,
        session_id: ExecutionSessionId::new("ses-broker"),
        actor: ExecutionActor::new("agent:codex", ExecutionActorKind::AgentAdapter),
        identity,
        context: ExecutionContext {
            host_app_id: HostApplicationId::new("headless-workspace-host"),
            host_capabilities: vec!["workspace".into(), "agent".into()],
            origin: ExecutionOrigin::HeadlessHost,
            scopes: vec![ws.clone()],
            active_scope: Some(ws.clone()),
            scope_target_digest: digest,
            policy_epoch: 1,
            snapshot: None,
        },
        scope: ws,
        sensitivity: SensitivityTier::Restricted,
        observed_coverage: ExecutionCoverage::Enforced,
        policy_hash: sha256_hex(b"policy-v1"),
        any_protected: true,
        ttl: Duration::from_secs(30),
        single_use: true,
    }
}

#[test]
fn broker_enforces_before_secret_access_and_never_leaks_raw_secrets() {
    let root = fresh_temp_dir("audit");
    let raw_secret = "sk-proj-superSecretTestValue9876543210abcdef";
    let store = Arc::new(InMemorySecretStore::new());
    let ref_id = store
        .insert_literal("sec:prod:openai_api_key", raw_secret)
        .unwrap();

    let audit = Arc::new(
        AuditLog::open(AuditConfig::new(root.clone(), "headless-workspace-host")).unwrap(),
    );
    let coord = Arc::new(ExecutionCoordinator::new());
    let broker = CredentialBroker::new("headless-workspace-host", store, Arc::clone(&coord))
        .with_audit_log(Arc::clone(&audit));

    let req = sample_lease_req(ref_id.clone(), IdentityTrust::VerifiedOs);
    let policies = vec![ExecutionPolicy::new(
        "sec-pol",
        edda_security_core::execution::ExecutionScope::Workspace("prod".into()),
        EnforcementLevel::Mandatory,
        Some(ExecutionCoverage::Cooperative),
    )];
    let spy_confirm = SpyPlugin {
        seen_requests: Mutex::new(Vec::new()),
        decision: PolicyDecisionKind::Confirm,
    };

    // 1. Confirm without HumanAuthorizationToken MUST fail.
    let err = broker
        .request_secret_lease(&req, &policies, &[], Some(&spy_confirm), None)
        .unwrap_err();
    assert!(matches!(
        err,
        CredentialBrokerError::AuthorizationRequired(_)
    ));

    // Verify policy plugin NEVER received raw secret bytes.
    for seen in spy_confirm.seen_requests.lock().unwrap().iter() {
        assert!(!seen.contains(raw_secret));
        assert!(seen.contains("sec:prod:openai_api_key"));
    }

    // 2. Confirm WITH valid HumanAuthorizationToken issues lease, redacts Debug/Display,
    //    and enforces single-use consumption.
    let (exec_req, verdict) =
        broker.evaluate_secret_access(&req, &policies, &[], Some(&spy_confirm));
    let token = coord
        .issue_authorization_token(&exec_req, &verdict, Duration::from_secs(30))
        .unwrap();
    let lease = broker
        .request_secret_lease(&req, &policies, &[], Some(&spy_confirm), Some(&token))
        .unwrap();

    let dbg = format!("{lease:?}");
    let disp = format!("{lease}");
    assert!(!dbg.contains(raw_secret));
    assert!(!disp.contains(raw_secret));
    assert!(dbg.contains("[REDACTED]"));

    // Replay of single-use HumanAuthorizationToken fails.
    let replay = broker
        .request_secret_lease(&req, &policies, &[], Some(&spy_confirm), Some(&token))
        .unwrap_err();
    assert!(matches!(
        replay,
        CredentialBrokerError::AuthorizationFailed(AuthorizationError::AlreadyConsumed)
    ));

    // Consume lease once at execution boundary.
    let extracted = lease.with_secret(|s| s.to_owned()).unwrap();
    assert_eq!(extracted, raw_secret);
    let second_use = lease.with_secret(|s| s.to_owned()).unwrap_err();
    assert!(matches!(
        second_use,
        CredentialBrokerError::LeaseConsumed(_)
    ));

    // 3. Policy Allow with untrusted identity MUST fail closed.
    let untrusted_req = sample_lease_req(ref_id.clone(), IdentityTrust::Declared);
    let allow_rules = vec![ScopedPolicyRule {
        rule_id: "allow-sec".into(),
        scope_level: PolicyScopeLevel::Workspace,
        scope_id: Some("prod".into()),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Allow,
        reason: "allow".into(),
        reason_es: None,
        code: None,
    }];
    let untrusted_err = broker
        .request_secret_lease(&untrusted_req, &policies, &allow_rules, None, None)
        .unwrap_err();
    assert!(matches!(
        untrusted_err,
        CredentialBrokerError::UntrustedIdentity(_)
    ));

    // 4. Policy Allow with VerifiedOs identity succeeds and can be revoked per-session.
    let mut multi_req = sample_lease_req(ref_id, IdentityTrust::VerifiedOs);
    multi_req.single_use = false;
    let lease2 = broker
        .request_secret_lease(&multi_req, &policies, &allow_rules, None, None)
        .unwrap();
    assert_eq!(broker.revoke_session_leases(&multi_req.session_id), 1);
    assert!(matches!(
        lease2.with_secret(|_| ()).unwrap_err(),
        CredentialBrokerError::LeaseRevoked(_)
    ));

    // 4b. Abstaining evaluator (returning empty vec) + empty scoped_rules + no token MUST fail closed.
    struct AbstainingPlugin;
    impl ExecutionPluginEvaluator for AbstainingPlugin {
        fn evaluate_execution_hook(&self, _req: &ExecutionRequest) -> Vec<PolicyPluginVerdict> {
            Vec::new()
        }
    }
    let abstain_err = broker
        .request_secret_lease(&req, &policies, &[], Some(&AbstainingPlugin), None)
        .unwrap_err();
    assert!(matches!(
        abstain_err,
        CredentialBrokerError::AuthorizationRequired(_)
    ));

    // 4c. Passing an already-consumed HumanAuthorizationToken in an Allow branch MUST fail.
    let consumed_token_err = broker
        .request_secret_lease(&req, &policies, &allow_rules, None, Some(&token))
        .unwrap_err();
    assert!(matches!(
        consumed_token_err,
        CredentialBrokerError::AuthorizationFailed(AuthorizationError::AlreadyConsumed)
    ));

    // 5. Verify AuditLog recorded ref_id ONLY and ZERO raw secret bytes.
    audit.flush().unwrap();
    let ndjson = audit
        .export_redacted_ndjson(&AuditFilter::default())
        .unwrap();
    assert!(!ndjson.contains(raw_secret));
    assert!(ndjson.contains("sec:prod:openai_api_key"));
    assert!(ndjson.contains("pre_delivery_only_cannot_retract_injected_child_env"));

    audit.shutdown();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn immediate_pre_delivery_revalidation_and_management_audit_work_without_leaks() {
    let root = fresh_temp_dir("reval");
    let raw_secret = "sk-ant-syntheticRevalSecret9876543210";
    let store = Arc::new(InMemorySecretStore::new());
    let audit = Arc::new(
        AuditLog::open(AuditConfig::new(root.clone(), "headless-workspace-host")).unwrap(),
    );
    let coord = Arc::new(ExecutionCoordinator::new());
    let broker = CredentialBroker::new("headless-workspace-host", store, Arc::clone(&coord))
        .with_audit_log(Arc::clone(&audit));

    let ref_id = SecretRefId::for_profile("prod", "API_KEY").unwrap();
    let actor = ExecutionActor::new("human:local", ExecutionActorKind::HumanUser);
    let scope = ScopeRef::workspace("prod");
    broker
        .store_secret_ref(
            &ref_id,
            SecretValue::new(raw_secret).unwrap(),
            &actor,
            &scope,
        )
        .unwrap();
    assert!(broker.contains_secret_ref(&ref_id).unwrap());

    let allow_rules = vec![ScopedPolicyRule {
        rule_id: "allow-sec".into(),
        scope_level: PolicyScopeLevel::Workspace,
        scope_id: Some("prod".into()),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Allow,
        reason: "allow".into(),
        reason_es: None,
        code: None,
    }];
    let req = sample_lease_req(ref_id.clone(), IdentityTrust::VerifiedOs);

    // 1. Policy/epoch drift at delivery time revokes lease and refuses secret.
    let lease_drift = broker
        .request_secret_lease(&req, &[], &allow_rules, None, None)
        .unwrap();
    assert_eq!(broker.active_lease_count(), 1);
    let drifted_ctx = SecretDeliveryContext {
        session_alive: true,
        session_id: &req.session_id,
        actor_id: &req.actor.id,
        scope: &req.scope,
        host_app_id: &req.context.host_app_id,
        policy_epoch: req.context.policy_epoch + 1,
        policy_hash: &req.policy_hash,
        scope_target_digest: &req.context.scope_target_digest,
        any_protected: req.any_protected,
    };
    assert!(matches!(
        broker
            .consume_lease_revalidated(&lease_drift, &drifted_ctx, None)
            .unwrap_err(),
        CredentialBrokerError::LeaseRevoked(_)
    ));
    assert!(lease_drift.is_revoked());
    assert_eq!(broker.active_lease_count(), 0);

    // 2. Policy escalation to Deny during pre-delivery re-evaluation revokes lease.
    let lease_escalated = broker
        .request_secret_lease(&req, &[], &allow_rules, None, None)
        .unwrap();
    let valid_ctx = SecretDeliveryContext {
        session_alive: true,
        session_id: &req.session_id,
        actor_id: &req.actor.id,
        scope: &req.scope,
        host_app_id: &req.context.host_app_id,
        policy_epoch: req.context.policy_epoch,
        policy_hash: &req.policy_hash,
        scope_target_digest: &req.context.scope_target_digest,
        any_protected: req.any_protected,
    };
    let deny_rules = vec![ScopedPolicyRule {
        rule_id: "deny-sec".into(),
        scope_level: PolicyScopeLevel::Workspace,
        scope_id: Some("prod".into()),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Deny,
        reason: "revoked by policy".into(),
        reason_es: None,
        code: None,
    }];
    assert!(matches!(
        broker
            .consume_lease_revalidated(
                &lease_escalated,
                &valid_ctx,
                Some(SecretDeliveryReeval {
                    request: &req,
                    policies: &[],
                    scoped_rules: &deny_rules,
                    evaluator: None,
                }),
            )
            .unwrap_err(),
        CredentialBrokerError::AccessDenied(_)
    ));
    assert!(lease_escalated.is_revoked());

    // 3. Valid pre-delivery revalidation delivers once and consumes lease cleanly.
    let lease_ok = broker
        .request_secret_lease(&req, &[], &allow_rules, None, None)
        .unwrap();
    let val = broker
        .consume_lease_revalidated(
            &lease_ok,
            &valid_ctx,
            Some(SecretDeliveryReeval {
                request: &req,
                policies: &[],
                scoped_rules: &allow_rules,
                evaluator: None,
            }),
        )
        .unwrap();
    assert_eq!(val.expose_for_injection().unwrap(), raw_secret);
    assert!(lease_ok.is_consumed());

    // 4. Actor / scope / delete revocations work and audit cleanly.
    let lease_actor = broker
        .request_secret_lease(&req, &[], &allow_rules, None, None)
        .unwrap();
    assert_eq!(broker.revoke_actor_leases(&req.actor.id), 1);
    assert!(lease_actor.is_revoked());

    let lease_scope = broker
        .request_secret_lease(&req, &[], &allow_rules, None, None)
        .unwrap();
    assert_eq!(broker.revoke_scope_leases(&req.scope), 1);
    assert!(lease_scope.is_revoked());

    let lease_del = broker
        .request_secret_lease(&req, &[], &allow_rules, None, None)
        .unwrap();
    broker.delete_secret_ref(&ref_id, &actor, &scope).unwrap();
    assert!(lease_del.is_revoked());
    assert!(!broker.contains_secret_ref(&ref_id).unwrap());

    audit.flush().unwrap();
    let ndjson = audit
        .export_redacted_ndjson(&AuditFilter::default())
        .unwrap();
    assert!(!ndjson.contains(raw_secret));
    assert!(ndjson.contains("secret_ref_created"));
    assert!(ndjson.contains("secret_ref_deleted"));
    assert!(ndjson.contains("secret_lease_consumed"));

    audit.shutdown();
    let _ = std::fs::remove_dir_all(&root);
}
