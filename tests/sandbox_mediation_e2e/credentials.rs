use super::*;

#[test]
fn credential_broker_gates_leases_by_authorization_and_never_exposes_raw_secrets() {
    let tmp = temp_dir("cred-broker");
    let audit_log = Arc::new(
        AuditLog::open(AuditConfig::new(tmp.path().join("audit"), "edda")).expect("open audit"),
    );
    let coord = Arc::new(ExecutionCoordinator::new());
    let store = Arc::new(InMemorySecretStore::new());

    let raw_secret = "sk-proj-SYNTHETIC-TEST-SECRET-DO-NOT-LEAK-987654321";
    let ref_id = store
        .insert_literal("sec:prod:deploy_api_key", raw_secret)
        .expect("insert synthetic secret");

    // SecretRefId itself rejects raw secret literals.
    assert!(matches!(
        SecretRefId::parse(raw_secret),
        Err(CredentialBrokerError::InvalidSecretRef(_))
    ));

    let broker = CredentialBroker::new(
        "edda",
        Arc::clone(&store) as Arc<dyn edda::credential_broker::SecretStoreBackend>,
        Arc::clone(&coord),
    )
    .with_audit_log(Arc::clone(&audit_log));

    let prot = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::TabOverride,
        false,
    );
    let scope = ScopeRef::workspace("ws-prod");
    let digest = ScopeTargetDigest::compute(1, &[(scope.clone(), prot)]);
    let context = ExecutionContext {
        host_app_id: HostApplicationId::new("edda"),
        host_capabilities: vec!["workspace".to_owned(), "agent".to_owned()],
        origin: ExecutionOrigin::InteractiveUi,
        scopes: vec![scope.clone()],
        active_scope: Some(scope.clone()),
        scope_target_digest: digest,
        policy_epoch: 1,
        snapshot: None,
    };

    let make_lease_req = |identity: ExecutionIdentity| SecretLeaseRequest {
        ref_id: ref_id.clone(),
        session_id: ExecutionSessionId::new("ses-cred-1"),
        actor: ExecutionActor::new("agent:worker", ExecutionActorKind::AgentAdapter),
        identity,
        context: context.clone(),
        scope: scope.clone(),
        sensitivity: SensitivityTier::Restricted,
        observed_coverage: ExecutionCoverage::Enforced,
        policy_hash: sha256_hex(b"cred-policy-v1"),
        any_protected: true,
        ttl: Duration::from_secs(30),
        single_use: true,
    };

    let inspector = InspectingPolicyEvaluator::new();

    // 1. Confirm policy without HumanAuthorizationToken -> denied (AuthorizationRequired).
    let confirm_rules = vec![ScopedPolicyRule {
        rule_id: "confirm-secret".to_owned(),
        scope_level: PolicyScopeLevel::Workspace,
        scope_id: Some("ws-prod".to_owned()),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Confirm,
        reason: "Human confirmation required for secret lease".to_owned(),
        reason_es: None,
        code: Some("confirm_secret".to_owned()),
    }];
    let declared_req = make_lease_req(ExecutionIdentity::declared(
        "agent:worker",
        ExecutionActorKind::AgentAdapter,
    ));
    let missing_tok =
        broker.request_secret_lease(&declared_req, &[], &confirm_rules, Some(&inspector), None);
    assert!(matches!(
        missing_tok,
        Err(CredentialBrokerError::AuthorizationRequired(_))
    ));

    // 2. With valid single-use HumanAuthorizationToken -> lease issued!
    let (exec_req, verdict) =
        broker.evaluate_secret_access(&declared_req, &[], &confirm_rules, Some(&inspector));
    assert_eq!(verdict.decision, ExecutionDecision::Confirm);
    let token = coord
        .issue_authorization_token(&exec_req, &verdict, Duration::from_secs(30))
        .expect("issue Confirm token");

    let lease = broker
        .request_secret_lease(
            &declared_req,
            &[],
            &confirm_rules,
            Some(&inspector),
            Some(&token),
        )
        .expect("lease issued with valid token");

    // Replaying the same token MUST fail.
    let replay = broker.request_secret_lease(
        &declared_req,
        &[],
        &confirm_rules,
        Some(&inspector),
        Some(&token),
    );
    assert!(matches!(
        replay,
        Err(CredentialBrokerError::AuthorizationFailed(_))
    ));

    // 3. Debug/Display of SecretLease, SecretValue, and InMemorySecretStore MUST redact raw secret.
    let sv = SecretValue::new(raw_secret).expect("SecretValue");
    assert_eq!(format!("{sv:?}"), "[REDACTED]");
    assert_eq!(format!("{sv}"), "[REDACTED]");
    assert!(!format!("{lease:?}").contains(raw_secret));
    assert!(!format!("{lease}").contains(raw_secret));
    assert!(!format!("{store:?}").contains(raw_secret));

    // 4. Consume single-use lease at execution boundary; second use fails with LeaseConsumed.
    lease
        .with_secret(|val| assert_eq!(val, raw_secret))
        .expect("inject secret once");
    assert!(matches!(
        lease.with_secret(|_| ()),
        Err(CredentialBrokerError::LeaseConsumed(_))
    ));

    // 5. Allow policy with Declared (unverified) identity fails closed (`UntrustedIdentity`),
    //    while VerifiedChannel + Allow policy succeeds.
    let untrusted_allow =
        broker.request_secret_lease(&declared_req, &[], &[], Some(&inspector), None);
    assert!(matches!(
        untrusted_allow,
        Err(CredentialBrokerError::UntrustedIdentity(_))
    ));

    let mut verified_id =
        ExecutionIdentity::declared("agent:worker", ExecutionActorKind::AgentAdapter);
    verified_id.trust = IdentityTrust::VerifiedChannel;
    verified_id.channel_id = Some("uds-peercred".to_owned());
    let verified_req = make_lease_req(verified_id);
    let lease2 = broker
        .request_secret_lease(&verified_req, &[], &[], Some(&inspector), None)
        .expect("verified channel + explicit evaluator Allow succeeds");
    assert!(broker.revoke_lease(lease2.lease_id));
    assert!(matches!(
        lease2.with_secret(|_| ()),
        Err(CredentialBrokerError::LeaseRevoked(_))
    ));

    // 6. Verify policy plugins and AuditLog NEVER saw the raw secret value.
    let seen = inspector.seen_requests.lock().expect("lock seen");
    assert!(!seen.is_empty());
    for req_json in seen.iter() {
        assert!(!req_json.contains(raw_secret));
        assert!(req_json.contains("sec:prod:deploy_api_key"));
    }

    let exported = audit_log
        .export_redacted_ndjson(&AuditFilter::default())
        .expect("export audit");
    assert!(!exported.contains(raw_secret));
    let disk_ndjson =
        std::fs::read_to_string(audit_log.active_file_path()).expect("read audit.ndjson");
    assert!(!disk_ndjson.contains(raw_secret));
    assert!(disk_ndjson.contains("sec:prod:deploy_api_key"));

    audit_log.shutdown();
    let _ = ExecutionPolicy::new(
        "p-cov",
        ExecutionScope::Global,
        EnforcementLevel::Mandatory,
        Some(ExecutionCoverage::Enforced),
    );
}
