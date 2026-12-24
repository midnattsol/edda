use super::*;

struct CountingSecretStoreBackend {
    inner: InMemorySecretStore,
    fetch_count: AtomicUsize,
    fail_on_fetch: AtomicBool,
}

impl CountingSecretStoreBackend {
    fn new() -> Self {
        Self {
            inner: InMemorySecretStore::new(),
            fetch_count: AtomicUsize::new(0),
            fail_on_fetch: AtomicBool::new(false),
        }
    }

    fn fetches(&self) -> usize {
        self.fetch_count.load(Ordering::SeqCst)
    }
}

impl SecretStoreBackend for CountingSecretStoreBackend {
    fn backend_name(&self) -> &'static str {
        "counting-mock-store"
    }

    fn contains(&self, ref_id: &SecretRefId) -> Result<bool, CredentialBrokerError> {
        self.inner.contains(ref_id)
    }

    fn fetch_secret(&self, ref_id: &SecretRefId) -> Result<SecretValue, CredentialBrokerError> {
        self.fetch_count.fetch_add(1, Ordering::SeqCst);
        if self.fail_on_fetch.load(Ordering::SeqCst) {
            return Err(CredentialBrokerError::BackendError(
                "simulated store offline".to_owned(),
            ));
        }
        self.inner.fetch_secret(ref_id)
    }

    fn store_secret(
        &self,
        ref_id: &SecretRefId,
        secret: SecretValue,
    ) -> Result<(), CredentialBrokerError> {
        self.inner.store_secret(ref_id, secret)
    }

    fn delete_secret(&self, ref_id: &SecretRefId) -> Result<(), CredentialBrokerError> {
        self.inner.delete_secret(ref_id)
    }
}

/// Scenario C: Instrumented `CredentialBroker` -> 0 store reads on denied/pending before approval,
/// single-use delivery, expiry/session-close/policy-change/error handling, zero raw secret leaks.
#[test]
fn scenario_c_credential_broker_zero_reads_before_approval_and_zero_leakage() {
    let tmp = temp_dir("scen-c");
    let host_cfg = HostAppConfig::isolated_in(tmp.path(), "edda", "Edda", vec!["terminal".into()]);
    host_cfg.ensure_dirs().expect("ensure dirs");
    let coord = Arc::new(ExecutionCoordinator::new());
    let store = Arc::new(CountingSecretStoreBackend::new());
    let raw_secret_1 = "sk-proj-SCEN-C-SECRET-ALPHA-1234567890";
    let raw_secret_2 = "ghp_SCEN_C_SECRET_BETA_0987654321";
    let ref1 = SecretRefId::for_profile("prod", "OPENAI_API_KEY").expect("ref1");
    let ref2 = SecretRefId::for_profile("staging", "GH_TOKEN").expect("ref2");
    store
        .store_secret(&ref1, SecretValue::new(raw_secret_1).expect("sv1"))
        .expect("store 1");
    store
        .store_secret(&ref2, SecretValue::new(raw_secret_2).expect("sv2"))
        .expect("store 2");

    let rt = ProductionSecurityRuntime::new_isolated(
        Arc::clone(&coord),
        host_cfg,
        AuditConfig::new(tmp.path().join("audit"), "edda"),
        edda::fs_mediation::FsPolicyConfig::default(),
        Arc::clone(&store) as Arc<dyn SecretStoreBackend>,
    )
    .expect("runtime");

    let scope = ScopeRef::workspace("prod");
    let prot = resolve_protection(
        ProtectionOverride::Protected,
        ProtectionOrigin::WorkspaceRule,
        false,
    );
    let digest = ScopeTargetDigest::compute(1, &[(scope.clone(), prot)]);
    let mut verified_id = ExecutionIdentity::declared("human:local", ExecutionActorKind::HumanUser);
    verified_id.trust = IdentityTrust::VerifiedChannel;
    let ses_id = ExecutionSessionId::new("ses-cred-c");
    let policy_hash = sha256_hex(b"cred-c-v1");

    let req1 = SecretLeaseRequest {
        ref_id: ref1.clone(),
        session_id: ses_id.clone(),
        actor: ExecutionActor::new("human:local", ExecutionActorKind::HumanUser),
        identity: verified_id,
        context: ExecutionContext {
            host_app_id: HostApplicationId::new("edda"),
            host_capabilities: vec!["terminal".into()],
            origin: ExecutionOrigin::InteractiveUi,
            scopes: vec![scope.clone()],
            active_scope: Some(scope.clone()),
            scope_target_digest: digest.clone(),
            policy_epoch: 1,
            snapshot: None,
        },
        scope: scope.clone(),
        sensitivity: SensitivityTier::Restricted,
        observed_coverage: ExecutionCoverage::Enforced,
        policy_hash: policy_hash.clone(),
        any_protected: true,
        ttl: Duration::from_secs(30),
        single_use: true,
    };

    let deny_rules = vec![ScopedPolicyRule {
        rule_id: "deny-secret".to_owned(),
        scope_level: PolicyScopeLevel::Workspace,
        scope_id: Some("prod".to_owned()),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Deny,
        reason: "Secret denied".to_owned(),
        reason_es: None,
        code: Some("secret_denied".to_owned()),
    }];
    let confirm_rules = vec![ScopedPolicyRule {
        rule_id: "confirm-secret".to_owned(),
        scope_level: PolicyScopeLevel::Workspace,
        scope_id: Some("prod".to_owned()),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Confirm,
        reason: "Confirm secret".to_owned(),
        reason_es: None,
        code: Some("secret_confirm".to_owned()),
    }];

    // 1. Deny -> 0 store reads.
    let broker = rt.credential_broker.read().expect("read broker");
    assert!(matches!(
        broker.request_secret_lease(&req1, &[], &deny_rules, None, None),
        Err(CredentialBrokerError::AccessDenied(_))
    ));
    assert_eq!(store.fetches(), 0);

    // 2. Confirm without token -> 0 store reads.
    assert!(matches!(
        broker.request_secret_lease(&req1, &[], &confirm_rules, None, None),
        Err(CredentialBrokerError::AuthorizationRequired(_))
    ));
    assert_eq!(store.fetches(), 0);

    // 3. Approve with HumanAuthorizationToken -> exactly 1 store read; single-use delivery.
    let (exec_req, verdict) = broker.evaluate_secret_access(&req1, &[], &confirm_rules, None);
    let tok = coord
        .issue_authorization_token(&exec_req, &verdict, Duration::from_secs(30))
        .expect("issue token");
    let lease = broker
        .request_secret_lease(&req1, &[], &confirm_rules, None, Some(&tok))
        .expect("issue lease");
    assert_eq!(store.fetches(), 1);
    lease
        .with_secret(|v| assert_eq!(v, raw_secret_1))
        .expect("consume once");
    assert!(matches!(
        lease.with_secret(|_| ()),
        Err(CredentialBrokerError::LeaseConsumed(_))
    ));

    // 4. Session close revokes unconsumed lease; policy change blocks consume_lease_revalidated.
    let (exec_req2, verdict2) = broker.evaluate_secret_access(&req1, &[], &confirm_rules, None);
    let tok2 = coord
        .issue_authorization_token(&exec_req2, &verdict2, Duration::from_secs(30))
        .expect("issue tok2");
    let lease2 = broker
        .request_secret_lease(&req1, &[], &confirm_rules, None, Some(&tok2))
        .expect("lease2");
    assert_eq!(
        broker.revoke_session_leases(&ses_id),
        1,
        "revoked unconsumed lease2 on session close"
    );
    assert!(matches!(
        lease2.with_secret(|_| ()),
        Err(CredentialBrokerError::LeaseRevoked(_))
    ));

    // Revalidation rejection on policy change before delivery.
    let (exec_req3, verdict3) = broker.evaluate_secret_access(&req1, &[], &confirm_rules, None);
    let tok3 = coord
        .issue_authorization_token(&exec_req3, &verdict3, Duration::from_secs(30))
        .expect("issue tok3");
    let lease3 = broker
        .request_secret_lease(&req1, &[], &confirm_rules, None, Some(&tok3))
        .expect("lease3");
    let drifted_ctx = SecretDeliveryContext {
        session_alive: true,
        session_id: &ses_id,
        actor_id: &req1.actor.id,
        scope: &scope,
        host_app_id: &req1.context.host_app_id,
        policy_epoch: 2,
        policy_hash: "drifted-policy",
        scope_target_digest: &digest,
        any_protected: true,
    };
    assert!(
        broker
            .consume_lease_revalidated(&lease3, &drifted_ctx, None)
            .is_err()
    );

    // 5. Store backend error propagates cleanly without leaking partial data.
    store.fail_on_fetch.store(true, Ordering::SeqCst);
    let mut req2 = req1.clone();
    req2.ref_id = ref2.clone();
    let (er2, v2) = broker.evaluate_secret_access(&req2, &[], &confirm_rules, None);
    let tok4 = coord
        .issue_authorization_token(&er2, &v2, Duration::from_secs(30))
        .expect("issue tok4");
    assert!(matches!(
        broker.request_secret_lease(&req2, &[], &confirm_rules, None, Some(&tok4)),
        Err(CredentialBrokerError::BackendError(_))
    ));

    // 6. Multi-secret (>=2 secrets) Confirm sequence with real compiled aws-shield PluginHost evaluator:
    //    0 store fetches before approval; single-use delivery after approving both secrets.
    let multi_env = IsolatedEddaEnv::new("scen-c-multi");
    let plugins_dir = multi_env.root.path().join("plugins");
    let (_staged, _) = build_and_stage_aws_shield(&plugins_dir);
    let ph_host_cfg = HostAppConfig::isolated_in(
        multi_env.root.path(),
        "edda",
        "Edda",
        vec!["terminal".to_owned()],
    );
    ph_host_cfg.ensure_dirs().expect("ensure dirs");
    let ph = Arc::new(PluginHost::with_app_config(ph_host_cfg));
    let mut ph_cfg = PluginHostConfig {
        search_dirs: vec![plugins_dir],
        data_root: Some(multi_env.root.path().join("plugin-data")),
        locale: "en".to_owned(),
        ..Default::default()
    };
    ph.reload(ph_cfg.clone());
    let consent = ph.approve_consent("com.edda.aws-shield").expect("consent");
    ph_cfg
        .enabled_plugins
        .insert("com.edda.aws-shield".to_owned());
    ph_cfg
        .consented_plugins
        .insert("com.edda.aws-shield".to_owned(), consent);
    ph.reload(ph_cfg);

    store.fail_on_fetch.store(false, Ordering::SeqCst);
    let fetches_before_multi = store.fetches();
    let mut req_b = req1.clone();
    req_b.ref_id = ref2.clone();
    let (er_a, v_a) = broker.evaluate_secret_access(&req1, &[], &[], Some(ph.as_ref()));
    let (er_b, v_b) = broker.evaluate_secret_access(&req_b, &[], &[], Some(ph.as_ref()));
    assert_eq!(v_a.decision, ExecutionDecision::Confirm);
    assert_eq!(v_b.decision, ExecutionDecision::Confirm);
    // Unapproved batch -> 0 reads.
    assert!(matches!(
        broker.request_secret_lease(&req1, &[], &[], Some(ph.as_ref()), None),
        Err(CredentialBrokerError::AuthorizationRequired(_))
    ));
    assert!(matches!(
        broker.request_secret_lease(&req_b, &[], &[], Some(ph.as_ref()), None),
        Err(CredentialBrokerError::AuthorizationRequired(_))
    ));
    assert_eq!(store.fetches(), fetches_before_multi);

    // Approve both distinct secrets -> each fetches once, delivers once via consume_lease_revalidated.
    let tok_a = coord
        .issue_authorization_token(&er_a, &v_a, Duration::from_secs(30))
        .expect("tok_a");
    let tok_b = coord
        .issue_authorization_token(&er_b, &v_b, Duration::from_secs(30))
        .expect("tok_b");
    let lease_a = broker
        .request_secret_lease(&req1, &[], &[], Some(ph.as_ref()), Some(&tok_a))
        .expect("lease_a");
    let lease_b = broker
        .request_secret_lease(&req_b, &[], &[], Some(ph.as_ref()), Some(&tok_b))
        .expect("lease_b");
    assert_eq!(store.fetches(), fetches_before_multi + 2);
    let valid_ctx = SecretDeliveryContext {
        session_alive: true,
        session_id: &ses_id,
        actor_id: &req1.actor.id,
        scope: &scope,
        host_app_id: &req1.context.host_app_id,
        policy_epoch: 1,
        policy_hash: &policy_hash,
        scope_target_digest: &digest,
        any_protected: true,
    };
    let val_a = broker
        .consume_lease_revalidated(&lease_a, &valid_ctx, None)
        .expect("consume_a");
    let val_b = broker
        .consume_lease_revalidated(&lease_b, &valid_ctx, None)
        .expect("consume_b");
    assert_eq!(val_a.expose_for_injection().unwrap(), raw_secret_1);
    assert_eq!(val_b.expose_for_injection().unwrap(), raw_secret_2);
    ph.shutdown_all();

    // 7. AuditLog never contains raw secret values.
    let _ = rt.audit_log.flush();
    let disk_audit =
        std::fs::read_to_string(rt.audit_log.active_file_path()).expect("read audit.ndjson");
    assert!(!disk_audit.contains(raw_secret_1));
    assert!(!disk_audit.contains(raw_secret_2));
    assert!(disk_audit.contains("sec:profile:prod:OPENAI_API_KEY"));

    drop(broker);
    rt.shutdown();
}
