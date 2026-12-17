use super::*;
use edda::audit::{AuditConfig, AuditFilter, AuditLog};
use edda::credential_broker::InMemorySecretStore;
use edda::execution::ExecutionCoordinator;
use edda::policy::PolicyPluginVerdict;
use edda::protection::sha256_hex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

struct SpyStore {
    inner: InMemorySecretStore,
    fetches: AtomicUsize,
}

impl SpyStore {
    fn new() -> Self {
        Self {
            inner: InMemorySecretStore::new(),
            fetches: AtomicUsize::new(0),
        }
    }
    fn fetch_count(&self) -> usize {
        self.fetches.load(Ordering::Acquire)
    }
}

impl SecretStoreBackend for SpyStore {
    fn backend_name(&self) -> &'static str {
        "spy_in_memory"
    }
    fn contains(&self, ref_id: &SecretRefId) -> Result<bool, CredentialBrokerError> {
        self.inner.contains(ref_id)
    }
    fn fetch_secret(
        &self,
        ref_id: &SecretRefId,
    ) -> Result<edda::credential_broker::SecretValue, CredentialBrokerError> {
        self.fetches.fetch_add(1, Ordering::AcqRel);
        self.inner.fetch_secret(ref_id)
    }
    fn store_secret(
        &self,
        ref_id: &SecretRefId,
        secret: edda::credential_broker::SecretValue,
    ) -> Result<(), CredentialBrokerError> {
        self.inner.store_secret(ref_id, secret)
    }
    fn delete_secret(&self, ref_id: &SecretRefId) -> Result<(), CredentialBrokerError> {
        self.inner.delete_secret(ref_id)
    }
}

struct FixedPlugin {
    decision: PolicyDecisionKind,
    seen_raw_secret: std::sync::Mutex<Vec<String>>,
}

impl ExecutionPluginEvaluator for FixedPlugin {
    fn evaluate_execution_hook(&self, req: &ExecutionRequest) -> Vec<PolicyPluginVerdict> {
        if let Ok(json) = serde_json::to_string(req) {
            self.seen_raw_secret.lock().unwrap().push(json);
        }
        vec![PolicyPluginVerdict {
            plugin_id: "test-shield".to_owned(),
            plugin_name: "Test Shield".to_owned(),
            enforcement: PolicyEnforcement::Mandatory,
            decision: self.decision,
            reason: Some(format!("plugin:{:?}", self.decision)),
            code: Some("test_shield".to_owned()),
            timed_out: false,
            failed: false,
        }]
    }
}

fn temp_audit_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "edda-app-profiles-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn sample_input(
    prof_id: &str,
    any_protected: bool,
    rules: Vec<ScopedPolicyRule>,
) -> PrepareProfileSecretsInput {
    let mut requested = BTreeMap::new();
    requested.insert(
        prof_id.to_owned(),
        Profile {
            name: "Prod".into(),
            secrets: vec!["API_KEY".into()],
            ..Default::default()
        },
    );
    let mut any_protected_by_profile = BTreeMap::new();
    any_protected_by_profile.insert(prof_id.to_owned(), any_protected);
    let mut policies_by_profile = BTreeMap::new();
    policies_by_profile.insert(prof_id.to_owned(), Vec::new());
    let mut rules_by_profile = BTreeMap::new();
    rules_by_profile.insert(prof_id.to_owned(), rules);

    PrepareProfileSecretsInput {
        requested,
        default_shell: "bash".to_owned(),
        session_id: ExecutionSessionId::new("edda:win:1:pane:2"),
        base_cwd: PathBuf::from("/tmp"),
        group_id: None,
        target_pane_id: Some(PaneId(2)),
        workspace_name: None,
        protection_epoch: 1,
        any_protected,
        any_protected_by_profile,
        target_digest: ScopeTargetDigest::compute(1, &[]),
        observed_coverage: ExecutionCoverage::Enforced,
        policy_hash: sha256_hex(b"policy-1"),
        policies_by_profile,
        rules_by_profile,
        allow_interactive_unprotected: true,
    }
}

#[test]
fn prepare_profile_secrets_enforces_confirm_deny_and_single_use_without_leaks() {
    let root = temp_audit_dir("flow");
    let raw_secret = "sk-synthetic-profile-secret-000111222";
    let store = Arc::new(SpyStore::new());
    let ref_id = SecretRefId::for_profile("prod", "API_KEY").unwrap();
    store
        .inner
        .insert_literal(ref_id.as_str(), raw_secret)
        .unwrap();
    let audit = Arc::new(AuditLog::open(AuditConfig::new(root.clone(), "edda")).unwrap());
    let coord = Arc::new(ExecutionCoordinator::new());
    let broker = RwLock::new(
        CredentialBroker::new(
            "edda",
            Arc::clone(&store) as Arc<dyn SecretStoreBackend>,
            Arc::clone(&coord),
        )
        .with_audit_log(Arc::clone(&audit)),
    );

    // 1. Deny rule -> 0 secret store reads, Denied outcome.
    let deny_rule = ScopedPolicyRule {
        rule_id: "deny-prod".into(),
        scope_level: PolicyScopeLevel::Profile,
        scope_id: Some("prod".into()),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Deny,
        reason: "Blocked by profile policy".into(),
        reason_es: None,
        code: None,
    };
    let deny_in = sample_input("prod", true, vec![deny_rule]);
    assert!(matches!(
        prepare_profile_secrets(&deny_in, &broker, None, &[]),
        PreparedProfileSecrets::Denied { .. }
    ));
    assert_eq!(store.fetch_count(), 0);

    // 2. Protected profile without Allow -> NeedsConfirmation, 0 secret store reads!
    let confirm_plugin = FixedPlugin {
        decision: PolicyDecisionKind::Confirm,
        seen_raw_secret: std::sync::Mutex::new(Vec::new()),
    };
    let prot_in = sample_input("prod", true, Vec::new());
    let (outcome, challenge) =
        prepare_profile_secrets_with_challenge(&prot_in, &broker, Some(&confirm_plugin), &[]);
    assert!(matches!(
        outcome,
        PreparedProfileSecrets::NeedsConfirmation(_)
    ));
    assert_eq!(store.fetch_count(), 0);
    let challenge = challenge.expect("challenge produced");
    assert_eq!(challenge.ref_id, ref_id);
    assert_eq!(challenge.verdict.decision, ExecutionDecision::Confirm);
    for seen in confirm_plugin.seen_raw_secret.lock().unwrap().iter() {
        assert!(!seen.contains(raw_secret));
    }

    // 3. Issue single-use HumanAuthorizationToken -> 1 fetch -> consume once right at spawn.
    let tok = coord
        .issue_authorization_token(
            &challenge.request,
            &challenge.verdict,
            Duration::from_secs(30),
        )
        .unwrap();
    let ready = prepare_profile_secrets(
        &prot_in,
        &broker,
        Some(&confirm_plugin),
        &[(ref_id.clone(), tok)],
    );
    let PreparedProfileSecrets::Ready(bundle) = ready else {
        panic!("expected Ready after HumanAuthorizationToken");
    };
    assert_eq!(store.fetch_count(), 1);
    assert_eq!(bundle.total_leases(), 1);

    let prepared = bundle.consume_into_prepared(&broker, None, true);
    let ov = prepared.get("prod").unwrap().as_ref().unwrap();
    assert_eq!(ov.env.get("API_KEY").map(String::as_str), Some(raw_secret));

    // 4. Dropped unconsumed bundle revokes leases cleanly without consuming.
    let unprot_in = sample_input("prod", false, Vec::new());
    let PreparedProfileSecrets::Ready(bundle2) =
        prepare_profile_secrets(&unprot_in, &broker, None, &[])
    else {
        panic!("expected Ready for unprotected interactive launch");
    };
    assert_eq!(broker.read().unwrap().active_lease_count(), 1);
    drop(bundle2);
    assert_eq!(broker.read().unwrap().active_lease_count(), 0);

    audit.flush().unwrap();
    let ndjson = audit
        .export_redacted_ndjson(&AuditFilter::default())
        .unwrap();
    assert!(!ndjson.contains(raw_secret));
    assert!(ndjson.contains("sec:profile:prod:API_KEY"));

    audit.shutdown();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn plugin_authorized_protected_profile_passes_consume_into_prepared_and_revokes_on_plugin_deny() {
    let root = temp_audit_dir("plugin-allow");
    let raw_secret = "sk-synthetic-plugin-allow-999888";
    let store = Arc::new(SpyStore::new());
    let ref_id = SecretRefId::for_profile("prod", "API_KEY").unwrap();
    store
        .inner
        .insert_literal(ref_id.as_str(), raw_secret)
        .unwrap();
    let audit = Arc::new(AuditLog::open(AuditConfig::new(root.clone(), "edda")).unwrap());
    let coord = Arc::new(ExecutionCoordinator::new());
    let broker = RwLock::new(
        CredentialBroker::new(
            "edda",
            Arc::clone(&store) as Arc<dyn SecretStoreBackend>,
            Arc::clone(&coord),
        )
        .with_audit_log(Arc::clone(&audit)),
    );

    let allow_plugin = FixedPlugin {
        decision: PolicyDecisionKind::Allow,
        seen_raw_secret: std::sync::Mutex::new(Vec::new()),
    };
    let deny_plugin = FixedPlugin {
        decision: PolicyDecisionKind::Deny,
        seen_raw_secret: std::sync::Mutex::new(Vec::new()),
    };

    // Protected profile with empty scoped_rules, authorized exclusively by plugin Allow.
    let prot_in = sample_input("prod", true, Vec::new());

    // 1. Passing real plugin evaluator into consume_into_prepared succeeds.
    let PreparedProfileSecrets::Ready(bundle_ok) =
        prepare_profile_secrets(&prot_in, &broker, Some(&allow_plugin), &[])
    else {
        panic!("expected Ready when plugin returns Allow");
    };
    let prepared_ok = bundle_ok.consume_into_prepared(&broker, Some(&allow_plugin), true);
    assert_eq!(
        prepared_ok
            .get("prod")
            .unwrap()
            .as_ref()
            .unwrap()
            .env
            .get("API_KEY")
            .map(String::as_str),
        Some(raw_secret)
    );

    // 2. If plugin switches to Deny at delivery time, consume_into_prepared revokes and denies.
    let PreparedProfileSecrets::Ready(bundle_escalated) =
        prepare_profile_secrets(&prot_in, &broker, Some(&allow_plugin), &[])
    else {
        panic!("expected Ready when plugin returns Allow");
    };
    let prepared_denied = bundle_escalated.consume_into_prepared(&broker, Some(&deny_plugin), true);
    assert!(prepared_denied.get("prod").unwrap().is_err());
    assert_eq!(broker.read().unwrap().active_lease_count(), 0);

    // 3. Verify plugin never saw raw secret bytes.
    for seen in allow_plugin
        .seen_raw_secret
        .lock()
        .unwrap()
        .iter()
        .chain(deny_plugin.seen_raw_secret.lock().unwrap().iter())
    {
        assert!(!seen.contains(raw_secret));
    }

    audit.shutdown();
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn multi_secret_and_multi_profile_confirm_batch_never_loops_or_burns_tokens_early() {
    let root = temp_audit_dir("multi-confirm");
    let s1 = "sk-synthetic-multi-key-1";
    let s2 = "sk-synthetic-multi-key-2";
    let s3 = "sk-synthetic-multi-key-3";
    let store = Arc::new(SpyStore::new());
    let ref1 = SecretRefId::for_profile("prod1", "KEY_1").unwrap();
    let ref2 = SecretRefId::for_profile("prod1", "KEY_2").unwrap();
    let ref3 = SecretRefId::for_profile("prod2", "KEY_3").unwrap();
    store.inner.insert_literal(ref1.as_str(), s1).unwrap();
    store.inner.insert_literal(ref2.as_str(), s2).unwrap();
    store.inner.insert_literal(ref3.as_str(), s3).unwrap();

    let audit = Arc::new(AuditLog::open(AuditConfig::new(root.clone(), "edda")).unwrap());
    let coord = Arc::new(ExecutionCoordinator::new());
    let broker = RwLock::new(
        CredentialBroker::new(
            "edda",
            Arc::clone(&store) as Arc<dyn SecretStoreBackend>,
            Arc::clone(&coord),
        )
        .with_audit_log(Arc::clone(&audit)),
    );

    let mut requested = BTreeMap::new();
    requested.insert(
        "prod1".to_owned(),
        Profile {
            name: "Prod1".into(),
            secrets: vec!["KEY_1".into(), "KEY_2".into()],
            ..Default::default()
        },
    );
    requested.insert(
        "prod2".to_owned(),
        Profile {
            name: "Prod2".into(),
            secrets: vec!["KEY_3".into()],
            ..Default::default()
        },
    );
    let confirm_rule = |prof: &str| ScopedPolicyRule {
        rule_id: format!("confirm-{prof}"),
        scope_level: PolicyScopeLevel::Profile,
        scope_id: Some(prof.to_owned()),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Confirm,
        reason: "Confirm secret access".into(),
        reason_es: None,
        code: None,
    };
    let mut any_protected_by_profile = BTreeMap::new();
    any_protected_by_profile.insert("prod1".to_owned(), true);
    any_protected_by_profile.insert("prod2".to_owned(), true);
    let mut policies_by_profile = BTreeMap::new();
    policies_by_profile.insert("prod1".to_owned(), Vec::new());
    policies_by_profile.insert("prod2".to_owned(), Vec::new());
    let mut rules_by_profile = BTreeMap::new();
    rules_by_profile.insert("prod1".to_owned(), vec![confirm_rule("prod1")]);
    rules_by_profile.insert("prod2".to_owned(), vec![confirm_rule("prod2")]);

    let input = PrepareProfileSecretsInput {
        requested,
        default_shell: "bash".to_owned(),
        session_id: ExecutionSessionId::new("edda:win:1:pane:9"),
        base_cwd: PathBuf::from("/tmp"),
        group_id: None,
        target_pane_id: Some(PaneId(9)),
        workspace_name: None,
        protection_epoch: 1,
        any_protected: true,
        any_protected_by_profile,
        target_digest: ScopeTargetDigest::compute(1, &[]),
        observed_coverage: ExecutionCoverage::Enforced,
        policy_hash: sha256_hex(b"multi-policy"),
        policies_by_profile,
        rules_by_profile,
        allow_interactive_unprotected: true,
    };

    let batch_key = SecretBatchKey::from_input(&input);
    clear_batch_tokens(&batch_key);

    // Step 1: 0 tokens -> prompts for KEY_1, 0 store reads.
    let (out1, ch1) = prepare_profile_secrets_with_challenge(&input, &broker, None, &[]);
    assert!(matches!(out1, PreparedProfileSecrets::NeedsConfirmation(_)));
    assert_eq!(store.fetch_count(), 0);
    let ch1 = ch1.expect("challenge 1");
    assert_eq!(ch1.ref_id, ref1);
    let tok1 = coord
        .issue_authorization_token(&ch1.request, &ch1.verdict, Duration::from_secs(30))
        .unwrap();
    let accumulated1 = take_and_merge_batch_tokens(&batch_key, (ref1.clone(), tok1));

    // Step 2: only KEY_1 token -> prompts for KEY_2, 0 store reads, KEY_1 token NOT consumed!
    let (out2, ch2) = prepare_profile_secrets_with_challenge(&input, &broker, None, &accumulated1);
    assert!(matches!(out2, PreparedProfileSecrets::NeedsConfirmation(_)));
    assert_eq!(store.fetch_count(), 0);
    assert!(!accumulated1[0].1.is_consumed());
    let ch2 = ch2.expect("challenge 2");
    assert_eq!(ch2.ref_id, ref2);
    stash_batch_tokens(batch_key.clone(), accumulated1);

    let tok2 = coord
        .issue_authorization_token(&ch2.request, &ch2.verdict, Duration::from_secs(30))
        .unwrap();
    let accumulated2 = take_and_merge_batch_tokens(&batch_key, (ref2.clone(), tok2));
    assert_eq!(accumulated2.len(), 2);

    // Step 3: KEY_1 + KEY_2 tokens -> prompts for KEY_3 (second profile), 0 store reads!
    let (out3, ch3) = prepare_profile_secrets_with_challenge(&input, &broker, None, &accumulated2);
    assert!(matches!(out3, PreparedProfileSecrets::NeedsConfirmation(_)));
    assert_eq!(store.fetch_count(), 0);
    assert!(accumulated2.iter().all(|(_, t)| !t.is_consumed()));
    let ch3 = ch3.expect("challenge 3");
    assert_eq!(ch3.ref_id, ref3);
    stash_batch_tokens(batch_key.clone(), accumulated2);

    let tok3 = coord
        .issue_authorization_token(&ch3.request, &ch3.verdict, Duration::from_secs(30))
        .unwrap();
    let accumulated3 = take_and_merge_batch_tokens(&batch_key, (ref3.clone(), tok3));
    assert_eq!(accumulated3.len(), 3);

    // Step 4: all 3 tokens -> single atomic batch fetch (3 reads), all 3 tokens consumed, Ready!
    let (out4, ch4) = prepare_profile_secrets_with_challenge(&input, &broker, None, &accumulated3);
    assert!(ch4.is_none());
    let PreparedProfileSecrets::Ready(bundle) = out4 else {
        panic!("expected Ready after all 3 secrets approved");
    };
    assert_eq!(store.fetch_count(), 3);
    assert_eq!(bundle.total_leases(), 3);
    assert!(accumulated3.iter().all(|(_, t)| t.is_consumed()));

    let prepared = bundle.consume_into_prepared(&broker, None, true);
    let ov1 = prepared.get("prod1").unwrap().as_ref().unwrap();
    let ov2 = prepared.get("prod2").unwrap().as_ref().unwrap();
    assert_eq!(ov1.env.get("KEY_1").map(String::as_str), Some(s1));
    assert_eq!(ov1.env.get("KEY_2").map(String::as_str), Some(s2));
    assert_eq!(ov2.env.get("KEY_3").map(String::as_str), Some(s3));

    audit.shutdown();
    let _ = std::fs::remove_dir_all(&root);
}
