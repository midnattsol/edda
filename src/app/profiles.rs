use super::{EddaApp, TabGroup, TabGroupId};
use crate::i18n::Language;
use crate::pane::PaneId;
use crate::profiles::Profile;
use edda::credential_broker::{
    CredentialBroker, CredentialBrokerError, SecretDeliveryContext, SecretDeliveryReeval,
    SecretLease, SecretLeaseRequest, SecretRefId, SecretStoreBackend,
};
use edda::execution::{
    CoverageDomain, ExecutionAction, ExecutionContext, ExecutionCoverage, ExecutionDecision,
    ExecutionEvaluationVerdict, ExecutionHookKind, ExecutionOrigin, ExecutionPluginEvaluator,
    ExecutionPolicy, ExecutionRequest, ExecutionSessionId, HostApplicationId,
    HumanAuthorizationToken, PolicyEpoch, ScopeRef, SensitivityTier,
};
use edda::identity::{ExecutionActor, ExecutionActorKind, ExecutionIdentity};
use edda::policy::{PolicyDecisionKind, PolicyEnforcement, PolicyScopeLevel, ScopedPolicyRule};
use edda::protection::{ProtectionOverride, ScopeTargetDigest};
use edda::security_runtime::{PendingSecretLaunchRequest, global_security_runtime};
use gpui::{Context, Window};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

// Scoped to a single launch. Never retain credential values in the app or config.
pub(super) type Prepared = BTreeMap<String, Result<crate::profiles::Overrides, String>>;

/// Fallback process-wide `CredentialBroker` used only before `ProductionSecurityRuntime`
/// is initialized in `EddaApp::new`, so `active_leases` still survive `reload_config()`.
static FALLBACK_CREDENTIAL_BROKER: OnceLock<Arc<RwLock<CredentialBroker>>> = OnceLock::new();

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct SecretBatchKey {
    session_id: ExecutionSessionId,
    profile_ids: Vec<String>,
    base_cwd: PathBuf,
    group_id: Option<u64>,
}

impl SecretBatchKey {
    fn from_input(input: &PrepareProfileSecretsInput) -> Self {
        Self {
            session_id: input.session_id.clone(),
            profile_ids: input.requested.keys().cloned().collect(),
            base_cwd: input.base_cwd.clone(),
            group_id: input.group_id,
        }
    }

    fn from_launch(launch: &PendingSecretLaunchRequest) -> Self {
        Self {
            session_id: launch.session_id.clone(),
            profile_ids: launch.profile_ids.clone(),
            base_cwd: launch.base_cwd.clone(),
            group_id: launch.group_id,
        }
    }
}

type SecretBatchTokenList = Vec<(SecretRefId, HumanAuthorizationToken)>;
type SecretBatchTokenMap = BTreeMap<SecretBatchKey, SecretBatchTokenList>;

static PENDING_SECRET_BATCH_TOKENS: OnceLock<Mutex<SecretBatchTokenMap>> = OnceLock::new();

fn batch_token_map() -> &'static Mutex<SecretBatchTokenMap> {
    PENDING_SECRET_BATCH_TOKENS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

fn prune_batch_tokens(map: &mut SecretBatchTokenMap, now: Instant) {
    const MAX_PENDING_BATCHES: usize = 64;
    map.retain(|_, entries| {
        entries.retain(|(_, tok)| !tok.is_revoked() && !tok.is_consumed() && now <= tok.expires_at);
        !entries.is_empty()
    });
    while map.len() > MAX_PENDING_BATCHES {
        if let Some(first_key) = map.keys().next().cloned()
            && let Some(evicted) = map.remove(&first_key)
        {
            for (_, tok) in evicted {
                tok.revoke();
            }
        }
    }
}

fn clear_batch_tokens(key: &SecretBatchKey) {
    let mut guard = batch_token_map()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(removed) = guard.remove(key) {
        for (_, tok) in removed {
            tok.revoke();
        }
    }
    prune_batch_tokens(&mut guard, Instant::now());
}

fn take_and_merge_batch_tokens(
    key: &SecretBatchKey,
    new_token: (SecretRefId, HumanAuthorizationToken),
) -> Vec<(SecretRefId, HumanAuthorizationToken)> {
    let now = Instant::now();
    let mut guard = batch_token_map()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    prune_batch_tokens(&mut guard, now);
    let mut merged = guard.remove(key).unwrap_or_default();
    merged.retain(|(id, tok)| {
        if id == &new_token.0 {
            tok.revoke();
            false
        } else {
            !tok.is_revoked() && !tok.is_consumed() && now <= tok.expires_at
        }
    });
    merged.push(new_token);
    merged
}

fn stash_batch_tokens(key: SecretBatchKey, tokens: Vec<(SecretRefId, HumanAuthorizationToken)>) {
    let now = Instant::now();
    let mut guard = batch_token_map()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let kept: Vec<_> = tokens
        .into_iter()
        .filter(|(_, tok)| !tok.is_revoked() && !tok.is_consumed() && now <= tok.expires_at)
        .collect();
    if !kept.is_empty() {
        guard.insert(key, kept);
    }
    prune_batch_tokens(&mut guard, now);
}

fn revoke_token_slice(tokens: &[(SecretRefId, HumanAuthorizationToken)]) {
    for (_, tok) in tokens {
        tok.revoke();
    }
}

fn scrub_prepared(prepared: &mut Prepared) {
    for ov in prepared.values_mut().flatten() {
        ov.env.clear();
    }
    prepared.clear();
}

/// Returns the shared GUI-process `CredentialBroker` (`ProductionSecurityRuntime::credential_broker`
/// when initialized, otherwise a process-wide fallback sharing `coordinator` + `audit_log`).
pub(crate) fn app_credential_broker(app: &EddaApp) -> Arc<RwLock<CredentialBroker>> {
    if let Some(rt) = global_security_runtime() {
        return Arc::clone(&rt.credential_broker);
    }
    Arc::clone(FALLBACK_CREDENTIAL_BROKER.get_or_init(|| {
        let store: Arc<dyn SecretStoreBackend> =
            Arc::new(crate::credential_broker::KeyringSecretStore::new());
        let mut broker =
            CredentialBroker::new("edda", store, Arc::clone(&app.execution_coordinator));
        if let Some(log) = &app.audit_log {
            broker = broker.with_audit_log(Arc::clone(log));
        }
        Arc::new(RwLock::new(broker))
    }))
}

/// Immutable host snapshot gathered on the GPUI thread and evaluated off-GPUI by
/// [`prepare_profile_secrets`] / [`prepare_profile_secrets_with_challenge`].
#[derive(Debug, Clone)]
pub(crate) struct PrepareProfileSecretsInput {
    pub requested: BTreeMap<String, Profile>,
    pub default_shell: String,
    pub session_id: ExecutionSessionId,
    pub base_cwd: PathBuf,
    pub group_id: Option<TabGroupId>,
    pub target_pane_id: Option<PaneId>,
    pub workspace_name: Option<String>,
    pub protection_epoch: u64,
    pub any_protected: bool,
    pub any_protected_by_profile: BTreeMap<String, bool>,
    pub target_digest: ScopeTargetDigest,
    pub observed_coverage: ExecutionCoverage,
    pub policy_hash: String,
    pub policies_by_profile: BTreeMap<String, Vec<ExecutionPolicy>>,
    pub rules_by_profile: BTreeMap<String, Vec<ScopedPolicyRule>>,
    pub allow_interactive_unprotected: bool,
}

/// Concrete `BeforeSecretAccess` challenge returned alongside
/// [`PreparedProfileSecrets::NeedsConfirmation`] so Wave 2 can construct
/// `PendingOperation::SecretAccess` with the exact request & verdict.
#[derive(Debug)]
pub(crate) struct PendingSecretConfirmChallenge {
    pub launch: PendingSecretLaunchRequest,
    pub ref_id: SecretRefId,
    pub request: ExecutionRequest,
    pub verdict: ExecutionEvaluationVerdict,
    pub reason: String,
}

/// Single-use broker leases held until the exact moment of child spawn.
///
/// Dropping this bundle without calling [`Self::consume_into_prepared`] immediately revokes
/// and zeroizes all unconsumed leases.
#[derive(Debug)]
pub(crate) struct PreparedProfileLeaseBundle {
    pub requested: BTreeMap<String, Profile>,
    pub default_shell: String,
    pub config_errors: BTreeMap<String, String>,
    pub leases: BTreeMap<String, Vec<(String, Arc<SecretLease>)>>,
    pub session_id: ExecutionSessionId,
    pub protection_epoch: u64,
    pub policy_hash: String,
    pub target_digest: ScopeTargetDigest,
    pub any_protected_by_profile: BTreeMap<String, bool>,
    pub policies_by_profile: BTreeMap<String, Vec<ExecutionPolicy>>,
    pub rules_by_profile: BTreeMap<String, Vec<ScopedPolicyRule>>,
    pub allow_interactive_unprotected: bool,
    pub lease_requests: BTreeMap<(String, String), SecretLeaseRequest>,
    consumed: bool,
}

impl PreparedProfileLeaseBundle {
    pub(crate) fn total_leases(&self) -> usize {
        self.leases.values().map(Vec::len).sum()
    }

    pub(crate) fn revoke_all(&mut self) {
        for entries in self.leases.values() {
            for (_, lease) in entries {
                lease.revoke();
            }
        }
        self.consumed = true;
    }

    /// Performs immediate pre-delivery revalidation through `CredentialBroker` and consumes
    /// every single-use [`SecretLease`] once right before spawn via [`Profile::launch_with_leases`].
    pub(crate) fn consume_into_prepared(
        mut self,
        broker: &RwLock<CredentialBroker>,
        evaluator: Option<&dyn ExecutionPluginEvaluator>,
        session_alive: bool,
    ) -> Prepared {
        self.consumed = true;
        let mut out = Prepared::new();
        for (prof_id, err) in std::mem::take(&mut self.config_errors) {
            out.insert(prof_id, Err(err));
        }
        let host_app_id = HostApplicationId::new("edda");
        let actor_id = ExecutionIdentity::human_user().actor_id;

        let requested = std::mem::take(&mut self.requested);
        let default_shell = std::mem::take(&mut self.default_shell);
        let leases_map = std::mem::take(&mut self.leases);
        let broker_guard = broker
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        for (prof_id, prof) in requested {
            let prof_leases = leases_map.get(&prof_id).map(Vec::as_slice).unwrap_or(&[]);
            let scope = ScopeRef::custom("profile", prof_id.clone());
            let any_protected = self
                .any_protected_by_profile
                .get(&prof_id)
                .copied()
                .unwrap_or(false);
            let delivery_ctx = SecretDeliveryContext {
                session_alive,
                session_id: &self.session_id,
                actor_id: &actor_id,
                scope: &scope,
                host_app_id: &host_app_id,
                policy_epoch: self.protection_epoch,
                policy_hash: &self.policy_hash,
                scope_target_digest: &self.target_digest,
                any_protected,
            };
            let policies = self
                .policies_by_profile
                .get(&prof_id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let effective_rules = effective_rules_for_profile(
                self.rules_by_profile
                    .get(&prof_id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]),
                any_protected,
                self.allow_interactive_unprotected,
            );

            let mut failed: Option<String> = None;
            for (key, lease) in prof_leases {
                let reeval = self
                    .lease_requests
                    .get(&(prof_id.clone(), key.clone()))
                    .map(|req| SecretDeliveryReeval {
                        request: req,
                        policies,
                        scoped_rules: effective_rules.as_slice(),
                        evaluator,
                    });
                match broker_guard.revalidate_lease_for_delivery(lease, &delivery_ctx, reeval) {
                    Ok(()) => {}
                    Err(CredentialBrokerError::AccessDenied(reason)) => {
                        failed = Some(reason);
                        break;
                    }
                    Err(CredentialBrokerError::AuthorizationRequired(reason)) => {
                        failed = Some(reason);
                        break;
                    }
                    Err(_) => {
                        failed = Some(format!("{prof_id}: missing or locked secret {key}"));
                        break;
                    }
                }
            }

            if let Some(err) = failed {
                for (_, lease) in prof_leases {
                    lease.revoke();
                }
                out.insert(prof_id, Err(err));
            } else {
                match prof.launch_with_leases(&prof_id, &default_shell, prof_leases) {
                    Ok(cfg) => {
                        out.insert(prof_id, Ok(cfg));
                    }
                    Err(err) => {
                        for (_, lease) in prof_leases {
                            lease.revoke();
                        }
                        out.insert(prof_id, Err(err));
                    }
                }
            }
        }
        out
    }
}

impl Drop for PreparedProfileLeaseBundle {
    fn drop(&mut self) {
        if !self.consumed {
            self.revoke_all();
        }
    }
}

/// Result of off-GPUI profile secret preparation via [`CredentialBroker`].
#[derive(Debug)]
pub(crate) enum PreparedProfileSecrets {
    Ready(PreparedProfileLeaseBundle),
    NeedsConfirmation(PendingSecretLaunchRequest),
    Denied { reason: String },
}

fn interactive_allow_rule(prof_id: &str) -> ScopedPolicyRule {
    ScopedPolicyRule {
        rule_id: "host:interactive_profile_secret_allow".to_owned(),
        scope_level: PolicyScopeLevel::Application,
        scope_id: Some(format!("profile:{prof_id}")),
        enforcement: PolicyEnforcement::Advisory,
        decision: PolicyDecisionKind::Allow,
        reason: "Interactive human profile launch allowed by host policy".to_owned(),
        reason_es: Some(
            "Lanzamiento interactivo de perfil permitido por la política del host".to_owned(),
        ),
        code: Some("interactive_profile_secret_allow".to_owned()),
    }
}

fn protected_confirm_rule(prof_id: &str, reason: &str) -> ScopedPolicyRule {
    ScopedPolicyRule {
        rule_id: "host:protected_secret_confirm".to_owned(),
        scope_level: PolicyScopeLevel::Application,
        scope_id: Some(format!("profile:{prof_id}")),
        enforcement: PolicyEnforcement::Mandatory,
        decision: PolicyDecisionKind::Confirm,
        reason: reason.to_owned(),
        reason_es: Some(
            "El acceso a secretos en un ámbito protegido requiere confirmación humana".to_owned(),
        ),
        code: Some("protected_secret_confirm".to_owned()),
    }
}

fn effective_rules_for_profile(
    configured: &[ScopedPolicyRule],
    any_protected: bool,
    allow_interactive_unprotected: bool,
) -> Vec<ScopedPolicyRule> {
    let mut rules = configured.to_vec();
    if !any_protected && allow_interactive_unprotected && rules.is_empty() {
        rules.push(interactive_allow_rule("*"));
    }
    rules
}

/// Evaluates `BeforeSecretAccess` and acquires time-bounded [`SecretLease`]s off the GPUI
/// thread through `CredentialBroker`, returning structured confirmation or denial outcomes.
pub(crate) fn prepare_profile_secrets(
    input: &PrepareProfileSecretsInput,
    broker: &RwLock<CredentialBroker>,
    evaluator: Option<&dyn ExecutionPluginEvaluator>,
    auth_tokens: &[(SecretRefId, HumanAuthorizationToken)],
) -> PreparedProfileSecrets {
    prepare_profile_secrets_with_challenge(input, broker, evaluator, auth_tokens).0
}

/// Variant of [`prepare_profile_secrets`] that also yields [`PendingSecretConfirmChallenge`]
/// when `NeedsConfirmation` is returned, preserving exact `(ExecutionRequest, verdict)` for
/// `PendingOperation::SecretAccess` without re-evaluation skew.
///
/// Uses a two-phase batch protocol:
/// 1. Pre-flight validates `BeforeSecretAccess` and any supplied [`HumanAuthorizationToken`]s
///    across **all** requested profiles and secrets without consuming tokens or reading from
///    `SecretStoreBackend`.
/// 2. Only once every secret in the batch is authorized does it consume tokens and call
///    `CredentialBroker::request_secret_lease`, eliminating partial-batch store reads and
///    multi-secret confirmation loops.
pub(crate) fn prepare_profile_secrets_with_challenge(
    input: &PrepareProfileSecretsInput,
    broker: &RwLock<CredentialBroker>,
    evaluator: Option<&dyn ExecutionPluginEvaluator>,
    auth_tokens: &[(SecretRefId, HumanAuthorizationToken)],
) -> (
    PreparedProfileSecrets,
    Option<PendingSecretConfirmChallenge>,
) {
    struct StagedSecret {
        key: String,
        ref_id: SecretRefId,
        lease_req: SecretLeaseRequest,
    }
    struct StagedProfile {
        prof_id: String,
        prof: Profile,
        policies: Vec<ExecutionPolicy>,
        effective_rules: Vec<ScopedPolicyRule>,
        secrets: Vec<StagedSecret>,
    }

    let mut requested_ok = BTreeMap::new();
    let mut config_errors = BTreeMap::new();
    let mut leases: BTreeMap<String, Vec<(String, Arc<SecretLease>)>> = BTreeMap::new();
    let mut lease_requests = BTreeMap::new();
    let mut staged_profiles = Vec::new();

    let revoke_acquired = |acquired: &BTreeMap<String, Vec<(String, Arc<SecretLease>)>>| {
        for entries in acquired.values() {
            for (_, lease) in entries {
                lease.revoke();
            }
        }
    };

    let broker_guard = broker
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    // Phase 1: pre-flight all secrets across all requested profiles without burning tokens or
    // touching `SecretStoreBackend`.
    for (prof_id, prof) in &input.requested {
        if let Err(err) = prof.resolve_launch_config(prof_id, &input.default_shell) {
            config_errors.insert(prof_id.clone(), err);
            continue;
        }
        let refs = match prof.secret_ref_ids(prof_id) {
            Ok(r) => r,
            Err(err) => {
                config_errors.insert(prof_id.clone(), err);
                continue;
            }
        };

        let any_protected = input
            .any_protected_by_profile
            .get(prof_id)
            .copied()
            .unwrap_or(input.any_protected);
        let policies = input
            .policies_by_profile
            .get(prof_id)
            .cloned()
            .unwrap_or_default();
        let configured_rules = input
            .rules_by_profile
            .get(prof_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let effective_rules = effective_rules_for_profile(
            configured_rules,
            any_protected,
            input.allow_interactive_unprotected,
        );

        let scope = ScopeRef::custom("profile", prof_id.clone());
        let mut ctx_scopes = vec![scope.clone()];
        if let Some(ws) = input.workspace_name.as_deref() {
            ctx_scopes.push(ScopeRef::workspace(ws));
        }
        let identity = ExecutionIdentity::human_user();
        let actor = ExecutionActor::new(identity.actor_id.clone(), ExecutionActorKind::HumanUser);

        let mut prof_staged = Vec::new();
        let mut prof_failed: Option<String> = None;

        for (key, ref_id) in refs {
            let lease_req = SecretLeaseRequest {
                ref_id: ref_id.clone(),
                session_id: input.session_id.clone(),
                actor: actor.clone(),
                identity: identity.clone(),
                context: ExecutionContext {
                    host_app_id: HostApplicationId::new("edda"),
                    host_capabilities: Vec::new(),
                    origin: ExecutionOrigin::InteractiveUi,
                    scopes: ctx_scopes.clone(),
                    active_scope: Some(scope.clone()),
                    scope_target_digest: input.target_digest.clone(),
                    policy_epoch: input.protection_epoch,
                    snapshot: None,
                },
                scope: scope.clone(),
                sensitivity: SensitivityTier::Restricted,
                observed_coverage: input.observed_coverage,
                policy_hash: input.policy_hash.clone(),
                any_protected,
                ttl: Duration::from_secs(30),
                single_use: true,
            };

            let matching_token = auth_tokens
                .iter()
                .find(|(id, _)| id == &ref_id)
                .map(|(_, tok)| tok);

            match broker_guard.preflight_secret_lease(
                &lease_req,
                &policies,
                &effective_rules,
                evaluator,
                matching_token,
            ) {
                Ok(_) => {
                    prof_staged.push(StagedSecret {
                        key,
                        ref_id,
                        lease_req,
                    });
                }
                Err(CredentialBrokerError::AuthorizationRequired(reason)) => {
                    let (mut exec_req, mut verdict) = broker_guard.evaluate_secret_access(
                        &lease_req,
                        &policies,
                        &effective_rules,
                        evaluator,
                    );
                    if verdict.decision != ExecutionDecision::Confirm {
                        let mut confirm_rules = effective_rules.clone();
                        confirm_rules.push(protected_confirm_rule(prof_id, &reason));
                        let pair = broker_guard.evaluate_secret_access(
                            &lease_req,
                            &policies,
                            &confirm_rules,
                            evaluator,
                        );
                        exec_req = pair.0;
                        verdict = pair.1;
                    }
                    let launch = PendingSecretLaunchRequest {
                        profile_ids: input.requested.keys().cloned().collect(),
                        base_cwd: input.base_cwd.clone(),
                        group_id: input.group_id,
                        target_pane_id: input.target_pane_id.map(|p| p.0),
                        session_id: input.session_id.clone(),
                    };
                    let challenge = PendingSecretConfirmChallenge {
                        launch: launch.clone(),
                        ref_id,
                        request: exec_req,
                        verdict,
                        reason,
                    };
                    return (
                        PreparedProfileSecrets::NeedsConfirmation(launch),
                        Some(challenge),
                    );
                }
                Err(CredentialBrokerError::AccessDenied(reason))
                | Err(CredentialBrokerError::UntrustedIdentity(reason)) => {
                    return (PreparedProfileSecrets::Denied { reason }, None);
                }
                Err(CredentialBrokerError::AuthorizationFailed(err)) => {
                    return (
                        PreparedProfileSecrets::Denied {
                            reason: format!("Secret authorization token rejected: {err}"),
                        },
                        None,
                    );
                }
                Err(
                    CredentialBrokerError::NotFound(_)
                    | CredentialBrokerError::BackendError(_)
                    | CredentialBrokerError::InvalidSecretValue(_)
                    | CredentialBrokerError::InvalidSecretRef(_)
                    | CredentialBrokerError::InvalidTtl(_)
                    | CredentialBrokerError::LeaseExpired(_)
                    | CredentialBrokerError::LeaseRevoked(_)
                    | CredentialBrokerError::LeaseConsumed(_),
                ) => {
                    prof_failed = Some(format!("{prof_id}: missing or locked secret {key}"));
                    break;
                }
            }
        }

        if let Some(err) = prof_failed {
            config_errors.insert(prof_id.clone(), err);
        } else {
            staged_profiles.push(StagedProfile {
                prof_id: prof_id.clone(),
                prof: prof.clone(),
                policies,
                effective_rules,
                secrets: prof_staged,
            });
        }
    }

    // Phase 2: every secret across every profile passed pre-flight; now consume tokens and issue
    // all leases in one batch.
    for staged in staged_profiles {
        let mut prof_leases = Vec::new();
        let mut prof_failed: Option<String> = None;

        for StagedSecret {
            key,
            ref_id,
            lease_req,
        } in staged.secrets
        {
            let matching_token = auth_tokens
                .iter()
                .find(|(id, _)| id == &ref_id)
                .map(|(_, tok)| tok);

            match broker_guard.request_secret_lease(
                &lease_req,
                &staged.policies,
                &staged.effective_rules,
                evaluator,
                matching_token,
            ) {
                Ok(lease) => {
                    lease_requests.insert((staged.prof_id.clone(), key.clone()), lease_req);
                    prof_leases.push((key, lease));
                }
                Err(CredentialBrokerError::AuthorizationRequired(reason)) => {
                    for (_, lease) in &prof_leases {
                        lease.revoke();
                    }
                    revoke_acquired(&leases);
                    let (mut exec_req, mut verdict) = broker_guard.evaluate_secret_access(
                        &lease_req,
                        &staged.policies,
                        &staged.effective_rules,
                        evaluator,
                    );
                    if verdict.decision != ExecutionDecision::Confirm {
                        let mut confirm_rules = staged.effective_rules.clone();
                        confirm_rules.push(protected_confirm_rule(&staged.prof_id, &reason));
                        let pair = broker_guard.evaluate_secret_access(
                            &lease_req,
                            &staged.policies,
                            &confirm_rules,
                            evaluator,
                        );
                        exec_req = pair.0;
                        verdict = pair.1;
                    }
                    let launch = PendingSecretLaunchRequest {
                        profile_ids: input.requested.keys().cloned().collect(),
                        base_cwd: input.base_cwd.clone(),
                        group_id: input.group_id,
                        target_pane_id: input.target_pane_id.map(|p| p.0),
                        session_id: input.session_id.clone(),
                    };
                    let challenge = PendingSecretConfirmChallenge {
                        launch: launch.clone(),
                        ref_id,
                        request: exec_req,
                        verdict,
                        reason,
                    };
                    return (
                        PreparedProfileSecrets::NeedsConfirmation(launch),
                        Some(challenge),
                    );
                }
                Err(CredentialBrokerError::AccessDenied(reason))
                | Err(CredentialBrokerError::UntrustedIdentity(reason)) => {
                    for (_, lease) in &prof_leases {
                        lease.revoke();
                    }
                    revoke_acquired(&leases);
                    return (PreparedProfileSecrets::Denied { reason }, None);
                }
                Err(CredentialBrokerError::AuthorizationFailed(err)) => {
                    for (_, lease) in &prof_leases {
                        lease.revoke();
                    }
                    revoke_acquired(&leases);
                    return (
                        PreparedProfileSecrets::Denied {
                            reason: format!("Secret authorization token rejected: {err}"),
                        },
                        None,
                    );
                }
                Err(
                    CredentialBrokerError::NotFound(_)
                    | CredentialBrokerError::BackendError(_)
                    | CredentialBrokerError::InvalidSecretValue(_)
                    | CredentialBrokerError::InvalidSecretRef(_)
                    | CredentialBrokerError::InvalidTtl(_)
                    | CredentialBrokerError::LeaseExpired(_)
                    | CredentialBrokerError::LeaseRevoked(_)
                    | CredentialBrokerError::LeaseConsumed(_),
                ) => {
                    for (_, lease) in &prof_leases {
                        lease.revoke();
                    }
                    prof_failed = Some(format!(
                        "{}: missing or locked secret {key}",
                        staged.prof_id
                    ));
                    break;
                }
            }
        }

        if let Some(err) = prof_failed {
            config_errors.insert(staged.prof_id, err);
        } else {
            leases.insert(staged.prof_id.clone(), prof_leases);
            requested_ok.insert(staged.prof_id, staged.prof);
        }
    }

    (
        PreparedProfileSecrets::Ready(PreparedProfileLeaseBundle {
            requested: requested_ok,
            default_shell: input.default_shell.clone(),
            config_errors,
            leases,
            session_id: input.session_id.clone(),
            protection_epoch: input.protection_epoch,
            policy_hash: input.policy_hash.clone(),
            target_digest: input.target_digest.clone(),
            any_protected_by_profile: input.any_protected_by_profile.clone(),
            policies_by_profile: input.policies_by_profile.clone(),
            rules_by_profile: input.rules_by_profile.clone(),
            allow_interactive_unprotected: input.allow_interactive_unprotected,
            lease_requests,
            consumed: false,
        }),
        None,
    )
}

pub(crate) const CUSTOM_PROFILE_COLOR_IDX: u8 = u8::MAX;

pub(crate) fn profile_group_color_idx(p: &Profile) -> u8 {
    if p.rgb().is_some() {
        CUSTOM_PROFILE_COLOR_IDX
    } else {
        p.color_idx()
    }
}

pub(super) fn set_group_profile_in(
    groups: &mut [TabGroup],
    profiles: &BTreeMap<String, Profile>,
    gid: TabGroupId,
    profile: Option<String>,
) -> bool {
    let Some(group) = groups.iter_mut().find(|g| g.id == gid) else {
        return false;
    };
    if group.profile == profile {
        return false;
    }
    if let Some(id) = &profile {
        let Some(p) = profiles.get(id) else {
            return false;
        };
        if group.name.is_empty()
            || group.profile.as_ref().is_some_and(|old| {
                profiles
                    .get(old)
                    .is_some_and(|prev| group.name == prev.label(old))
            })
        {
            group.name = p.label(id).to_owned();
        }
        group.color_idx = profile_group_color_idx(p);
    } else if group.color_idx == CUSTOM_PROFILE_COLOR_IDX {
        group.color_idx = 0;
    }
    group.profile = profile;
    true
}

pub(super) fn reconcile_group_profiles_in(
    groups: &mut [TabGroup],
    old_profiles: &BTreeMap<String, Profile>,
    next_profiles: &BTreeMap<String, Profile>,
) {
    for group in groups {
        let Some(id) = &group.profile else {
            continue;
        };
        if let Some(p) = next_profiles.get(id) {
            if let Some(old) = old_profiles.get(id) {
                if group.name == old.label(id) {
                    group.name = p.label(id).to_owned();
                }
                if group.color_idx == profile_group_color_idx(old) {
                    group.color_idx = profile_group_color_idx(p);
                }
            }
        } else {
            if group.color_idx == CUSTOM_PROFILE_COLOR_IDX {
                group.color_idx = old_profiles.get(id).map_or(0, |old| old.color_idx());
            }
            group.profile = None;
        }
    }
}

fn preferred_group<'a>(
    groups: &'a mut [TabGroup],
    id: &str,
    active: Option<TabGroupId>,
) -> Option<&'a mut TabGroup> {
    groups
        .iter_mut()
        .filter(|g| g.profile.as_deref() == Some(id))
        .min_by_key(|g| Some(g.id) != active)
}

impl EddaApp {
    pub fn set_group_profile(
        &mut self,
        gid: TabGroupId,
        profile: Option<String>,
        cx: &mut Context<Self>,
    ) {
        if set_group_profile_in(&mut self.tab_groups, &self.config.profiles, gid, profile) {
            self.sync_bridge_snapshot();
            self.sync_titlebar(cx);
            cx.notify();
        }
    }

    pub(crate) fn reconcile_group_profiles_against(
        &mut self,
        next_profiles: &BTreeMap<String, Profile>,
    ) {
        reconcile_group_profiles_in(&mut self.tab_groups, &self.config.profiles, next_profiles);
    }

    pub fn profile_of(&self, pane: PaneId) -> Option<&str> {
        self.panes.get(&pane)?.profile.as_deref()
    }

    pub(crate) fn is_migrated_protected_profile(&self, profile_id: &str) -> bool {
        self.config
            .security
            .auto_protect_profile_ids
            .contains(profile_id)
    }

    pub(super) fn profile_group(&mut self, id: &str) -> Option<TabGroupId> {
        let p = self.config.profiles.get(id)?;
        let active = self.tabs.get(self.active_tab).and_then(|tab| tab.group_id);
        if let Some(g) = preferred_group(&mut self.tab_groups, id, active) {
            g.collapsed = false;
            return Some(g.id);
        }
        let name = p.label(id).to_owned();
        let color_idx = profile_group_color_idx(p);
        let gid = self.alloc_id();
        self.tab_groups.push(TabGroup {
            id: gid,
            name,
            profile: Some(id.into()),
            color_idx,
            collapsed: false,
            default_protected: false,
        });
        Some(gid)
    }

    pub fn group_color(&self, g: &TabGroup, t: crate::theme::Theme) -> gpui::Hsla {
        if g.color_idx == CUSTOM_PROFILE_COLOR_IDX
            && let Some(rgb) = g
                .profile
                .as_ref()
                .and_then(|id| self.config.profiles.get(id))
                .and_then(|p| p.rgb())
        {
            return gpui::rgb(rgb).into();
        }
        t.tab_group_color(g.color_idx)
    }

    pub(crate) fn credential_broker_handle(&self) -> Arc<RwLock<CredentialBroker>> {
        app_credential_broker(self)
    }

    pub(crate) fn build_prepare_profile_secrets_input(
        &self,
        requested: BTreeMap<String, Profile>,
        workspace_name: Option<String>,
    ) -> PrepareProfileSecretsInput {
        let target_pane = self.active_pane_id();
        self.build_prepare_profile_secrets_input_for(
            requested,
            workspace_name,
            target_pane,
            None,
            self.active_cwd(),
            self.tabs.get(self.active_tab).and_then(|t| t.group_id),
        )
    }

    fn build_prepare_profile_secrets_input_for(
        &self,
        requested: BTreeMap<String, Profile>,
        workspace_name: Option<String>,
        target_pane: Option<PaneId>,
        session_override: Option<ExecutionSessionId>,
        base_cwd: PathBuf,
        group_id: Option<TabGroupId>,
    ) -> PrepareProfileSecretsInput {
        let session_id =
            session_override.unwrap_or_else(|| self.pane_execution_session_id(target_pane));
        let reg_cov = self
            .execution_coordinator
            .coverage_registry()
            .snapshot(&session_id)
            .get(CoverageDomain::CredentialAccess);
        let observed_coverage = if reg_cov == ExecutionCoverage::Unknown {
            self.pane_execution_coverage(target_pane, CoverageDomain::CredentialAccess)
        } else {
            reg_cov
        };
        let pane_ids: Vec<PaneId> = target_pane.into_iter().collect();
        let raw_digest = self.current_target_digest(&pane_ids);
        let target_digest = ScopeTargetDigest {
            epoch: raw_digest.epoch,
            scope_count: raw_digest.target_count,
            sha256_hex: raw_digest.sha256_hex,
        };
        let policy_hash = self.resolved_config_policy_hash();
        let pane_protected = target_pane.is_some_and(|pid| self.pane_protection(pid).protected);
        let tab_protected = self
            .tabs
            .get(self.active_tab)
            .is_some_and(|t| t.protection_override == ProtectionOverride::Protected);

        let mut any_protected = pane_protected || tab_protected;
        let mut any_protected_by_profile = BTreeMap::new();
        let mut policies_by_profile = BTreeMap::new();
        let mut rules_by_profile = BTreeMap::new();

        let active_group_id = group_id;

        for (prof_id, prof) in &requested {
            let prof_protected =
                pane_protected || tab_protected || self.is_migrated_protected_profile(prof_id);
            any_protected |= prof_protected;
            any_protected_by_profile.insert(prof_id.clone(), prof_protected);

            let mut policies = self.effective_minimum_coverage_policies(target_pane, Some(prof_id));
            if let Some(ws_name) = workspace_name.as_deref()
                && let Some(ws) = self.config.workspaces.get(ws_name)
                && let Some(pol) = &ws.policy
                && let Some(min_cov) = pol.minimum_coverage
            {
                let enforcement = match pol.enforcement.or(self.config.security.policy.enforcement)
                {
                    Some(edda::policy::PolicyEnforcement::Advisory) => {
                        edda::execution::EnforcementLevel::Advisory
                    }
                    _ => edda::execution::EnforcementLevel::Mandatory,
                };
                policies.push(ExecutionPolicy::new(
                    edda::execution::PolicyId::new(format!("workspace:{ws_name}")),
                    edda::execution::ExecutionScope::Workspace(ws_name.to_owned()),
                    enforcement,
                    Some(min_cov),
                ));
            }
            policies_by_profile.insert(prof_id.clone(), policies);

            let mut rules = Vec::new();
            let push_block = |dst: &mut Vec<ScopedPolicyRule>,
                              block: &crate::config::ScopedPolicyConfig,
                              level: PolicyScopeLevel,
                              scope_id: Option<String>| {
                if block.enabled == Some(false) {
                    return;
                }
                for r in &block.rules {
                    if r.applies_to_hook(Some(ExecutionHookKind::BeforeSecretAccess)) {
                        dst.push(r.to_scoped_rule(level, scope_id.clone()));
                    }
                }
            };

            push_block(
                &mut rules,
                &self.config.security.policy,
                PolicyScopeLevel::Global,
                None,
            );
            if let Some(ws_name) = workspace_name.as_deref()
                && let Some(ws) = self.config.workspaces.get(ws_name)
                && let Some(pol) = &ws.policy
            {
                push_block(
                    &mut rules,
                    pol,
                    PolicyScopeLevel::Workspace,
                    Some(ws_name.to_owned()),
                );
            }
            if let Some(pol) = &prof.policy {
                push_block(
                    &mut rules,
                    pol,
                    PolicyScopeLevel::Profile,
                    Some(prof_id.clone()),
                );
            }
            let matching_group = self
                .tab_groups
                .iter()
                .find(|g| g.profile.as_deref() == Some(prof_id))
                .or_else(|| {
                    active_group_id.and_then(|gid| self.tab_groups.iter().find(|g| g.id == gid))
                });
            if let Some(grp) = matching_group
                && let Some(grp_cfg) = self.config.groups.get(&grp.name)
                && let Some(pol) = &grp_cfg.policy
            {
                push_block(
                    &mut rules,
                    pol,
                    PolicyScopeLevel::Group,
                    Some(grp.name.clone()),
                );
            }
            rules_by_profile.insert(prof_id.clone(), rules);
        }

        let default_shell = self
            .config
            .terminal
            .shell
            .clone()
            .unwrap_or_else(crate::platform::default_shell);
        PrepareProfileSecretsInput {
            requested,
            default_shell,
            session_id,
            base_cwd,
            group_id: active_group_id,
            target_pane_id: target_pane,
            workspace_name,
            protection_epoch: self.protection_epoch,
            any_protected,
            any_protected_by_profile,
            target_digest,
            observed_coverage,
            policy_hash,
            policies_by_profile,
            rules_by_profile,
            allow_interactive_unprotected: true,
        }
    }

    fn check_secret_launch_drift(
        &self,
        input: &PrepareProfileSecretsInput,
        shell_config: Option<&str>,
        start_pane_protected: bool,
        start_runtime_policy_epoch: Option<PolicyEpoch>,
    ) -> bool {
        if shell_config != self.config.terminal.shell.as_deref()
            || input
                .requested
                .iter()
                .any(|(id, p)| self.config.profiles.get(id) != Some(p))
        {
            return true;
        }
        let current_policy_hash = self.resolved_config_policy_hash();
        let current_pane_protected = input
            .target_pane_id
            .is_some_and(|pid| self.pane_protection(pid).protected);
        let current_runtime_policy_epoch = global_security_runtime().map(|rt| rt.policy_epoch());
        self.protection_epoch != input.protection_epoch
            || current_policy_hash != input.policy_hash
            || current_pane_protected != start_pane_protected
            || current_runtime_policy_epoch != start_runtime_policy_epoch
    }

    pub(super) fn prepare_profiles(
        &mut self,
        ids: impl IntoIterator<Item = String>,
        window: &Window,
        cx: &mut Context<Self>,
        action: impl FnOnce(&mut Self, &Window, &mut Context<Self>, &Prepared) + 'static,
    ) {
        self.prepare_profiles_with_tokens(ids, Vec::new(), window, cx, action);
    }

    fn handle_profile_secret_confirmation(
        &mut self,
        input: &PrepareProfileSecretsInput,
        pending: PendingSecretLaunchRequest,
        challenge: Option<PendingSecretConfirmChallenge>,
        cx: &mut Context<Self>,
    ) {
        if let Some(ch) = challenge {
            self.record_audit_event(
                edda::audit::AuditEventKind::ExecutionEvaluated,
                (
                    Some(ch.request.hook),
                    Some(ch.request.action),
                    Some(ch.verdict.decision),
                ),
                input.target_pane_id,
                Some(ch.verdict.coverage_at_eval),
                Some(format!(
                    "profiles={};ref={}",
                    ch.launch.profile_ids.join(","),
                    ch.ref_id
                )),
                Some(ch.reason.clone()),
            );
            let continuation = if let Some(gid) = ch.launch.group_id
                && let Some(pid) = ch.launch.profile_ids.first()
                && ch.launch.profile_ids.len() == 1
            {
                super::ProfileLaunchContinuation::NewTabInGroup {
                    profile_id: pid.clone(),
                    group_id: gid,
                }
            } else if let Some(pid) = ch.launch.profile_ids.first()
                && ch.launch.profile_ids.len() == 1
            {
                super::ProfileLaunchContinuation::NewTab {
                    profile_id: pid.clone(),
                }
            } else {
                super::ProfileLaunchContinuation::Workspace
            };
            let target_panes = input.target_pane_id.into_iter().collect();
            let title = format!(
                "Confirm secret access ({})",
                ch.launch.profile_ids.join(", ")
            );
            let preview = ch.ref_id.to_string();
            let secret_id = ch.ref_id;
            let launch = ch.launch;
            self.enqueue_pending_operation(
                ch.request,
                ch.verdict,
                (title, ch.reason, preview, target_panes),
                super::PendingOperationKind::SecretAccess {
                    launch: Box::new(launch),
                    secret_ids: vec![secret_id],
                    continuation: Box::new(continuation),
                },
                cx,
            );
        } else {
            self.record_audit_event(
                edda::audit::AuditEventKind::ExecutionEvaluated,
                (
                    Some(ExecutionHookKind::BeforeSecretAccess),
                    Some(ExecutionAction::SecretAccess),
                    Some(ExecutionDecision::Confirm),
                ),
                input.target_pane_id,
                Some(input.observed_coverage),
                Some(format!("profiles={}", pending.profile_ids.join(","))),
                Some("Secret access requires confirmation by policy".to_owned()),
            );
            self.show_toast(
                match self.language() {
                    Language::Es => "El acceso a secretos requiere confirmación de política.",
                    Language::En => "Secret access requires confirmation by policy.",
                }
                .to_owned(),
                cx,
            );
        }
    }

    pub(crate) fn execute_confirmed_secret_access(
        &mut self,
        launch: PendingSecretLaunchRequest,
        secret_ids: Vec<SecretRefId>,
        continuation: super::ProfileLaunchContinuation,
        token: HumanAuthorizationToken,
        cx: &mut Context<Self>,
    ) {
        let Some(secret_id) = secret_ids.into_iter().next() else {
            token.revoke();
            return;
        };
        let batch_key = SecretBatchKey::from_launch(&launch);
        let auth_tokens = take_and_merge_batch_tokens(&batch_key, (secret_id, token));
        let requested: BTreeMap<_, _> = launch
            .profile_ids
            .iter()
            .filter_map(|id| {
                let profile = self.config.profiles.get(id)?;
                (!profile.secrets.is_empty()).then(|| (id.clone(), profile.clone()))
            })
            .collect();
        if requested.is_empty() {
            revoke_token_slice(&auth_tokens);
            return;
        }
        let target_pane = launch.target_pane_id.map(PaneId);
        let input = self.build_prepare_profile_secrets_input_for(
            requested,
            None,
            target_pane,
            Some(launch.session_id.clone()),
            launch.base_cwd.clone(),
            launch.group_id,
        );
        let start_pane_protected =
            target_pane.is_some_and(|pid| self.pane_protection(pid).protected);
        let start_runtime_policy_epoch = global_security_runtime().map(|rt| rt.policy_epoch());
        let broker = app_credential_broker(self);
        let coordinator = Arc::clone(&self.execution_coordinator);
        let coordinator_bg = Arc::clone(&coordinator);
        let shell_config = self.config.terminal.shell.clone();

        cx.spawn(async move |this, cx| {
            let (input, outcome, challenge, auth_tokens) = cx
                .background_executor()
                .spawn(async move {
                    let evaluator: Option<&dyn ExecutionPluginEvaluator> = if coordinator_bg
                        .is_hook_interested(ExecutionHookKind::BeforeSecretAccess)
                    {
                        Some(edda::plugin_host::global_plugin_host())
                    } else {
                        None
                    };
                    let (outcome, challenge) = prepare_profile_secrets_with_challenge(
                        &input,
                        &broker,
                        evaluator,
                        &auth_tokens,
                    );
                    (input, outcome, challenge, auth_tokens)
                })
                .await;

            let ready_bundle = match this.update(cx, |app, cx| {
                if app.check_secret_launch_drift(
                    &input,
                    shell_config.as_deref(),
                    start_pane_protected,
                    start_runtime_policy_epoch,
                ) {
                    revoke_token_slice(&auth_tokens);
                    drop(outcome);
                    app.show_toast(
                        match app.language() {
                            Language::Es => {
                                "La política, perfil o protección ha cambiado. Vuelve a intentarlo."
                            }
                            Language::En => {
                                "Profile, policy, or protection changed. Please try again."
                            }
                        }
                        .to_owned(),
                        cx,
                    );
                    return None;
                }
                match outcome {
                    PreparedProfileSecrets::Ready(bundle) => Some(bundle),
                    PreparedProfileSecrets::NeedsConfirmation(next_pending) => {
                        stash_batch_tokens(batch_key, auth_tokens);
                        app.handle_profile_secret_confirmation(&input, next_pending, challenge, cx);
                        None
                    }
                    PreparedProfileSecrets::Denied { reason } => {
                        revoke_token_slice(&auth_tokens);
                        app.show_toast(reason, cx);
                        None
                    }
                }
            }) {
                Ok(Some(bundle)) => bundle,
                _ => return,
            };

            let lease_count = ready_bundle.total_leases();
            let broker_for_consume = match this.update(cx, |app, _| app_credential_broker(app)) {
                Ok(b) => b,
                Err(_) => return,
            };
            let mut prepared =
                if coordinator.is_hook_interested(ExecutionHookKind::BeforeSecretAccess) {
                    cx.background_executor()
                        .spawn(async move {
                            let evaluator: Option<&dyn ExecutionPluginEvaluator> =
                                Some(edda::plugin_host::global_plugin_host());
                            ready_bundle.consume_into_prepared(&broker_for_consume, evaluator, true)
                        })
                        .await
                } else {
                    ready_bundle.consume_into_prepared(&broker_for_consume, None, true)
                };

            let _ = this.update(cx, |app, cx| {
                if app.check_secret_launch_drift(
                    &input,
                    shell_config.as_deref(),
                    start_pane_protected,
                    start_runtime_policy_epoch,
                ) {
                    scrub_prepared(&mut prepared);
                    app.show_toast(
                        match app.language() {
                            Language::Es => {
                                "La política, perfil o protección ha cambiado. Vuelve a intentarlo."
                            }
                            Language::En => {
                                "Profile, policy, or protection changed. Please try again."
                            }
                        }
                        .to_owned(),
                        cx,
                    );
                    return;
                }
                match continuation {
                    super::ProfileLaunchContinuation::NewTab { profile_id } => {
                        if app.spawn_profile_tab(
                            &prepared,
                            &profile_id,
                            &launch.base_cwd,
                            launch.group_id,
                            cx,
                        ) {
                            app.close_overlays(cx);
                            app.sync_titlebar(cx);
                            cx.notify();
                        }
                    }
                    super::ProfileLaunchContinuation::NewTabInGroup {
                        profile_id,
                        group_id,
                    } => {
                        if app.tab_group(group_id).and_then(|g| g.profile.as_ref())
                            == Some(&profile_id)
                            && app.spawn_profile_tab(
                                &prepared,
                                &profile_id,
                                &launch.base_cwd,
                                Some(group_id),
                                cx,
                            )
                        {
                            app.sync_titlebar(cx);
                            cx.notify();
                        }
                    }
                    super::ProfileLaunchContinuation::Workspace => {
                        for profile_id in &launch.profile_ids {
                            let _ = app.spawn_profile_tab(
                                &prepared,
                                profile_id,
                                &launch.base_cwd,
                                launch.group_id,
                                cx,
                            );
                        }
                        app.close_overlays(cx);
                        app.sync_titlebar(cx);
                        cx.notify();
                    }
                }
                scrub_prepared(&mut prepared);
                if lease_count > 0 {
                    app.emit_after_action(
                        ExecutionAction::SecretAccess,
                        target_pane,
                        &format!("profile_secrets_consumed:{lease_count}"),
                    );
                }
            });
        })
        .detach();
    }

    pub(crate) fn prepare_profiles_with_tokens(
        &mut self,
        ids: impl IntoIterator<Item = String>,
        auth_tokens: Vec<(SecretRefId, HumanAuthorizationToken)>,
        window: &Window,
        cx: &mut Context<Self>,
        action: impl FnOnce(&mut Self, &Window, &mut Context<Self>, &Prepared) + 'static,
    ) {
        let requested: BTreeMap<_, _> = ids
            .into_iter()
            .filter_map(|id| {
                let profile = self.config.profiles.get(&id)?;
                (!profile.secrets.is_empty()).then(|| (id, profile.clone()))
            })
            .collect();
        if requested.is_empty() {
            action(self, window, cx, &Prepared::new());
            return;
        }

        let input = self.build_prepare_profile_secrets_input(requested, None);
        if auth_tokens.is_empty() {
            clear_batch_tokens(&SecretBatchKey::from_input(&input));
        }
        let start_pane_protected = input
            .target_pane_id
            .is_some_and(|pid| self.pane_protection(pid).protected);
        let start_runtime_policy_epoch = global_security_runtime().map(|rt| rt.policy_epoch());
        let broker = app_credential_broker(self);
        let coordinator = Arc::clone(&self.execution_coordinator);
        let coordinator_bg = Arc::clone(&coordinator);
        let shell_config = self.config.terminal.shell.clone();

        cx.spawn_in(window, async move |this, cx| {
            let (input, outcome, challenge) = cx
                .background_executor()
                .spawn(async move {
                    let evaluator: Option<&dyn ExecutionPluginEvaluator> = if coordinator_bg
                        .is_hook_interested(ExecutionHookKind::BeforeSecretAccess)
                    {
                        Some(edda::plugin_host::global_plugin_host())
                    } else {
                        None
                    };
                    let (outcome, challenge) = if auth_tokens.is_empty() {
                        prepare_profile_secrets_with_challenge(&input, &broker, evaluator, &[])
                    } else {
                        (
                            prepare_profile_secrets(&input, &broker, evaluator, &auth_tokens),
                            None,
                        )
                    };
                    (input, outcome, challenge)
                })
                .await;

            let ready_bundle = match this.update_in(cx, |app, _window, cx| {
                if app.check_secret_launch_drift(
                    &input,
                    shell_config.as_deref(),
                    start_pane_protected,
                    start_runtime_policy_epoch,
                ) {
                    drop(outcome);
                    app.show_toast(
                        match app.language() {
                            Language::Es => {
                                "La política, perfil o protección ha cambiado. Vuelve a intentarlo."
                            }
                            Language::En => {
                                "Profile, policy, or protection changed. Please try again."
                            }
                        }
                        .to_owned(),
                        cx,
                    );
                    return None;
                }
                match outcome {
                    PreparedProfileSecrets::Ready(bundle) => Some(bundle),
                    PreparedProfileSecrets::NeedsConfirmation(pending) => {
                        app.handle_profile_secret_confirmation(&input, pending, challenge, cx);
                        None
                    }
                    PreparedProfileSecrets::Denied { reason } => {
                        app.show_toast(reason, cx);
                        None
                    }
                }
            }) {
                Ok(Some(bundle)) => bundle,
                _ => return,
            };

            let lease_count = ready_bundle.total_leases();
            let broker_for_consume =
                match this.update_in(cx, |app, _, _| app_credential_broker(app)) {
                    Ok(b) => b,
                    Err(_) => return,
                };
            let mut prepared =
                if coordinator.is_hook_interested(ExecutionHookKind::BeforeSecretAccess) {
                    cx.background_executor()
                        .spawn(async move {
                            let evaluator: Option<&dyn ExecutionPluginEvaluator> =
                                Some(edda::plugin_host::global_plugin_host());
                            ready_bundle.consume_into_prepared(&broker_for_consume, evaluator, true)
                        })
                        .await
                } else {
                    ready_bundle.consume_into_prepared(&broker_for_consume, None, true)
                };

            let _ = this.update_in(cx, |app, window, cx| {
                if app.check_secret_launch_drift(
                    &input,
                    shell_config.as_deref(),
                    start_pane_protected,
                    start_runtime_policy_epoch,
                ) {
                    scrub_prepared(&mut prepared);
                    app.show_toast(
                        match app.language() {
                            Language::Es => {
                                "La política, perfil o protección ha cambiado. Vuelve a intentarlo."
                            }
                            Language::En => {
                                "Profile, policy, or protection changed. Please try again."
                            }
                        }
                        .to_owned(),
                        cx,
                    );
                    return;
                }
                action(app, window, cx, &prepared);
                scrub_prepared(&mut prepared);
                if lease_count > 0 {
                    app.emit_after_action(
                        ExecutionAction::SecretAccess,
                        input.target_pane_id,
                        &format!("profile_secrets_consumed:{lease_count}"),
                    );
                }
            });
        })
        .detach();
    }

    pub(super) fn spawn_profile_tab(
        &mut self,
        prepared: &Prepared,
        id: &str,
        base: &Path,
        group: Option<TabGroupId>,
        cx: &mut Context<Self>,
    ) -> bool {
        let wsl_cwd = self.active_wsl_cwd();
        let mut req = match self.build_configured_launch_request(
            base,
            wsl_cwd.clone(),
            None,
            Some((id, prepared)),
            true,
        ) {
            Ok(req) => req,
            Err(e) => {
                self.show_toast(e.into_message(), cx);
                return false;
            }
        };
        let group = group.or_else(|| self.profile_group(id));
        req.group_name = group
            .and_then(|gid| self.tab_group(gid))
            .map(|g| g.name.clone());
        let target = req.target.clone();
        let base = base.to_owned();
        let id = id.to_owned();
        self.launch_supervised_pty_interactive(req, cx, move |app, result, cx| match result {
            Ok(pane) => {
                app.push_pane_tab(pane);
                if app.is_migrated_protected_profile(&id) {
                    app.set_tab_protection_override(
                        app.active_tab,
                        edda::protection::ProtectionOverride::Protected,
                        edda::protection::ProtectionOrigin::MigratedProfile,
                        cx,
                    );
                }
                if let Some(gid) = group {
                    app.assign_tab_to_group(app.active_tab, Some(gid), cx);
                }
                app.bump_layout_version();
                app.sync_bridge_snapshot();
                app.sync_titlebar(cx);
                app.ensure_cursor_blink_task(cx);
                cx.notify();
            }
            Err(super::panes::LaunchPtyError::NeedsConfirmation {
                request,
                verdict,
                program,
            }) => {
                let placement = group.map_or(
                    super::SpawnPlacement::NewTab,
                    super::SpawnPlacement::TabInGroup,
                );
                app.enqueue_spawn_confirmation(
                    *request,
                    *verdict,
                    program,
                    edda::security_runtime::PendingSpawnRequest {
                        cwd: base,
                        wsl_cwd,
                        command: None,
                        profile: Some(id),
                        group_id: group,
                        use_profile_dir: true,
                        target,
                        title: None,
                    },
                    placement,
                    cx,
                );
            }
            Err(super::panes::LaunchPtyError::Failed(error)) => {
                app.prune_empty_tab_groups();
                app.show_toast(error, cx);
            }
        });
        true
    }

    pub fn open_profile(&mut self, id: &str, window: &Window, cx: &mut Context<Self>) {
        if self.settings_overlay.is_some() {
            return;
        }
        let dir = crate::platform::home_dir().unwrap_or_else(|| self.active_cwd());
        let id = id.to_owned();
        self.prepare_profiles(
            Some(id.clone()),
            window,
            cx,
            move |app, window, cx, prepared| {
                if app.spawn_profile_tab(prepared, &id, &dir, None, cx) {
                    app.close_overlays(cx);
                    app.commit_layout_change(window, cx);
                }
            },
        );
    }

    pub fn open_profile_picker(&mut self, cx: &mut Context<Self>) {
        self.close_overlays(cx);
        self.palette = Some(crate::ui::palette::PaletteState::profiles(
            &self.config,
            self.language(),
        ));
        cx.notify();
    }
    pub fn manage_profiles(&mut self, cx: &mut Context<Self>) {
        if self.settings_overlay.is_none() {
            self.toggle_settings(cx)
        }
        if let Some(s) = self.settings_overlay.as_mut() {
            s.active_tab = crate::ui::settings::SettingsTab::Profiles;
        }
        self.sync_titlebar(cx);
        cx.notify();
    }
    pub fn profile_label(&self, id: &str) -> String {
        let Some(p) = self.config.profiles.get(id) else {
            return if self.language() == Language::Es {
                format!("⚠ {id} (eliminado)")
            } else {
                format!("⚠ {id} (removed)")
            };
        };
        let name = p.label(id);
        name.to_owned()
    }
    pub(super) fn profile_warning(&self) -> String {
        if self.language() == Language::Es {
            "Hay varios perfiles. Repite la acción para confirmar la difusión entre perfiles."
        } else {
            "Multiple profiles. Repeat to confirm cross-profile broadcast."
        }
        .into()
    }
}

#[test]
fn profile_launch_prefers_active_matching_group_then_first() {
    let group = |id, profile: Option<&str>| TabGroup {
        id,
        profile: profile.map(str::to_owned),
        name: "Shared name".into(),
        color_idx: 0,
        collapsed: false,
        default_protected: false,
    };
    let mut groups = [
        group(1, None),
        group(2, Some("demo")),
        group(3, Some("demo")),
        group(4, Some("other")),
    ];
    for (active, expected) in [(None, 2), (Some(1), 2), (Some(3), 3), (Some(4), 2)] {
        assert_eq!(
            preferred_group(&mut groups, "demo", active).unwrap().id,
            expected
        );
    }
    assert!(preferred_group(&mut groups, "new", None).is_none());
}

#[test]
fn old_profile_group_setting_is_accepted_but_retired() {
    let profile: crate::profiles::Profile =
        toml::from_str("auto_group = false\nname = 'Demo'").unwrap();
    assert_eq!(profile.name, "Demo");
    assert!(!toml::to_string(&profile).unwrap().contains("auto_group"));
}

#[cfg(test)]
mod broker_tests {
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
    fn plugin_authorized_protected_profile_passes_consume_into_prepared_and_revokes_on_plugin_deny()
    {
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
        let prepared_denied =
            bundle_escalated.consume_into_prepared(&broker, Some(&deny_plugin), true);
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
        let (out2, ch2) =
            prepare_profile_secrets_with_challenge(&input, &broker, None, &accumulated1);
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
        let (out3, ch3) =
            prepare_profile_secrets_with_challenge(&input, &broker, None, &accumulated2);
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
        let (out4, ch4) =
            prepare_profile_secrets_with_challenge(&input, &broker, None, &accumulated3);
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
}
