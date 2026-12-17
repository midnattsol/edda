mod preparation;
pub(crate) use preparation::*;
mod confirmation;
mod credentials;
mod groups;
mod launch;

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
mod broker_tests;
