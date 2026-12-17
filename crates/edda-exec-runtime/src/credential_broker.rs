//! Reference-based `CredentialBroker` (`SecretStoreBackend`, `InMemorySecretStore`,
//! `SecretRefId`, `SecretLease`).
//!
//! Security invariants:
//! - Agents, tools, logs, audit records, and policy plugins interact strictly with opaque
//!   [`SecretRefId`] references—NEVER raw secret bytes.
//! - [`CredentialBroker::request_secret_lease`] always evaluates
//!   [`ExecutionHookKind::BeforeSecretAccess`] BEFORE fetching any secret from
//!   [`SecretStoreBackend`], requiring either a verified [`HumanAuthorizationToken`]
//!   (`Confirm`) or an explicit `Allow` policy verdict backed by a verified identity.
//! - [`SecretValue`] and [`SecretLease`] implement zeroizing drop semantics, omit
//!   `Serialize`/`Deserialize`, and redact to `"[REDACTED]"` in `Debug`/`Display`.
//! - **Retroactive revocation boundary:** [`SecretLease::revoke`] and
//!   [`CredentialBroker::revoke_session_leases`] immediately zeroize unconsumed broker
//!   buffers and block any future [`SecretLease::take_secret`] /
//!   [`CredentialBroker::consume_lease_revalidated`] delivery. However, once a secret
//!   has been consumed and injected into a spawned child process's OS environment
//!   (`environ`), process isolation prevents the broker from retroactively erasing
//!   already-delivered bytes inside that child process.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use edda_security_core::execution::{
    AuthorizationBinding, AuthorizationError, CoverageDomain, ExecutionAction, ExecutionCapability,
    ExecutionContext, ExecutionCoordinator, ExecutionCoverage, ExecutionDecision,
    ExecutionEvaluationVerdict, ExecutionHookKind, ExecutionPluginEvaluator, ExecutionPolicy,
    ExecutionRequest, ExecutionRequestId, ExecutionResource, ExecutionSessionId, ExecutionTarget,
    HumanAuthorizationToken, ResourceKind, SensitivityTier,
};
use edda_security_core::identity::{ActorId, ExecutionActor, ExecutionIdentity};
use edda_security_core::policy::{PolicyPluginVerdict, ScopedPolicyRule};
use edda_security_core::protection::ScopeTargetDigest;
use edda_security_core::redact::redact_secrets;
use edda_security_core::scopes::{HostApplicationId, ScopeRef};
use serde::{Deserialize, Serialize};

use crate::audit::{AuditEventKind, AuditLog, AuditRecord};

pub const MAX_SECRET_LEASE_TTL: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialBrokerError {
    InvalidSecretRef(String),
    InvalidSecretValue(String),
    NotFound(SecretRefId),
    AccessDenied(String),
    AuthorizationRequired(String),
    AuthorizationFailed(AuthorizationError),
    UntrustedIdentity(String),
    LeaseExpired(SecretLeaseId),
    LeaseRevoked(SecretLeaseId),
    LeaseConsumed(SecretLeaseId),
    InvalidTtl(String),
    BackendError(String),
}

impl fmt::Display for CredentialBrokerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSecretRef(msg) => write!(f, "invalid secret reference: {msg}"),
            Self::InvalidSecretValue(msg) => write!(f, "invalid secret value: {msg}"),
            Self::NotFound(id) => write!(f, "secret reference '{id}' not found"),
            Self::AccessDenied(msg) => write!(f, "secret access denied: {msg}"),
            Self::AuthorizationRequired(msg) => {
                write!(f, "secret access authorization required: {msg}")
            }
            Self::AuthorizationFailed(err) => write!(f, "authorization token rejected: {err}"),
            Self::UntrustedIdentity(msg) => {
                write!(f, "untrusted identity for secret access: {msg}")
            }
            Self::LeaseExpired(id) => write!(f, "secret lease {id} expired"),
            Self::LeaseRevoked(id) => write!(f, "secret lease {id} revoked"),
            Self::LeaseConsumed(id) => write!(f, "secret lease {id} already consumed"),
            Self::InvalidTtl(msg) => write!(f, "invalid secret lease TTL: {msg}"),
            Self::BackendError(msg) => write!(f, "secret store backend error: {msg}"),
        }
    }
}

impl std::error::Error for CredentialBrokerError {}

/// Opaque reference identifier for a stored credential (e.g. `"sec:prod:api_token"` or
/// `"sec:profile:prod:API_TOKEN"`). Never holds raw secret material.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SecretRefId(String);

impl SecretRefId {
    /// Creates a validated [`SecretRefId`], rejecting empty strings, whitespace, NUL bytes,
    /// and accidental raw secret literals.
    pub fn parse(raw: &str) -> Result<Self, CredentialBrokerError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(CredentialBrokerError::InvalidSecretRef(
                "secret reference ID cannot be empty".to_owned(),
            ));
        }
        if trimmed.len() > 256 || trimmed.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err(CredentialBrokerError::InvalidSecretRef(
                "secret reference ID contains invalid whitespace/control characters or exceeds 256 bytes"
                    .to_owned(),
            ));
        }
        if redact_secrets(trimmed).1 > 0 {
            return Err(CredentialBrokerError::InvalidSecretRef(
                "secret reference ID appears to contain a raw secret literal".to_owned(),
            ));
        }
        Ok(Self(trimmed.to_owned()))
    }

    pub fn new(raw: impl Into<String>) -> Result<Self, CredentialBrokerError> {
        Self::parse(&raw.into())
    }

    pub fn for_profile(profile_id: &str, key: &str) -> Result<Self, CredentialBrokerError> {
        Self::parse(&format!("sec:profile:{profile_id}:{key}"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SecretRefId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Unique identifier for an issued [`SecretLease`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SecretLeaseId(pub u64);

impl SecretLeaseId {
    fn next() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

impl fmt::Display for SecretLeaseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "lease:{}", self.0)
    }
}

/// Zeroizing secret container. Intentionally omits `Serialize`/`Deserialize` and redacts
/// all `Debug`/`Display` output to `"[REDACTED]"`.
pub struct SecretValue {
    bytes: Vec<u8>,
}

impl SecretValue {
    pub fn new(raw: impl Into<String>) -> Result<Self, CredentialBrokerError> {
        let s = raw.into();
        if s.contains('\0') {
            return Err(CredentialBrokerError::InvalidSecretValue(
                "secret value contains NUL byte".to_owned(),
            ));
        }
        Ok(Self {
            bytes: s.into_bytes(),
        })
    }

    /// Exposes the underlying secret strictly for execution-boundary injection (e.g. `Command::env`).
    pub fn expose_for_injection(&self) -> Result<&str, CredentialBrokerError> {
        std::str::from_utf8(&self.bytes).map_err(|_| {
            CredentialBrokerError::InvalidSecretValue("non-UTF8 secret bytes".to_owned())
        })
    }

    pub fn duplicate_for_lease(&self) -> Self {
        Self {
            bytes: self.bytes.clone(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.bytes);
    }
}

fn zeroize_bytes(buf: &mut Vec<u8>) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference to an owned byte inside `Vec<u8>`.
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
    buf.clear();
    buf.shrink_to_fit();
}

/// Host execution context verified immediately before a [`SecretLease`] delivers secret
/// material at the spawn/execution boundary.
#[derive(Debug, Clone)]
pub struct SecretDeliveryContext<'a> {
    pub session_alive: bool,
    pub session_id: &'a ExecutionSessionId,
    pub actor_id: &'a ActorId,
    pub scope: &'a ScopeRef,
    pub host_app_id: &'a HostApplicationId,
    pub policy_epoch: u64,
    pub policy_hash: &'a str,
    pub scope_target_digest: &'a ScopeTargetDigest,
    pub any_protected: bool,
}

/// Optional live `BeforeSecretAccess` re-evaluation parameters checked immediately
/// before a [`SecretLease`] delivers secret material.
pub struct SecretDeliveryReeval<'a> {
    pub request: &'a SecretLeaseRequest,
    pub policies: &'a [ExecutionPolicy],
    pub scoped_rules: &'a [ScopedPolicyRule],
    pub evaluator: Option<&'a dyn ExecutionPluginEvaluator>,
}

/// Time-bounded, revocable credential lease issued strictly after `BeforeSecretAccess` authorization.
///
/// Intentionally omits `Serialize`, `Deserialize`, and `Clone`, and redacts secret contents in
/// `Debug`/`Display`.
///
/// Revocation guarantees immediate zeroization and denial for any unconsumed delivery,
/// but cannot retroactively scrub environment bytes already inherited by an already-spawned
/// child OS process.
pub struct SecretLease {
    pub lease_id: SecretLeaseId,
    pub ref_id: SecretRefId,
    pub session_id: ExecutionSessionId,
    pub actor_id: ActorId,
    pub issued_at: Instant,
    pub expires_at: Instant,
    pub single_use: bool,
    host_app_id: HostApplicationId,
    scope: ScopeRef,
    policy_epoch: u64,
    policy_hash: String,
    scope_target_digest: ScopeTargetDigest,
    any_protected: bool,
    authorized_via_token: bool,
    consumed: AtomicBool,
    revoked: AtomicBool,
    secret: Mutex<Option<SecretValue>>,
}

impl fmt::Debug for SecretLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretLease")
            .field("lease_id", &self.lease_id)
            .field("ref_id", &self.ref_id)
            .field("session_id", &self.session_id)
            .field("actor_id", &self.actor_id)
            .field("single_use", &self.single_use)
            .field("revoked", &self.is_revoked())
            .field("consumed", &self.is_consumed())
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Display for SecretLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SecretLease({}, ref={}, actor={}, secret=[REDACTED])",
            self.lease_id, self.ref_id, self.actor_id
        )
    }
}

impl SecretLease {
    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    pub fn is_consumed(&self) -> bool {
        self.consumed.load(Ordering::Acquire)
    }

    pub fn is_expired(&self) -> bool {
        Instant::now() > self.expires_at
    }

    /// Immediately revokes this lease and zeroizes any held secret material.
    ///
    /// Note: this blocks future deliveries and wipes broker-held memory, but cannot
    /// retract values already copied into a running child process's environment.
    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
        let mut guard = self
            .secret
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        drop(guard.take());
    }

    pub fn scope(&self) -> &ScopeRef {
        &self.scope
    }

    /// Revalidates that the lease is still usable and that session liveness, destination
    /// scope, actor, host app, policy epoch/hash, target digest, and protection state match
    /// the original issuance context. Any mismatch revokes and zeroizes the lease.
    pub fn validate_delivery_context(
        &self,
        ctx: &SecretDeliveryContext<'_>,
    ) -> Result<(), CredentialBrokerError> {
        self.validate_usable()?;
        let matches = ctx.session_alive
            && ctx.session_id == &self.session_id
            && ctx.actor_id == &self.actor_id
            && ctx.scope == &self.scope
            && ctx.host_app_id == &self.host_app_id
            && ctx.policy_epoch == self.policy_epoch
            && ctx.policy_hash == self.policy_hash
            && ctx.scope_target_digest == &self.scope_target_digest
            && ctx.any_protected == self.any_protected;
        if !matches {
            self.revoke();
            return Err(CredentialBrokerError::LeaseRevoked(self.lease_id));
        }
        Ok(())
    }

    /// Executes `f` with the secret value at the execution boundary while checking revocation,
    /// expiration, and single-use constraints. Single-use leases are immediately zeroized upon return.
    pub fn with_secret<R>(&self, f: impl FnOnce(&str) -> R) -> Result<R, CredentialBrokerError> {
        self.validate_usable()?;
        if self.single_use {
            let val = self.take_secret()?;
            let s = val.expose_for_injection()?;
            Ok(f(s))
        } else {
            let guard = self
                .secret
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(val) = guard.as_ref() else {
                return Err(CredentialBrokerError::LeaseRevoked(self.lease_id));
            };
            let s = val.expose_for_injection()?;
            Ok(f(s))
        }
    }

    /// Extracts a zeroizing [`SecretValue`] for spawn-time environment injection.
    pub fn take_secret(&self) -> Result<SecretValue, CredentialBrokerError> {
        self.validate_usable()?;
        if self.single_use {
            if self
                .consumed
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return Err(CredentialBrokerError::LeaseConsumed(self.lease_id));
            }
            let mut guard = self
                .secret
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .take()
                .ok_or(CredentialBrokerError::LeaseRevoked(self.lease_id))
        } else {
            let guard = self
                .secret
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let val = guard
                .as_ref()
                .ok_or(CredentialBrokerError::LeaseRevoked(self.lease_id))?;
            Ok(val.duplicate_for_lease())
        }
    }

    fn validate_usable(&self) -> Result<(), CredentialBrokerError> {
        if self.is_revoked() {
            return Err(CredentialBrokerError::LeaseRevoked(self.lease_id));
        }
        if self.is_expired() {
            self.revoke();
            return Err(CredentialBrokerError::LeaseExpired(self.lease_id));
        }
        if self.single_use && self.is_consumed() {
            return Err(CredentialBrokerError::LeaseConsumed(self.lease_id));
        }
        Ok(())
    }
}

/// Host-agnostic secret store backend trait.
pub trait SecretStoreBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn contains(&self, ref_id: &SecretRefId) -> Result<bool, CredentialBrokerError>;
    fn fetch_secret(&self, ref_id: &SecretRefId) -> Result<SecretValue, CredentialBrokerError>;
    fn store_secret(
        &self,
        ref_id: &SecretRefId,
        secret: SecretValue,
    ) -> Result<(), CredentialBrokerError>;
    fn delete_secret(&self, ref_id: &SecretRefId) -> Result<(), CredentialBrokerError>;
}

/// Deterministic 100% offline secret store for tests and headless hosts.
#[derive(Default)]
pub struct InMemorySecretStore {
    entries: Mutex<BTreeMap<SecretRefId, SecretValue>>,
}

impl fmt::Debug for InMemorySecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        f.debug_struct("InMemorySecretStore")
            .field("entry_count", &count)
            .field("values", &"[REDACTED]")
            .finish()
    }
}

impl InMemorySecretStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_literal(
        &self,
        ref_id: &str,
        secret: &str,
    ) -> Result<SecretRefId, CredentialBrokerError> {
        let id = SecretRefId::parse(ref_id)?;
        let val = SecretValue::new(secret)?;
        self.store_secret(&id, val)?;
        Ok(id)
    }
}

impl SecretStoreBackend for InMemorySecretStore {
    fn backend_name(&self) -> &'static str {
        "in_memory"
    }

    fn contains(&self, ref_id: &SecretRefId) -> Result<bool, CredentialBrokerError> {
        Ok(self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains_key(ref_id))
    }

    fn fetch_secret(&self, ref_id: &SecretRefId) -> Result<SecretValue, CredentialBrokerError> {
        let guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .get(ref_id)
            .map(SecretValue::duplicate_for_lease)
            .ok_or_else(|| CredentialBrokerError::NotFound(ref_id.clone()))
    }

    fn store_secret(
        &self,
        ref_id: &SecretRefId,
        secret: SecretValue,
    ) -> Result<(), CredentialBrokerError> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(ref_id.clone(), secret);
        Ok(())
    }

    fn delete_secret(&self, ref_id: &SecretRefId) -> Result<(), CredentialBrokerError> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(ref_id);
        Ok(())
    }
}

/// Request parameters for acquiring a reference-only [`SecretLease`].
#[derive(Debug, Clone)]
pub struct SecretLeaseRequest {
    pub ref_id: SecretRefId,
    pub session_id: ExecutionSessionId,
    pub actor: ExecutionActor,
    pub identity: ExecutionIdentity,
    pub context: ExecutionContext,
    pub scope: ScopeRef,
    pub sensitivity: SensitivityTier,
    pub observed_coverage: ExecutionCoverage,
    pub policy_hash: String,
    pub any_protected: bool,
    pub ttl: Duration,
    pub single_use: bool,
}

/// Reference-only credential broker gating secret retrieval behind
/// [`ExecutionHookKind::BeforeSecretAccess`].
pub struct CredentialBroker {
    host_app_id: HostApplicationId,
    store: Arc<dyn SecretStoreBackend>,
    coordinator: Arc<ExecutionCoordinator>,
    audit_log: Option<Arc<AuditLog>>,
    active_leases: Mutex<Vec<Weak<SecretLease>>>,
}

impl fmt::Debug for CredentialBroker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CredentialBroker")
            .field("host_app_id", &self.host_app_id)
            .field("backend", &self.store.backend_name())
            .finish()
    }
}

impl CredentialBroker {
    pub fn new(
        host_app_id: impl Into<HostApplicationId>,
        store: Arc<dyn SecretStoreBackend>,
        coordinator: Arc<ExecutionCoordinator>,
    ) -> Self {
        Self {
            host_app_id: host_app_id.into(),
            store,
            coordinator,
            audit_log: None,
            active_leases: Mutex::new(Vec::new()),
        }
    }

    pub fn with_audit_log(mut self, audit_log: Arc<AuditLog>) -> Self {
        self.audit_log = Some(audit_log);
        self
    }

    pub fn backend_name(&self) -> &'static str {
        self.store.backend_name()
    }

    /// Builds the reference-only [`ExecutionRequest`] passed to policy evaluators for
    /// [`ExecutionHookKind::BeforeSecretAccess`] (zero raw secret material included).
    pub fn build_execution_request(&self, req: &SecretLeaseRequest) -> ExecutionRequest {
        let ref_str = req.ref_id.as_str();
        ExecutionRequest {
            request_id: ExecutionRequestId::next(),
            hook: ExecutionHookKind::BeforeSecretAccess,
            action: ExecutionAction::SecretAccess,
            session_id: req.session_id.clone(),
            actor: req.actor.clone(),
            identity: req.identity.clone(),
            context: req.context.clone(),
            targets: vec![ExecutionTarget::SecretRef {
                ref_id: ref_str.to_owned(),
                scope: req.scope.clone(),
            }],
            resources: vec![ExecutionResource::sanitized(
                ResourceKind::SecretRef,
                ref_str,
                req.scope.clone(),
                req.sensitivity,
            )],
            required_capability: Some(ExecutionCapability::BrokerSecretRef),
            payload_hash: ExecutionRequest::hash_payload(ref_str.as_bytes()),
            payload_bytes: ref_str.len(),
            preview: Some(format!("secret_ref:{ref_str}")),
            coverage_domain: CoverageDomain::CredentialAccess,
            observed_coverage: req.observed_coverage,
            policy_hash: req.policy_hash.clone(),
            any_protected: req.any_protected,
            shell_capable_preexec: true,
            is_protection_downgrade: false,
            legacy_policy_request: None,
        }
    }

    /// Evaluates [`ExecutionHookKind::BeforeSecretAccess`] without ever touching the secret store.
    pub fn evaluate_secret_access(
        &self,
        req: &SecretLeaseRequest,
        policies: &[ExecutionPolicy],
        scoped_rules: &[ScopedPolicyRule],
        evaluator: Option<&dyn ExecutionPluginEvaluator>,
    ) -> (ExecutionRequest, ExecutionEvaluationVerdict) {
        let (exec_req, verdict, _) =
            self.evaluate_secret_access_tracked(req, policies, scoped_rules, evaluator);
        (exec_req, verdict)
    }

    fn evaluate_secret_access_tracked(
        &self,
        req: &SecretLeaseRequest,
        policies: &[ExecutionPolicy],
        scoped_rules: &[ScopedPolicyRule],
        evaluator: Option<&dyn ExecutionPluginEvaluator>,
    ) -> (ExecutionRequest, ExecutionEvaluationVerdict, bool) {
        struct CountingEvaluator<'a> {
            inner: &'a dyn ExecutionPluginEvaluator,
            verdict_count: AtomicUsize,
        }
        impl ExecutionPluginEvaluator for CountingEvaluator<'_> {
            fn evaluate_execution_hook(&self, req: &ExecutionRequest) -> Vec<PolicyPluginVerdict> {
                let verdicts = self.inner.evaluate_execution_hook(req);
                self.verdict_count
                    .fetch_add(verdicts.len(), Ordering::AcqRel);
                verdicts
            }
        }

        let exec_req = self.build_execution_request(req);
        let wrapper = evaluator.map(|inner| CountingEvaluator {
            inner,
            verdict_count: AtomicUsize::new(0),
        });
        let verdict = self.coordinator.evaluate(
            &exec_req,
            policies,
            scoped_rules,
            wrapper.as_ref().map(|w| w as &dyn ExecutionPluginEvaluator),
        );
        let returned_verdict = wrapper
            .as_ref()
            .is_some_and(|w| w.verdict_count.load(Ordering::Acquire) > 0);
        (exec_req, verdict, returned_verdict)
    }

    /// Pre-flight checks `BeforeSecretAccess`, identity trust, and any supplied
    /// [`HumanAuthorizationToken`] **without** consuming the token or fetching from
    /// [`SecretStoreBackend`]. Used by multi-secret batches so an unapproved second
    /// secret never burns an already-approved first secret's single-use token.
    pub fn preflight_secret_lease(
        &self,
        req: &SecretLeaseRequest,
        policies: &[ExecutionPolicy],
        scoped_rules: &[ScopedPolicyRule],
        evaluator: Option<&dyn ExecutionPluginEvaluator>,
        auth_token: Option<&HumanAuthorizationToken>,
    ) -> Result<(ExecutionRequest, ExecutionEvaluationVerdict), CredentialBrokerError> {
        if req.ttl.is_zero() || req.ttl > MAX_SECRET_LEASE_TTL {
            return Err(CredentialBrokerError::InvalidTtl(format!(
                "TTL must be between 1ms and {}s",
                MAX_SECRET_LEASE_TTL.as_secs()
            )));
        }
        let (exec_req, verdict, evaluator_returned_verdict) =
            self.evaluate_secret_access_tracked(req, policies, scoped_rules, evaluator);
        let binding = AuthorizationBinding {
            host_app_id: &exec_req.context.host_app_id,
            action: exec_req.action,
            session_id: &exec_req.session_id,
            actor_id: &exec_req.actor.id,
            scope_target_digest: &exec_req.context.scope_target_digest,
            payload_hash: &exec_req.payload_hash,
            policy_hash: &exec_req.policy_hash,
            protection_protected: exec_req.any_protected,
        };
        match verdict.decision {
            ExecutionDecision::Deny => {
                let reason = verdict
                    .reasons
                    .first()
                    .map(|r| r.reason.clone())
                    .unwrap_or_else(|| "BeforeSecretAccess denied by policy".to_owned());
                self.audit_denied(req, "secret_access_denied", &reason);
                Err(CredentialBrokerError::AccessDenied(reason))
            }
            ExecutionDecision::Confirm => {
                let Some(token) = auth_token else {
                    let msg =
                        "BeforeSecretAccess verdict is Confirm; HumanAuthorizationToken required"
                            .to_owned();
                    self.audit_denied(req, "secret_authorization_missing", &msg);
                    return Err(CredentialBrokerError::AuthorizationRequired(msg));
                };
                if let Err(err) = validate_token_without_consuming(token, &binding) {
                    let msg = format!("BeforeSecretAccess token invalid: {err}");
                    self.audit_denied(req, "secret_authorization_rejected", &msg);
                    return Err(CredentialBrokerError::AuthorizationFailed(err));
                }
                Ok((exec_req, verdict))
            }
            ExecutionDecision::Allow => {
                if !req.identity.trust.is_verified() {
                    let msg = format!(
                        "Identity '{}' has trust {:?}; VerifiedOs/VerifiedChannel required for Allow",
                        req.identity.actor_id, req.identity.trust
                    );
                    self.audit_denied(req, "secret_untrusted_identity", &msg);
                    return Err(CredentialBrokerError::UntrustedIdentity(msg));
                }
                if let Some(token) = auth_token {
                    if let Err(err) = validate_token_without_consuming(token, &binding) {
                        let msg =
                            format!("BeforeSecretAccess token invalid in Allow branch: {err}");
                        self.audit_denied(req, "secret_authorization_rejected", &msg);
                        return Err(CredentialBrokerError::AuthorizationFailed(err));
                    }
                } else if scoped_rules.is_empty() && !evaluator_returned_verdict {
                    let msg =
                        "BeforeSecretAccess requires explicit Allow verdict/rule or HumanAuthorizationToken"
                            .to_owned();
                    self.audit_denied(req, "secret_authorization_missing", &msg);
                    return Err(CredentialBrokerError::AuthorizationRequired(msg));
                }
                Ok((exec_req, verdict))
            }
        }
    }

    /// Requests a time-bounded [`SecretLease`] for `req.ref_id`.
    ///
    /// Enforces verified `BeforeSecretAccess` authorization:
    /// - `Deny`: fails closed and audits `SecretAccessDenied`.
    /// - `Confirm`: requires and atomically consumes a matching single-use
    ///   [`HumanAuthorizationToken`](edda_security_core::execution::HumanAuthorizationToken).
    /// - `Allow`: requires a verified identity (`IdentityTrust::VerifiedOs` /
    ///   `VerifiedChannel`) AND either an explicit policy/plugin evaluation or a valid
    ///   `HumanAuthorizationToken`.
    pub fn request_secret_lease(
        &self,
        req: &SecretLeaseRequest,
        policies: &[ExecutionPolicy],
        scoped_rules: &[ScopedPolicyRule],
        evaluator: Option<&dyn ExecutionPluginEvaluator>,
        auth_token: Option<&edda_security_core::execution::HumanAuthorizationToken>,
    ) -> Result<Arc<SecretLease>, CredentialBrokerError> {
        if req.ttl.is_zero() || req.ttl > MAX_SECRET_LEASE_TTL {
            return Err(CredentialBrokerError::InvalidTtl(format!(
                "TTL must be between 1ms and {}s",
                MAX_SECRET_LEASE_TTL.as_secs()
            )));
        }

        let (exec_req, verdict, evaluator_returned_verdict) =
            self.evaluate_secret_access_tracked(req, policies, scoped_rules, evaluator);

        let build_binding = || AuthorizationBinding {
            host_app_id: &exec_req.context.host_app_id,
            action: exec_req.action,
            session_id: &exec_req.session_id,
            actor_id: &exec_req.actor.id,
            scope_target_digest: &exec_req.context.scope_target_digest,
            payload_hash: &exec_req.payload_hash,
            policy_hash: &exec_req.policy_hash,
            protection_protected: exec_req.any_protected,
        };

        let mut authorized_via_token = false;
        match verdict.decision {
            ExecutionDecision::Deny => {
                let reason = verdict
                    .reasons
                    .first()
                    .map(|r| r.reason.clone())
                    .unwrap_or_else(|| "BeforeSecretAccess denied by policy".to_owned());
                self.audit_denied(req, "secret_access_denied", &reason);
                return Err(CredentialBrokerError::AccessDenied(reason));
            }
            ExecutionDecision::Confirm => {
                let Some(token) = auth_token else {
                    let msg =
                        "BeforeSecretAccess verdict is Confirm; HumanAuthorizationToken required"
                            .to_owned();
                    self.audit_denied(req, "secret_authorization_missing", &msg);
                    return Err(CredentialBrokerError::AuthorizationRequired(msg));
                };
                let binding = build_binding();
                if let Err(err) = token.consume(&binding) {
                    let msg = format!("BeforeSecretAccess token invalid: {err}");
                    self.audit_denied(req, "secret_authorization_rejected", &msg);
                    return Err(CredentialBrokerError::AuthorizationFailed(err));
                }
                authorized_via_token = true;
            }
            ExecutionDecision::Allow => {
                if !req.identity.trust.is_verified() {
                    let msg = format!(
                        "Identity '{}' has trust {:?}; VerifiedOs/VerifiedChannel required for Allow",
                        req.identity.actor_id, req.identity.trust
                    );
                    self.audit_denied(req, "secret_untrusted_identity", &msg);
                    return Err(CredentialBrokerError::UntrustedIdentity(msg));
                }
                if let Some(token) = auth_token {
                    let binding = build_binding();
                    if let Err(err) = token.consume(&binding) {
                        let msg =
                            format!("BeforeSecretAccess token invalid in Allow branch: {err}");
                        self.audit_denied(req, "secret_authorization_rejected", &msg);
                        return Err(CredentialBrokerError::AuthorizationFailed(err));
                    }
                    authorized_via_token = true;
                } else {
                    let has_explicit_allow = !scoped_rules.is_empty() || evaluator_returned_verdict;
                    if !has_explicit_allow {
                        let msg =
                            "BeforeSecretAccess requires explicit Allow verdict/rule or HumanAuthorizationToken"
                                .to_owned();
                        self.audit_denied(req, "secret_authorization_missing", &msg);
                        return Err(CredentialBrokerError::AuthorizationRequired(msg));
                    }
                }
            }
        }

        // Only now, after BeforeSecretAccess authorization succeeded, fetch the secret.
        let secret = self.store.fetch_secret(&req.ref_id)?;
        let now = Instant::now();
        let lease_id = SecretLeaseId::next();
        let lease = Arc::new(SecretLease {
            lease_id,
            ref_id: req.ref_id.clone(),
            session_id: req.session_id.clone(),
            actor_id: req.actor.id.clone(),
            issued_at: now,
            expires_at: now + req.ttl,
            single_use: req.single_use,
            host_app_id: req.context.host_app_id.clone(),
            scope: req.scope.clone(),
            policy_epoch: req.context.policy_epoch,
            policy_hash: req.policy_hash.clone(),
            scope_target_digest: req.context.scope_target_digest.clone(),
            any_protected: req.any_protected,
            authorized_via_token,
            consumed: AtomicBool::new(false),
            revoked: AtomicBool::new(false),
            secret: Mutex::new(Some(secret)),
        });

        {
            let mut active = self
                .active_leases
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            active.retain(|w| w.strong_count() > 0);
            active.push(Arc::downgrade(&lease));
        }

        self.audit_issued(req, lease_id);
        Ok(lease)
    }

    /// Performs immediate pre-delivery revalidation (session liveness, context/destination/actor/
    /// policy epoch invariants, and optional live `BeforeSecretAccess` policy re-evaluation) without
    /// yet consuming the lease. Revokes the lease on any drift or escalation.
    pub fn revalidate_lease_for_delivery(
        &self,
        lease: &SecretLease,
        delivery: &SecretDeliveryContext<'_>,
        reeval: Option<SecretDeliveryReeval<'_>>,
    ) -> Result<(), CredentialBrokerError> {
        if let Err(err) = lease.validate_delivery_context(delivery) {
            self.audit_lease_event(
                AuditEventKind::SecretAccessDenied,
                lease,
                "secret_lease_invalidated",
                Some("Lease invalidated during immediate pre-delivery revalidation"),
            );
            return Err(err);
        }

        if let Some(SecretDeliveryReeval {
            request: req,
            policies,
            scoped_rules,
            evaluator,
        }) = reeval
        {
            if req.ref_id != lease.ref_id
                || req.session_id != lease.session_id
                || req.actor.id != lease.actor_id
                || req.scope != lease.scope
            {
                lease.revoke();
                self.audit_lease_event(
                    AuditEventKind::SecretAccessDenied,
                    lease,
                    "secret_lease_context_mismatch",
                    Some("Lease re-evaluation request diverged from issued binding"),
                );
                return Err(CredentialBrokerError::LeaseRevoked(lease.lease_id));
            }
            let (_exec_req, verdict, evaluator_returned_verdict) =
                self.evaluate_secret_access_tracked(req, policies, scoped_rules, evaluator);
            match verdict.decision {
                ExecutionDecision::Deny => {
                    let reason = verdict
                        .reasons
                        .first()
                        .map(|r| r.reason.clone())
                        .unwrap_or_else(|| {
                            "BeforeSecretAccess denied on pre-delivery revalidation".to_owned()
                        });
                    lease.revoke();
                    self.audit_lease_event(
                        AuditEventKind::SecretAccessDenied,
                        lease,
                        "secret_lease_policy_denied",
                        Some(&reason),
                    );
                    return Err(CredentialBrokerError::AccessDenied(reason));
                }
                ExecutionDecision::Confirm if !lease.authorized_via_token => {
                    lease.revoke();
                    self.audit_lease_event(
                        AuditEventKind::SecretAccessDenied,
                        lease,
                        "secret_lease_policy_escalated",
                        Some("Policy escalated to Confirm before lease delivery"),
                    );
                    return Err(CredentialBrokerError::AuthorizationRequired(
                        "BeforeSecretAccess escalated to Confirm before lease delivery".to_owned(),
                    ));
                }
                ExecutionDecision::Allow
                    if !lease.authorized_via_token
                        && scoped_rules.is_empty()
                        && !evaluator_returned_verdict =>
                {
                    lease.revoke();
                    self.audit_lease_event(
                        AuditEventKind::SecretAccessDenied,
                        lease,
                        "secret_lease_authorization_lost",
                        Some("Explicit Allow rule/verdict no longer present at delivery"),
                    );
                    return Err(CredentialBrokerError::AuthorizationRequired(
                        "BeforeSecretAccess explicit Allow rule/verdict missing at delivery"
                            .to_owned(),
                    ));
                }
                ExecutionDecision::Confirm | ExecutionDecision::Allow => {}
            }
        }
        Ok(())
    }

    /// Performs immediate pre-delivery revalidation and extracts/consumes the [`SecretValue`].
    pub fn consume_lease_revalidated(
        &self,
        lease: &SecretLease,
        delivery: &SecretDeliveryContext<'_>,
        reeval: Option<SecretDeliveryReeval<'_>>,
    ) -> Result<SecretValue, CredentialBrokerError> {
        self.revalidate_lease_for_delivery(lease, delivery, reeval)?;
        let val = lease.take_secret()?;
        self.audit_lease_event(
            AuditEventKind::Custom("secret_lease_consumed".to_owned()),
            lease,
            "secret_lease_consumed",
            Some("Single-use secret delivered at process boundary"),
        );
        Ok(val)
    }

    pub fn active_lease_count(&self) -> usize {
        let mut active = self
            .active_leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        active.retain(|weak| {
            weak.upgrade().is_some_and(|lease| {
                !lease.is_revoked()
                    && !lease.is_expired()
                    && !(lease.single_use && lease.is_consumed())
            })
        });
        active.len()
    }

    pub fn revoke_lease(&self, lease_id: SecretLeaseId) -> bool {
        let revoked_leases = self.revoke_matching(|lease| lease.lease_id == lease_id);
        for lease in &revoked_leases {
            self.audit_lease_event(
                AuditEventKind::Custom("secret_lease_revoked".to_owned()),
                lease,
                "secret_lease_revoked",
                Some("Explicit lease revocation"),
            );
        }
        !revoked_leases.is_empty()
    }

    pub fn revoke_session_leases(&self, session_id: &ExecutionSessionId) -> usize {
        let revoked_leases = self.revoke_matching(|lease| &lease.session_id == session_id);
        for lease in &revoked_leases {
            self.audit_lease_event(
                AuditEventKind::Custom("secret_lease_revoked".to_owned()),
                lease,
                "secret_lease_session_revoked",
                Some("Session closed or invalidated"),
            );
        }
        revoked_leases.len()
    }

    pub fn revoke_actor_leases(&self, actor_id: &ActorId) -> usize {
        let revoked_leases = self.revoke_matching(|lease| &lease.actor_id == actor_id);
        for lease in &revoked_leases {
            self.audit_lease_event(
                AuditEventKind::Custom("secret_lease_revoked".to_owned()),
                lease,
                "secret_lease_actor_revoked",
                Some("Actor changed or invalidated"),
            );
        }
        revoked_leases.len()
    }

    pub fn revoke_scope_leases(&self, scope: &ScopeRef) -> usize {
        let revoked_leases = self.revoke_matching(|lease| &lease.scope == scope);
        for lease in &revoked_leases {
            self.audit_lease_event(
                AuditEventKind::Custom("secret_lease_revoked".to_owned()),
                lease,
                "secret_lease_scope_revoked",
                Some("Destination/profile/scope changed or invalidated"),
            );
        }
        revoked_leases.len()
    }

    pub fn revoke_ref_leases(&self, ref_id: &SecretRefId) -> usize {
        let revoked_leases = self.revoke_matching(|lease| &lease.ref_id == ref_id);
        for lease in &revoked_leases {
            self.audit_lease_event(
                AuditEventKind::Custom("secret_lease_revoked".to_owned()),
                lease,
                "secret_lease_ref_revoked",
                Some("Secret reference updated or deleted"),
            );
        }
        revoked_leases.len()
    }

    pub fn revoke_all_leases(&self, reason: &str) -> usize {
        let revoked_leases = self.revoke_matching(|_| true);
        for lease in &revoked_leases {
            self.audit_lease_event(
                AuditEventKind::Custom("secret_lease_revoked".to_owned()),
                lease,
                "secret_lease_policy_revoked",
                Some(reason),
            );
        }
        revoked_leases.len()
    }

    fn revoke_matching(&self, mut pred: impl FnMut(&SecretLease) -> bool) -> Vec<Arc<SecretLease>> {
        let mut active = self
            .active_leases
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut revoked_leases = Vec::new();
        active.retain(|weak| {
            if let Some(lease) = weak.upgrade() {
                if lease.is_revoked() || (lease.single_use && lease.is_consumed()) {
                    return false;
                }
                if pred(&lease) {
                    lease.revoke();
                    revoked_leases.push(lease);
                    return false;
                }
                true
            } else {
                false
            }
        });
        revoked_leases
    }

    /// Management API: checks if a [`SecretRefId`] exists in the underlying [`SecretStoreBackend`]
    /// without reading secret material.
    pub fn contains_secret_ref(&self, ref_id: &SecretRefId) -> Result<bool, CredentialBrokerError> {
        self.store.contains(ref_id)
    }

    /// Management API: creates or updates a [`SecretRefId`] through [`SecretStoreBackend`],
    /// revokes any stale active leases for that reference, and emits a redacted audit record
    /// (`secret_ref_created` / `secret_ref_updated`, never raw secret bytes).
    pub fn store_secret_ref(
        &self,
        ref_id: &SecretRefId,
        secret: SecretValue,
        actor: &ExecutionActor,
        scope: &ScopeRef,
    ) -> Result<(), CredentialBrokerError> {
        let existed = self.store.contains(ref_id).unwrap_or(false);
        self.store.store_secret(ref_id, secret)?;
        let _ = self.revoke_ref_leases(ref_id);
        let (kind, code) = if existed {
            ("secret_ref_updated", "secret_ref_updated")
        } else {
            ("secret_ref_created", "secret_ref_created")
        };
        self.audit_management_event(kind, ref_id, actor, scope, code);
        Ok(())
    }

    /// Management API: deletes a [`SecretRefId`] through [`SecretStoreBackend`], revokes any
    /// active leases for that reference, and emits a redacted `secret_ref_deleted` audit record.
    pub fn delete_secret_ref(
        &self,
        ref_id: &SecretRefId,
        actor: &ExecutionActor,
        scope: &ScopeRef,
    ) -> Result<(), CredentialBrokerError> {
        self.store.delete_secret(ref_id)?;
        let _ = self.revoke_ref_leases(ref_id);
        self.audit_management_event(
            "secret_ref_deleted",
            ref_id,
            actor,
            scope,
            "secret_ref_deleted",
        );
        Ok(())
    }

    /// Returns a shared handle to the underlying [`SecretStoreBackend`] for explicit
    /// settings-management transactions (never exposed to plugins/agents).
    pub fn store_backend(&self) -> Arc<dyn SecretStoreBackend> {
        Arc::clone(&self.store)
    }

    fn audit_management_event(
        &self,
        event_name: &str,
        ref_id: &SecretRefId,
        actor: &ExecutionActor,
        scope: &ScopeRef,
        code: &str,
    ) {
        let Some(log) = &self.audit_log else {
            return;
        };
        let mut rec = AuditRecord::new(
            self.host_app_id.clone(),
            AuditEventKind::Custom(event_name.to_owned()),
        );
        rec.scope = Some(scope.clone());
        rec.actor_id = Some(actor.id.clone());
        rec.actor_kind = Some(actor.kind);
        rec.target_summary = Some(ref_id.as_str().to_owned());
        rec.outcome_code = Some(code.to_owned());
        rec.metadata
            .insert("ref_id".to_owned(), ref_id.as_str().to_owned());
        rec.metadata
            .insert("backend".to_owned(), self.store.backend_name().to_owned());
        let _ = log.record(rec.redacted());
    }

    fn audit_lease_event(
        &self,
        kind: AuditEventKind,
        lease: &SecretLease,
        code: &str,
        reason: Option<&str>,
    ) {
        let Some(log) = &self.audit_log else {
            return;
        };
        let mut rec = AuditRecord::new(self.host_app_id.clone(), kind);
        rec.session_id = Some(lease.session_id.clone());
        rec.scope = Some(lease.scope.clone());
        rec.actor_id = Some(lease.actor_id.clone());
        rec.hook = Some(ExecutionHookKind::BeforeSecretAccess);
        rec.action = Some(ExecutionAction::SecretAccess);
        rec.target_summary = Some(lease.ref_id.as_str().to_owned());
        rec.reason = reason.map(str::to_owned);
        rec.outcome_code = Some(code.to_owned());
        rec.metadata
            .insert("ref_id".to_owned(), lease.ref_id.as_str().to_owned());
        rec.metadata
            .insert("lease_id".to_owned(), lease.lease_id.to_string());
        rec.metadata.insert(
            "revocation_boundary".to_owned(),
            "pre_delivery_only_cannot_retract_injected_child_env".to_owned(),
        );
        let _ = log.record(rec.redacted());
    }

    fn audit_issued(&self, req: &SecretLeaseRequest, lease_id: SecretLeaseId) {
        let Some(log) = &self.audit_log else {
            return;
        };
        let mut rec = AuditRecord::new(self.host_app_id.clone(), AuditEventKind::SecretLeaseIssued);
        rec.session_id = Some(req.session_id.clone());
        rec.scope = Some(req.scope.clone());
        rec.actor_id = Some(req.actor.id.clone());
        rec.actor_kind = Some(req.actor.kind);
        rec.hook = Some(ExecutionHookKind::BeforeSecretAccess);
        rec.action = Some(ExecutionAction::SecretAccess);
        rec.decision = Some(ExecutionDecision::Allow);
        rec.coverage = Some(req.observed_coverage);
        rec.target_summary = Some(req.ref_id.as_str().to_owned());
        rec.outcome_code = Some("secret_lease_issued".to_owned());
        rec.metadata
            .insert("ref_id".to_owned(), req.ref_id.as_str().to_owned());
        rec.metadata
            .insert("lease_id".to_owned(), lease_id.to_string());
        rec.metadata
            .insert("single_use".to_owned(), req.single_use.to_string());
        rec.metadata.insert(
            "revocation_boundary".to_owned(),
            "pre_delivery_only_cannot_retract_injected_child_env".to_owned(),
        );
        let _ = log.record(rec.redacted());
    }

    fn audit_denied(&self, req: &SecretLeaseRequest, code: &str, reason: &str) {
        let Some(log) = &self.audit_log else {
            return;
        };
        let mut rec =
            AuditRecord::new(self.host_app_id.clone(), AuditEventKind::SecretAccessDenied);
        rec.session_id = Some(req.session_id.clone());
        rec.scope = Some(req.scope.clone());
        rec.actor_id = Some(req.actor.id.clone());
        rec.actor_kind = Some(req.actor.kind);
        rec.hook = Some(ExecutionHookKind::BeforeSecretAccess);
        rec.action = Some(ExecutionAction::SecretAccess);
        rec.decision = Some(ExecutionDecision::Deny);
        rec.coverage = Some(req.observed_coverage);
        rec.target_summary = Some(req.ref_id.as_str().to_owned());
        rec.reason = Some(reason.to_owned());
        rec.outcome_code = Some(code.to_owned());
        rec.metadata
            .insert("ref_id".to_owned(), req.ref_id.as_str().to_owned());
        let _ = log.record(rec.redacted());
    }
}

fn validate_token_without_consuming(
    token: &HumanAuthorizationToken,
    binding: &AuthorizationBinding<'_>,
) -> Result<(), AuthorizationError> {
    if token.is_revoked() {
        return Err(AuthorizationError::Revoked);
    }
    if token.is_consumed() {
        return Err(AuthorizationError::AlreadyConsumed);
    }
    if Instant::now() > token.expires_at {
        return Err(AuthorizationError::Expired);
    }
    if &token.host_app_id != binding.host_app_id {
        return Err(AuthorizationError::HostMismatch);
    }
    if token.action != binding.action {
        return Err(AuthorizationError::ActionMismatch);
    }
    if &token.session_id != binding.session_id {
        return Err(AuthorizationError::SessionMismatch);
    }
    if &token.actor_id != binding.actor_id {
        return Err(AuthorizationError::ActorMismatch);
    }
    if &token.scope_target_digest != binding.scope_target_digest {
        return Err(AuthorizationError::TargetDigestMismatch);
    }
    if token.payload_hash != binding.payload_hash {
        return Err(AuthorizationError::PayloadMismatch);
    }
    if token.policy_hash != binding.policy_hash {
        return Err(AuthorizationError::PolicyMismatch);
    }
    if token.protection_protected != binding.protection_protected {
        return Err(AuthorizationError::ProtectionChanged);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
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
        let mut identity =
            ExecutionIdentity::declared("agent:codex", ExecutionActorKind::AgentAdapter);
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
}
