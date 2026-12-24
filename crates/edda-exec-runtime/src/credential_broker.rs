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

mod issuance;
mod management;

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
}

#[cfg(test)]
mod tests;
