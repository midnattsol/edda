use super::*;

/// Errors returned when validating or consuming a `HumanAuthorizationToken`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationError {
    AlreadyConsumed,
    Revoked,
    Expired,
    HostMismatch,
    ActionMismatch,
    SessionMismatch,
    ActorMismatch,
    TargetDigestMismatch,
    PayloadMismatch,
    PolicyMismatch,
    ProtectionChanged,
    DecisionNotConfirm,
    RequestMismatch,
}

impl fmt::Display for AuthorizationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyConsumed => f.write_str("human authorization token already consumed"),
            Self::Revoked => f.write_str("human authorization token revoked"),
            Self::Expired => f.write_str("human authorization token expired"),
            Self::HostMismatch => f.write_str("host application ID changed"),
            Self::ActionMismatch => f.write_str("execution action changed"),
            Self::SessionMismatch => f.write_str("execution session ID changed"),
            Self::ActorMismatch => f.write_str("actor ID changed"),
            Self::TargetDigestMismatch => f.write_str("scope target digest or epoch changed"),
            Self::PayloadMismatch => f.write_str("payload hash changed"),
            Self::PolicyMismatch => f.write_str("policy hash changed"),
            Self::ProtectionChanged => f.write_str("protection state changed"),
            Self::DecisionNotConfirm => {
                f.write_str("human authorization token can only be issued for Confirm verdicts")
            }
            Self::RequestMismatch => f.write_str("verdict request ID does not match request"),
        }
    }
}

/// Expected execution binding verified immediately before execution commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationBinding<'a> {
    pub host_app_id: &'a HostApplicationId,
    pub action: ExecutionAction,
    pub session_id: &'a ExecutionSessionId,
    pub actor_id: &'a ActorId,
    pub scope_target_digest: &'a ScopeTargetDigest,
    pub payload_hash: &'a str,
    pub policy_hash: &'a str,
    pub protection_protected: bool,
}

/// Single-use, host-controlled authorization token bound to all execution invariants.
///
/// Security invariants:
/// - Intentionally does NOT implement `serde::Deserialize` or `serde::Serialize` or `Clone`,
///   so it can never be constructed, injected, or forged over JSON-RPC, `tieline/1`, or MCP.
/// - Atomic single-use via `AtomicBool::compare_exchange`.
/// - Revocable on close, disconnect, policy change, or protection change.
/// - Zero API auto-approve capability.
#[derive(Debug)]
pub struct HumanAuthorizationToken {
    pub authorization_id: AuthorizationId,
    pub host_app_id: HostApplicationId,
    pub action: ExecutionAction,
    pub session_id: ExecutionSessionId,
    pub actor_id: ActorId,
    pub scope_target_digest: ScopeTargetDigest,
    pub payload_hash: String,
    pub policy_hash: String,
    pub protection_protected: bool,
    pub expires_at: Instant,
    consumed: AtomicBool,
    revoked: AtomicBool,
}

impl HumanAuthorizationToken {
    pub(super) fn from_request(req: &ExecutionRequest, ttl: Duration) -> Self {
        Self {
            authorization_id: AuthorizationId::next(),
            host_app_id: req.context.host_app_id.clone(),
            action: req.action,
            session_id: req.session_id.clone(),
            actor_id: req.actor.id.clone(),
            scope_target_digest: req.context.scope_target_digest.clone(),
            payload_hash: req.payload_hash.clone(),
            policy_hash: req.policy_hash.clone(),
            protection_protected: req.any_protected,
            expires_at: Instant::now() + ttl,
            consumed: AtomicBool::new(false),
            revoked: AtomicBool::new(false),
        }
    }

    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
    }

    pub fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    pub fn is_consumed(&self) -> bool {
        self.consumed.load(Ordering::Acquire)
    }

    pub fn consume(&self, binding: &AuthorizationBinding<'_>) -> Result<(), AuthorizationError> {
        self.consume_at(binding, Instant::now())
    }

    pub fn consume_at(
        &self,
        binding: &AuthorizationBinding<'_>,
        now: Instant,
    ) -> Result<(), AuthorizationError> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(AuthorizationError::Revoked);
        }
        if self.consumed.load(Ordering::Acquire) {
            return Err(AuthorizationError::AlreadyConsumed);
        }
        if now > self.expires_at {
            return Err(AuthorizationError::Expired);
        }
        if &self.host_app_id != binding.host_app_id {
            return Err(AuthorizationError::HostMismatch);
        }
        if self.action != binding.action {
            return Err(AuthorizationError::ActionMismatch);
        }
        if &self.session_id != binding.session_id {
            return Err(AuthorizationError::SessionMismatch);
        }
        if &self.actor_id != binding.actor_id {
            return Err(AuthorizationError::ActorMismatch);
        }
        if &self.scope_target_digest != binding.scope_target_digest {
            return Err(AuthorizationError::TargetDigestMismatch);
        }
        if self.payload_hash != binding.payload_hash {
            return Err(AuthorizationError::PayloadMismatch);
        }
        if self.policy_hash != binding.policy_hash {
            return Err(AuthorizationError::PolicyMismatch);
        }
        if self.protection_protected != binding.protection_protected {
            return Err(AuthorizationError::ProtectionChanged);
        }
        if self
            .consumed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(AuthorizationError::AlreadyConsumed);
        }
        if self.revoked.load(Ordering::Acquire) {
            return Err(AuthorizationError::Revoked);
        }
        Ok(())
    }
}

/// Monotonic policy epoch used to detect policy or protection drift between confirm
/// evaluation and user continuation (TOCTOU protection).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PolicyEpoch(pub u64);

impl PolicyEpoch {
    pub const fn new(epoch: u64) -> Self {
        Self(epoch)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }

    pub const fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

impl Default for PolicyEpoch {
    fn default() -> Self {
        Self(1)
    }
}

impl fmt::Display for PolicyEpoch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "epoch:{}", self.0)
    }
}

/// Errors returned when revalidating a pending confirmation immediately before continuation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevalidationError {
    Expired,
    PolicyEpochChanged { expected: u64, actual: u64 },
    TargetDigestMismatch,
    PayloadMismatch,
    PolicyHashMismatch,
    ProtectionChanged,
}

impl fmt::Display for RevalidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Expired => f.write_str("pending confirmation expired"),
            Self::PolicyEpochChanged { expected, actual } => write!(
                f,
                "policy epoch changed between submit and confirm (expected {expected}, got {actual})"
            ),
            Self::TargetDigestMismatch => {
                f.write_str("target digest changed between submit and confirm")
            }
            Self::PayloadMismatch => f.write_str("operation payload changed before execution"),
            Self::PolicyHashMismatch => f.write_str("policy hash changed before execution"),
            Self::ProtectionChanged => f.write_str("protection state changed before execution"),
        }
    }
}

impl std::error::Error for RevalidationError {}

/// Immutable TOCTOU revalidation snapshot captured when a `Confirm` operation enters pending state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmationRevalidationSnapshot {
    pub policy_epoch_at_eval: PolicyEpoch,
    pub scope_target_digest: ScopeTargetDigest,
    pub payload_hash: String,
    pub policy_hash: String,
    pub protection_protected: bool,
    pub expires_at: Instant,
}

impl ConfirmationRevalidationSnapshot {
    pub fn from_request(req: &ExecutionRequest, expires_at: Instant) -> Self {
        Self {
            policy_epoch_at_eval: PolicyEpoch::new(req.context.policy_epoch),
            scope_target_digest: req.context.scope_target_digest.clone(),
            payload_hash: req.payload_hash.clone(),
            policy_hash: req.policy_hash.clone(),
            protection_protected: req.any_protected,
            expires_at,
        }
    }

    pub fn validate_at(
        &self,
        current_policy_epoch: PolicyEpoch,
        current_target_digest: &ScopeTargetDigest,
        current_payload_hash: &str,
        current_policy_hash: &str,
        current_protected: bool,
        now: Instant,
    ) -> Result<(), RevalidationError> {
        if now > self.expires_at {
            return Err(RevalidationError::Expired);
        }
        if current_policy_epoch != self.policy_epoch_at_eval {
            return Err(RevalidationError::PolicyEpochChanged {
                expected: self.policy_epoch_at_eval.as_u64(),
                actual: current_policy_epoch.as_u64(),
            });
        }
        if current_target_digest != &self.scope_target_digest {
            return Err(RevalidationError::TargetDigestMismatch);
        }
        if current_payload_hash != self.payload_hash {
            return Err(RevalidationError::PayloadMismatch);
        }
        if current_policy_hash != self.policy_hash {
            return Err(RevalidationError::PolicyHashMismatch);
        }
        if current_protected != self.protection_protected {
            return Err(RevalidationError::ProtectionChanged);
        }
        Ok(())
    }
}

/// R6-aligned host-agnostic display metadata for human confirmation prompts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmationDisplayMetadata {
    pub actor_display: String,
    pub host_app_id: String,
    pub adapter_id: Option<String>,
    pub profile_id: Option<String>,
    pub session_id: String,
    pub hook: ExecutionHookKind,
    pub action: ExecutionAction,
    pub target_summaries: Vec<String>,
    pub triggering_plugins: Vec<String>,
    pub reasons: Vec<PolicyVerdictReason>,
    pub decision: ExecutionDecision,
    /// Strictly `false` whenever `decision == ExecutionDecision::Deny` (zero authorize option on Deny).
    pub can_authorize: bool,
    pub coverage: ExecutionCoverage,
    pub coverage_breakdown: Option<CoveragePostureBreakdown>,
    pub redacted_preview: Option<String>,
    pub policy_epoch: u64,
    pub target_digest_hex: String,
}

impl ConfirmationDisplayMetadata {
    pub fn from_request_and_verdict(
        req: &ExecutionRequest,
        verdict: &ExecutionEvaluationVerdict,
        coverage_breakdown: Option<CoveragePostureBreakdown>,
    ) -> Self {
        let adapter_id = req.targets.iter().find_map(|t| match t {
            ExecutionTarget::Adapter { adapter_id } => Some(adapter_id.clone()),
            _ => None,
        });
        let profile_id = req.context.scopes.iter().find_map(|s| match &s.kind {
            crate::scopes::ScopeKind::Custom(kind) if kind == "profile" => Some(s.id.clone()),
            _ => None,
        });
        let target_summaries = req
            .targets
            .iter()
            .map(|t| match t {
                ExecutionTarget::Scope { scope, protection } => {
                    format!(
                        "{}:{} (protected={})",
                        scope.kind.as_str(),
                        scope.id,
                        protection.protected
                    )
                }
                ExecutionTarget::Pane {
                    window_id,
                    tab_id,
                    pane_id,
                    protection,
                } => format!(
                    "win:{window_id}:tab:{tab_id}:pane:{pane_id} (protected={})",
                    protection.protected
                ),
                ExecutionTarget::FilePath { path, .. } => redact_secrets(path).0,
                ExecutionTarget::NetworkEndpoint { host, port, scheme } => {
                    format!("{scheme}://{host}:{port}")
                }
                ExecutionTarget::Process { pid, program } => {
                    format!("pid:{pid} ({})", redact_secrets(program).0)
                }
                ExecutionTarget::SecretRef { ref_id, .. } => format!("secret_ref:{ref_id}"),
                ExecutionTarget::Adapter { adapter_id } => format!("adapter:{adapter_id}"),
                ExecutionTarget::Policy { policy_id } => format!("policy:{}", policy_id.as_str()),
            })
            .collect();
        let mut triggering_plugins = Vec::new();
        for r in &verdict.reasons {
            if !r.source_label.is_empty() && !triggering_plugins.contains(&r.source_label) {
                triggering_plugins.push(r.source_label.clone());
            }
        }
        let redacted_preview = req.preview.as_deref().map(|p| redact_secrets(p).0);
        let headline_coverage = coverage_breakdown
            .as_ref()
            .map_or(verdict.coverage_at_eval, |b| b.headline);
        Self {
            actor_display: req
                .actor
                .display_name
                .clone()
                .unwrap_or_else(|| req.actor.id.to_string()),
            host_app_id: req.context.host_app_id.as_str().to_owned(),
            adapter_id,
            profile_id,
            session_id: req.session_id.as_str().to_owned(),
            hook: req.hook,
            action: req.action,
            target_summaries,
            triggering_plugins,
            reasons: verdict.reasons.clone(),
            decision: verdict.decision,
            can_authorize: verdict.decision == ExecutionDecision::Confirm,
            coverage: headline_coverage,
            coverage_breakdown,
            redacted_preview,
            policy_epoch: req.context.policy_epoch,
            target_digest_hex: req.context.scope_target_digest.sha256_hex.clone(),
        }
    }
}
