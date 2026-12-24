//! Centralized Policy Engine, multi-scope precedence resolver, bounded paste
//! sanitization/preview, single-use confirmation tokens, and zero-allocation
//! atomic fast-path masks.

mod engine;
mod paste;
mod precedence;

pub use engine::*;
pub use paste::*;
pub use precedence::*;

use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::protection::{ProtectionTarget, ProtectionTargetDigest, sha256_hex};

/// Maximum bytes inspected during synchronous paste pre-scan (`1 MiB`).
pub const PASTE_PRESCAN_MAX_BYTES: usize = 1_048_576;
/// Maximum lines inspected during synchronous paste pre-scan.
pub const PASTE_PRESCAN_MAX_LINES: usize = 4_096;
/// Maximum lines rendered in the sanitized paste confirmation preview.
pub const PASTE_PREVIEW_MAX_LINES: usize = 12;
/// Maximum UTF-8 characters rendered in the sanitized paste confirmation preview.
pub const PASTE_PREVIEW_MAX_CHARS: usize = 1_024;
/// Default plugin policy evaluation deadline (`1500ms`).
pub const DEFAULT_POLICY_TIMEOUT_MS: u64 = 1_500;

/// Canonical policy extension hooks across native Edda rules and external plugins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyHookKind {
    BeforePaste,
    BeforeBroadcast,
    BeforeAgentWrite,
    BeforeExternalWrite,
    BeforeClose,
    BeforeProtectionChange,
    BeforeCommand,
}

impl PolicyHookKind {
    pub const ALL: [Self; 7] = [
        Self::BeforePaste,
        Self::BeforeBroadcast,
        Self::BeforeAgentWrite,
        Self::BeforeExternalWrite,
        Self::BeforeClose,
        Self::BeforeProtectionChange,
        Self::BeforeCommand,
    ];

    pub const fn bit(self) -> usize {
        1usize << (self as usize)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BeforePaste => "before_paste",
            Self::BeforeBroadcast => "before_broadcast",
            Self::BeforeAgentWrite => "before_agent_write",
            Self::BeforeExternalWrite => "before_external_write",
            Self::BeforeClose => "before_close",
            Self::BeforeProtectionChange => "before_protection_change",
            Self::BeforeCommand => "before_command",
        }
    }

    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw.trim() {
            "before_paste" => Some(Self::BeforePaste),
            "before_broadcast" => Some(Self::BeforeBroadcast),
            "before_agent_write" => Some(Self::BeforeAgentWrite),
            "before_external_write" => Some(Self::BeforeExternalWrite),
            "before_close" => Some(Self::BeforeClose),
            "before_protection_change" => Some(Self::BeforeProtectionChange),
            "before_command" => Some(Self::BeforeCommand),
            _ => None,
        }
    }
}

impl fmt::Display for PolicyHookKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deterministic decision precedence: `Deny > Confirm > Allow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDecisionKind {
    Allow = 0,
    Confirm = 1,
    Deny = 2,
}

/// Enforcement behavior for an installed plugin policy hook or rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PolicyEnforcement {
    #[default]
    Mandatory,
    Advisory,
}

/// Default host policy for external/agent/control writes targeting protected terminals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExternalWritePolicy {
    #[default]
    Confirm,
    Deny,
    Allow,
}

/// Origin of a terminal write or lifecycle operation under evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WriteSource {
    InteractiveKeyboard,
    Paste,
    Drop,
    Snippet,
    History,
    Broadcast,
    MissionControlQuick,
    ControlApi,
    Mcp,
    AgentGrant,
    AgentProposal,
    SpawnCommand,
    Plugin,
}

/// Snapshot of host security settings consumed synchronously by `PolicyEngine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyHostSettings {
    pub confirm_protected_multiline_paste: bool,
    pub confirm_all_multiline_paste: bool,
    pub confirm_close_protected_running: bool,
    pub exclude_protected_from_broadcast: bool,
    pub require_broadcast_reconfirm: bool,
    pub external_write_policy: ExternalWritePolicy,
    pub gate_spawn_cmd_on_protected: bool,
}

impl Default for PolicyHostSettings {
    fn default() -> Self {
        Self {
            confirm_protected_multiline_paste: true,
            confirm_all_multiline_paste: false,
            confirm_close_protected_running: true,
            exclude_protected_from_broadcast: true,
            require_broadcast_reconfirm: true,
            external_write_policy: ExternalWritePolicy::Confirm,
            gate_spawn_cmd_on_protected: true,
        }
    }
}

/// Context for `PolicyHookKind::BeforeProtectionChange`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionChangeContext {
    pub from_protected: bool,
    pub to_protected: bool,
    pub is_downgrade: bool,
}

impl ProtectionChangeContext {
    pub const fn new(from_protected: bool, to_protected: bool) -> Self {
        Self {
            from_protected,
            to_protected,
            is_downgrade: from_protected && !to_protected,
        }
    }
}

/// JSON-serializable policy evaluation request shared by the host and plugin RPC bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyEvaluationRequest {
    pub hook: PolicyHookKind,
    pub source: WriteSource,
    pub target_digest: ProtectionTargetDigest,
    pub targets: Vec<ProtectionTarget>,
    pub payload_hash: String,
    pub payload_bytes: usize,
    #[serde(default)]
    pub paste_scan: Option<PasteScanResult>,
    #[serde(default)]
    pub has_running_process: bool,
    #[serde(default)]
    pub explicit_broadcast_opt_in: bool,
    #[serde(default)]
    pub has_protected_grant: bool,
    #[serde(default)]
    pub protection_change: Option<ProtectionChangeContext>,
    #[serde(default)]
    pub command_preview: Option<String>,
    #[serde(default)]
    pub shell_capable_preexec: bool,
    #[serde(default)]
    pub plugin_id_actor: Option<String>,
}

impl PolicyEvaluationRequest {
    pub fn hash_payload(bytes: &[u8]) -> String {
        sha256_hex(bytes)
    }

    pub fn any_target_protected(&self) -> bool {
        self.targets.iter().any(|t| t.protection.protected)
    }
}

/// Verdict returned by a single external plugin policy hook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPluginVerdict {
    pub plugin_id: String,
    pub plugin_name: String,
    pub enforcement: PolicyEnforcement,
    pub decision: PolicyDecisionKind,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub timed_out: bool,
    #[serde(default)]
    pub failed: bool,
}

/// Reason entry recorded in a final `PolicyVerdict`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyVerdictReason {
    pub source_label: String,
    pub enforcement: PolicyEnforcement,
    pub decision: PolicyDecisionKind,
    pub reason: String,
    #[serde(default)]
    pub reason_es: Option<String>,
    pub code: Option<String>,
    pub capped_from_deny: bool,
}

impl PolicyVerdictReason {
    /// Returns the Spanish translation when `is_es` is true and a localized string is present;
    /// otherwise falls back to the English/plugin-supplied `reason`.
    pub fn localized_reason(&self, is_es: bool) -> &str {
        if is_es && let Some(es) = self.reason_es.as_deref().filter(|s| !s.is_empty()) {
            return es;
        }
        &self.reason
    }
}

/// Final combined decision produced by `PolicyEngine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyVerdict {
    pub decision: PolicyDecisionKind,
    pub host_decision: PolicyDecisionKind,
    pub reasons: Vec<PolicyVerdictReason>,
    pub target_digest: ProtectionTargetDigest,
    pub payload_hash: String,
    pub blocked_by_host: bool,
}

/// Trait implemented by `PluginHost` to evaluate external plugin policies cleanly
/// without introducing circular module dependencies.
pub trait PolicyPluginEvaluator: Send + Sync {
    fn evaluate_hook(&self, req: &PolicyEvaluationRequest) -> Vec<PolicyPluginVerdict>;
}

/// Validation failure returned by `ConfirmationToken::consume`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmationError {
    AlreadyConsumed,
    Expired,
    TargetMismatch,
    PayloadMismatch,
}

impl fmt::Display for ConfirmationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyConsumed => f.write_str("confirmation token already consumed"),
            Self::Expired => f.write_str("confirmation token expired"),
            Self::TargetMismatch => f.write_str("target or protection epoch changed"),
            Self::PayloadMismatch => f.write_str("payload digest changed"),
        }
    }
}

/// Single-use confirmation token binding an approval modal to an exact `(target_digest, payload_hash)`.
///
/// Intentionally does NOT implement `serde::Deserialize` so tokens can never be forged over RPC.
#[derive(Debug)]
pub struct ConfirmationToken {
    pub id: u64,
    consumed: AtomicBool,
    pub target_digest: ProtectionTargetDigest,
    pub payload_hash: String,
    pub expires_at: Instant,
}

impl ConfirmationToken {
    pub fn issue(
        target_digest: ProtectionTargetDigest,
        payload_hash: impl Into<String>,
        ttl: Duration,
    ) -> Self {
        static NEXT_TOKEN_ID: AtomicU64 = AtomicU64::new(1);
        Self {
            id: NEXT_TOKEN_ID.fetch_add(1, Ordering::Relaxed),
            consumed: AtomicBool::new(false),
            target_digest,
            payload_hash: payload_hash.into(),
            expires_at: Instant::now() + ttl,
        }
    }

    pub fn is_consumed(&self) -> bool {
        self.consumed.load(Ordering::Acquire)
    }

    /// Validates expiry, `target_digest` (including `protection_epoch`), and `payload_hash`,
    /// then atomically marks the token consumed exactly once.
    pub fn consume(
        &self,
        current_digest: &ProtectionTargetDigest,
        current_payload_hash: &str,
    ) -> Result<(), ConfirmationError> {
        self.consume_at(current_digest, current_payload_hash, Instant::now())
    }

    fn consume_at(
        &self,
        current_digest: &ProtectionTargetDigest,
        current_payload_hash: &str,
        now: Instant,
    ) -> Result<(), ConfirmationError> {
        if self.consumed.load(Ordering::Acquire) {
            return Err(ConfirmationError::AlreadyConsumed);
        }
        if now > self.expires_at {
            return Err(ConfirmationError::Expired);
        }
        if &self.target_digest != current_digest {
            return Err(ConfirmationError::TargetMismatch);
        }
        if self.payload_hash != current_payload_hash {
            return Err(ConfirmationError::PayloadMismatch);
        }
        if self
            .consumed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(ConfirmationError::AlreadyConsumed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
