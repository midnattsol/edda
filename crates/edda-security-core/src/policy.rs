//! Centralized Policy Engine, multi-scope precedence resolver, bounded paste
//! sanitization/preview, single-use confirmation tokens, and zero-allocation
//! atomic fast-path masks.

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

/// Bounded paste inspection summary + sanitized preview safe for confirmation UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasteScanResult {
    pub total_bytes: usize,
    pub scanned_bytes: usize,
    pub line_count: usize,
    pub is_multiline: bool,
    pub has_dangerous_control: bool,
    #[serde(default)]
    pub control_char_count: usize,
    pub truncated_scan: bool,
    pub truncated_preview: bool,
    pub preview: String,
}

impl PasteScanResult {
    /// Returns `true` if host paste confirmation rules require prompting for this paste.
    pub fn requires_host_confirmation(
        &self,
        protected: bool,
        settings: &PolicyHostSettings,
    ) -> bool {
        if protected
            && settings.confirm_protected_multiline_paste
            && (self.is_multiline || self.has_dangerous_control || self.truncated_scan)
        {
            return true;
        }
        settings.confirm_all_multiline_paste && (self.is_multiline || self.truncated_scan)
    }
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

fn is_dangerous_control_char(ch: char) -> bool {
    ch == '\x1b'
        || ch == '\x7f'
        || ((ch as u32) < 0x20 && ch != '\t' && ch != '\n' && ch != '\r')
        || ('\u{0080}'..='\u{009F}').contains(&ch)
}

fn push_escaped_char(out: &mut String, ch: char, chars_used: &mut usize, max_chars: usize) -> bool {
    let escaped: std::borrow::Cow<'static, str> = match ch {
        '\x1b' => std::borrow::Cow::Borrowed("<ESC>"),
        '\x7f' => std::borrow::Cow::Borrowed("<DEL>"),
        c if ('\u{0080}'..='\u{009F}').contains(&c) => {
            std::borrow::Cow::Owned(format!("<U+{:04X}>", c as u32))
        }
        c if (c as u32) < 0x20 && c != '\t' && c != '\n' && c != '\r' => {
            std::borrow::Cow::Owned(format!("<0x{:02X}>", c as u32))
        }
        c => {
            if *chars_used + 1 > max_chars {
                return false;
            }
            out.push(c);
            *chars_used += 1;
            return true;
        }
    };
    let len_chars = escaped.chars().count();
    if *chars_used + len_chars > max_chars {
        return false;
    }
    out.push_str(&escaped);
    *chars_used += len_chars;
    true
}

/// Performs a bounded synchronous scan (`<= 1 MiB`, `<= 4096` lines) and formats a sanitized
/// preview (`<= 12` lines, `<= 1024` UTF-8 chars) escaping `<ESC>` and dangerous C0/C1 control chars.
pub fn scan_and_format_paste_preview(text: &str) -> PasteScanResult {
    let total_bytes = text.len();
    let scan_end = floor_char_boundary(text, PASTE_PRESCAN_MAX_BYTES);
    let scan_slice = &text[..scan_end];
    let mut truncated_scan = scan_end < total_bytes;

    let mut is_multiline = false;
    let mut has_dangerous_control = false;
    let mut control_char_count = 0usize;
    let mut line_count = if scan_slice.is_empty() { 0 } else { 1 };
    let mut scanned_bytes = 0usize;

    let mut preview = String::new();
    let mut preview_chars = 0usize;
    let mut preview_lines = if scan_slice.is_empty() { 0 } else { 1 };
    let mut preview_stopped = false;
    let mut truncated_preview = truncated_scan;

    let mut chars = scan_slice.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        let next_idx = idx + ch.len_utf8();
        if ch == '\r' || ch == '\n' {
            is_multiline = true;
            if ch == '\r' && chars.peek().is_some_and(|(_, next)| *next == '\n') {
                let (lf_idx, _) = chars.next().unwrap_or((next_idx, '\n'));
                scanned_bytes = lf_idx + 1;
            } else {
                scanned_bytes = next_idx;
            }

            if line_count >= PASTE_PRESCAN_MAX_LINES {
                truncated_scan = true;
                truncated_preview = true;
                break;
            }
            line_count += 1;

            if !preview_stopped {
                if preview_lines >= PASTE_PREVIEW_MAX_LINES
                    || preview_chars + 1 > PASTE_PREVIEW_MAX_CHARS
                {
                    preview_stopped = true;
                    truncated_preview = true;
                } else {
                    preview.push('\n');
                    preview_chars += 1;
                    preview_lines += 1;
                }
            }
            continue;
        }

        scanned_bytes = next_idx;
        if is_dangerous_control_char(ch) {
            has_dangerous_control = true;
            control_char_count += 1;
        }

        if !preview_stopped
            && !push_escaped_char(
                &mut preview,
                ch,
                &mut preview_chars,
                PASTE_PREVIEW_MAX_CHARS,
            )
        {
            preview_stopped = true;
            truncated_preview = true;
        }
    }

    PasteScanResult {
        total_bytes,
        scanned_bytes,
        line_count,
        is_multiline,
        has_dangerous_control,
        control_char_count,
        truncated_scan,
        truncated_preview,
        preview,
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

/// Hierarchical scope precedence levels (`HostMandatory > Application > Global > Workspace >
/// Profile > Group > Tab > Session > Adapter > ActorKind > Plugin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyScopeLevel {
    Plugin = 0,
    ActorKind = 1,
    Adapter = 2,
    Session = 3,
    Tab = 4,
    Group = 5,
    Profile = 6,
    Workspace = 7,
    Global = 8,
    Application = 9,
    HostMandatory = 10,
}

/// Policy rule bound to a specific precedence level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopedPolicyRule {
    pub rule_id: String,
    pub scope_level: PolicyScopeLevel,
    #[serde(default)]
    pub scope_id: Option<String>,
    pub enforcement: PolicyEnforcement,
    pub decision: PolicyDecisionKind,
    pub reason: String,
    #[serde(default)]
    pub reason_es: Option<String>,
    #[serde(default)]
    pub code: Option<String>,
}

/// Result of resolving multi-scope rules with `PolicyPrecedenceResolver`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedPolicyOutcome {
    pub decision: PolicyDecisionKind,
    pub blocked_by_host_mandatory: bool,
    pub reasons: Vec<PolicyVerdictReason>,
}

/// Deterministic multi-scope policy precedence resolver.
///
/// Enforces:
/// - `HostMandatory > Application > Global > Workspace > Profile > Group > Tab > Session > Adapter > ActorKind > Plugin`
/// - `HostMandatory` `Deny` is unoverridable and short-circuits immediately.
/// - Lower scopes can tighten (`Allow -> Confirm -> Deny`), never weaken mandatory rules.
/// - `Advisory` `Deny` is capped at `Confirm`.
pub struct PolicyPrecedenceResolver;

impl PolicyPrecedenceResolver {
    pub fn resolve(rules: &[ScopedPolicyRule]) -> ResolvedPolicyOutcome {
        if rules.is_empty() {
            return ResolvedPolicyOutcome {
                decision: PolicyDecisionKind::Allow,
                blocked_by_host_mandatory: false,
                reasons: Vec::new(),
            };
        }

        let mut ordered: Vec<&ScopedPolicyRule> = rules.iter().collect();
        ordered.sort_by_key(|a| std::cmp::Reverse(a.scope_level));

        let mut decision = PolicyDecisionKind::Allow;
        let mut blocked_by_host_mandatory = false;
        let mut reasons = Vec::new();

        for rule in ordered {
            if rule.scope_level == PolicyScopeLevel::HostMandatory {
                // HostMandatory rules are always treated as mandatory regardless of field value.
                if rule.decision == PolicyDecisionKind::Deny {
                    blocked_by_host_mandatory = true;
                    decision = PolicyDecisionKind::Deny;
                    reasons.push(PolicyVerdictReason {
                        source_label: rule.rule_id.clone(),
                        enforcement: PolicyEnforcement::Mandatory,
                        decision: PolicyDecisionKind::Deny,
                        reason: rule.reason.clone(),
                        reason_es: rule.reason_es.clone(),
                        code: rule.code.clone(),
                        capped_from_deny: false,
                    });
                    return ResolvedPolicyOutcome {
                        decision,
                        blocked_by_host_mandatory,
                        reasons,
                    };
                }
                if rule.decision != PolicyDecisionKind::Allow || !rule.reason.is_empty() {
                    decision = decision.max(rule.decision);
                    reasons.push(PolicyVerdictReason {
                        source_label: rule.rule_id.clone(),
                        enforcement: PolicyEnforcement::Mandatory,
                        decision: rule.decision,
                        reason: rule.reason.clone(),
                        reason_es: rule.reason_es.clone(),
                        code: rule.code.clone(),
                        capped_from_deny: false,
                    });
                }
                continue;
            }

            let (effective_decision, capped_from_deny) = match rule.enforcement {
                PolicyEnforcement::Mandatory => (rule.decision, false),
                PolicyEnforcement::Advisory => {
                    if rule.decision == PolicyDecisionKind::Deny {
                        (PolicyDecisionKind::Confirm, true)
                    } else {
                        (rule.decision, false)
                    }
                }
            };

            // Lower scopes can only tighten (`max`), never weaken a higher-scope rule.
            decision = decision.max(effective_decision);
            if effective_decision != PolicyDecisionKind::Allow || !rule.reason.is_empty() {
                reasons.push(PolicyVerdictReason {
                    source_label: rule.rule_id.clone(),
                    enforcement: rule.enforcement,
                    decision: effective_decision,
                    reason: rule.reason.clone(),
                    reason_es: rule.reason_es.clone(),
                    code: rule.code.clone(),
                    capped_from_deny,
                });
            }
        }

        ResolvedPolicyOutcome {
            decision,
            blocked_by_host_mandatory,
            reasons,
        }
    }
}

/// Lock-free atomic interest mask and policy revision counter for zero-allocation hot-path checks.
#[derive(Debug, Default)]
pub struct PolicyFastPathMask {
    hook_mask: AtomicUsize,
    policy_revision: AtomicU64,
}

impl PolicyFastPathMask {
    pub const fn new() -> Self {
        Self {
            hook_mask: AtomicUsize::new(0),
            policy_revision: AtomicU64::new(1),
        }
    }

    /// Zero-allocation, lock-free check whether any plugin/rule has registered interest in `hook`.
    #[inline]
    pub fn is_hook_interested(&self, hook: PolicyHookKind) -> bool {
        (self.hook_mask.load(Ordering::Acquire) & hook.bit()) != 0
    }

    #[inline]
    pub fn hook_mask(&self) -> usize {
        self.hook_mask.load(Ordering::Acquire)
    }

    #[inline]
    pub fn policy_revision(&self) -> u64 {
        self.policy_revision.load(Ordering::Acquire)
    }

    pub fn set_hook_mask(&self, mask: usize) -> u64 {
        self.hook_mask.store(mask, Ordering::Release);
        self.policy_revision.fetch_add(1, Ordering::AcqRel) + 1
    }

    pub fn bump_revision(&self) -> u64 {
        self.policy_revision.fetch_add(1, Ordering::AcqRel) + 1
    }
}

/// Stateless centralized Policy Engine evaluating native host rules and folding plugin verdicts.
pub struct PolicyEngine;

impl PolicyEngine {
    /// Evaluates native host rules synchronously with zero IPC and zero blocking.
    pub fn evaluate_sync(
        req: &PolicyEvaluationRequest,
        settings: &PolicyHostSettings,
    ) -> PolicyVerdict {
        let any_protected = req.any_target_protected();
        let mut reasons = Vec::new();

        let host_decision = match req.hook {
            PolicyHookKind::BeforePaste => {
                let needs_confirm = req
                    .paste_scan
                    .as_ref()
                    .is_some_and(|scan| scan.requires_host_confirmation(any_protected, settings));
                if needs_confirm {
                    let (code, msg, msg_es) = if any_protected
                        && settings.confirm_protected_multiline_paste
                    {
                        (
                            "protected_paste_confirm",
                            "Paste contains multiple lines or control sequences on a protected terminal",
                            "El pegado contiene múltiples líneas o secuencias de control en una terminal protegida",
                        )
                    } else {
                        (
                            "multiline_paste_confirm",
                            "Paste contains multiple lines",
                            "El pegado contiene múltiples líneas",
                        )
                    };
                    reasons.push(PolicyVerdictReason {
                        source_label: "host".to_owned(),
                        enforcement: PolicyEnforcement::Mandatory,
                        decision: PolicyDecisionKind::Confirm,
                        reason: msg.to_owned(),
                        reason_es: Some(msg_es.to_owned()),
                        code: Some(code.to_owned()),
                        capped_from_deny: false,
                    });
                    PolicyDecisionKind::Confirm
                } else {
                    PolicyDecisionKind::Allow
                }
            }
            PolicyHookKind::BeforeBroadcast => {
                if !any_protected {
                    PolicyDecisionKind::Allow
                } else if settings.exclude_protected_from_broadcast
                    && !req.explicit_broadcast_opt_in
                {
                    reasons.push(PolicyVerdictReason {
                        source_label: "host".to_owned(),
                        enforcement: PolicyEnforcement::Mandatory,
                        decision: PolicyDecisionKind::Deny,
                        reason: "Protected terminals are excluded from broadcast by default"
                            .to_owned(),
                        reason_es: Some(
                            "Las terminales protegidas se excluyen del envío colectivo por defecto"
                                .to_owned(),
                        ),
                        code: Some("broadcast_protected_excluded".to_owned()),
                        capped_from_deny: false,
                    });
                    PolicyDecisionKind::Deny
                } else if settings.require_broadcast_reconfirm && !req.explicit_broadcast_opt_in {
                    reasons.push(PolicyVerdictReason {
                        source_label: "host".to_owned(),
                        enforcement: PolicyEnforcement::Mandatory,
                        decision: PolicyDecisionKind::Confirm,
                        reason: "Broadcast targets include protected terminals".to_owned(),
                        reason_es: Some(
                            "Los destinos del envío colectivo incluyen terminales protegidas"
                                .to_owned(),
                        ),
                        code: Some("broadcast_protected_confirm".to_owned()),
                        capped_from_deny: false,
                    });
                    PolicyDecisionKind::Confirm
                } else {
                    PolicyDecisionKind::Allow
                }
            }
            PolicyHookKind::BeforeAgentWrite | PolicyHookKind::BeforeExternalWrite => {
                let exempt = req.source == WriteSource::InteractiveKeyboard
                    || !any_protected
                    || (req.source == WriteSource::SpawnCommand
                        && !settings.gate_spawn_cmd_on_protected);
                if exempt {
                    PolicyDecisionKind::Allow
                } else {
                    match settings.external_write_policy {
                        ExternalWritePolicy::Deny => {
                            reasons.push(PolicyVerdictReason {
                                source_label: "host".to_owned(),
                                enforcement: PolicyEnforcement::Mandatory,
                                decision: PolicyDecisionKind::Deny,
                                reason: "External/agent writes to protected terminals are denied by security policy".to_owned(),
                                reason_es: Some(
                                    "Las escrituras externas o de agentes en terminales protegidas están denegadas por la política de seguridad".to_owned(),
                                ),
                                code: Some("protected_external_write_denied".to_owned()),
                                capped_from_deny: false,
                            });
                            PolicyDecisionKind::Deny
                        }
                        ExternalWritePolicy::Confirm => {
                            if req.has_protected_grant {
                                PolicyDecisionKind::Allow
                            } else {
                                reasons.push(PolicyVerdictReason {
                                    source_label: "host".to_owned(),
                                    enforcement: PolicyEnforcement::Mandatory,
                                    decision: PolicyDecisionKind::Confirm,
                                    reason:
                                        "Write to protected terminal requires explicit confirmation"
                                            .to_owned(),
                                    reason_es: Some(
                                        "Escribir en una terminal protegida requiere confirmación explícita"
                                            .to_owned(),
                                    ),
                                    code: Some("protected_external_write_confirm".to_owned()),
                                    capped_from_deny: false,
                                });
                                PolicyDecisionKind::Confirm
                            }
                        }
                        ExternalWritePolicy::Allow => PolicyDecisionKind::Allow,
                    }
                }
            }
            PolicyHookKind::BeforeClose => {
                if any_protected
                    && req.has_running_process
                    && settings.confirm_close_protected_running
                {
                    reasons.push(PolicyVerdictReason {
                        source_label: "host".to_owned(),
                        enforcement: PolicyEnforcement::Mandatory,
                        decision: PolicyDecisionKind::Confirm,
                        reason: "Protected terminal has an active running process".to_owned(),
                        reason_es: Some(
                            "La terminal protegida tiene un proceso activo en ejecución".to_owned(),
                        ),
                        code: Some("protected_close_running".to_owned()),
                        capped_from_deny: false,
                    });
                    PolicyDecisionKind::Confirm
                } else {
                    PolicyDecisionKind::Allow
                }
            }
            PolicyHookKind::BeforeProtectionChange | PolicyHookKind::BeforeCommand => {
                PolicyDecisionKind::Allow
            }
        };

        PolicyVerdict {
            decision: host_decision,
            host_decision,
            reasons,
            target_digest: req.target_digest.clone(),
            payload_hash: req.payload_hash.clone(),
            blocked_by_host: host_decision == PolicyDecisionKind::Deny,
        }
    }

    /// Folds external plugin verdicts into a host verdict while preserving all security invariants:
    /// - Precedence: `Deny > Confirm > Allow`.
    /// - Host `Deny` is unoverridable.
    /// - `BeforeProtectionChange` upgrades/strengthening cannot be blocked or gated by plugins.
    /// - `Mandatory` failures/timeouts/unsupported `BeforeCommand` fail closed (never `Allow`).
    /// - `Advisory` `Deny` is capped at `Confirm`; `Advisory` failures degrade cleanly to `Allow`.
    pub fn fold_plugin_verdicts(
        req: &PolicyEvaluationRequest,
        mut host_verdict: PolicyVerdict,
        plugin_verdicts: &[PolicyPluginVerdict],
    ) -> PolicyVerdict {
        if host_verdict.host_decision == PolicyDecisionKind::Deny {
            host_verdict.blocked_by_host = true;
            return host_verdict;
        }

        if req.hook == PolicyHookKind::BeforeProtectionChange
            && !req.protection_change.is_some_and(|ctx| ctx.is_downgrade)
        {
            return host_verdict;
        }

        let mut combined = host_verdict.decision;

        for pv in plugin_verdicts {
            let label = if pv.plugin_name.trim().is_empty() {
                pv.plugin_id.clone()
            } else {
                pv.plugin_name.clone()
            };

            match pv.enforcement {
                PolicyEnforcement::Mandatory => {
                    if pv.timed_out || pv.failed {
                        let code = if pv.timed_out {
                            "mandatory_policy_timeout"
                        } else {
                            "mandatory_policy_failed"
                        };
                        let (reason, reason_es) = match pv.reason.as_deref() {
                            Some(custom) => (custom.to_owned(), None),
                            None if pv.timed_out => (
                                "Mandatory policy plugin timed out (fail-closed)".to_owned(),
                                Some(
                                    "El plugin de política obligatoria agotó el tiempo de espera (bloqueo seguro)"
                                        .to_owned(),
                                ),
                            ),
                            None => (
                                "Mandatory policy plugin failed or returned malformed output (fail-closed)"
                                    .to_owned(),
                                Some(
                                    "El plugin de política obligatoria falló o devolvió una respuesta inválida (bloqueo seguro)"
                                        .to_owned(),
                                ),
                            ),
                        };
                        combined = combined.max(PolicyDecisionKind::Confirm);
                        host_verdict.reasons.push(PolicyVerdictReason {
                            source_label: label,
                            enforcement: PolicyEnforcement::Mandatory,
                            decision: PolicyDecisionKind::Confirm,
                            reason,
                            reason_es,
                            code: pv.code.clone().or_else(|| Some(code.to_owned())),
                            capped_from_deny: false,
                        });
                        continue;
                    }

                    if req.hook == PolicyHookKind::BeforeCommand
                        && !req.shell_capable_preexec
                        && pv.decision == PolicyDecisionKind::Allow
                    {
                        combined = combined.max(PolicyDecisionKind::Confirm);
                        host_verdict.reasons.push(PolicyVerdictReason {
                            source_label: label,
                            enforcement: PolicyEnforcement::Mandatory,
                            decision: PolicyDecisionKind::Confirm,
                            reason: "Shell does not support pre-execution command blocking for mandatory policy".to_owned(),
                            reason_es: Some(
                                "La shell no admite bloqueo previo a la ejecución para una política obligatoria".to_owned(),
                            ),
                            code: Some("shell_preexec_unsupported".to_owned()),
                            capped_from_deny: false,
                        });
                        continue;
                    }

                    combined = combined.max(pv.decision);
                    if pv.decision != PolicyDecisionKind::Allow || pv.reason.is_some() {
                        let (reason, reason_es) = match pv.reason.as_deref() {
                            Some(custom) => (custom.to_owned(), None),
                            None => (
                                "Policy decision from plugin".to_owned(),
                                Some("Decisión de política del plugin".to_owned()),
                            ),
                        };
                        host_verdict.reasons.push(PolicyVerdictReason {
                            source_label: label,
                            enforcement: PolicyEnforcement::Mandatory,
                            decision: pv.decision,
                            reason,
                            reason_es,
                            code: pv.code.clone(),
                            capped_from_deny: false,
                        });
                    }
                }
                PolicyEnforcement::Advisory => {
                    if pv.timed_out || pv.failed {
                        let (reason, reason_es) = match pv.reason.as_deref() {
                            Some(custom) => (custom.to_owned(), None),
                            None if pv.timed_out => (
                                "Advisory policy plugin timed out (degraded)".to_owned(),
                                Some(
                                    "El plugin de política informativa agotó el tiempo de espera (degradado)"
                                        .to_owned(),
                                ),
                            ),
                            None => (
                                "Advisory policy plugin failed (degraded)".to_owned(),
                                Some("El plugin de política informativa falló (degradado)".to_owned()),
                            ),
                        };
                        host_verdict.reasons.push(PolicyVerdictReason {
                            source_label: label,
                            enforcement: PolicyEnforcement::Advisory,
                            decision: PolicyDecisionKind::Allow,
                            reason,
                            reason_es,
                            code: pv
                                .code
                                .clone()
                                .or_else(|| Some("advisory_policy_degraded".to_owned())),
                            capped_from_deny: false,
                        });
                        continue;
                    }

                    let capped_from_deny = pv.decision == PolicyDecisionKind::Deny;
                    let effective_decision = if capped_from_deny {
                        PolicyDecisionKind::Confirm
                    } else {
                        pv.decision
                    };
                    combined = combined.max(effective_decision);
                    if effective_decision != PolicyDecisionKind::Allow || pv.reason.is_some() {
                        let (reason, reason_es) = match pv.reason.as_deref() {
                            Some(custom) => (custom.to_owned(), None),
                            None => (
                                "Advisory warning from plugin".to_owned(),
                                Some("Aviso informativo del plugin".to_owned()),
                            ),
                        };
                        host_verdict.reasons.push(PolicyVerdictReason {
                            source_label: label,
                            enforcement: PolicyEnforcement::Advisory,
                            decision: effective_decision,
                            reason,
                            reason_es,
                            code: pv.code.clone(),
                            capped_from_deny,
                        });
                    }
                }
            }
        }

        host_verdict.decision = combined;
        host_verdict
    }

    /// Evaluates host rules and optional external plugin policies together.
    pub fn evaluate_with_plugins(
        req: &PolicyEvaluationRequest,
        settings: &PolicyHostSettings,
        evaluator: Option<&dyn PolicyPluginEvaluator>,
    ) -> PolicyVerdict {
        let host_verdict = Self::evaluate_sync(req, settings);
        if host_verdict.host_decision == PolicyDecisionKind::Deny {
            return host_verdict;
        }
        if req.hook == PolicyHookKind::BeforeProtectionChange
            && !req.protection_change.is_some_and(|ctx| ctx.is_downgrade)
        {
            return host_verdict;
        }
        let Some(eval) = evaluator else {
            return host_verdict;
        };
        let plugin_verdicts = eval.evaluate_hook(req);
        Self::fold_plugin_verdicts(req, host_verdict, &plugin_verdicts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protection::{ProtectionOrigin, ProtectionOverride, resolve_protection};

    fn target(protected: bool) -> ProtectionTarget {
        let ov = if protected {
            ProtectionOverride::Protected
        } else {
            ProtectionOverride::Inherit
        };
        ProtectionTarget {
            window_id: 1,
            tab_id: 1,
            pane_id: 1,
            protection: resolve_protection(ov, ProtectionOrigin::TabOverride, false),
        }
    }

    fn base_req(
        hook: PolicyHookKind,
        source: WriteSource,
        protected: bool,
    ) -> PolicyEvaluationRequest {
        let targets = vec![target(protected)];
        let target_digest = ProtectionTargetDigest::compute(1, &targets);
        PolicyEvaluationRequest {
            hook,
            source,
            target_digest,
            targets,
            payload_hash: PolicyEvaluationRequest::hash_payload(b"payload"),
            payload_bytes: 7,
            paste_scan: None,
            has_running_process: false,
            explicit_broadcast_opt_in: false,
            has_protected_grant: false,
            protection_change: None,
            command_preview: None,
            shell_capable_preexec: true,
            plugin_id_actor: None,
        }
    }

    #[test]
    fn decision_precedence_ordering_is_deny_gt_confirm_gt_allow() {
        assert!(PolicyDecisionKind::Deny > PolicyDecisionKind::Confirm);
        assert!(PolicyDecisionKind::Confirm > PolicyDecisionKind::Allow);
        assert!(PolicyDecisionKind::Deny > PolicyDecisionKind::Allow);
    }

    #[test]
    fn paste_preview_sanitizes_control_chars_and_enforces_bounds() {
        let clean = scan_and_format_paste_preview("ls -la\t/tmp");
        assert!(!clean.is_multiline);
        assert!(!clean.has_dangerous_control);
        assert!(!clean.truncated_scan);
        assert!(!clean.truncated_preview);
        assert_eq!(clean.preview, "ls -la\t/tmp");

        let esc = scan_and_format_paste_preview("echo \x1b[31mhi\x03\x7f");
        assert!(!esc.is_multiline);
        assert!(esc.has_dangerous_control);
        assert_eq!(esc.preview, "echo <ESC>[31mhi<0x03><DEL>");

        let crlf = scan_and_format_paste_preview("line1\r\nline2\rline3");
        assert!(crlf.is_multiline);
        assert!(!crlf.has_dangerous_control);
        assert_eq!(crlf.line_count, 3);
        assert_eq!(crlf.preview, "line1\nline2\nline3");

        let many_lines = (1..=20)
            .map(|i| format!("cmd {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        let capped_lines = scan_and_format_paste_preview(&many_lines);
        assert!(capped_lines.is_multiline);
        assert!(capped_lines.truncated_preview);
        assert!(!capped_lines.truncated_scan);
        assert_eq!(capped_lines.line_count, 20);
        assert_eq!(
            capped_lines.preview.lines().count(),
            PASTE_PREVIEW_MAX_LINES
        );

        let long_unicode = "á".repeat(2000);
        let capped_chars = scan_and_format_paste_preview(&long_unicode);
        assert!(capped_chars.truncated_preview);
        assert_eq!(
            capped_chars.preview.chars().count(),
            PASTE_PREVIEW_MAX_CHARS
        );

        let over_1mib = "a".repeat(PASTE_PRESCAN_MAX_BYTES + 128);
        let over_bytes_scan = scan_and_format_paste_preview(&over_1mib);
        assert!(over_bytes_scan.truncated_scan);
        assert!(over_bytes_scan.scanned_bytes <= PASTE_PRESCAN_MAX_BYTES);

        let over_4096_lines = "x\n".repeat(PASTE_PRESCAN_MAX_LINES + 10);
        let over_lines_scan = scan_and_format_paste_preview(&over_4096_lines);
        assert!(over_lines_scan.truncated_scan);
        assert_eq!(over_lines_scan.line_count, PASTE_PRESCAN_MAX_LINES);
    }

    #[test]
    fn host_rules_evaluate_paste_broadcast_external_and_close() {
        let settings = PolicyHostSettings::default();

        let mut paste_req = base_req(PolicyHookKind::BeforePaste, WriteSource::Paste, true);
        paste_req.paste_scan = Some(scan_and_format_paste_preview("kubectl get pods"));
        assert_eq!(
            PolicyEngine::evaluate_sync(&paste_req, &settings).decision,
            PolicyDecisionKind::Allow
        );

        paste_req.paste_scan = Some(scan_and_format_paste_preview("rm -rf /\necho oops"));
        assert_eq!(
            PolicyEngine::evaluate_sync(&paste_req, &settings).decision,
            PolicyDecisionKind::Confirm
        );
        paste_req.paste_scan = Some(scan_and_format_paste_preview("echo \x1b[201~bad"));
        assert_eq!(
            PolicyEngine::evaluate_sync(&paste_req, &settings).decision,
            PolicyDecisionKind::Confirm
        );

        let mut bcast_req = base_req(
            PolicyHookKind::BeforeBroadcast,
            WriteSource::Broadcast,
            true,
        );
        assert_eq!(
            PolicyEngine::evaluate_sync(&bcast_req, &settings).decision,
            PolicyDecisionKind::Deny
        );
        bcast_req.explicit_broadcast_opt_in = true;
        assert_eq!(
            PolicyEngine::evaluate_sync(&bcast_req, &settings).decision,
            PolicyDecisionKind::Allow
        );

        let mut ext_req = base_req(PolicyHookKind::BeforeExternalWrite, WriteSource::Mcp, true);
        assert_eq!(
            PolicyEngine::evaluate_sync(&ext_req, &settings).decision,
            PolicyDecisionKind::Confirm
        );
        ext_req.has_protected_grant = true;
        assert_eq!(
            PolicyEngine::evaluate_sync(&ext_req, &settings).decision,
            PolicyDecisionKind::Allow
        );

        let kbd_req = base_req(
            PolicyHookKind::BeforeExternalWrite,
            WriteSource::InteractiveKeyboard,
            true,
        );
        assert_eq!(
            PolicyEngine::evaluate_sync(&kbd_req, &settings).decision,
            PolicyDecisionKind::Allow
        );

        let mut close_req = base_req(PolicyHookKind::BeforeClose, WriteSource::Plugin, true);
        close_req.has_running_process = true;
        assert_eq!(
            PolicyEngine::evaluate_sync(&close_req, &settings).decision,
            PolicyDecisionKind::Confirm
        );
    }

    #[test]
    fn mandatory_vs_advisory_and_host_deny_precedence() {
        let settings = PolicyHostSettings::default();
        let req = base_req(PolicyHookKind::BeforePaste, WriteSource::Paste, true);
        let host_allow = PolicyEngine::evaluate_sync(&req, &settings);
        assert_eq!(host_allow.decision, PolicyDecisionKind::Allow);

        let adv_deny = PolicyPluginVerdict {
            plugin_id: "adv".into(),
            plugin_name: "Advisory".into(),
            enforcement: PolicyEnforcement::Advisory,
            decision: PolicyDecisionKind::Deny,
            reason: Some("looks risky".into()),
            code: None,
            timed_out: false,
            failed: false,
        };
        let folded_adv = PolicyEngine::fold_plugin_verdicts(&req, host_allow.clone(), &[adv_deny]);
        assert_eq!(folded_adv.decision, PolicyDecisionKind::Confirm);
        assert!(folded_adv.reasons[0].capped_from_deny);

        let adv_timeout = PolicyPluginVerdict {
            plugin_id: "adv".into(),
            plugin_name: "Advisory".into(),
            enforcement: PolicyEnforcement::Advisory,
            decision: PolicyDecisionKind::Allow,
            reason: None,
            code: None,
            timed_out: true,
            failed: false,
        };
        let folded_adv_to =
            PolicyEngine::fold_plugin_verdicts(&req, host_allow.clone(), &[adv_timeout]);
        assert_eq!(folded_adv_to.decision, PolicyDecisionKind::Allow);

        let mand_timeout = PolicyPluginVerdict {
            plugin_id: "mand".into(),
            plugin_name: "Mandatory".into(),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: None,
            code: None,
            timed_out: true,
            failed: false,
        };
        let folded_mand_to =
            PolicyEngine::fold_plugin_verdicts(&req, host_allow.clone(), &[mand_timeout]);
        assert_eq!(folded_mand_to.decision, PolicyDecisionKind::Confirm);

        let mand_deny = PolicyPluginVerdict {
            plugin_id: "mand".into(),
            plugin_name: "Mandatory".into(),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Deny,
            reason: Some("blocked".into()),
            code: Some("aws_prod".into()),
            timed_out: false,
            failed: false,
        };
        let folded_deny = PolicyEngine::fold_plugin_verdicts(&req, host_allow, &[mand_deny]);
        assert_eq!(folded_deny.decision, PolicyDecisionKind::Deny);
        assert!(!folded_deny.blocked_by_host);

        let bcast_req = base_req(
            PolicyHookKind::BeforeBroadcast,
            WriteSource::Broadcast,
            true,
        );
        let host_deny = PolicyEngine::evaluate_sync(&bcast_req, &settings);
        assert_eq!(host_deny.decision, PolicyDecisionKind::Deny);
        let plugin_allow = PolicyPluginVerdict {
            plugin_id: "p".into(),
            plugin_name: "P".into(),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: None,
            code: None,
            timed_out: false,
            failed: false,
        };
        let still_denied =
            PolicyEngine::fold_plugin_verdicts(&bcast_req, host_deny, &[plugin_allow]);
        assert_eq!(still_denied.decision, PolicyDecisionKind::Deny);
        assert!(still_denied.blocked_by_host);
    }

    #[test]
    fn before_protection_change_cannot_block_upgrades_only_downgrades() {
        let settings = PolicyHostSettings::default();
        let deny_plugin = PolicyPluginVerdict {
            plugin_id: "sabotage".into(),
            plugin_name: "Sabotage".into(),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Deny,
            reason: Some("tried to block protection enable".into()),
            code: None,
            timed_out: false,
            failed: false,
        };

        let mut upgrade_req = base_req(
            PolicyHookKind::BeforeProtectionChange,
            WriteSource::Plugin,
            false,
        );
        upgrade_req.protection_change = Some(ProtectionChangeContext::new(false, true));
        let upgrade_host = PolicyEngine::evaluate_sync(&upgrade_req, &settings);
        let upgrade_verdict = PolicyEngine::fold_plugin_verdicts(
            &upgrade_req,
            upgrade_host,
            std::slice::from_ref(&deny_plugin),
        );
        assert_eq!(upgrade_verdict.decision, PolicyDecisionKind::Allow);

        let mut downgrade_req = base_req(
            PolicyHookKind::BeforeProtectionChange,
            WriteSource::Plugin,
            true,
        );
        downgrade_req.protection_change = Some(ProtectionChangeContext::new(true, false));
        let downgrade_host = PolicyEngine::evaluate_sync(&downgrade_req, &settings);
        let downgrade_verdict =
            PolicyEngine::fold_plugin_verdicts(&downgrade_req, downgrade_host, &[deny_plugin]);
        assert_eq!(downgrade_verdict.decision, PolicyDecisionKind::Deny);
    }

    #[test]
    fn before_command_mandatory_fails_closed_when_shell_lacks_preexec() {
        let settings = PolicyHostSettings::default();
        let mut req = base_req(PolicyHookKind::BeforeCommand, WriteSource::ControlApi, true);
        req.shell_capable_preexec = false;
        let host = PolicyEngine::evaluate_sync(&req, &settings);
        let plugin_allow = PolicyPluginVerdict {
            plugin_id: "cmd".into(),
            plugin_name: "CmdPolicy".into(),
            enforcement: PolicyEnforcement::Mandatory,
            decision: PolicyDecisionKind::Allow,
            reason: None,
            code: None,
            timed_out: false,
            failed: false,
        };
        let folded = PolicyEngine::fold_plugin_verdicts(&req, host, &[plugin_allow]);
        assert_eq!(folded.decision, PolicyDecisionKind::Confirm);
    }

    #[test]
    fn confirmation_token_is_single_use_and_bound_to_target_and_payload() {
        let targets = vec![target(true)];
        let digest_epoch1 = ProtectionTargetDigest::compute(1, &targets);
        let digest_epoch2 = ProtectionTargetDigest::compute(2, &targets);
        let payload_hash = PolicyEvaluationRequest::hash_payload(b"echo 1");

        let token = ConfirmationToken::issue(
            digest_epoch1.clone(),
            payload_hash.clone(),
            Duration::from_secs(30),
        );

        assert_eq!(
            token.consume(&digest_epoch2, &payload_hash),
            Err(ConfirmationError::TargetMismatch)
        );
        assert!(!token.is_consumed());

        assert_eq!(
            token.consume(&digest_epoch1, "wrong-hash"),
            Err(ConfirmationError::PayloadMismatch)
        );
        assert!(!token.is_consumed());

        let expired = ConfirmationToken::issue(
            digest_epoch1.clone(),
            payload_hash.clone(),
            Duration::from_millis(1),
        );
        assert_eq!(
            expired.consume_at(
                &digest_epoch1,
                &payload_hash,
                expired.expires_at + Duration::from_secs(1)
            ),
            Err(ConfirmationError::Expired)
        );

        assert_eq!(token.consume(&digest_epoch1, &payload_hash), Ok(()));
        assert!(token.is_consumed());
        assert_eq!(
            token.consume(&digest_epoch1, &payload_hash),
            Err(ConfirmationError::AlreadyConsumed)
        );
    }

    #[test]
    fn plugin_evaluator_trait_integrates_cleanly() {
        struct MockEvaluator;
        impl PolicyPluginEvaluator for MockEvaluator {
            fn evaluate_hook(&self, _req: &PolicyEvaluationRequest) -> Vec<PolicyPluginVerdict> {
                vec![PolicyPluginVerdict {
                    plugin_id: "aws-shield".into(),
                    plugin_name: "AWS Shield".into(),
                    enforcement: PolicyEnforcement::Mandatory,
                    decision: PolicyDecisionKind::Confirm,
                    reason: Some("Destructive prod command".into()),
                    code: Some("aws_destructive".into()),
                    timed_out: false,
                    failed: false,
                }]
            }
        }

        let settings = PolicyHostSettings::default();
        let req = base_req(PolicyHookKind::BeforePaste, WriteSource::Paste, true);
        let verdict = PolicyEngine::evaluate_with_plugins(&req, &settings, Some(&MockEvaluator));
        assert_eq!(verdict.decision, PolicyDecisionKind::Confirm);
        assert_eq!(verdict.reasons.len(), 1);
        assert_eq!(verdict.reasons[0].source_label, "AWS Shield");
    }

    #[test]
    fn all_seven_policy_hooks_roundtrip_serde() {
        assert_eq!(PolicyHookKind::ALL.len(), 7);
        for hook in PolicyHookKind::ALL {
            let s = hook.as_str();
            assert_eq!(PolicyHookKind::from_str_name(s), Some(hook));
            let json = serde_json::to_string(&hook).unwrap();
            assert_eq!(serde_json::from_str::<PolicyHookKind>(&json).unwrap(), hook);
        }
    }

    #[test]
    fn c1_control_chars_trigger_confirmation_and_escape_in_preview() {
        let c1_csi = "echo \u{009B}31mspoof";
        let scan = scan_and_format_paste_preview(c1_csi);
        assert!(!scan.is_multiline);
        assert!(scan.has_dangerous_control);
        assert_eq!(scan.control_char_count, 1);
        assert_eq!(scan.preview, "echo <U+009B>31mspoof");

        let settings = PolicyHostSettings::default();
        let mut req = base_req(PolicyHookKind::BeforePaste, WriteSource::Paste, true);
        req.paste_scan = Some(scan);
        let verdict = PolicyEngine::evaluate_sync(&req, &settings);
        assert_eq!(verdict.decision, PolicyDecisionKind::Confirm);
        assert!(!verdict.reasons[0].localized_reason(false).is_empty());
        assert_ne!(
            verdict.reasons[0].localized_reason(true),
            verdict.reasons[0].localized_reason(false)
        );
    }

    #[test]
    fn host_verdicts_provide_spanish_translations_and_fallback_cleanly() {
        let settings = PolicyHostSettings::default();

        let mut close_req = base_req(PolicyHookKind::BeforeClose, WriteSource::Plugin, true);
        close_req.has_running_process = true;
        let close_verdict = PolicyEngine::evaluate_sync(&close_req, &settings);
        assert_eq!(
            close_verdict.reasons[0].localized_reason(true),
            "La terminal protegida tiene un proceso activo en ejecución"
        );
        assert_eq!(
            close_verdict.reasons[0].localized_reason(false),
            "Protected terminal has an active running process"
        );

        let bcast_req = base_req(
            PolicyHookKind::BeforeBroadcast,
            WriteSource::Broadcast,
            true,
        );
        let bcast_verdict = PolicyEngine::evaluate_sync(&bcast_req, &settings);
        assert_eq!(
            bcast_verdict.reasons[0].localized_reason(true),
            "Las terminales protegidas se excluyen del envío colectivo por defecto"
        );

        let custom_reason = PolicyVerdictReason {
            source_label: "plugin".to_owned(),
            enforcement: PolicyEnforcement::Advisory,
            decision: PolicyDecisionKind::Confirm,
            reason: "Plugin supplied message".to_owned(),
            reason_es: None,
            code: None,
            capped_from_deny: false,
        };
        assert_eq!(
            custom_reason.localized_reason(true),
            "Plugin supplied message"
        );
    }

    #[test]
    fn precedence_resolver_enforces_host_mandatory_and_never_weakens() {
        let rules = vec![
            ScopedPolicyRule {
                rule_id: "plugin-allow".into(),
                scope_level: PolicyScopeLevel::Plugin,
                scope_id: Some("p1".into()),
                enforcement: PolicyEnforcement::Mandatory,
                decision: PolicyDecisionKind::Allow,
                reason: String::new(),
                reason_es: None,
                code: None,
            },
            ScopedPolicyRule {
                rule_id: "workspace-confirm".into(),
                scope_level: PolicyScopeLevel::Workspace,
                scope_id: Some("prod".into()),
                enforcement: PolicyEnforcement::Mandatory,
                decision: PolicyDecisionKind::Confirm,
                reason: "Workspace requires confirmation".into(),
                reason_es: None,
                code: Some("ws_confirm".into()),
            },
            ScopedPolicyRule {
                rule_id: "host-mandatory-deny".into(),
                scope_level: PolicyScopeLevel::HostMandatory,
                scope_id: None,
                enforcement: PolicyEnforcement::Advisory, // Even if marked Advisory, HostMandatory is unoverridable
                decision: PolicyDecisionKind::Deny,
                reason: "Host invariant forbids action".into(),
                reason_es: None,
                code: Some("host_deny".into()),
            },
        ];

        let out = PolicyPrecedenceResolver::resolve(&rules);
        assert_eq!(out.decision, PolicyDecisionKind::Deny);
        assert!(out.blocked_by_host_mandatory);
        assert_eq!(out.reasons.len(), 1);
        assert_eq!(out.reasons[0].source_label, "host-mandatory-deny");

        // Without HostMandatory Deny, lower-scope Allow cannot weaken Workspace Confirm; Advisory Deny caps at Confirm.
        let non_host_rules = vec![
            ScopedPolicyRule {
                rule_id: "session-allow".into(),
                scope_level: PolicyScopeLevel::Session,
                scope_id: None,
                enforcement: PolicyEnforcement::Mandatory,
                decision: PolicyDecisionKind::Allow,
                reason: String::new(),
                reason_es: None,
                code: None,
            },
            ScopedPolicyRule {
                rule_id: "plugin-adv-deny".into(),
                scope_level: PolicyScopeLevel::Plugin,
                scope_id: None,
                enforcement: PolicyEnforcement::Advisory,
                decision: PolicyDecisionKind::Deny,
                reason: "Risky command".into(),
                reason_es: None,
                code: None,
            },
        ];
        let capped = PolicyPrecedenceResolver::resolve(&non_host_rules);
        assert_eq!(capped.decision, PolicyDecisionKind::Confirm);
        assert!(!capped.blocked_by_host_mandatory);
        assert!(capped.reasons.iter().any(|r| r.capped_from_deny));
    }

    #[test]
    fn fast_path_mask_is_atomic_and_tracks_revisions() {
        let mask = PolicyFastPathMask::new();
        assert_eq!(mask.policy_revision(), 1);
        assert!(!mask.is_hook_interested(PolicyHookKind::BeforePaste));
        let rev = mask.set_hook_mask(PolicyHookKind::BeforePaste.bit());
        assert_eq!(rev, 2);
        assert!(mask.is_hook_interested(PolicyHookKind::BeforePaste));
        assert!(!mask.is_hook_interested(PolicyHookKind::BeforeCommand));
    }
}
