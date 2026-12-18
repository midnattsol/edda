//! Granular capability model (v1.0 + R3 execution/adapter capabilities),
//! risk classification, lifecycle/consent states, canonical SHA-256 capability
//! fingerprinting, default-deny method checks, and non-bypassable Secret Shield redaction.

use std::collections::BTreeSet;
use std::fmt;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

use edda_security_core::execution::ExecutionHookKind;
use edda_security_core::policy::PolicyHookKind;
use edda_security_core::protection::sha256_hex;
use edda_security_core::redact::redact_secrets;
use serde::{Deserialize, Serialize};

/// Granular API capabilities that an external manifest plugin or adapter may request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PluginCapability {
    #[serde(rename = "context.read")]
    ContextRead,
    #[serde(rename = "terminal.output_meta")]
    TerminalOutputMeta,
    #[serde(rename = "shell.telemetry")]
    ShellTelemetry,
    #[serde(rename = "terminal.read_buffer")]
    TerminalReadBuffer,
    #[serde(rename = "terminal.write")]
    TerminalWrite,
    #[serde(rename = "policy.evaluate")]
    PolicyHook,
    #[serde(rename = "policy.observe")]
    PolicyObserve,
    #[serde(rename = "ui.notify")]
    UiNotify,
    #[serde(rename = "commands.register")]
    CommandsRegister,
    // R3 capabilities (RPC v1.1 + Agent Adapter Framework)
    #[serde(rename = "agent.register")]
    AgentRegister,
    #[serde(rename = "agent.session")]
    AgentSession,
    #[serde(rename = "agent.observe")]
    AgentObserve,
    #[serde(rename = "agent.authorize")]
    AgentAuthorize,
    #[serde(rename = "agent.tool_call")]
    AgentToolCall,
    #[serde(rename = "execution.evaluate")]
    ExecutionEvaluate,
    #[serde(rename = "execution.observe")]
    ExecutionObserve,
    #[serde(rename = "execution.coverage")]
    ExecutionCoverage,
    #[serde(rename = "credential.broker_ref")]
    CredentialBrokerRef,
}

impl PluginCapability {
    pub const ALL: [Self; 18] = [
        Self::ContextRead,
        Self::TerminalOutputMeta,
        Self::ShellTelemetry,
        Self::TerminalReadBuffer,
        Self::TerminalWrite,
        Self::PolicyHook,
        Self::PolicyObserve,
        Self::UiNotify,
        Self::CommandsRegister,
        Self::AgentRegister,
        Self::AgentSession,
        Self::AgentObserve,
        Self::AgentAuthorize,
        Self::AgentToolCall,
        Self::ExecutionEvaluate,
        Self::ExecutionObserve,
        Self::ExecutionCoverage,
        Self::CredentialBrokerRef,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ContextRead => "context.read",
            Self::TerminalOutputMeta => "terminal.output_meta",
            Self::ShellTelemetry => "shell.telemetry",
            Self::TerminalReadBuffer => "terminal.read_buffer",
            Self::TerminalWrite => "terminal.write",
            Self::PolicyHook => "policy.evaluate",
            Self::PolicyObserve => "policy.observe",
            Self::UiNotify => "ui.notify",
            Self::CommandsRegister => "commands.register",
            Self::AgentRegister => "agent.register",
            Self::AgentSession => "agent.session",
            Self::AgentObserve => "agent.observe",
            Self::AgentAuthorize => "agent.authorize",
            Self::AgentToolCall => "agent.tool_call",
            Self::ExecutionEvaluate => "execution.evaluate",
            Self::ExecutionObserve => "execution.observe",
            Self::ExecutionCoverage => "execution.coverage",
            Self::CredentialBrokerRef => "credential.broker_ref",
        }
    }

    pub fn from_str_name(raw: &str) -> Option<Self> {
        match raw.trim() {
            "context.read" => Some(Self::ContextRead),
            "terminal.output_meta" => Some(Self::TerminalOutputMeta),
            "shell.telemetry" => Some(Self::ShellTelemetry),
            "terminal.read_buffer" => Some(Self::TerminalReadBuffer),
            "terminal.write" => Some(Self::TerminalWrite),
            "policy.evaluate" => Some(Self::PolicyHook),
            "policy.observe" => Some(Self::PolicyObserve),
            "ui.notify" => Some(Self::UiNotify),
            "commands.register" => Some(Self::CommandsRegister),
            "agent.register" => Some(Self::AgentRegister),
            "agent.session" => Some(Self::AgentSession),
            "agent.observe" => Some(Self::AgentObserve),
            "agent.authorize" => Some(Self::AgentAuthorize),
            "agent.tool_call" => Some(Self::AgentToolCall),
            "execution.evaluate" => Some(Self::ExecutionEvaluate),
            "execution.observe" => Some(Self::ExecutionObserve),
            "execution.coverage" => Some(Self::ExecutionCoverage),
            "credential.broker_ref" => Some(Self::CredentialBrokerRef),
            _ => None,
        }
    }

    /// Risk classification surfaced in host consent dialogs and Settings → Plugins.
    pub const fn risk_tier(self) -> CapabilityRiskTier {
        match self {
            Self::ContextRead
            | Self::PolicyObserve
            | Self::UiNotify
            | Self::CommandsRegister
            | Self::AgentObserve
            | Self::ExecutionObserve
            | Self::ExecutionCoverage => CapabilityRiskTier::Low,
            Self::TerminalOutputMeta
            | Self::ShellTelemetry
            | Self::PolicyHook
            | Self::AgentRegister
            | Self::AgentSession
            | Self::ExecutionEvaluate => CapabilityRiskTier::Medium,
            Self::TerminalReadBuffer
            | Self::AgentAuthorize
            | Self::AgentToolCall
            | Self::CredentialBrokerRef => CapabilityRiskTier::High,
            Self::TerminalWrite => CapabilityRiskTier::Critical,
        }
    }
}

impl fmt::Display for PluginCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Risk tier assigned to each plugin capability for explicit user consent UX.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityRiskTier {
    Low,
    Medium,
    High,
    Critical,
}

impl CapabilityRiskTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Coarse lifecycle state kind for UI badges and filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginStateKind {
    Disabled,
    Available,
    Active,
    PendingConsent,
    PendingReconsent,
    Error,
    Incompatible,
}

/// Detailed lifecycle & consent state of a discovered plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PluginState {
    Disabled,
    Available,
    Active,
    PendingConsent,
    PendingReconsent { reasons: Vec<String> },
    Error { message: String, crash_loop: bool },
    Incompatible { reason: String },
}

impl PluginState {
    pub const fn kind(&self) -> PluginStateKind {
        match self {
            Self::Disabled => PluginStateKind::Disabled,
            Self::Available => PluginStateKind::Available,
            Self::Active => PluginStateKind::Active,
            Self::PendingConsent => PluginStateKind::PendingConsent,
            Self::PendingReconsent { .. } => PluginStateKind::PendingReconsent,
            Self::Error { .. } => PluginStateKind::Error,
            Self::Incompatible { .. } => PluginStateKind::Incompatible,
        }
    }

    pub const fn is_active(&self) -> bool {
        matches!(self, Self::Active)
    }

    pub const fn is_crash_loop(&self) -> bool {
        matches!(
            self,
            Self::Error {
                crash_loop: true,
                ..
            }
        )
    }
}

/// Persisted consent snapshot bound to a specific plugin binary and capability set.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ConsentRecord {
    pub capability_fingerprint: String,
    pub granted_capabilities: Vec<String>,
    pub granted_events: Vec<String>,
    pub granted_policies: Vec<PolicyHookKind>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub granted_execution_hooks: Vec<ExecutionHookKind>,
    pub entrypoint_sha256: String,
    pub entrypoint_path: Option<String>,
}

impl ConsentRecord {
    /// Returns all effective `ExecutionHookKind`s granted by this consent record,
    /// bridging legacy `granted_policies` when `granted_execution_hooks` is empty.
    pub fn effective_execution_hooks(&self) -> Vec<ExecutionHookKind> {
        let mut set = BTreeSet::new();
        for &legacy in &self.granted_policies {
            set.insert(ExecutionHookKind::from(legacy));
        }
        for &hook in &self.granted_execution_hooks {
            set.insert(hook);
        }
        set.into_iter().collect()
    }
}

/// Result of verifying a plugin's current manifest + binary against persisted consent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsentEvaluation {
    Valid,
    MissingConsent,
    ReconsentRequired { reasons: Vec<String> },
}

/// Maximum executable file size hashed in-memory check (256 MiB safety bound).
const MAX_HASH_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// Computes the lowercase hex SHA-256 digest of a regular file on disk.
pub fn hash_file_sha256(path: &Path) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("stat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() > MAX_HASH_FILE_BYTES {
        return Err(format!(
            "{} exceeds maximum executable size ({} bytes)",
            path.display(),
            meta.len()
        ));
    }
    let file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut reader = BufReader::new(file);
    let mut buf = Vec::with_capacity(meta.len() as usize);
    reader
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(sha256_hex(&buf))
}

fn push_len_prefixed_str(buf: &mut Vec<u8>, s: &str) {
    buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn push_len_prefixed_list(buf: &mut Vec<u8>, items: &[String]) {
    buf.extend_from_slice(&(items.len() as u64).to_le_bytes());
    for item in items {
        push_len_prefixed_str(buf, item);
    }
}

/// Computes the canonical SHA-256 capability fingerprint binding:
/// - canonical resolved entrypoint path
/// - entrypoint binary SHA-256 hex digest
/// - static manifest `args`
/// - sorted granted capabilities
/// - sorted subscribed events
/// - sorted registered policy hooks
pub fn compute_capability_fingerprint(
    canonical_entrypoint: &Path,
    entrypoint_sha256: &str,
    args: &[String],
    capabilities: &[PluginCapability],
    events: &[String],
    policies: &[PolicyHookKind],
) -> String {
    let mut sorted_caps: Vec<String> = capabilities
        .iter()
        .map(|c| c.as_str().to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    sorted_caps.sort();

    let sorted_events: Vec<String> = events
        .iter()
        .map(|e| e.trim().to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let sorted_policies: Vec<String> = policies
        .iter()
        .map(|p| p.as_str().to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut buf = Vec::with_capacity(256);
    push_len_prefixed_str(&mut buf, "edda-cap-fp-v1");
    push_len_prefixed_str(&mut buf, &canonical_entrypoint.to_string_lossy());
    push_len_prefixed_str(&mut buf, entrypoint_sha256);
    push_len_prefixed_list(&mut buf, args);
    push_len_prefixed_list(&mut buf, &sorted_caps);
    push_len_prefixed_list(&mut buf, &sorted_events);
    push_len_prefixed_list(&mut buf, &sorted_policies);

    sha256_hex(&buf)
}

/// Optional v1.1 host/kind binding included in [`compute_execution_capability_fingerprint`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExecutionFingerprintBinding<'a> {
    pub plugin_kind_tag: Option<&'a str>,
    pub host_app_id: Option<&'a str>,
}

/// Computes the canonical SHA-256 capability fingerprint for v1.1 manifests supporting
/// all 19 `ExecutionHookKind`s and an optional host application binding.
///
/// When `binding` has no `host_app_id` / non-default kind and all hooks map to the 7 legacy
/// `PolicyHookKind`s, delegates to [`compute_capability_fingerprint`] so v1.0 consent records remain stable.
pub fn compute_execution_capability_fingerprint(
    canonical_entrypoint: &Path,
    entrypoint_sha256: &str,
    args: &[String],
    capabilities: &[PluginCapability],
    events: &[String],
    execution_hooks: &[ExecutionHookKind],
    binding: ExecutionFingerprintBinding<'_>,
) -> String {
    let all_legacy = execution_hooks
        .iter()
        .all(|h| h.to_legacy_policy_hook().is_some());
    let default_kind = binding
        .plugin_kind_tag
        .is_none_or(|k| k == "utility_plugin");
    if all_legacy && default_kind && binding.host_app_id.is_none() {
        let legacy: Vec<PolicyHookKind> = execution_hooks
            .iter()
            .filter_map(|h| h.to_legacy_policy_hook())
            .collect();
        return compute_capability_fingerprint(
            canonical_entrypoint,
            entrypoint_sha256,
            args,
            capabilities,
            events,
            &legacy,
        );
    }

    let sorted_caps: Vec<String> = capabilities
        .iter()
        .map(|c| c.as_str().to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_events: Vec<String> = events
        .iter()
        .map(|e| e.trim().to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let sorted_hooks: Vec<String> = execution_hooks
        .iter()
        .map(|h| h.as_str().to_owned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut buf = Vec::with_capacity(320);
    push_len_prefixed_str(&mut buf, "edda-cap-fp-v2");
    push_len_prefixed_str(&mut buf, binding.host_app_id.unwrap_or(""));
    push_len_prefixed_str(
        &mut buf,
        binding.plugin_kind_tag.unwrap_or("utility_plugin"),
    );
    push_len_prefixed_str(&mut buf, &canonical_entrypoint.to_string_lossy());
    push_len_prefixed_str(&mut buf, entrypoint_sha256);
    push_len_prefixed_list(&mut buf, args);
    push_len_prefixed_list(&mut buf, &sorted_caps);
    push_len_prefixed_list(&mut buf, &sorted_events);
    push_len_prefixed_list(&mut buf, &sorted_hooks);

    sha256_hex(&buf)
}

/// Evaluates whether a persisted `ConsentRecord` still matches the current manifest and binary.
pub fn evaluate_consent(
    record: Option<&ConsentRecord>,
    canonical_entrypoint: &Path,
    entrypoint_sha256: &str,
    current_fingerprint: &str,
    requested_caps: &[PluginCapability],
    requested_events: &[String],
    requested_policies: &[PolicyHookKind],
) -> ConsentEvaluation {
    let hooks: Vec<ExecutionHookKind> = requested_policies
        .iter()
        .copied()
        .map(ExecutionHookKind::from)
        .collect();
    evaluate_execution_consent(
        record,
        canonical_entrypoint,
        entrypoint_sha256,
        current_fingerprint,
        requested_caps,
        requested_events,
        &hooks,
    )
}

/// Evaluates whether a persisted `ConsentRecord` matches all requested capabilities, events,
/// and all 19 `ExecutionHookKind`s.
pub fn evaluate_execution_consent(
    record: Option<&ConsentRecord>,
    canonical_entrypoint: &Path,
    entrypoint_sha256: &str,
    current_fingerprint: &str,
    requested_caps: &[PluginCapability],
    requested_events: &[String],
    requested_hooks: &[ExecutionHookKind],
) -> ConsentEvaluation {
    let Some(rec) = record else {
        return ConsentEvaluation::MissingConsent;
    };

    let mut reasons = Vec::new();

    if rec.entrypoint_sha256 != entrypoint_sha256 {
        reasons.push("entrypoint binary SHA-256 changed".to_owned());
    }

    let current_path = canonical_entrypoint.to_string_lossy();
    if let Some(prev_path) = &rec.entrypoint_path
        && prev_path != current_path.as_ref()
    {
        reasons.push("resolved entrypoint path changed".to_owned());
    }

    let granted_cap_set: BTreeSet<&str> = rec
        .granted_capabilities
        .iter()
        .map(String::as_str)
        .collect();
    for cap in requested_caps {
        if !granted_cap_set.contains(cap.as_str()) {
            reasons.push(format!("new capability requested: {}", cap.as_str()));
        }
    }

    let granted_event_set: BTreeSet<&str> = rec.granted_events.iter().map(String::as_str).collect();
    for ev in requested_events {
        if !granted_event_set.contains(ev.as_str()) {
            reasons.push(format!("new event subscription requested: {ev}"));
        }
    }

    let granted_hook_set: BTreeSet<ExecutionHookKind> =
        rec.effective_execution_hooks().into_iter().collect();
    for hook in requested_hooks {
        if !granted_hook_set.contains(hook) {
            reasons.push(format!("new policy hook requested: {}", hook.as_str()));
        }
    }

    if rec.capability_fingerprint != current_fingerprint && reasons.is_empty() {
        reasons.push("capability fingerprint mismatch (args or manifest changed)".to_owned());
    } else if rec.capability_fingerprint != current_fingerprint {
        reasons.push("capability fingerprint mismatch".to_owned());
    }

    if reasons.is_empty() {
        ConsentEvaluation::Valid
    } else {
        ConsentEvaluation::ReconsentRequired { reasons }
    }
}

/// Error returned when a plugin invokes a host RPC method without the required capability.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityDeniedError {
    pub method: String,
    pub required_capability: PluginCapability,
}

impl fmt::Display for CapabilityDeniedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "capability '{}' required for host method '{}'",
            self.required_capability.as_str(),
            self.method
        )
    }
}

/// Maps a host-exposed JSON-RPC method name to the required capability.
pub fn required_capability_for_method(method: &str) -> Option<PluginCapability> {
    match method.trim() {
        "context.get_active"
        | "context.get_snapshot"
        | "context/get_snapshot"
        | "context/get_host_snapshot" => Some(PluginCapability::ContextRead),
        "terminal.read_buffer" => Some(PluginCapability::TerminalReadBuffer),
        "terminal.send" | "terminal.propose_send" => Some(PluginCapability::TerminalWrite),
        "ui.notify" => Some(PluginCapability::UiNotify),
        "agent/register" | "agent.register" => Some(PluginCapability::AgentRegister),
        "agent/session" | "agent.session" => Some(PluginCapability::AgentSession),
        "agent/turn" | "agent/observe" | "agent.observe" => Some(PluginCapability::AgentObserve),
        "agent/authorize" | "agent.authorize" => Some(PluginCapability::AgentAuthorize),
        "agent/tool_call" | "agent.tool_call" => Some(PluginCapability::AgentToolCall),
        "execution/evaluate" | "execution.evaluate" => Some(PluginCapability::ExecutionEvaluate),
        "execution/observe" | "execution.observe" => Some(PluginCapability::ExecutionObserve),
        "execution/coverage" | "execution.coverage" => Some(PluginCapability::ExecutionCoverage),
        "credential/broker_ref" | "credential.broker_ref" => {
            Some(PluginCapability::CredentialBrokerRef)
        }
        _ => None,
    }
}

/// Default-deny capability guard for every host-exposed RPC method.
pub fn authorize_host_method(
    granted: &[PluginCapability],
    method: &str,
) -> Result<Option<PluginCapability>, CapabilityDeniedError> {
    let Some(required) = required_capability_for_method(method) else {
        return Ok(None);
    };
    if granted.contains(&required) {
        Ok(Some(required))
    } else {
        Err(CapabilityDeniedError {
            method: method.to_owned(),
            required_capability: required,
        })
    }
}

/// Output of non-bypassable Secret Shield redaction for `terminal.read_buffer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedBuffer {
    pub text: String,
    pub redaction_count: usize,
}

/// Non-bypassable host-side Secret Shield wrapper for `terminal.read_buffer`.
pub fn redact_terminal_buffer_for_plugin(raw_text: &str) -> RedactedBuffer {
    let (text, redaction_count) = redact_secrets(raw_text);
    RedactedBuffer {
        text,
        redaction_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_parsing_rejects_unknown_and_assigns_risk_tiers() {
        for cap in PluginCapability::ALL {
            assert_eq!(PluginCapability::from_str_name(cap.as_str()), Some(cap));
        }
        assert_eq!(PluginCapability::ALL.len(), 18);
        assert_eq!(PluginCapability::from_str_name("aws.admin"), None);
        assert_eq!(PluginCapability::from_str_name(""), None);
        assert_eq!(
            PluginCapability::ContextRead.risk_tier(),
            CapabilityRiskTier::Low
        );
        assert_eq!(
            PluginCapability::TerminalOutputMeta.risk_tier(),
            CapabilityRiskTier::Medium
        );
        assert_eq!(
            PluginCapability::TerminalReadBuffer.risk_tier(),
            CapabilityRiskTier::High
        );
        assert_eq!(
            PluginCapability::TerminalWrite.risk_tier(),
            CapabilityRiskTier::Critical
        );

        // R3 capabilities & risk tiers
        assert_eq!(
            PluginCapability::AgentRegister.risk_tier(),
            CapabilityRiskTier::Medium
        );
        assert_eq!(
            PluginCapability::AgentSession.risk_tier(),
            CapabilityRiskTier::Medium
        );
        assert_eq!(
            PluginCapability::AgentObserve.risk_tier(),
            CapabilityRiskTier::Low
        );
        assert_eq!(
            PluginCapability::AgentAuthorize.risk_tier(),
            CapabilityRiskTier::High
        );
        assert_eq!(
            PluginCapability::AgentToolCall.risk_tier(),
            CapabilityRiskTier::High
        );
        assert_eq!(
            PluginCapability::ExecutionEvaluate.risk_tier(),
            CapabilityRiskTier::Medium
        );
        assert_eq!(
            PluginCapability::ExecutionObserve.risk_tier(),
            CapabilityRiskTier::Low
        );
        assert_eq!(
            PluginCapability::ExecutionCoverage.risk_tier(),
            CapabilityRiskTier::Low
        );
        assert_eq!(
            PluginCapability::CredentialBrokerRef.risk_tier(),
            CapabilityRiskTier::High
        );
    }

    #[test]
    fn r3_methods_require_matching_capabilities_default_deny() {
        let granted = [
            PluginCapability::AgentRegister,
            PluginCapability::ExecutionCoverage,
        ];
        assert!(authorize_host_method(&granted, "agent/register").is_ok());
        assert!(authorize_host_method(&granted, "execution/coverage").is_ok());
        assert!(authorize_host_method(&granted, "agent/authorize").is_err());
        assert!(authorize_host_method(&granted, "agent/tool_call").is_err());
        assert!(authorize_host_method(&granted, "agent/session").is_err());
        assert!(authorize_host_method(&granted, "agent/observe").is_err());
        assert!(authorize_host_method(&granted, "execution/evaluate").is_err());
        assert!(authorize_host_method(&granted, "credential/broker_ref").is_err());
    }

    #[test]
    fn fingerprint_detects_binary_args_and_capability_changes() {
        let ep = Path::new("/tmp/plugins/demo/bin/demo");
        let fp1 = compute_capability_fingerprint(
            ep,
            "sha_a",
            &["--safe".to_owned()],
            &[PluginCapability::ContextRead],
            &["tab.focused".to_owned()],
            &[PolicyHookKind::BeforePaste],
        );
        let fp_reordered = compute_capability_fingerprint(
            ep,
            "sha_a",
            &["--safe".to_owned()],
            &[PluginCapability::ContextRead],
            &["tab.focused".to_owned()],
            &[PolicyHookKind::BeforePaste],
        );
        assert_eq!(fp1, fp_reordered);

        // Changing binary digest, args, capabilities, events, or policies invalidates fingerprint.
        assert_ne!(
            fp1,
            compute_capability_fingerprint(
                ep,
                "sha_b",
                &["--safe".to_owned()],
                &[PluginCapability::ContextRead],
                &["tab.focused".to_owned()],
                &[PolicyHookKind::BeforePaste],
            )
        );
        assert_ne!(
            fp1,
            compute_capability_fingerprint(
                ep,
                "sha_a",
                &["--unsafe".to_owned()],
                &[PluginCapability::ContextRead],
                &["tab.focused".to_owned()],
                &[PolicyHookKind::BeforePaste],
            )
        );
        assert_ne!(
            fp1,
            compute_capability_fingerprint(
                ep,
                "sha_a",
                &["--safe".to_owned()],
                &[
                    PluginCapability::ContextRead,
                    PluginCapability::TerminalWrite
                ],
                &["tab.focused".to_owned()],
                &[PolicyHookKind::BeforePaste],
            )
        );
    }

    #[test]
    fn consent_evaluation_blocks_escalation_and_binary_swap() {
        let ep = Path::new("/plugins/demo/bin/demo");
        let fp = compute_capability_fingerprint(
            ep,
            "deadbeef",
            &[],
            &[PluginCapability::ContextRead],
            &["tab.focused".to_owned()],
            &[],
        );
        let record = ConsentRecord {
            capability_fingerprint: fp.clone(),
            granted_capabilities: vec!["context.read".to_owned()],
            granted_events: vec!["tab.focused".to_owned()],
            granted_policies: vec![],
            granted_execution_hooks: vec![],
            entrypoint_sha256: "deadbeef".to_owned(),
            entrypoint_path: Some(ep.to_string_lossy().into_owned()),
        };

        assert_eq!(
            evaluate_consent(
                Some(&record),
                ep,
                "deadbeef",
                &fp,
                &[PluginCapability::ContextRead],
                &["tab.focused".to_owned()],
                &[],
            ),
            ConsentEvaluation::Valid
        );

        // New requested capability triggers ReconsentRequired.
        let escalated_fp = compute_capability_fingerprint(
            ep,
            "deadbeef",
            &[],
            &[
                PluginCapability::ContextRead,
                PluginCapability::TerminalWrite,
            ],
            &["tab.focused".to_owned()],
            &[],
        );
        match evaluate_consent(
            Some(&record),
            ep,
            "deadbeef",
            &escalated_fp,
            &[
                PluginCapability::ContextRead,
                PluginCapability::TerminalWrite,
            ],
            &["tab.focused".to_owned()],
            &[],
        ) {
            ConsentEvaluation::ReconsentRequired { reasons } => {
                assert!(reasons.iter().any(|r| r.contains("terminal.write")));
            }
            other => panic!("expected ReconsentRequired, got {other:?}"),
        }

        // Binary swap with identical capabilities triggers ReconsentRequired.
        let swapped_fp = compute_capability_fingerprint(
            ep,
            "cafebabe",
            &[],
            &[PluginCapability::ContextRead],
            &["tab.focused".to_owned()],
            &[],
        );
        match evaluate_consent(
            Some(&record),
            ep,
            "cafebabe",
            &swapped_fp,
            &[PluginCapability::ContextRead],
            &["tab.focused".to_owned()],
            &[],
        ) {
            ConsentEvaluation::ReconsentRequired { reasons } => {
                assert!(reasons.iter().any(|r| r.contains("SHA-256")));
            }
            other => panic!("expected ReconsentRequired, got {other:?}"),
        }
    }

    #[test]
    fn default_deny_and_secret_shield_redaction() {
        let granted = [PluginCapability::ContextRead];
        assert!(authorize_host_method(&granted, "context.get_active").is_ok());
        assert!(authorize_host_method(&granted, "terminal.read_buffer").is_err());
        assert!(authorize_host_method(&granted, "terminal.send").is_err());
        assert!(authorize_host_method(&granted, "ui.notify").is_err());

        let redacted = redact_terminal_buffer_for_plugin(
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\nok\n",
        );
        assert_eq!(redacted.redaction_count, 1);
        assert!(!redacted.text.contains("wJalrXUtnFEMI"));
        assert!(redacted.text.contains("AWS_SECRET_ACCESS_KEY=[REDACTED]"));
    }
}
