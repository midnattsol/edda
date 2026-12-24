//! Granular capability model (v1.0 + R3 execution/adapter capabilities),
//! risk classification, lifecycle/consent states, canonical SHA-256 capability
//! fingerprinting, default-deny method checks, and non-bypassable Secret Shield redaction.

mod consent;

pub use consent::*;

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
mod tests;
