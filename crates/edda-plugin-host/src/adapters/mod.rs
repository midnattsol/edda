//! Host-agnostic Agent Adapter Framework (`Adapter`, `PolicyPlugin`, `UtilityPlugin`,
//! `SupervisedExecutionBackend`), authenticated local UDS / Windows Named Pipe bridge,
//! atomic config install/uninstall, and `AdapterRegistry`.

pub mod bridge;
pub use edda_adapter_install::formats as install;
pub mod registry;

/// Read-only view of an authenticated turn. Retaining a view never extends a grant.
pub trait TurnObserver: Send + Sync {
    fn adapter(&self) -> Option<&str>;
    fn observation(&self) -> Option<(bridge::AgentTurnState, u64)>;
    fn elapsed_secs(&self) -> u64;
    fn current(&self) -> Option<bridge::AgentTurnState> {
        self.observation().map(|(state, _)| state)
    }
}

use std::fmt;

use edda_security_core::execution::ExecutionHookKind;

use crate::capabilities::PluginCapability;
use crate::manifest::PluginKind;

pub use bridge::{
    ADAPTER_BRIDGE_TIMEOUT, AdapterBridge, AdapterBridgeClient, AdapterBridgeError,
    AdapterBridgeHandler, AgentCancelParams, AgentCancelResult, AgentCompleteParams,
    AgentCompleteResult, BridgeAuditEvent, BridgeConfirmResolution, BridgeEndpoint,
    BridgeHostBackend, BridgePeerIdentity, BridgeRequestFrame, DEFAULT_SCOPED_TOKEN_TTL,
    EDDA_ADAPTER_TOKEN_ENV, HostAdapterBridgeHandler, IssuedAdapterToken, MAX_BRIDGE_INFLIGHT,
    METHOD_AGENT_CANCEL, METHOD_AGENT_COMPLETE, PendingAdapterToken, ScopedAdapterTokenRegistry,
    ScopedTokenGrant, ScopedTokenSpec, classify_tool_call_hooks, constant_time_eq,
    generate_adapter_token,
};
pub use install::{
    AtomicInstallResult, EDDA_MANAGED_MARKER_KEY, FileError, InstallConsent, InstallError,
    atomic_replace_with_backup, install_json_hook_entry, install_toml_section,
    uninstall_json_hook_entry, uninstall_toml_section, validate_path_within_base,
    validate_target_not_symlink,
};
pub use registry::{
    AdapterRecord, AdapterRegistry, AdapterRegistryConfig, AdapterRegistryError,
    AdapterSessionRecord, AdapterState, RequestPermit,
};

/// Error returned when a plugin's declared capabilities/hooks violate its `PluginKind` role boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleSeparationError {
    pub kind: PluginKind,
    pub reason: String,
}

impl fmt::Display for RoleSeparationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "role separation violation for {}: {}",
            self.kind, self.reason
        )
    }
}

impl std::error::Error for RoleSeparationError {}

/// Enforces strict role separation between `Adapter`, `PolicyPlugin`, `UtilityPlugin`,
/// and `SupervisedExecutionBackend`.
pub fn validate_plugin_role(
    kind: PluginKind,
    capabilities: &[PluginCapability],
    execution_hooks: &[ExecutionHookKind],
) -> Result<(), RoleSeparationError> {
    let has = |cap: PluginCapability| capabilities.contains(&cap);
    match kind {
        PluginKind::Adapter => {
            if has(PluginCapability::PolicyHook) || has(PluginCapability::CredentialBrokerRef) {
                return Err(RoleSeparationError {
                    kind,
                    reason: "adapters cannot act as policy evaluators or credential brokers"
                        .to_owned(),
                });
            }
            if !execution_hooks.is_empty() {
                return Err(RoleSeparationError {
                    kind,
                    reason: "adapters cannot register policy evaluation hooks directly".to_owned(),
                });
            }
        }
        PluginKind::PolicyPlugin => {
            if has(PluginCapability::AgentRegister)
                || has(PluginCapability::AgentSession)
                || has(PluginCapability::AgentToolCall)
                || has(PluginCapability::TerminalWrite)
                || has(PluginCapability::CredentialBrokerRef)
            {
                return Err(RoleSeparationError {
                    kind,
                    reason:
                        "policy plugins cannot register adapters, drive tool calls, write terminals, or hold credential broker refs"
                            .to_owned(),
                });
            }
        }
        PluginKind::UtilityPlugin => {
            if has(PluginCapability::AgentRegister)
                || has(PluginCapability::AgentAuthorize)
                || has(PluginCapability::AgentToolCall)
                || has(PluginCapability::CredentialBrokerRef)
            {
                return Err(RoleSeparationError {
                    kind,
                    reason:
                        "utility plugins cannot register adapters, authorize tools, or hold credential broker refs"
                            .to_owned(),
                });
            }
        }
        PluginKind::SupervisedExecutionBackend => {
            // Supervised execution backends mediate processes/tools inside an isolated runtime/sandbox.
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn role_separation_blocks_cross_role_privilege_mixing() {
        assert!(
            validate_plugin_role(
                PluginKind::Adapter,
                &[
                    PluginCapability::AgentRegister,
                    PluginCapability::AgentToolCall
                ],
                &[],
            )
            .is_ok()
        );
        assert!(
            validate_plugin_role(
                PluginKind::Adapter,
                &[PluginCapability::PolicyHook],
                &[ExecutionHookKind::BeforeToolCall],
            )
            .is_err()
        );
        assert!(
            validate_plugin_role(
                PluginKind::PolicyPlugin,
                &[
                    PluginCapability::PolicyHook,
                    PluginCapability::ExecutionEvaluate
                ],
                &[ExecutionHookKind::BeforeToolCall],
            )
            .is_ok()
        );
        assert!(
            validate_plugin_role(
                PluginKind::PolicyPlugin,
                &[
                    PluginCapability::PolicyHook,
                    PluginCapability::CredentialBrokerRef
                ],
                &[],
            )
            .is_err()
        );
        assert!(
            validate_plugin_role(
                PluginKind::UtilityPlugin,
                &[PluginCapability::AgentRegister],
                &[],
            )
            .is_err()
        );
        assert!(
            validate_plugin_role(
                PluginKind::SupervisedExecutionBackend,
                &[
                    PluginCapability::AgentRegister,
                    PluginCapability::ExecutionCoverage,
                    PluginCapability::CredentialBrokerRef,
                ],
                &[ExecutionHookKind::BeforeProcessSpawn],
            )
            .is_ok()
        );
    }
}
