use super::*;

/// Parameters for `agent/cancel` (adapter cancels a pending or in-flight operation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCancelParams {
    pub adapter_id: String,
    pub session_id: ExecutionSessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Response returned by `agent/cancel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCancelResult {
    pub cancelled: bool,
    pub session_id: ExecutionSessionId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_id: Option<String>,
}

/// Parameters for `agent/complete` (adapter notifies completion of an operation or session).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCompleteParams {
    pub adapter_id: String,
    pub session_id: ExecutionSessionId,
    #[serde(default = "default_complete_outcome")]
    pub outcome_code: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub close_session: bool,
    #[serde(default)]
    pub revoke_token: bool,
}

pub(super) fn default_complete_outcome() -> String {
    "completed".to_owned()
}

/// Response returned by `agent/complete`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCompleteResult {
    pub completed: bool,
    pub session_closed: bool,
    pub token_revoked: bool,
}

/// Parameters for `agent/confirm_status` (non-blocking poll of a pending human confirmation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentConfirmStatusParams {
    pub adapter_id: String,
    pub session_id: ExecutionSessionId,
    pub pending_id: String,
}

/// Response returned by `agent/confirm_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentConfirmStatusResult {
    pub pending_id: String,
    pub status: String,
    pub decision: ExecutionDecision,
    pub authorized: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_id: Option<AuthorizationId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

/// Resolution returned by [`BridgeHostBackend::handle_confirm`] when a request evaluates to
/// `ExecutionDecision::Confirm`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeConfirmResolution {
    /// Non-interactive or unconfirmable host: fail closed (`authorized/allowed = false`,
    /// `code = "confirmation_required"`).
    FailClosed { reason: Option<String> },
    /// Interactive host queued a bounded pending confirmation (`PendingOperation::AdapterToolCall`)
    /// returning `pending_id` and `code = "confirmation_required"`.
    Pending {
        pending_id: String,
        reason: Option<String>,
    },
    /// Interactive host obtained and consumed a real host-issued `HumanAuthorizationToken`.
    Approved {
        authorization_id: Option<AuthorizationId>,
        reason: Option<String>,
    },
    /// Interactive host rejected or expired the confirmation.
    Denied {
        reason: String,
        code: Option<String>,
    },
}

/// State of an agent turn, independent of tool authorization and command exit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentTurnState {
    Ready,
    Working,
    Waiting,
    Blocked,
    Completed,
    Closed,
}

/// Audit event emitted by [`HostAdapterBridgeHandler`] to host audit sinks.
#[derive(Debug, Clone)]
pub enum BridgeAuditEvent<'a> {
    AdapterRegistered {
        adapter_id: &'a str,
        kind: PluginKind,
        coverage: ExecutionCoverage,
        decision: ExecutionDecision,
        reason: Option<&'a str>,
    },
    SessionLifecycle {
        adapter_id: &'a str,
        session_id: &'a ExecutionSessionId,
        action: AgentSessionAction,
        coverage: ExecutionCoverage,
    },
    ExecutionEvaluated {
        request: &'a ExecutionRequest,
        decision: ExecutionDecision,
        coverage: ExecutionCoverage,
        reason: Option<&'a str>,
        outcome_code: Option<&'a str>,
        pending_id: Option<&'a str>,
    },
    OperationCancelled {
        adapter_id: &'a str,
        session_id: &'a ExecutionSessionId,
        pending_id: Option<&'a str>,
        reason: Option<&'a str>,
    },
    ObservationRecorded {
        adapter_id: &'a str,
        session_id: &'a ExecutionSessionId,
        hook: ExecutionHookKind,
        action: ExecutionAction,
        summary: &'a str,
        outcome_code: &'a str,
        coverage: ExecutionCoverage,
    },
    AuthRejected {
        peer_uid: Option<u32>,
        peer_pid: Option<u32>,
        adapter_id: Option<&'a str>,
        session_id: Option<&'a ExecutionSessionId>,
        method: &'a str,
        reason: &'a str,
    },
}

/// Host-agnostic backend interface powering [`HostAdapterBridgeHandler`] across Edda and
/// standalone hosts (`edda-headless-host` / Cynamon).
pub trait BridgeHostBackend: Send + Sync + 'static {
    /// Advisory turn state. Routing always follows the verified grant.
    fn report_turn(&self, _grant: &ScopedTokenGrant, _state: AgentTurnState) -> bool {
        false
    }

    fn host_app_config(&self) -> &HostAppConfig;
    fn coordinator(&self) -> Arc<ExecutionCoordinator>;
    fn adapter_registry(&self) -> &AdapterRegistry;
    fn event_bus(&self) -> &PluginEventBus;
    fn host_snapshot(&self) -> HostContextSnapshot;
    fn plugin_evaluator(&self) -> Option<&dyn ExecutionPluginEvaluator>;

    fn collect_policies_and_rules(
        &self,
        _req: &ExecutionRequest,
    ) -> (Vec<ExecutionPolicy>, Vec<ScopedPolicyRule>) {
        (Vec::new(), Vec::new())
    }

    fn is_adapter_consented(&self, _adapter_id: &str) -> bool {
        true
    }

    fn handle_confirm(
        &self,
        _req: &ExecutionRequest,
        _verdict: &ExecutionEvaluationVerdict,
    ) -> BridgeConfirmResolution {
        BridgeConfirmResolution::FailClosed { reason: None }
    }

    fn check_confirm_status(
        &self,
        _adapter_id: &str,
        _session_id: &ExecutionSessionId,
        pending_id: &str,
    ) -> BridgeConfirmResolution {
        BridgeConfirmResolution::Pending {
            pending_id: pending_id.to_owned(),
            reason: Some("confirmation pending".to_owned()),
        }
    }

    fn on_cancel_operation(
        &self,
        _adapter_id: &str,
        _session_id: &ExecutionSessionId,
        _pending_id: Option<&str>,
        _reason: Option<&str>,
    ) {
    }

    fn on_bridge_audit(&self, _event: BridgeAuditEvent<'_>) {}
}

impl BridgeHostBackend for &'static PluginHost {
    fn host_app_config(&self) -> &HostAppConfig {
        self.app_config()
    }

    fn coordinator(&self) -> Arc<ExecutionCoordinator> {
        self.execution_coordinator()
    }

    fn adapter_registry(&self) -> &AdapterRegistry {
        self.adapters()
    }

    fn event_bus(&self) -> &PluginEventBus {
        PluginHost::event_bus(self)
    }

    fn host_snapshot(&self) -> HostContextSnapshot {
        PluginHost::host_snapshot(self)
    }

    fn plugin_evaluator(&self) -> Option<&dyn ExecutionPluginEvaluator> {
        Some(*self as &dyn ExecutionPluginEvaluator)
    }
}

impl BridgeHostBackend for Arc<PluginHost> {
    fn host_app_config(&self) -> &HostAppConfig {
        self.app_config()
    }

    fn coordinator(&self) -> Arc<ExecutionCoordinator> {
        self.execution_coordinator()
    }

    fn adapter_registry(&self) -> &AdapterRegistry {
        self.adapters()
    }

    fn event_bus(&self) -> &PluginEventBus {
        PluginHost::event_bus(self.as_ref())
    }

    fn host_snapshot(&self) -> HostContextSnapshot {
        PluginHost::host_snapshot(self)
    }

    fn plugin_evaluator(&self) -> Option<&dyn ExecutionPluginEvaluator> {
        Some(self.as_ref() as &dyn ExecutionPluginEvaluator)
    }
}

/// Maps an adapter tool name (e.g. `Bash`, `Read`, `Edit`, `Write`, `Delete`, `WebFetch`)
/// to its primary [`ExecutionHookKind`], [`ExecutionAction`], [`CoverageDomain`], and
/// [`ExecutionCapability`].
pub fn classify_tool_call_hooks(
    tool_name: &str,
    targets: &[ExecutionTarget],
    resources: &[ExecutionResource],
) -> (
    ExecutionHookKind,
    ExecutionAction,
    CoverageDomain,
    Option<ExecutionCapability>,
) {
    let lower = tool_name.trim().to_ascii_lowercase();
    match lower.as_str() {
        "bash" | "shell" | "shell_exec" | "run_shell_command" | "command" | "local_shell"
        | "exec" => (
            ExecutionHookKind::BeforeCommand,
            ExecutionAction::ShellCommand,
            CoverageDomain::CommandExec,
            Some(ExecutionCapability::InvokeTool),
        ),
        "read" | "read_file" | "glob" | "grep" | "grep_search" | "list_directory" | "view_file"
        | "ls" => (
            ExecutionHookKind::BeforeFileRead,
            ExecutionAction::FileRead,
            CoverageDomain::FileSystem,
            Some(ExecutionCapability::AccessFile),
        ),
        "write" | "write_file" | "edit" | "edit_file" | "multiedit" | "notebookedit"
        | "replace" | "apply_patch" | "filechange" => (
            ExecutionHookKind::BeforeFileWrite,
            ExecutionAction::FileWrite,
            CoverageDomain::FileSystem,
            Some(ExecutionCapability::AccessFile),
        ),
        "delete" | "delete_file" | "remove_file" | "rm" => (
            ExecutionHookKind::BeforeFileDelete,
            ExecutionAction::FileDelete,
            CoverageDomain::FileSystem,
            Some(ExecutionCapability::AccessFile),
        ),
        "webfetch" | "web_fetch" | "websearch" | "google_web_search" | "http_request" | "fetch"
        | "curl" | "network" => (
            ExecutionHookKind::BeforeNetworkRequest,
            ExecutionAction::NetworkRequest,
            CoverageDomain::Network,
            Some(ExecutionCapability::AccessNetwork),
        ),
        _ => {
            if targets
                .iter()
                .any(|t| matches!(t, ExecutionTarget::NetworkEndpoint { .. }))
                || resources
                    .iter()
                    .any(|r| r.kind == edda_security_core::execution::ResourceKind::NetworkEndpoint)
            {
                (
                    ExecutionHookKind::BeforeNetworkRequest,
                    ExecutionAction::NetworkRequest,
                    CoverageDomain::Network,
                    Some(ExecutionCapability::AccessNetwork),
                )
            } else {
                (
                    ExecutionHookKind::BeforeToolCall,
                    ExecutionAction::ToolCall,
                    CoverageDomain::ToolCall,
                    Some(ExecutionCapability::InvokeTool),
                )
            }
        }
    }
}
