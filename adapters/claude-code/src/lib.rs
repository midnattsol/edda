//! Claude Code official hook adapter (`PreToolUse`, `PermissionRequest`,
//! `PostToolUse`, `Stop`) + `edda-plugin-rpc/1` `"1.1"` plugin interface
//! + atomic consented `settings.json` installer/uninstaller.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use edda_plugin_sdk::protocol::{
    AgentAuthorizeParams, AgentAuthorizeResult, AgentObserveParams, AgentObserveResult,
    AgentRegisterParams, AgentSessionAction, AgentSessionParams, AgentSessionResult,
    CoverageDomain, EffectiveProtection, ExecutionAction, ExecutionActor, ExecutionActorKind,
    ExecutionCapability, ExecutionContext, ExecutionCoverage, ExecutionCoverageParams,
    ExecutionCoverageResult, ExecutionDecision, ExecutionEvaluateParams, ExecutionHookKind,
    ExecutionIdentity, ExecutionOrigin, ExecutionRequest, ExecutionRequestId, ExecutionResource,
    ExecutionSessionId, ExecutionTarget, ExecutionVerdictResult, HostApplicationId, HostCapability,
    InitializeParamsV11, InitializeResult, METHOD_AGENT_AUTHORIZE, METHOD_AGENT_OBSERVE,
    METHOD_AGENT_REGISTER, METHOD_AGENT_SESSION, PluginCapability, ProtectionOrigin,
    ProtectionOverride, RPC_PROTOCOL_VERSION_1_1, ResourceKind, RpcErrorObject, ScopeRef,
    ScopeTargetDigest, SensitivityTier, SessionCoverageSnapshot, sha256_hex,
};
use edda_plugin_sdk::turn::{
    EddaSessionEnv, build_session_start_additional_context, build_session_start_hook_output,
};
use edda_plugin_sdk::{AdapterClient, ClientError, PluginContext, PluginHandler};
use serde::{Deserialize, Serialize};

pub const ADAPTER_ID: &str = "com.edda.adapter.claude-code";
pub const ADAPTER_SHORT_ID: &str = "claude-code";
pub const AGENT_NAME: &str = "Claude Code";
pub const EDDA_MANAGED_MARKER_KEY: &str = "edda_adapter_id";
pub const METHOD_AGENT_CANCEL: &str = "agent/cancel";
pub const EDDA_ADAPTER_BRIDGE_ENV: &str = "EDDA_ADAPTER_BRIDGE";
pub const EDDA_EXECUTION_SESSION_ID_ENV: &str = "EDDA_EXECUTION_SESSION_ID";

/// Connects to Edda's authenticated local adapter bridge using `EDDA_ADAPTER_BRIDGE` (preferred)
/// or fallback `EDDA_ADAPTER_ENDPOINT` / `EDDA_ADAPTER_SOCKET` + `EDDA_ADAPTER_TOKEN`.
pub fn client_from_env() -> Result<AdapterClient, ClientError> {
    AdapterClient::from_env()
}

pub enum HookMode {
    Standalone,
    Managed,
}

/// Explicit hook scope, independent of the terminal tab's UI state.
pub fn protected_scope_from_env() -> bool {
    std::env::var("EDDA_PROTECTED_SCOPE").is_ok_and(|v| v == "1" || v == "true")
}

/// Shared stdin/stdout entry point for the standalone adapter and the Edda-managed global hook.
pub fn run_hook(args: &[String], mode: HookMode) -> i32 {
    use std::io::Read;
    let defer = args.iter().any(|a| a == "--defer")
        || std::env::var("EDDA_CLAUDE_DEFER").is_ok_and(|v| v == "1" || v == "true");
    let protected_scope = protected_scope_from_env();
    let mut stdin_raw = String::new();
    if let Err(err) = std::io::stdin().read_to_string(&mut stdin_raw) {
        eprintln!("[edda-adapter-claude-code] failed to read hook stdin: {err}");
        return 2;
    }
    let input: ClaudeHookInput = match serde_json::from_str(&stdin_raw) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("[edda-adapter-claude-code] invalid hook JSON on stdin: {err}");
            return 2;
        }
    };
    let mut client = match client_from_env() {
        Ok(c) => c,
        Err(err) => {
            if std::env::var_os("EDDA_ADAPTER_TOKEN").is_none_or(|t| t.is_empty())
                && let Some(out) = unbridged_session_start_output(&stdin_raw)
            {
                if let Ok(json_line) = serde_json::to_string(&out) {
                    println!("{json_line}");
                }
                return 0;
            }
            eprintln!("[edda-adapter-claude-code] bridge unavailable (failing closed): {err}");
            return 2;
        }
    };
    let opts = HookOptions {
        defer_on_confirm: defer,
        protected_scope,
        ..Default::default()
    };
    edda_plugin_sdk::turn::report_hook(ADAPTER_ID, &input.hook_event_name, None);
    let outcome = process_claude_hook(&mut client, &input, &opts);
    if let Some(msg) = &outcome.stderr_message {
        eprintln!("{msg}");
    }
    // An Edda allow verdict must still pass Claude's own permission checks.
    if matches!(mode, HookMode::Managed)
        && outcome.exit_code == 0
        && outcome.stdout_json["hookSpecificOutput"]["permissionDecision"] == "allow"
    {
        return 0;
    }
    if let Ok(json_line) = serde_json::to_string(&outcome.stdout_json) {
        println!("{json_line}");
    }
    outcome.exit_code
}

/// Resolves the bridge [`ExecutionSessionId`], preferring `EDDA_EXECUTION_SESSION_ID` when set
/// and non-empty so scoped bridge tokens match the host-minted session.
pub fn effective_session_id(native_session_id: Option<&str>) -> ExecutionSessionId {
    effective_session_id_with(
        std::env::var(EDDA_EXECUTION_SESSION_ID_ENV).ok().as_deref(),
        native_session_id,
    )
}

fn effective_session_id_with(
    env_override: Option<&str>,
    native_session_id: Option<&str>,
) -> ExecutionSessionId {
    if let Some(env_sid) = env_override.map(str::trim).filter(|s| !s.is_empty()) {
        return ExecutionSessionId::new(env_sid);
    }
    let raw = native_session_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("claude-session-default");
    ExecutionSessionId::new(raw)
}

fn is_not_registered_error(err: &ClientError) -> bool {
    matches!(
        err,
        ClientError::Remote(rpc_err)
            if rpc_err.message.to_ascii_lowercase().contains("not registered")
    )
}

fn register_adapter_with_bridge<B: BridgeRpcCaller>(bridge: &mut B) -> Result<(), ClientError> {
    let params = AgentRegisterParams {
        adapter_id: ADAPTER_ID.to_owned(),
        agent_name: AGENT_NAME.to_owned(),
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        supported_hooks: vec![
            ExecutionHookKind::BeforeCommand,
            ExecutionHookKind::BeforeFileRead,
            ExecutionHookKind::BeforeFileWrite,
            ExecutionHookKind::BeforeFileDelete,
            ExecutionHookKind::BeforeNetworkRequest,
            ExecutionHookKind::BeforeToolCall,
            ExecutionHookKind::AfterAction,
        ],
        reported_coverage: ExecutionCoverage::Cooperative,
        capabilities: vec![
            PluginCapability::AgentRegister.as_str().to_owned(),
            PluginCapability::AgentSession.as_str().to_owned(),
            PluginCapability::AgentObserve.as_str().to_owned(),
            PluginCapability::AgentAuthorize.as_str().to_owned(),
            PluginCapability::AgentToolCall.as_str().to_owned(),
            PluginCapability::ExecutionEvaluate.as_str().to_owned(),
        ],
        os_pid: Some(std::process::id()),
        executable_path: None,
    };
    let val = serde_json::to_value(&params).map_err(|e| ClientError::Serialize(e.to_string()))?;
    let _ = bridge.call_bridge(METHOD_AGENT_REGISTER, val)?;
    Ok(())
}

/// Sends an `agent/cancel` notification/request to Edda's adapter bridge so pending host
/// confirmation operations can be cleaned up cleanly when Claude Code aborts.
pub fn send_cancel<B: BridgeRpcCaller>(
    bridge: &mut B,
    session_id: &str,
    pending_id: Option<&str>,
    reason: Option<&str>,
) -> Result<serde_json::Value, ClientError> {
    let effective_sid = effective_session_id(Some(session_id));
    bridge.call_bridge(
        METHOD_AGENT_CANCEL,
        serde_json::json!({
            "adapter_id": ADAPTER_ID,
            "session_id": effective_sid,
            "pending_id": pending_id,
            "reason": reason,
        }),
    )
}

static REQUEST_SEQ: AtomicU64 = AtomicU64::new(1);

pub const CLAUDE_HOOK_EVENTS: [&str; 5] = [
    "PreToolUse",
    "PermissionRequest",
    "PostToolUse",
    "Stop",
    "UserPromptSubmit",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaudeCodeLimitations {
    pub adapter_id: String,
    pub nominal_coverage: ExecutionCoverage,
    pub post_tool_coverage: ExecutionCoverage,
    pub unhooked_or_ssh_coverage: ExecutionCoverage,
    pub limitations: Vec<String>,
}

pub fn honest_limitations() -> ClaudeCodeLimitations {
    ClaudeCodeLimitations {
        adapter_id: ADAPTER_ID.to_owned(),
        nominal_coverage: ExecutionCoverage::Cooperative,
        post_tool_coverage: ExecutionCoverage::Observed,
        unhooked_or_ssh_coverage: ExecutionCoverage::Unknown,
        limitations: vec![
            "Cooperative when PreToolUse/PermissionRequest hooks are installed and bridged via local authenticated IPC.".to_owned(),
            "PostToolUse and Stop are strictly Observed (post-hoc telemetry only; cannot undo executed tools).".to_owned(),
            "Returning \"allow\" from a hook cannot override Claude Code's own explicit permissions.deny rules.".to_owned(),
            "Unhooked interactive sessions, nested subshells outside hook scope, or remote SSH sessions revert to Observed / Unknown.".to_owned(),
            "Pre-execution bridge timeouts, auth failures, or disconnects fail closed (exit code 2 + stderr + permissionDecision=\"deny\").".to_owned(),
        ],
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClaudeHookEventKind {
    PreToolUse,
    PermissionRequest,
    PostToolUse,
    Stop,
    UserPromptSubmit,
    Notification,
    SessionStart,
    SessionEnd,
}

impl ClaudeHookEventKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "PreToolUse" => Some(Self::PreToolUse),
            "PermissionRequest" => Some(Self::PermissionRequest),
            "PostToolUse" => Some(Self::PostToolUse),
            "Stop" => Some(Self::Stop),
            "UserPromptSubmit" => Some(Self::UserPromptSubmit),
            "Notification" => Some(Self::Notification),
            "SessionStart" => Some(Self::SessionStart),
            "SessionEnd" => Some(Self::SessionEnd),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreToolUse => "PreToolUse",
            Self::PermissionRequest => "PermissionRequest",
            Self::PostToolUse => "PostToolUse",
            Self::Stop => "Stop",
            Self::UserPromptSubmit => "UserPromptSubmit",
            Self::Notification => "Notification",
            Self::SessionStart => "SessionStart",
            Self::SessionEnd => "SessionEnd",
        }
    }

    pub const fn is_pre_execution(self) -> bool {
        matches!(self, Self::PreToolUse | Self::PermissionRequest)
    }
}

/// Official Claude Code hook stdin JSON payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClaudeHookInput {
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub transcript_path: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub permission_mode: Option<String>,
    pub hook_event_name: String,
    #[serde(default)]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub tool_input: serde_json::Value,
    #[serde(default)]
    pub tool_use_id: Option<String>,
    #[serde(default)]
    pub tool_response: Option<serde_json::Value>,
    #[serde(default)]
    pub stop_hook_active: Option<bool>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Claude Code `PreToolUse` `permissionDecision` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaudePermissionDecision {
    Allow,
    Deny,
    Ask,
    Defer,
}

impl ClaudePermissionDecision {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Ask => "ask",
            Self::Defer => "defer",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaudeHookSpecificOutput {
    pub hook_event_name: String,
    pub permission_decision: ClaudePermissionDecision,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission_decision_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<ClaudePermissionRequestDecision>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaudePermissionRequestDecision {
    pub behavior: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaudePreHookOutput {
    pub hook_specific_output: ClaudeHookSpecificOutput,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookProcessingOutcome {
    pub exit_code: i32,
    pub stdout_json: serde_json::Value,
    pub stderr_message: Option<String>,
    pub coverage: ExecutionCoverage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookOptions {
    pub defer_on_confirm: bool,
    pub host_app_id: String,
    pub host_capabilities: Vec<String>,
    pub protected_scope: bool,
}

impl Default for HookOptions {
    fn default() -> Self {
        Self {
            defer_on_confirm: false,
            host_app_id: "edda".to_owned(),
            host_capabilities: vec![
                HostCapability::WORKSPACE.to_owned(),
                HostCapability::SESSION.to_owned(),
                HostCapability::AGENT.to_owned(),
                HostCapability::PROCESS.to_owned(),
            ],
            protected_scope: false,
        }
    }
}

/// Abstract bridge transport so production uses `AdapterClient` over UDS/Pipe
/// and tests can inject deterministic in-memory or failing bridges.
pub trait BridgeRpcCaller {
    fn call_bridge(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ClientError>;
}

impl BridgeRpcCaller for AdapterClient {
    fn call_bridge(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.call_raw(method, params)
    }
}

mod hooks;
mod install;
mod plugin;
mod request;

pub use hooks::*;
pub use install::*;
pub use plugin::*;
pub use request::*;

#[cfg(test)]
mod tests;
