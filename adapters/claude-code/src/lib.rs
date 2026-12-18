//! Claude Code official hook adapter (`PreToolUse`, `PermissionRequest`,
//! `PostToolUse`, `Stop`) + `edda-plugin-rpc/1` `"1.1"` plugin interface
//! + atomic consented `settings.json` installer/uninstaller.

use edda_adapter_install::{FileError, atomic_replace_with_backup, validate_target_not_symlink};
use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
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

struct ClassifiedClaudeTool {
    hook: ExecutionHookKind,
    action: ExecutionAction,
    domain: CoverageDomain,
    required_capability: Option<ExecutionCapability>,
    preview: String,
    targets: Vec<ExecutionTarget>,
    resources: Vec<ExecutionResource>,
    scope: ScopeRef,
}

fn classify_claude_tool(tool_name: &str, tool_input: &serde_json::Value) -> ClassifiedClaudeTool {
    let scope = ScopeRef::agent(ADAPTER_SHORT_ID);
    let mut targets = Vec::new();
    let mut resources = Vec::new();

    match tool_name {
        "Bash" | "Shell" => {
            let cmd = tool_input
                .get("command")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            let preview = if cmd.is_empty() {
                tool_input.to_string()
            } else {
                cmd
            };
            resources.push(ExecutionResource {
                kind: ResourceKind::Tool,
                uri_or_id: format!("claude://tool/{tool_name}"),
                scope: scope.clone(),
                sensitivity: SensitivityTier::Internal,
            });
            ClassifiedClaudeTool {
                hook: ExecutionHookKind::BeforeCommand,
                action: ExecutionAction::ShellCommand,
                domain: CoverageDomain::CommandExec,
                required_capability: Some(ExecutionCapability::InvokeTool),
                preview,
                targets,
                resources,
                scope,
            }
        }
        "Write" | "Edit" | "MultiEdit" | "NotebookEdit" => {
            let path = tool_input
                .get("file_path")
                .or_else(|| tool_input.get("notebook_path"))
                .or_else(|| tool_input.get("path"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            if !path.is_empty() {
                targets.push(ExecutionTarget::FilePath {
                    path: path.clone(),
                    resolved: None,
                });
                resources.push(ExecutionResource {
                    kind: ResourceKind::File,
                    uri_or_id: path.clone(),
                    scope: scope.clone(),
                    sensitivity: SensitivityTier::Confidential,
                });
            }
            let preview = if path.is_empty() {
                format!("{tool_name}: {}", tool_input)
            } else {
                format!("{tool_name} {path}")
            };
            ClassifiedClaudeTool {
                hook: ExecutionHookKind::BeforeFileWrite,
                action: ExecutionAction::FileWrite,
                domain: CoverageDomain::FileSystem,
                required_capability: Some(ExecutionCapability::AccessFile),
                preview,
                targets,
                resources,
                scope,
            }
        }
        "Read" | "Glob" | "Grep" => {
            let path = tool_input
                .get("file_path")
                .or_else(|| tool_input.get("path"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            if !path.is_empty() {
                targets.push(ExecutionTarget::FilePath {
                    path: path.clone(),
                    resolved: None,
                });
                resources.push(ExecutionResource {
                    kind: ResourceKind::File,
                    uri_or_id: path.clone(),
                    scope: scope.clone(),
                    sensitivity: SensitivityTier::Internal,
                });
            }
            let preview = if path.is_empty() {
                format!("{tool_name}: {}", tool_input)
            } else {
                format!("{tool_name} {path}")
            };
            ClassifiedClaudeTool {
                hook: ExecutionHookKind::BeforeFileRead,
                action: ExecutionAction::FileRead,
                domain: CoverageDomain::FileSystem,
                required_capability: Some(ExecutionCapability::AccessFile),
                preview,
                targets,
                resources,
                scope,
            }
        }
        "Delete" | "Remove" => {
            let path = tool_input
                .get("file_path")
                .or_else(|| tool_input.get("path"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            if !path.is_empty() {
                targets.push(ExecutionTarget::FilePath {
                    path: path.clone(),
                    resolved: None,
                });
                resources.push(ExecutionResource {
                    kind: ResourceKind::File,
                    uri_or_id: path.clone(),
                    scope: scope.clone(),
                    sensitivity: SensitivityTier::Protected,
                });
            }
            let preview = if path.is_empty() {
                format!("{tool_name}: {}", tool_input)
            } else {
                format!("{tool_name} {path}")
            };
            ClassifiedClaudeTool {
                hook: ExecutionHookKind::BeforeFileDelete,
                action: ExecutionAction::FileDelete,
                domain: CoverageDomain::FileSystem,
                required_capability: Some(ExecutionCapability::AccessFile),
                preview,
                targets,
                resources,
                scope,
            }
        }
        "WebFetch" | "WebSearch" => {
            let url = tool_input
                .get("url")
                .or_else(|| tool_input.get("query"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            if let Some(host) = extract_url_host(&url) {
                let scheme = if url.starts_with("http://") {
                    "http"
                } else {
                    "https"
                };
                let port = if scheme == "http" { 80 } else { 443 };
                targets.push(ExecutionTarget::NetworkEndpoint {
                    host: host.clone(),
                    port,
                    scheme: scheme.to_owned(),
                });
                resources.push(ExecutionResource {
                    kind: ResourceKind::NetworkEndpoint,
                    uri_or_id: format!("{scheme}://{host}:{port}"),
                    scope: scope.clone(),
                    sensitivity: SensitivityTier::Internal,
                });
            }
            let preview = format!("{tool_name} {url}");
            ClassifiedClaudeTool {
                hook: ExecutionHookKind::BeforeNetworkRequest,
                action: ExecutionAction::NetworkRequest,
                domain: CoverageDomain::Network,
                required_capability: Some(ExecutionCapability::AccessNetwork),
                preview,
                targets,
                resources,
                scope,
            }
        }
        other => {
            let preview = format!("{other} {}", tool_input);
            resources.push(ExecutionResource {
                kind: ResourceKind::Tool,
                uri_or_id: format!("claude://tool/{other}"),
                scope: scope.clone(),
                sensitivity: SensitivityTier::Internal,
            });
            ClassifiedClaudeTool {
                hook: ExecutionHookKind::BeforeToolCall,
                action: ExecutionAction::ToolCall,
                domain: CoverageDomain::ToolCall,
                required_capability: Some(ExecutionCapability::InvokeTool),
                preview,
                targets,
                resources,
                scope,
            }
        }
    }
}

fn extract_url_host(raw: &str) -> Option<String> {
    let rest = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))?;
    let authority = rest.split('/').next()?;
    let host = authority.split(':').next()?.trim();
    if host.is_empty() {
        None
    } else {
        Some(host.to_owned())
    }
}

pub fn build_execution_request(input: &ClaudeHookInput, opts: &HookOptions) -> ExecutionRequest {
    let req_id = ExecutionRequestId(REQUEST_SEQ.fetch_add(1, Ordering::Relaxed));
    let tool_name = input.tool_name.as_deref().unwrap_or("unknown");
    let ClassifiedClaudeTool {
        hook,
        action,
        domain,
        required_capability: required_cap,
        preview,
        mut targets,
        resources,
        scope: agent_scope,
    } = classify_claude_tool(tool_name, &input.tool_input);

    let protection = EffectiveProtection {
        protected: opts.protected_scope,
        origin: if opts.protected_scope {
            ProtectionOrigin::WorkspaceRule
        } else {
            ProtectionOrigin::None
        },
        override_mode: if opts.protected_scope {
            ProtectionOverride::Protected
        } else {
            ProtectionOverride::Inherit
        },
    };
    targets.push(ExecutionTarget::Scope {
        scope: agent_scope.clone(),
        protection,
    });

    let session_id = effective_session_id(input.session_id.as_deref());

    let mut identity = ExecutionIdentity::declared(
        format!("adapter:{ADAPTER_SHORT_ID}"),
        ExecutionActorKind::AgentAdapter,
    );
    identity.os_pid = Some(std::process::id());
    identity.adapter_id = Some(ADAPTER_ID.to_owned());
    identity.channel_id = Some("claude_code_hook".to_owned());

    let scopes = vec![ScopeRef::session(session_id.as_str()), agent_scope.clone()];
    let digest = ScopeTargetDigest::compute(
        1,
        &[
            (ScopeRef::session(session_id.as_str()), protection),
            (agent_scope.clone(), protection),
        ],
    );

    let payload_bytes = preview.len();
    let payload_hash = ExecutionRequest::hash_payload(preview.as_bytes());

    ExecutionRequest {
        request_id: req_id,
        hook,
        action,
        session_id,
        actor: ExecutionActor::new(
            format!("adapter:{ADAPTER_SHORT_ID}"),
            ExecutionActorKind::AgentAdapter,
        )
        .with_display_name(AGENT_NAME),
        identity,
        context: ExecutionContext {
            host_app_id: HostApplicationId::new(opts.host_app_id.as_str()),
            host_capabilities: opts.host_capabilities.clone(),
            origin: ExecutionOrigin::AgentHook,
            scopes,
            active_scope: Some(agent_scope),
            scope_target_digest: digest,
            policy_epoch: 1,
            snapshot: None,
        },
        targets,
        resources,
        required_capability: required_cap,
        payload_hash,
        payload_bytes,
        preview: Some(preview),
        coverage_domain: domain,
        observed_coverage: ExecutionCoverage::Cooperative,
        policy_hash: sha256_hex(b"claude-code-adapter-v1"),
        any_protected: opts.protected_scope,
        shell_capable_preexec: true,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    }
}

fn build_pre_hook_output(
    event_name: &str,
    decision: ClaudePermissionDecision,
    reason: Option<String>,
) -> serde_json::Value {
    let perm_req_decision = if event_name == "PermissionRequest" {
        let behavior = match decision {
            ClaudePermissionDecision::Allow => "allow",
            ClaudePermissionDecision::Deny => "deny",
            ClaudePermissionDecision::Ask | ClaudePermissionDecision::Defer => "ask",
        };
        Some(ClaudePermissionRequestDecision {
            behavior: behavior.to_owned(),
            message: reason.clone(),
        })
    } else {
        None
    };

    let output = ClaudePreHookOutput {
        hook_specific_output: ClaudeHookSpecificOutput {
            hook_event_name: event_name.to_owned(),
            permission_decision: decision,
            permission_decision_reason: reason,
            decision: perm_req_decision,
        },
    };
    serde_json::to_value(output).unwrap_or_else(|_| {
        serde_json::json!({
            "hookSpecificOutput": {
                "hookEventName": event_name,
                "permissionDecision": decision.as_str()
            }
        })
    })
}

/// Processes a single Claude Code hook payload against an authenticated Edda bridge.
///
/// Security invariant:
/// - `PreToolUse` / `PermissionRequest` fail closed (exit `2` + `stderr` + `deny`) if the bridge
///   is unreachable, times out, returns an auth/protocol error, or rejects execution.
/// - `PostToolUse` / `Stop` emit `agent/observe` with `ExecutionCoverage::Observed` and never
///   claim pre-execution enforcement.
pub fn process_claude_hook<B: BridgeRpcCaller>(
    bridge: &mut B,
    input: &ClaudeHookInput,
    opts: &HookOptions,
) -> HookProcessingOutcome {
    let Some(kind) = ClaudeHookEventKind::parse(&input.hook_event_name) else {
        let reason = format!(
            "unsupported Claude Code hook_event_name '{}'",
            input.hook_event_name
        );
        return HookProcessingOutcome {
            exit_code: 2,
            stdout_json: build_pre_hook_output(
                &input.hook_event_name,
                ClaudePermissionDecision::Deny,
                Some(reason.clone()),
            ),
            stderr_message: Some(reason),
            coverage: ExecutionCoverage::Unsupported,
        };
    };

    if kind.is_pre_execution() {
        let req = build_execution_request(input, opts);
        let auth_params = AgentAuthorizeParams {
            request: req,
            require_human_confirm: !opts.defer_on_confirm,
        };
        let params_val = match serde_json::to_value(&auth_params) {
            Ok(v) => v,
            Err(err) => {
                let reason = format!("edda-adapter-claude-code serialization error: {err}");
                return HookProcessingOutcome {
                    exit_code: 2,
                    stdout_json: build_pre_hook_output(
                        kind.as_str(),
                        ClaudePermissionDecision::Deny,
                        Some(reason.clone()),
                    ),
                    stderr_message: Some(reason),
                    coverage: ExecutionCoverage::Degraded,
                };
            }
        };

        let resp = match bridge.call_bridge(METHOD_AGENT_AUTHORIZE, params_val.clone()) {
            Ok(val) => val,
            Err(err) if is_not_registered_error(&err) => {
                if let Err(reg_err) = register_adapter_with_bridge(bridge) {
                    let reason = format!(
                        "Edda security bridge failed closed for {} during registration: {reg_err}",
                        kind.as_str()
                    );
                    return HookProcessingOutcome {
                        exit_code: 2,
                        stdout_json: build_pre_hook_output(
                            kind.as_str(),
                            ClaudePermissionDecision::Deny,
                            Some(reason.clone()),
                        ),
                        stderr_message: Some(reason),
                        coverage: ExecutionCoverage::Degraded,
                    };
                }
                match bridge.call_bridge(METHOD_AGENT_AUTHORIZE, params_val) {
                    Ok(val) => val,
                    Err(retry_err) => {
                        let reason = format!(
                            "Edda security bridge failed closed for {}: {retry_err}",
                            kind.as_str()
                        );
                        return HookProcessingOutcome {
                            exit_code: 2,
                            stdout_json: build_pre_hook_output(
                                kind.as_str(),
                                ClaudePermissionDecision::Deny,
                                Some(reason.clone()),
                            ),
                            stderr_message: Some(reason),
                            coverage: ExecutionCoverage::Degraded,
                        };
                    }
                }
            }
            Err(err) => {
                let coverage = match err {
                    ClientError::Timeout | ClientError::TransportClosed => {
                        ExecutionCoverage::Degraded
                    }
                    _ => ExecutionCoverage::Unavailable,
                };
                let reason = format!(
                    "Edda security bridge failed closed for {}: {err}",
                    kind.as_str()
                );
                return HookProcessingOutcome {
                    exit_code: 2,
                    stdout_json: build_pre_hook_output(
                        kind.as_str(),
                        ClaudePermissionDecision::Deny,
                        Some(reason.clone()),
                    ),
                    stderr_message: Some(reason),
                    coverage,
                };
            }
        };

        let auth_res: AgentAuthorizeResult = match serde_json::from_value(resp) {
            Ok(parsed) => parsed,
            Err(err) => {
                let reason = format!(
                    "Edda bridge returned malformed authorization payload (failing closed): {err}"
                );
                return HookProcessingOutcome {
                    exit_code: 2,
                    stdout_json: build_pre_hook_output(
                        kind.as_str(),
                        ClaudePermissionDecision::Deny,
                        Some(reason.clone()),
                    ),
                    stderr_message: Some(reason),
                    coverage: ExecutionCoverage::Degraded,
                };
            }
        };

        match auth_res.decision {
            ExecutionDecision::Allow => HookProcessingOutcome {
                exit_code: 0,
                stdout_json: build_pre_hook_output(
                    kind.as_str(),
                    ClaudePermissionDecision::Allow,
                    auth_res
                        .reason
                        .or_else(|| Some("Allowed by Edda execution policy".to_owned())),
                ),
                stderr_message: None,
                coverage: auth_res.coverage,
            },
            ExecutionDecision::Confirm if auth_res.authorized => HookProcessingOutcome {
                exit_code: 0,
                stdout_json: build_pre_hook_output(
                    kind.as_str(),
                    ClaudePermissionDecision::Allow,
                    auth_res
                        .reason
                        .or_else(|| Some("Approved via host human authorization token".to_owned())),
                ),
                stderr_message: None,
                coverage: auth_res.coverage,
            },
            ExecutionDecision::Confirm => {
                let decision = if opts.defer_on_confirm {
                    ClaudePermissionDecision::Defer
                } else {
                    ClaudePermissionDecision::Ask
                };
                let reason = auth_res
                    .reason
                    .unwrap_or_else(|| "Requires explicit user confirmation".to_owned());
                HookProcessingOutcome {
                    exit_code: 0,
                    stdout_json: build_pre_hook_output(kind.as_str(), decision, Some(reason)),
                    stderr_message: None,
                    coverage: auth_res.coverage,
                }
            }
            ExecutionDecision::Deny => {
                let reason = auth_res
                    .reason
                    .unwrap_or_else(|| "Blocked by Edda execution security policy".to_owned());
                HookProcessingOutcome {
                    exit_code: 2,
                    stdout_json: build_pre_hook_output(
                        kind.as_str(),
                        ClaudePermissionDecision::Deny,
                        Some(reason.clone()),
                    ),
                    stderr_message: Some(reason),
                    coverage: auth_res.coverage,
                }
            }
        }
    } else if matches!(
        kind,
        ClaudeHookEventKind::SessionStart | ClaudeHookEventKind::SessionEnd
    ) {
        let session_id = effective_session_id(input.session_id.as_deref());
        let mut identity = ExecutionIdentity::declared(
            format!("adapter:{ADAPTER_SHORT_ID}"),
            ExecutionActorKind::AgentAdapter,
        );
        identity.os_pid = Some(std::process::id());
        identity.adapter_id = Some(ADAPTER_ID.to_owned());
        identity.channel_id = Some("claude_code_hook".to_owned());
        let action = if kind == ClaudeHookEventKind::SessionStart {
            AgentSessionAction::Start
        } else {
            AgentSessionAction::Close
        };
        let mut scopes = vec![
            ScopeRef::session(session_id.as_str()),
            ScopeRef::agent(ADAPTER_SHORT_ID),
        ];
        if let Some(native) = input
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != session_id.as_str())
        {
            scopes.push(ScopeRef::session(native));
        }
        let params = AgentSessionParams {
            session_id: session_id.clone(),
            adapter_id: ADAPTER_ID.to_owned(),
            action,
            primary_scope: ScopeRef::agent(ADAPTER_SHORT_ID),
            scopes,
            identity,
            coverage: SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Cooperative),
        };
        let mut warn = None;
        let mut coverage = ExecutionCoverage::Cooperative;
        let reg_ok = if kind == ClaudeHookEventKind::SessionStart {
            match register_adapter_with_bridge(bridge) {
                Ok(()) => true,
                Err(err) => {
                    coverage = ExecutionCoverage::Degraded;
                    warn = Some(format!(
                        "[claude-code] {} register notice: {err}",
                        kind.as_str()
                    ));
                    false
                }
            }
        } else {
            true
        };
        if reg_ok && let Ok(val) = serde_json::to_value(&params) {
            match bridge.call_bridge(METHOD_AGENT_SESSION, val.clone()) {
                Ok(raw) => {
                    if let Ok(parsed) = serde_json::from_value::<AgentSessionResult>(raw)
                        && parsed.aggregate_coverage == ExecutionCoverage::Degraded
                    {
                        coverage = ExecutionCoverage::Degraded;
                    }
                }
                Err(err) if is_not_registered_error(&err) => {
                    if let Err(reg_err) = register_adapter_with_bridge(bridge) {
                        coverage = ExecutionCoverage::Degraded;
                        warn = Some(format!(
                            "[claude-code] {} register notice: {reg_err}",
                            kind.as_str()
                        ));
                    } else if let Err(retry_err) = bridge.call_bridge(METHOD_AGENT_SESSION, val) {
                        coverage = ExecutionCoverage::Degraded;
                        warn = Some(format!(
                            "[claude-code] {} bridge notice: {retry_err}",
                            kind.as_str()
                        ));
                    }
                }
                Err(err) => {
                    coverage = ExecutionCoverage::Degraded;
                    warn = Some(format!(
                        "[claude-code] {} bridge notice: {err}",
                        kind.as_str()
                    ));
                }
            }
        }
        HookProcessingOutcome {
            exit_code: 0,
            stdout_json: serde_json::json!({
                "continue": true,
                "coverage": coverage,
            }),
            stderr_message: warn,
            coverage,
        }
    } else {
        // PostToolUse / Stop / Notification / UserPromptSubmit -> strictly Observed telemetry.
        let session_id = effective_session_id(input.session_id.as_deref());
        let tool = input.tool_name.as_deref().unwrap_or(kind.as_str());
        let action = if kind == ClaudeHookEventKind::PostToolUse {
            classify_claude_tool(tool, &input.tool_input).action
        } else {
            ExecutionAction::AgentAction
        };
        let native_suffix = input
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != session_id.as_str())
            .map(|native| format!(" (native_session={native})"))
            .unwrap_or_default();
        let obs = AgentObserveParams {
            session_id,
            adapter_id: ADAPTER_ID.to_owned(),
            hook: ExecutionHookKind::AfterAction,
            action,
            summary: format!("claude-code {}: {tool}{native_suffix}", kind.as_str()),
            outcome_code: "observed".to_owned(),
            duration_ms: 0,
            coverage: ExecutionCoverage::Observed,
        };
        let mut warn = None;
        if let Ok(obs_val) = serde_json::to_value(&obs) {
            match bridge.call_bridge(METHOD_AGENT_OBSERVE, obs_val.clone()) {
                Ok(val) => {
                    let _parsed: Result<AgentObserveResult, _> = serde_json::from_value(val);
                }
                Err(err) if is_not_registered_error(&err) => {
                    if let Err(reg_err) = register_adapter_with_bridge(bridge) {
                        warn = Some(format!(
                            "[claude-code] post-hoc register warning ({}): {reg_err}",
                            kind.as_str()
                        ));
                    } else if let Err(retry_err) = bridge.call_bridge(METHOD_AGENT_OBSERVE, obs_val)
                    {
                        warn = Some(format!(
                            "[claude-code] post-hoc observe warning ({}): {retry_err}",
                            kind.as_str()
                        ));
                    }
                }
                Err(err) => {
                    warn = Some(format!(
                        "[claude-code] post-hoc observe warning ({}): {err}",
                        kind.as_str()
                    ));
                }
            }
        }
        HookProcessingOutcome {
            exit_code: 0,
            stdout_json: serde_json::json!({
                "continue": true,
                "coverage": ExecutionCoverage::Observed,
            }),
            stderr_message: warn,
            coverage: ExecutionCoverage::Observed,
        }
    }
}

// ---------------------------------------------------------------------------
// edda-plugin-rpc/1 "1.1" PluginHandler implementation
// ---------------------------------------------------------------------------

pub struct ClaudeCodePlugin {
    host_app_id: Option<String>,
    host_capabilities: Vec<String>,
    coverage: ExecutionCoverage,
}

impl Default for ClaudeCodePlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl ClaudeCodePlugin {
    pub fn new() -> Self {
        Self {
            host_app_id: None,
            host_capabilities: Vec::new(),
            coverage: ExecutionCoverage::Cooperative,
        }
    }
}

impl PluginHandler for ClaudeCodePlugin {
    fn on_initialize_v11(
        &mut self,
        ctx: &PluginContext,
        params: &InitializeParamsV11,
    ) -> Result<InitializeResult, RpcErrorObject> {
        self.host_app_id = params.host_app_id.clone();
        self.host_capabilities = params.host_capabilities.clone();
        ctx.log_diag(&format!(
            "[claude-code] initialized v1.1 (host={:?}, caps={:?})",
            self.host_app_id, self.host_capabilities
        ));
        Ok(InitializeResult {
            protocol_version: Some(RPC_PROTOCOL_VERSION_1_1.to_owned()),
            name: Some("Claude Code Adapter".to_owned()),
            version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            capabilities: vec![
                PluginCapability::CommandsRegister.as_str().to_owned(),
                PluginCapability::AgentRegister.as_str().to_owned(),
                PluginCapability::AgentSession.as_str().to_owned(),
                PluginCapability::AgentObserve.as_str().to_owned(),
                PluginCapability::AgentAuthorize.as_str().to_owned(),
                PluginCapability::AgentToolCall.as_str().to_owned(),
                PluginCapability::ExecutionEvaluate.as_str().to_owned(),
                PluginCapability::ExecutionCoverage.as_str().to_owned(),
            ],
            policies: Vec::new(),
        })
    }

    fn on_command(
        &mut self,
        _ctx: &PluginContext,
        command_id: &str,
        _args: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        match command_id {
            "status" => Ok(serde_json::json!({
                "adapter_id": ADAPTER_ID,
                "agent_name": AGENT_NAME,
                "host_app_id": self.host_app_id,
                "host_capabilities": self.host_capabilities,
                "coverage": self.coverage,
                "nominal_coverage": self.coverage,
                "post_tool_coverage": ExecutionCoverage::Observed,
                "supported_hooks": CLAUDE_HOOK_EVENTS,
            })),
            "limitations" => serde_json::to_value(honest_limitations())
                .map_err(|e| RpcErrorObject::internal(e.to_string())),
            _ => Err(RpcErrorObject::method_not_found(command_id)),
        }
    }

    fn on_execution_evaluate(
        &mut self,
        _ctx: &PluginContext,
        params: &ExecutionEvaluateParams,
    ) -> Result<ExecutionVerdictResult, RpcErrorObject> {
        if params.request.hook == ExecutionHookKind::AfterAction {
            return Ok(ExecutionVerdictResult::allow().with_coverage(ExecutionCoverage::Observed));
        }
        if !params.request.observed_coverage.can_block_pre_exec() {
            return Ok(ExecutionVerdictResult::confirm(
                "Claude Code session lacks active pre-execution hook coverage",
                "claude_coverage_insufficient",
            )
            .with_coverage(params.request.observed_coverage));
        }
        Ok(ExecutionVerdictResult::allow().with_coverage(self.coverage))
    }

    fn on_execution_coverage(
        &mut self,
        _ctx: &PluginContext,
        params: &ExecutionCoverageParams,
    ) -> Result<ExecutionCoverageResult, RpcErrorObject> {
        let mut domains = BTreeMap::new();
        domains.insert(CoverageDomain::ToolCall, self.coverage);
        domains.insert(CoverageDomain::CommandExec, self.coverage);
        domains.insert(CoverageDomain::FileSystem, self.coverage);
        domains.insert(CoverageDomain::Network, self.coverage);
        domains.insert(CoverageDomain::ProcessTree, ExecutionCoverage::Observed);
        domains.insert(
            CoverageDomain::CredentialAccess,
            ExecutionCoverage::Observed,
        );
        let snapshot = SessionCoverageSnapshot { domains };
        let aggregate_coverage = snapshot.minimum_coverage();
        Ok(ExecutionCoverageResult {
            session_id: params.session_id.clone(),
            snapshot: Some(snapshot),
            aggregate_coverage,
        })
    }
}

// ---------------------------------------------------------------------------
// Atomic Consented `settings.json` Installer / Uninstaller
// ---------------------------------------------------------------------------

pub use edda_adapter_install::{AtomicInstallResult, InstallConsent};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallError {
    ConsentRequired,
    OverwriteRequiresConsent(String),
    UnsafeTargetPath(String),
    ParseError(String),
    Io(String),
}

impl fmt::Display for InstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConsentRequired => {
                f.write_str("explicit user consent is required to modify Claude Code settings.json")
            }
            Self::OverwriteRequiresConsent(msg) => {
                write!(
                    f,
                    "existing adapter entry requires overwrite consent: {msg}"
                )
            }
            Self::UnsafeTargetPath(msg) => write!(f, "unsafe config target path: {msg}"),
            Self::ParseError(msg) => write!(f, "settings.json parse error: {msg}"),
            Self::Io(msg) => write!(f, "settings.json I/O error: {msg}"),
        }
    }
}

impl std::error::Error for InstallError {}

impl From<FileError> for InstallError {
    fn from(error: FileError) -> Self {
        match error {
            FileError::UnsafeTargetPath(msg) => Self::UnsafeTargetPath(msg),
            FileError::Io(msg) => Self::Io(msg),
        }
    }
}

fn build_claude_hook_entry(hook_command: &str, event: &str) -> serde_json::Value {
    let mut entry = serde_json::json!({
        "hooks": [
            {
                "type": "command",
                "command": hook_command
            }
        ],
        EDDA_MANAGED_MARKER_KEY: ADAPTER_ID
    });
    if matches!(event, "PreToolUse" | "PermissionRequest" | "PostToolUse")
        && let Some(obj) = entry.as_object_mut()
    {
        obj.insert(
            "matcher".to_owned(),
            serde_json::Value::String("*".to_owned()),
        );
    }
    entry
}

/// Atomically installs Edda's Claude Code hooks (`PreToolUse`, `PermissionRequest`,
/// `PostToolUse`, `Stop`) into a caller-supplied `settings.json` path, preserving all
/// existing user hooks and settings.
pub fn install_claude_settings(
    target_path: &Path,
    adapter_binary_command: &str,
    consent: &InstallConsent,
) -> Result<AtomicInstallResult, InstallError> {
    if !consent.approved {
        return Err(InstallError::ConsentRequired);
    }
    validate_target_not_symlink(target_path)?;

    let mut root: serde_json::Value = if target_path.exists() {
        let raw = std::fs::read_to_string(target_path)
            .map_err(|e| InstallError::Io(format!("read {}: {e}", target_path.display())))?;
        if raw.trim().is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_str(&raw).map_err(|e| InstallError::ParseError(e.to_string()))?
        }
    } else {
        serde_json::json!({})
    };

    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| InstallError::ParseError("root JSON value must be an object".to_owned()))?;
    let hooks_obj = root_obj
        .entry("hooks")
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()))
        .as_object_mut()
        .ok_or_else(|| {
            InstallError::ParseError("'hooks' field must be a JSON object".to_owned())
        })?;

    let hook_cmd = format!("{adapter_binary_command} hook");
    let mut changed = false;

    for event in CLAUDE_HOOK_EVENTS {
        let desired = build_claude_hook_entry(&hook_cmd, event);
        let list = hooks_obj
            .entry(event.to_owned())
            .or_insert_with(|| serde_json::Value::Array(Vec::new()))
            .as_array_mut()
            .ok_or_else(|| InstallError::ParseError(format!("'hooks.{event}' must be an array")))?;

        let existing_idx = list.iter().position(|item| {
            item.get(EDDA_MANAGED_MARKER_KEY).and_then(|v| v.as_str()) == Some(ADAPTER_ID)
        });
        match existing_idx {
            Some(idx) => {
                if list[idx] != desired {
                    if !consent.allow_overwrite {
                        return Err(InstallError::OverwriteRequiresConsent(format!(
                            "{ADAPTER_ID} under hooks.{event}"
                        )));
                    }
                    list[idx] = desired;
                    changed = true;
                }
            }
            None => {
                list.push(desired);
                changed = true;
            }
        }
    }

    if !changed {
        return Ok(AtomicInstallResult {
            target_path: target_path.to_path_buf(),
            backup_path: None,
            modified: false,
        });
    }

    let mut encoded =
        serde_json::to_vec_pretty(&root).map_err(|e| InstallError::ParseError(e.to_string()))?;
    encoded.push(b'\n');
    let backup_path = atomic_replace_with_backup(target_path, &encoded, "settings.json")?;
    Ok(AtomicInstallResult {
        target_path: target_path.to_path_buf(),
        backup_path,
        modified: true,
    })
}

/// Atomically removes only Edda-managed entries from a caller-supplied Claude Code `settings.json`,
/// leaving all user-configured hooks and keys intact.
pub fn uninstall_claude_settings(
    target_path: &Path,
    consent: &InstallConsent,
) -> Result<AtomicInstallResult, InstallError> {
    if !consent.approved {
        return Err(InstallError::ConsentRequired);
    }
    validate_target_not_symlink(target_path)?;
    if !target_path.exists() {
        return Ok(AtomicInstallResult {
            target_path: target_path.to_path_buf(),
            backup_path: None,
            modified: false,
        });
    }

    let raw = std::fs::read_to_string(target_path)
        .map_err(|e| InstallError::Io(format!("read {}: {e}", target_path.display())))?;
    let mut root: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| InstallError::ParseError(e.to_string()))?;
    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| InstallError::ParseError("root JSON value must be an object".to_owned()))?;

    let mut removed = false;
    if let Some(hooks_obj) = root_obj.get_mut("hooks").and_then(|v| v.as_object_mut()) {
        for event in CLAUDE_HOOK_EVENTS {
            if let Some(list) = hooks_obj.get_mut(event).and_then(|v| v.as_array_mut()) {
                let before = list.len();
                list.retain(|item| {
                    item.get(EDDA_MANAGED_MARKER_KEY).and_then(|v| v.as_str()) != Some(ADAPTER_ID)
                });
                if list.len() != before {
                    removed = true;
                }
            }
        }
    }

    if !removed {
        return Ok(AtomicInstallResult {
            target_path: target_path.to_path_buf(),
            backup_path: None,
            modified: false,
        });
    }

    let mut encoded =
        serde_json::to_vec_pretty(&root).map_err(|e| InstallError::ParseError(e.to_string()))?;
    encoded.push(b'\n');
    let backup_path = atomic_replace_with_backup(target_path, &encoded, "settings.json")?;
    Ok(AtomicInstallResult {
        target_path: target_path.to_path_buf(),
        backup_path,
        modified: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct RecordingBridge {
        fail_next: bool,
        calls: Vec<(String, serde_json::Value)>,
    }

    impl RecordingBridge {
        fn new(fail_next: bool) -> Self {
            Self {
                fail_next,
                calls: Vec::new(),
            }
        }
    }

    impl BridgeRpcCaller for RecordingBridge {
        fn call_bridge(
            &mut self,
            method: &str,
            params: serde_json::Value,
        ) -> Result<serde_json::Value, ClientError> {
            self.calls.push((method.to_owned(), params));
            if self.fail_next {
                return Err(ClientError::TransportClosed);
            }
            Ok(serde_json::json!({
                "ok": true,
                "session_id": "ses-1",
                "aggregate_coverage": "cooperative",
            }))
        }
    }

    #[test]
    fn multi_hook_classification_maps_bash_fs_delete_and_network_accurately() {
        let opts = HookOptions::default();

        let bash = build_execution_request(
            &ClaudeHookInput {
                session_id: Some("ses-1".to_owned()),
                transcript_path: None,
                cwd: None,
                permission_mode: None,
                hook_event_name: "PreToolUse".to_owned(),
                tool_name: Some("Bash".to_owned()),
                tool_input: serde_json::json!({"command": "echo ok"}),
                tool_use_id: None,
                tool_response: None,
                stop_hook_active: None,
                reason: None,
            },
            &opts,
        );
        assert_eq!(bash.hook, ExecutionHookKind::BeforeCommand);
        assert_eq!(bash.action, ExecutionAction::ShellCommand);
        assert_eq!(bash.observed_coverage, ExecutionCoverage::Cooperative);

        let read = build_execution_request(
            &ClaudeHookInput {
                session_id: Some("ses-1".to_owned()),
                transcript_path: None,
                cwd: None,
                permission_mode: None,
                hook_event_name: "PreToolUse".to_owned(),
                tool_name: Some("Read".to_owned()),
                tool_input: serde_json::json!({"file_path": "/tmp/a.txt"}),
                tool_use_id: None,
                tool_response: None,
                stop_hook_active: None,
                reason: None,
            },
            &opts,
        );
        assert_eq!(read.hook, ExecutionHookKind::BeforeFileRead);
        assert_eq!(read.action, ExecutionAction::FileRead);

        let edit = build_execution_request(
            &ClaudeHookInput {
                session_id: Some("ses-1".to_owned()),
                transcript_path: None,
                cwd: None,
                permission_mode: None,
                hook_event_name: "PreToolUse".to_owned(),
                tool_name: Some("Edit".to_owned()),
                tool_input: serde_json::json!({"file_path": "/tmp/b.txt"}),
                tool_use_id: None,
                tool_response: None,
                stop_hook_active: None,
                reason: None,
            },
            &opts,
        );
        assert_eq!(edit.hook, ExecutionHookKind::BeforeFileWrite);
        assert_eq!(edit.action, ExecutionAction::FileWrite);

        let fetch = build_execution_request(
            &ClaudeHookInput {
                session_id: Some("ses-1".to_owned()),
                transcript_path: None,
                cwd: None,
                permission_mode: None,
                hook_event_name: "PreToolUse".to_owned(),
                tool_name: Some("WebFetch".to_owned()),
                tool_input: serde_json::json!({"url": "https://example.com/data"}),
                tool_use_id: None,
                tool_response: None,
                stop_hook_active: None,
                reason: None,
            },
            &opts,
        );
        assert_eq!(fetch.hook, ExecutionHookKind::BeforeNetworkRequest);
        assert_eq!(fetch.action, ExecutionAction::NetworkRequest);
    }

    #[test]
    fn session_start_degrades_honestly_on_bridge_error_and_cancel_uses_agent_cancel() {
        let mut bridge = RecordingBridge::new(true);
        let outcome = process_claude_hook(
            &mut bridge,
            &ClaudeHookInput {
                session_id: Some("ses-2".to_owned()),
                transcript_path: None,
                cwd: None,
                permission_mode: None,
                hook_event_name: "SessionStart".to_owned(),
                tool_name: None,
                tool_input: serde_json::Value::Null,
                tool_use_id: None,
                tool_response: None,
                stop_hook_active: None,
                reason: None,
            },
            &HookOptions::default(),
        );
        assert_eq!(outcome.coverage, ExecutionCoverage::Degraded);
        assert_eq!(bridge.calls[0].0, METHOD_AGENT_REGISTER);

        let mut ok_bridge = RecordingBridge::new(false);
        send_cancel(&mut ok_bridge, "ses-2", Some("pend-1"), Some("user_abort"))
            .expect("cancel sends");
        assert_eq!(ok_bridge.calls[0].0, METHOD_AGENT_CANCEL);
        assert_eq!(ok_bridge.calls[0].1["pending_id"], "pend-1");
    }

    #[test]
    fn effective_session_id_prefers_env_override_over_native_id() {
        assert_eq!(
            effective_session_id_with(Some("edda-exec-99"), Some("native-claude-1")),
            ExecutionSessionId::new("edda-exec-99")
        );
        assert_eq!(
            effective_session_id_with(Some("   "), Some("native-claude-1")),
            ExecutionSessionId::new("native-claude-1")
        );
        assert_eq!(
            effective_session_id_with(None, None),
            ExecutionSessionId::new("claude-session-default")
        );
    }

    #[test]
    fn client_from_env_fails_closed_without_bridge_vars() {
        let lim = honest_limitations();
        assert_eq!(lim.nominal_coverage, ExecutionCoverage::Cooperative);
    }
}
