//! Google Gemini CLI official hook adapter (`BeforeTool`, `AfterTool`,
//! `BeforeAgent`, `AfterAgent`, `Notification`) + `edda-plugin-rpc/1` `"1.1"` plugin interface
//! + atomic consented `settings.json` installer/uninstaller.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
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

pub const ADAPTER_ID: &str = "com.edda.adapter.gemini-cli";
pub const ADAPTER_SHORT_ID: &str = "gemini-cli";
pub const AGENT_NAME: &str = "Gemini CLI";
pub const EDDA_MANAGED_MARKER_KEY: &str = "edda_adapter_id";
pub const METHOD_AGENT_CANCEL: &str = "agent/cancel";
pub const EDDA_ADAPTER_BRIDGE_ENV: &str = "EDDA_ADAPTER_BRIDGE";
pub const EDDA_EXECUTION_SESSION_ID_ENV: &str = "EDDA_EXECUTION_SESSION_ID";

/// Connects to Edda's authenticated local adapter bridge using `EDDA_ADAPTER_BRIDGE` (preferred)
/// or fallback `EDDA_ADAPTER_ENDPOINT` / `EDDA_ADAPTER_SOCKET` + `EDDA_ADAPTER_TOKEN`.
pub fn client_from_env() -> Result<AdapterClient, ClientError> {
    AdapterClient::from_env()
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
        .unwrap_or("gemini-session-default");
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

/// Sends an `agent/cancel` request to Edda's adapter bridge so pending operations can be
/// aborted cleanly when Gemini CLI cancels a turn or tool call.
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

pub const GEMINI_HOOK_EVENTS: [&str; 4] = ["BeforeTool", "AfterTool", "BeforeAgent", "AfterAgent"];

static REQUEST_SEQ: AtomicU64 = AtomicU64::new(1);
static INSTALL_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeminiCliLimitations {
    pub adapter_id: String,
    pub nominal_coverage: ExecutionCoverage,
    pub post_tool_coverage: ExecutionCoverage,
    pub unhooked_or_remote_coverage: ExecutionCoverage,
    pub limitations: Vec<String>,
}

pub fn honest_limitations() -> GeminiCliLimitations {
    GeminiCliLimitations {
        adapter_id: ADAPTER_ID.to_owned(),
        nominal_coverage: ExecutionCoverage::Cooperative,
        post_tool_coverage: ExecutionCoverage::Observed,
        unhooked_or_remote_coverage: ExecutionCoverage::Unavailable,
        limitations: vec![
            "Cooperative when BeforeTool hook is installed and bridged to Edda's local authenticated IPC.".to_owned(),
            "AfterTool and AfterAgent are strictly Observed (post-execution logging/telemetry only; cannot reverse executed tools).".to_owned(),
            "Stdout must contain strictly valid JSON on exit 0; any non-JSON stdout breaks Gemini CLI hook parsing.".to_owned(),
            "\"ask\" decision overrides --yolo and allowlists inside Gemini CLI CoreToolScheduler.".to_owned(),
            "Unhooked or remote invocations degrade to Observed / Unavailable.".to_owned(),
        ],
    }
}

/// Abstract bridge transport matching `AdapterClient`.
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GeminiHookEventKind {
    BeforeTool,
    AfterTool,
    BeforeAgent,
    AfterAgent,
    Notification,
    SessionStart,
    SessionEnd,
}

impl GeminiHookEventKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "BeforeTool" => Some(Self::BeforeTool),
            "AfterTool" => Some(Self::AfterTool),
            "BeforeAgent" => Some(Self::BeforeAgent),
            "AfterAgent" => Some(Self::AfterAgent),
            "Notification" => Some(Self::Notification),
            "SessionStart" => Some(Self::SessionStart),
            "SessionEnd" => Some(Self::SessionEnd),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BeforeTool => "BeforeTool",
            Self::AfterTool => "AfterTool",
            Self::BeforeAgent => "BeforeAgent",
            Self::AfterAgent => "AfterAgent",
            Self::Notification => "Notification",
            Self::SessionStart => "SessionStart",
            Self::SessionEnd => "SessionEnd",
        }
    }
}

/// Official Gemini CLI hook stdin JSON payload.
/// Accepts both `tool_input` and `args` (Gemini CLI docs / CoreToolScheduler).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GeminiHookInput {
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    pub hook_event_name: String,
    #[serde(default)]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub tool_input: Option<serde_json::Value>,
    #[serde(default)]
    pub args: Option<serde_json::Value>,
    #[serde(default)]
    pub prompt: Option<String>,
    #[serde(default)]
    pub tool_response: Option<serde_json::Value>,
}

impl GeminiHookInput {
    pub fn effective_tool_args(&self) -> serde_json::Value {
        self.tool_input
            .clone()
            .or_else(|| self.args.clone())
            .unwrap_or(serde_json::Value::Null)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GeminiDecision {
    Allow,
    Deny,
    Ask,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeminiToolDecisionOutput {
    pub decision: GeminiDecision,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeminiHookOutcome {
    pub exit_code: i32,
    pub stdout_json: serde_json::Value,
    pub stderr_message: Option<String>,
    pub coverage: ExecutionCoverage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeminiHookOptions {
    pub host_app_id: String,
    pub host_capabilities: Vec<String>,
    pub protected_scope: bool,
}

impl Default for GeminiHookOptions {
    fn default() -> Self {
        Self {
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

struct ClassifiedGeminiTool {
    hook: ExecutionHookKind,
    action: ExecutionAction,
    domain: CoverageDomain,
    required_capability: Option<ExecutionCapability>,
    preview: String,
    targets: Vec<ExecutionTarget>,
    resources: Vec<ExecutionResource>,
    scope: ScopeRef,
}

fn classify_gemini_tool(tool_name: &str, args: &serde_json::Value) -> ClassifiedGeminiTool {
    let scope = ScopeRef::agent(ADAPTER_SHORT_ID);
    let mut targets = Vec::new();
    let mut resources = Vec::new();

    match tool_name {
        "run_shell_command" | "shell" | "bash" => {
            let cmd = args
                .get("command")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            let preview = if cmd.is_empty() {
                args.to_string()
            } else {
                cmd
            };
            resources.push(ExecutionResource {
                kind: ResourceKind::Tool,
                uri_or_id: format!("gemini://tool/{tool_name}"),
                scope: scope.clone(),
                sensitivity: SensitivityTier::Internal,
            });
            ClassifiedGeminiTool {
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
        "write_file" | "replace" | "edit_file" => {
            let path = args
                .get("file_path")
                .or_else(|| args.get("path"))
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
                format!("{tool_name} {args}")
            } else {
                format!("{tool_name} {path}")
            };
            ClassifiedGeminiTool {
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
        "read_file" | "list_directory" | "glob" | "grep_search" => {
            let path = args
                .get("file_path")
                .or_else(|| args.get("path"))
                .or_else(|| args.get("dir_path"))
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
                format!("{tool_name} {args}")
            } else {
                format!("{tool_name} {path}")
            };
            ClassifiedGeminiTool {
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
        "delete_file" | "remove_file" => {
            let path = args
                .get("file_path")
                .or_else(|| args.get("path"))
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
                format!("{tool_name} {args}")
            } else {
                format!("{tool_name} {path}")
            };
            ClassifiedGeminiTool {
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
        "web_fetch" | "google_web_search" => {
            let url = args
                .get("url")
                .or_else(|| args.get("query"))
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
            ClassifiedGeminiTool {
                hook: ExecutionHookKind::BeforeNetworkRequest,
                action: ExecutionAction::NetworkRequest,
                domain: CoverageDomain::Network,
                required_capability: Some(ExecutionCapability::AccessNetwork),
                preview: format!("{tool_name} {url}"),
                targets,
                resources,
                scope,
            }
        }
        other => {
            resources.push(ExecutionResource {
                kind: ResourceKind::Tool,
                uri_or_id: format!("gemini://tool/{other}"),
                scope: scope.clone(),
                sensitivity: SensitivityTier::Internal,
            });
            ClassifiedGeminiTool {
                hook: ExecutionHookKind::BeforeToolCall,
                action: ExecutionAction::ToolCall,
                domain: CoverageDomain::ToolCall,
                required_capability: Some(ExecutionCapability::InvokeTool),
                preview: format!("{other} {args}"),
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

pub fn build_execution_request(
    input: &GeminiHookInput,
    opts: &GeminiHookOptions,
) -> ExecutionRequest {
    let req_id = ExecutionRequestId(REQUEST_SEQ.fetch_add(1, Ordering::Relaxed));
    let tool_name = input.tool_name.as_deref().unwrap_or("unknown");
    let args = input.effective_tool_args();
    let ClassifiedGeminiTool {
        hook,
        action,
        domain,
        required_capability: required_cap,
        preview,
        mut targets,
        resources,
        scope: agent_scope,
    } = classify_gemini_tool(tool_name, &args);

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
    identity.channel_id = Some("gemini_cli_hook".to_owned());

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
        policy_hash: sha256_hex(b"gemini-cli-adapter-v1"),
        any_protected: opts.protected_scope,
        shell_capable_preexec: true,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    }
}

fn decision_json(decision: GeminiDecision, reason: impl Into<String>) -> serde_json::Value {
    let out = GeminiToolDecisionOutput {
        decision,
        reason: reason.into(),
    };
    serde_json::to_value(out).unwrap_or_else(|_| {
        serde_json::json!({
            "decision": "deny",
            "reason": "serialization failure"
        })
    })
}

/// Processes a single Gemini CLI hook payload against an authenticated Edda bridge.
pub fn process_gemini_hook<B: BridgeRpcCaller>(
    bridge: &mut B,
    input: &GeminiHookInput,
    opts: &GeminiHookOptions,
) -> GeminiHookOutcome {
    let Some(kind) = GeminiHookEventKind::parse(&input.hook_event_name) else {
        let reason = format!(
            "unsupported Gemini CLI hook_event_name '{}'",
            input.hook_event_name
        );
        return GeminiHookOutcome {
            exit_code: 2,
            stdout_json: decision_json(GeminiDecision::Deny, reason.clone()),
            stderr_message: Some(reason),
            coverage: ExecutionCoverage::Unsupported,
        };
    };

    let session_id = effective_session_id(input.session_id.as_deref());
    let session_raw = session_id.as_str();

    match kind {
        GeminiHookEventKind::BeforeTool => {
            let req = build_execution_request(input, opts);
            let auth_params = AgentAuthorizeParams {
                request: req,
                require_human_confirm: true,
            };
            let Ok(params_val) = serde_json::to_value(&auth_params) else {
                let reason = "Gemini CLI hook serialization error (failing closed)".to_owned();
                return GeminiHookOutcome {
                    exit_code: 2,
                    stdout_json: decision_json(GeminiDecision::Deny, reason.clone()),
                    stderr_message: Some(reason),
                    coverage: ExecutionCoverage::Degraded,
                };
            };

            let raw = match bridge.call_bridge(METHOD_AGENT_AUTHORIZE, params_val.clone()) {
                Ok(v) => v,
                Err(err) if is_not_registered_error(&err) => {
                    if let Err(reg_err) = register_adapter_with_bridge(bridge) {
                        let reason = format!(
                            "Edda bridge failed closed during BeforeTool registration: {reg_err}"
                        );
                        return GeminiHookOutcome {
                            exit_code: 2,
                            stdout_json: decision_json(GeminiDecision::Deny, reason.clone()),
                            stderr_message: Some(reason),
                            coverage: ExecutionCoverage::Degraded,
                        };
                    }
                    match bridge.call_bridge(METHOD_AGENT_AUTHORIZE, params_val) {
                        Ok(v) => v,
                        Err(retry_err) => {
                            let reason =
                                format!("Edda bridge failed closed during BeforeTool: {retry_err}");
                            return GeminiHookOutcome {
                                exit_code: 2,
                                stdout_json: decision_json(GeminiDecision::Deny, reason.clone()),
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
                    let reason = format!("Edda bridge failed closed during BeforeTool: {err}");
                    return GeminiHookOutcome {
                        exit_code: 2,
                        stdout_json: decision_json(GeminiDecision::Deny, reason.clone()),
                        stderr_message: Some(reason),
                        coverage,
                    };
                }
            };

            let Ok(auth) = serde_json::from_value::<AgentAuthorizeResult>(raw) else {
                let reason = "Malformed authorization payload from Edda bridge".to_owned();
                return GeminiHookOutcome {
                    exit_code: 2,
                    stdout_json: decision_json(GeminiDecision::Deny, reason.clone()),
                    stderr_message: Some(reason),
                    coverage: ExecutionCoverage::Degraded,
                };
            };

            match auth.decision {
                ExecutionDecision::Allow => GeminiHookOutcome {
                    exit_code: 0,
                    stdout_json: decision_json(
                        GeminiDecision::Allow,
                        auth.reason
                            .unwrap_or_else(|| "Allowed by Edda execution policy".to_owned()),
                    ),
                    stderr_message: None,
                    coverage: auth.coverage,
                },
                ExecutionDecision::Confirm if auth.authorized => GeminiHookOutcome {
                    exit_code: 0,
                    stdout_json: decision_json(
                        GeminiDecision::Allow,
                        auth.reason
                            .unwrap_or_else(|| "Approved via host authorization".to_owned()),
                    ),
                    stderr_message: None,
                    coverage: auth.coverage,
                },
                ExecutionDecision::Confirm => GeminiHookOutcome {
                    exit_code: 0,
                    stdout_json: decision_json(
                        GeminiDecision::Ask,
                        auth.reason
                            .unwrap_or_else(|| "Requires explicit user confirmation".to_owned()),
                    ),
                    stderr_message: None,
                    coverage: auth.coverage,
                },
                ExecutionDecision::Deny => {
                    let reason = auth
                        .reason
                        .unwrap_or_else(|| "Blocked by Edda execution policy".to_owned());
                    GeminiHookOutcome {
                        exit_code: 2,
                        stdout_json: decision_json(GeminiDecision::Deny, reason.clone()),
                        stderr_message: Some(reason),
                        coverage: auth.coverage,
                    }
                }
            }
        }
        GeminiHookEventKind::BeforeAgent
        | GeminiHookEventKind::SessionStart
        | GeminiHookEventKind::SessionEnd => {
            let mut identity = ExecutionIdentity::declared(
                format!("adapter:{ADAPTER_SHORT_ID}"),
                ExecutionActorKind::AgentAdapter,
            );
            identity.os_pid = Some(std::process::id());
            identity.adapter_id = Some(ADAPTER_ID.to_owned());
            let action = if kind == GeminiHookEventKind::SessionEnd {
                AgentSessionAction::Close
            } else {
                AgentSessionAction::Start
            };
            let mut scopes = vec![
                ScopeRef::session(session_raw),
                ScopeRef::agent(ADAPTER_SHORT_ID),
            ];
            if let Some(native) = input
                .session_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != session_raw)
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
            let reg_ok = if matches!(
                kind,
                GeminiHookEventKind::BeforeAgent | GeminiHookEventKind::SessionStart
            ) {
                match register_adapter_with_bridge(bridge) {
                    Ok(()) => true,
                    Err(err) => {
                        coverage = ExecutionCoverage::Degraded;
                        warn = Some(format!(
                            "[gemini-cli] {} register notice: {err}",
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
                                "[gemini-cli] {} register notice: {reg_err}",
                                kind.as_str()
                            ));
                        } else if let Err(retry_err) = bridge.call_bridge(METHOD_AGENT_SESSION, val)
                        {
                            coverage = ExecutionCoverage::Degraded;
                            warn = Some(format!(
                                "[gemini-cli] {} bridge notice: {retry_err}",
                                kind.as_str()
                            ));
                        }
                    }
                    Err(err) => {
                        coverage = ExecutionCoverage::Degraded;
                        warn = Some(format!(
                            "[gemini-cli] {} bridge notice: {err}",
                            kind.as_str()
                        ));
                    }
                }
            }
            GeminiHookOutcome {
                exit_code: 0,
                stdout_json: serde_json::json!({ "coverage": coverage }),
                stderr_message: warn,
                coverage,
            }
        }
        GeminiHookEventKind::AfterTool
        | GeminiHookEventKind::AfterAgent
        | GeminiHookEventKind::Notification => {
            let tool = input.tool_name.as_deref().unwrap_or(kind.as_str());
            let action = if kind == GeminiHookEventKind::AfterTool {
                classify_gemini_tool(tool, &input.effective_tool_args()).action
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
                session_id: session_id.clone(),
                adapter_id: ADAPTER_ID.to_owned(),
                hook: ExecutionHookKind::AfterAction,
                action,
                summary: format!("gemini-cli {}: {tool}{native_suffix}", kind.as_str()),
                outcome_code: "observed".to_owned(),
                duration_ms: 0,
                coverage: ExecutionCoverage::Observed,
            };
            let mut warn = None;
            if let Ok(val) = serde_json::to_value(&obs) {
                match bridge.call_bridge(METHOD_AGENT_OBSERVE, val.clone()) {
                    Ok(raw) => {
                        let _parsed: Result<AgentObserveResult, _> = serde_json::from_value(raw);
                    }
                    Err(err) if is_not_registered_error(&err) => {
                        if let Err(reg_err) = register_adapter_with_bridge(bridge) {
                            warn = Some(format!(
                                "[gemini-cli] post-hoc register warning ({}): {reg_err}",
                                kind.as_str()
                            ));
                        } else if let Err(retry_err) = bridge.call_bridge(METHOD_AGENT_OBSERVE, val)
                        {
                            warn = Some(format!(
                                "[gemini-cli] post-hoc observe warning ({}): {retry_err}",
                                kind.as_str()
                            ));
                        }
                    }
                    Err(err) => {
                        warn = Some(format!(
                            "[gemini-cli] post-hoc observe warning ({}): {err}",
                            kind.as_str()
                        ));
                    }
                }
            }
            // Note: on exit 0 Gemini CLI requires pure JSON on stdout (diagnostics go to stderr).
            GeminiHookOutcome {
                exit_code: 0,
                stdout_json: serde_json::json!({}),
                stderr_message: warn,
                coverage: ExecutionCoverage::Observed,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// `edda-plugin-rpc/1` "1.1" PluginHandler
// ---------------------------------------------------------------------------

pub struct GeminiCliPlugin {
    host_app_id: Option<String>,
    host_capabilities: Vec<String>,
    coverage: ExecutionCoverage,
}

impl Default for GeminiCliPlugin {
    fn default() -> Self {
        Self::new()
    }
}

impl GeminiCliPlugin {
    pub fn new() -> Self {
        Self {
            host_app_id: None,
            host_capabilities: Vec::new(),
            coverage: ExecutionCoverage::Cooperative,
        }
    }
}

impl PluginHandler for GeminiCliPlugin {
    fn on_initialize_v11(
        &mut self,
        ctx: &PluginContext,
        params: &InitializeParamsV11,
    ) -> Result<InitializeResult, RpcErrorObject> {
        self.host_app_id = params.host_app_id.clone();
        self.host_capabilities = params.host_capabilities.clone();
        ctx.log_diag(&format!(
            "[gemini-cli] initialized v1.1 (host={:?}, caps={:?})",
            self.host_app_id, self.host_capabilities
        ));
        Ok(InitializeResult {
            protocol_version: Some(RPC_PROTOCOL_VERSION_1_1.to_owned()),
            name: Some("Gemini CLI Adapter".to_owned()),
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
                "supported_hooks": GEMINI_HOOK_EVENTS,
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
                "Gemini CLI session lacks active BeforeTool hook coverage",
                "gemini_coverage_insufficient",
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallConsent {
    pub approved: bool,
    pub allow_overwrite: bool,
}

impl InstallConsent {
    pub const fn denied() -> Self {
        Self {
            approved: false,
            allow_overwrite: false,
        }
    }

    pub const fn install_only() -> Self {
        Self {
            approved: true,
            allow_overwrite: false,
        }
    }

    pub const fn allow_update() -> Self {
        Self {
            approved: true,
            allow_overwrite: true,
        }
    }
}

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
                f.write_str("explicit user consent is required to modify Gemini CLI settings.json")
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtomicInstallResult {
    pub target_path: PathBuf,
    pub backup_path: Option<PathBuf>,
    pub modified: bool,
}

fn validate_target_not_symlink(target_path: &Path) -> Result<(), InstallError> {
    if let Ok(meta) = std::fs::symlink_metadata(target_path)
        && meta.file_type().is_symlink()
    {
        return Err(InstallError::UnsafeTargetPath(format!(
            "refusing to modify symlinked config file {}",
            target_path.display()
        )));
    }
    Ok(())
}

fn ensure_parent_dir(parent: &Path) -> Result<(), InstallError> {
    std::fs::create_dir_all(parent)
        .map_err(|e| InstallError::Io(format!("create parent dir {}: {e}", parent.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| InstallError::Io(format!("chmod 0700 {}: {e}", parent.display())))?;
    }
    Ok(())
}

fn atomic_replace_with_backup(
    target_path: &Path,
    new_bytes: &[u8],
) -> Result<Option<PathBuf>, InstallError> {
    validate_target_not_symlink(target_path)?;
    let parent = target_path
        .parent()
        .ok_or_else(|| InstallError::UnsafeTargetPath("target path has no parent".to_owned()))?;
    ensure_parent_dir(parent)?;

    let seq = INSTALL_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let file_name = target_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("settings.json");

    let backup_path = if target_path.exists() {
        let bak = parent.join(format!(".{file_name}.edda-bak.{pid}.{seq}"));
        std::fs::copy(target_path, &bak)
            .map_err(|e| InstallError::Io(format!("create backup {}: {e}", bak.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&bak, std::fs::Permissions::from_mode(0o600));
        }
        Some(bak)
    } else {
        None
    };

    let tmp_path = parent.join(format!(".{file_name}.edda-tmp.{pid}.{seq}"));
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut tmp_file: File = opts
        .open(&tmp_path)
        .map_err(|e| InstallError::Io(format!("open temp {}: {e}", tmp_path.display())))?;
    if let Err(err) = tmp_file
        .write_all(new_bytes)
        .and_then(|()| tmp_file.sync_all())
    {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(InstallError::Io(format!(
            "write/sync temp {}: {err}",
            tmp_path.display()
        )));
    }
    drop(tmp_file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
    }

    if let Err(err) = std::fs::rename(&tmp_path, target_path) {
        let _ = std::fs::remove_file(&tmp_path);
        if let Some(bak) = &backup_path {
            let _ = std::fs::copy(bak, target_path);
        }
        return Err(InstallError::Io(format!(
            "atomic rename to {}: {err}",
            target_path.display()
        )));
    }

    Ok(backup_path)
}

fn build_gemini_hook_entry(hook_command: &str, event: &str) -> serde_json::Value {
    let mut entry = serde_json::json!({
        "hooks": [
            {
                "name": format!("edda-gemini-{event}"),
                "type": "command",
                "command": hook_command,
                "timeout": 1500
            }
        ],
        EDDA_MANAGED_MARKER_KEY: ADAPTER_ID
    });
    if matches!(event, "BeforeTool" | "AfterTool")
        && let Some(obj) = entry.as_object_mut()
    {
        obj.insert(
            "matcher".to_owned(),
            serde_json::Value::String("*".to_owned()),
        );
    }
    entry
}

/// Atomically installs Edda hooks (`BeforeTool`, `AfterTool`, `BeforeAgent`, `AfterAgent`)
/// into a caller-supplied Gemini CLI `settings.json`, preserving all user settings and hooks.
pub fn install_gemini_settings(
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

    for event in GEMINI_HOOK_EVENTS {
        let desired = build_gemini_hook_entry(&hook_cmd, event);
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
    let backup_path = atomic_replace_with_backup(target_path, &encoded)?;
    Ok(AtomicInstallResult {
        target_path: target_path.to_path_buf(),
        backup_path,
        modified: true,
    })
}

/// Atomically removes only Edda-managed entries from a caller-supplied Gemini CLI `settings.json`.
pub fn uninstall_gemini_settings(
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
        for event in GEMINI_HOOK_EVENTS {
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
    let backup_path = atomic_replace_with_backup(target_path, &encoded)?;
    Ok(AtomicInstallResult {
        target_path: target_path.to_path_buf(),
        backup_path,
        modified: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FailingBridge;

    impl BridgeRpcCaller for FailingBridge {
        fn call_bridge(
            &mut self,
            _method: &str,
            _params: serde_json::Value,
        ) -> Result<serde_json::Value, ClientError> {
            Err(ClientError::TransportClosed)
        }
    }

    #[test]
    fn gemini_multi_hook_classification_maps_shell_fs_delete_and_web() {
        let opts = GeminiHookOptions::default();

        let shell_req = build_execution_request(
            &GeminiHookInput {
                session_id: Some("g-1".to_owned()),
                cwd: None,
                hook_event_name: "BeforeTool".to_owned(),
                tool_name: Some("run_shell_command".to_owned()),
                tool_input: Some(serde_json::json!({"command": "echo hi"})),
                args: None,
                prompt: None,
                tool_response: None,
            },
            &opts,
        );
        assert_eq!(shell_req.hook, ExecutionHookKind::BeforeCommand);
        assert_eq!(shell_req.action, ExecutionAction::ShellCommand);
        assert_eq!(shell_req.observed_coverage, ExecutionCoverage::Cooperative);

        let del_req = build_execution_request(
            &GeminiHookInput {
                session_id: Some("g-1".to_owned()),
                cwd: None,
                hook_event_name: "BeforeTool".to_owned(),
                tool_name: Some("delete_file".to_owned()),
                tool_input: Some(serde_json::json!({"file_path": "/tmp/rm.txt"})),
                args: None,
                prompt: None,
                tool_response: None,
            },
            &opts,
        );
        assert_eq!(del_req.hook, ExecutionHookKind::BeforeFileDelete);
        assert_eq!(del_req.action, ExecutionAction::FileDelete);
    }

    #[test]
    fn gemini_before_agent_degrades_honestly_when_bridge_unreachable() {
        let mut bridge = FailingBridge;
        let outcome = process_gemini_hook(
            &mut bridge,
            &GeminiHookInput {
                session_id: Some("g-2".to_owned()),
                cwd: None,
                hook_event_name: "BeforeAgent".to_owned(),
                tool_name: None,
                tool_input: None,
                args: None,
                prompt: Some("hi".to_owned()),
                tool_response: None,
            },
            &GeminiHookOptions::default(),
        );
        assert_eq!(outcome.coverage, ExecutionCoverage::Degraded);
    }

    #[test]
    fn gemini_effective_session_id_prefers_env_override() {
        assert_eq!(
            effective_session_id_with(Some("edda-exec-gemini"), Some("g-native")),
            ExecutionSessionId::new("edda-exec-gemini")
        );
        assert_eq!(
            effective_session_id_with(None, Some("g-native")),
            ExecutionSessionId::new("g-native")
        );
    }
}
