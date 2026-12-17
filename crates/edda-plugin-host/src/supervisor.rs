//! Cross-platform external plugin process supervisor, clean environment builder,
//! lazy activation triggers, crash-loop protection, atomic hook bitmask syncing,
//! and `PolicyPluginEvaluator` + `ExecutionPluginEvaluator` implementations.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use edda_security_core::execution::{
    CoverageDomain, ExecutionAction, ExecutionContext, ExecutionCoordinator, ExecutionCoverage,
    ExecutionDecision, ExecutionEvaluationVerdict, ExecutionHookKind, ExecutionPluginEvaluator,
    ExecutionRequest, ExecutionRequestId,
};
use edda_security_core::identity::{ExecutionActor, ExecutionActorKind, ExecutionIdentity};
use edda_security_core::policy::{
    PolicyDecisionKind, PolicyEnforcement, PolicyEvaluationRequest, PolicyHookKind,
    PolicyPluginEvaluator, PolicyPluginVerdict, WriteSource,
};
use edda_security_core::protection::ProtectionTargetDigest;
use edda_security_core::scopes::{HostContextSnapshot, ScopeRef};
use serde::{Deserialize, Serialize};

use crate::adapters::{
    AdapterRegistry, AdapterRegistryConfig, classify_tool_call_hooks, validate_plugin_role,
};
use crate::bus::{AdapterLifecyclePhase, PluginEventBus, PluginEventKind, PluginEventPayload};
use crate::capabilities::{
    ConsentEvaluation, ConsentRecord, ExecutionFingerprintBinding, PluginCapability, PluginState,
    authorize_host_method, compute_execution_capability_fingerprint, evaluate_execution_consent,
    hash_file_sha256, redact_terminal_buffer_for_plugin,
};
use crate::host_profile::HostAppConfig;
use crate::manifest::{
    DiscoveredManifestEntry, InvalidManifestEntry, NotificationLevel, PluginKind, PluginManifest,
    ValidatedManifest, discover_manifests_in_dirs,
};
use crate::rpc::{
    AgentAuthorizeParams, AgentAuthorizeResult, AgentObserveParams, AgentObserveResult,
    AgentRegisterParams, AgentSessionParams, AgentToolCallParams, AgentToolCallResult,
    COMMAND_EXECUTE_TIMEOUT, DiagnosticRingBuffer, ERR_CAPABILITY_DENIED, ERR_INTERNAL,
    ERR_INVALID_PARAMS, ERR_METHOD_NOT_FOUND, ERR_PROTECTED_REJECTED, ExecutionCoverageParams,
    ExecutionCoverageResult, ExecutionEvaluateParams, ExecutionVerdictResult, InitializeParams,
    METHOD_AGENT_AUTHORIZE, METHOD_AGENT_OBSERVE, METHOD_AGENT_REGISTER, METHOD_AGENT_SESSION,
    METHOD_AGENT_TOOL_CALL, METHOD_EXECUTION_COVERAGE, METHOD_EXECUTION_EVALUATE,
    POLICY_EVALUATE_TIMEOUT, RPC_PROTOCOL_VERSION, RpcConnection, RpcErrorObject, RpcEventSink,
    RpcHostHandler, RpcTransportError,
};
use crate::{
    HostActionError, HostContextProvider, NullContextProvider, NullHostContextProvider,
    PluginHostContextProvider, PluginNotification,
};

pub const CRASH_LOOP_WINDOW: Duration = Duration::from_secs(30);
pub const CRASH_LOOP_MAX_CRASHES: usize = 3;
pub const MAX_CONCURRENT_EXECUTION_EVALUATIONS: usize = 32;
const CRASH_BACKOFFS: [Duration; 3] = [
    Duration::from_millis(250),
    Duration::from_millis(1_000),
    Duration::from_millis(3_000),
];
const MAX_READ_BUFFER_LINES: usize = 2_000;
const DEFAULT_READ_BUFFER_LINES: usize = 200;
const MAX_NOTIFICATION_QUEUE: usize = 128;

/// Minimal host policy override for a plugin hook (`<plugin_id>:<hook>` or `<plugin_id>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginPolicyOverride {
    pub enabled: bool,
    pub enforcement: PolicyEnforcement,
}

impl Default for PluginPolicyOverride {
    fn default() -> Self {
        Self {
            enabled: true,
            enforcement: PolicyEnforcement::Mandatory,
        }
    }
}

/// Configuration snapshot supplied to [`PluginHost::reload`].
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PluginHostConfig {
    pub search_dirs: Vec<PathBuf>,
    pub data_root: Option<PathBuf>,
    pub locale: String,
    pub enabled_plugins: BTreeSet<String>,
    pub consented_plugins: BTreeMap<String, ConsentRecord>,
    pub plugin_settings: BTreeMap<String, BTreeMap<String, serde_json::Value>>,
    pub policy_overrides: BTreeMap<String, PluginPolicyOverride>,
}

/// Immutable UI/CLI snapshot of a discovered manifest plugin and its runtime state.
#[derive(Debug, Clone, PartialEq)]
pub struct PluginRecordSnapshot {
    pub id: String,
    pub kind: PluginKind,
    pub name: String,
    pub version: String,
    pub author: String,
    pub description: String,
    pub plugin_root: PathBuf,
    pub resolved_entrypoint: Option<PathBuf>,
    pub entrypoint_sha256: Option<String>,
    pub capability_fingerprint: Option<String>,
    pub negotiated_protocol: Option<String>,
    pub capabilities: Vec<PluginCapability>,
    pub events: Vec<PluginEventKind>,
    pub policies: Vec<PolicyHookKind>,
    pub execution_policies: Vec<ExecutionHookKind>,
    pub state: PluginState,
    pub enabled: bool,
    pub stderr_lines: Vec<String>,
    pub outbound_dropped: u64,
    pub frame_too_large_count: u64,
    pub manifest: Option<PluginManifest>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginHostError {
    NotFound(String),
    NotPermitted(String),
    Incompatible(String),
    SpawnFailed(String),
    Rpc(RpcTransportError),
}

impl fmt::Display for PluginHostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(id) => write!(f, "plugin '{id}' not found"),
            Self::NotPermitted(msg) => write!(f, "plugin not permitted: {msg}"),
            Self::Incompatible(msg) => write!(f, "plugin incompatible: {msg}"),
            Self::SpawnFailed(msg) => write!(f, "failed to spawn plugin: {msg}"),
            Self::Rpc(err) => write!(f, "plugin RPC error: {err}"),
        }
    }
}

impl std::error::Error for PluginHostError {}

/// Builds the minimal clean environment map passed to a spawned external plugin process
/// (`EDDA_PLUGIN_PROTOCOL = "1.0"`).
pub fn build_clean_plugin_env<'a, I>(
    parent_vars: I,
    plugin_id: &str,
    data_dir: &Path,
    locale: &str,
) -> BTreeMap<String, String>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    build_clean_plugin_env_for_protocol(
        parent_vars,
        plugin_id,
        data_dir,
        locale,
        RPC_PROTOCOL_VERSION,
        None,
    )
}

/// Builds the minimal clean environment map with explicit negotiated protocol version and
/// optional host application ID (`EDDA_HOST_APP_ID`).
pub fn build_clean_plugin_env_for_protocol<'a, I>(
    parent_vars: I,
    plugin_id: &str,
    data_dir: &Path,
    locale: &str,
    protocol_version: &str,
    host_app_id: Option<&str>,
) -> BTreeMap<String, String>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    let mut clean = BTreeMap::new();

    #[cfg(unix)]
    let allowlist: &[&str] = &["PATH", "HOME", "TMPDIR"];
    #[cfg(windows)]
    let allowlist: &[&str] = &[
        "SystemDrive",
        "WINDIR",
        "COMSPEC",
        "PATHEXT",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "SYSTEMROOT",
    ];
    #[cfg(not(any(unix, windows)))]
    let allowlist: &[&str] = &["PATH", "HOME", "TMPDIR"];

    for (key, val) in parent_vars {
        let matched = allowlist.iter().any(|allowed| {
            #[cfg(windows)]
            {
                key.eq_ignore_ascii_case(allowed)
            }
            #[cfg(not(windows))]
            {
                key == *allowed
            }
        });
        if matched && !val.is_empty() {
            clean.insert(key.to_owned(), val.to_owned());
        }
    }

    clean.insert(
        "EDDA_PLUGIN_PROTOCOL".to_owned(),
        protocol_version.to_owned(),
    );
    clean.insert("EDDA_PLUGIN_ID".to_owned(), plugin_id.to_owned());
    clean.insert(
        "EDDA_PLUGIN_DATA_DIR".to_owned(),
        data_dir.to_string_lossy().into_owned(),
    );
    clean.insert("EDDA_LOCALE".to_owned(), locale.to_owned());
    if let Some(app_id) = host_app_id {
        clean.insert("EDDA_HOST_APP_ID".to_owned(), app_id.to_owned());
    }
    clean
}

fn current_clean_env(
    plugin_id: &str,
    data_dir: &Path,
    locale: &str,
    protocol_version: &str,
    host_app_id: Option<&str>,
) -> BTreeMap<String, String> {
    let owned: Vec<(String, String)> = std::env::vars().collect();
    let refs = owned.iter().map(|(k, v)| (k.as_str(), v.as_str()));
    build_clean_plugin_env_for_protocol(
        refs,
        plugin_id,
        data_dir,
        locale,
        protocol_version,
        host_app_id,
    )
}

#[cfg(windows)]
mod win_job {
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;

    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;

    #[repr(C)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateJobObjectW(
            lp_job_attributes: *const core::ffi::c_void,
            lp_name: *const u16,
        ) -> *mut core::ffi::c_void;
        fn SetInformationJobObject(
            h_job: *mut core::ffi::c_void,
            job_object_information_class: i32,
            lp_job_object_information: *const core::ffi::c_void,
            cb_job_object_information_length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(
            h_job: *mut core::ffi::c_void,
            h_process: *mut core::ffi::c_void,
        ) -> i32;
        fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
    }

    pub(super) struct WindowsJobObject(*mut core::ffi::c_void);

    unsafe impl Send for WindowsJobObject {}
    unsafe impl Sync for WindowsJobObject {}

    impl WindowsJobObject {
        pub(super) fn attach(child: &Child) -> Option<Self> {
            let handle = unsafe { CreateJobObjectW(core::ptr::null(), core::ptr::null()) };
            if handle.is_null() {
                return None;
            }
            let mut info: JobObjectExtendedLimitInformation = unsafe { core::mem::zeroed() };
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let info_size = core::mem::size_of::<JobObjectExtendedLimitInformation>() as u32;
            let ok_set = unsafe {
                SetInformationJobObject(
                    handle,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&raw const info).cast(),
                    info_size,
                )
            };
            if ok_set == 0 {
                unsafe {
                    CloseHandle(handle);
                }
                return None;
            }
            let ok_assign = unsafe { AssignProcessToJobObject(handle, child.as_raw_handle()) };
            if ok_assign == 0 {
                unsafe {
                    CloseHandle(handle);
                }
                return None;
            }
            Some(Self(handle))
        }
    }

    impl Drop for WindowsJobObject {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }
}

struct RunningProcess {
    generation: u64,
    child: Child,
    #[cfg(windows)]
    job: Option<win_job::WindowsJobObject>,
    conn: Arc<RpcConnection>,
    expected_shutdown: bool,
}

struct ManagedPlugin {
    activation: Arc<Mutex<()>>,
    id: String,
    kind: PluginKind,
    name: String,
    version: String,
    author: String,
    description: String,
    plugin_root: PathBuf,
    validated: Option<ValidatedManifest>,
    capability_fingerprint: Option<String>,
    state: PluginState,
    enabled: bool,
    generation: u64,
    diagnostics: DiagnosticRingBuffer,
    running: Option<RunningProcess>,
    recent_crashes: VecDeque<Instant>,
    total_outbound_dropped: u64,
    total_frame_too_large: u64,
}

enum SupervisorEvent {
    TransportClosed { plugin_id: String, generation: u64 },
    ScheduleRestart { plugin_id: String, delay: Duration },
    Shutdown,
}

struct PendingRestart {
    plugin_id: String,
    at: Instant,
}

struct HostInner {
    policy_routes: BTreeMap<PolicyHookKind, Vec<(String, PolicyEnforcement)>>,
    execution_routes: BTreeMap<ExecutionHookKind, Vec<(String, PolicyEnforcement)>>,
    config: PluginHostConfig,
    plugins: BTreeMap<String, ManagedPlugin>,
    disabled_unconsented: BTreeSet<String>,
    host_generation: u64,
    next_generation: u64,
    notifications: VecDeque<PluginNotification>,
}

impl HostInner {
    fn new() -> Self {
        Self {
            config: PluginHostConfig {
                locale: "en".to_owned(),
                ..Default::default()
            },
            policy_routes: BTreeMap::new(),
            execution_routes: BTreeMap::new(),
            plugins: BTreeMap::new(),
            disabled_unconsented: BTreeSet::new(),
            host_generation: 1,
            next_generation: 1,
            notifications: VecDeque::new(),
        }
    }
}

struct HostShared {
    app_config: HostAppConfig,
    policy_mask: AtomicUsize,
    execution_hooks_mask: AtomicUsize,
    policy_epoch: AtomicU64,
    inflight_evaluations: AtomicUsize,
    inner: Mutex<HostInner>,
    bus: PluginEventBus,
    adapters: AdapterRegistry,
    coordinator: Mutex<Arc<ExecutionCoordinator>>,
    on_event_available_counts: [AtomicUsize; PluginEventKind::ALL.len()],
    context_provider: Mutex<Arc<dyn PluginHostContextProvider>>,
    host_context_provider: Mutex<Arc<dyn HostContextProvider>>,
    supervisor_tx: Mutex<Option<mpsc::Sender<SupervisorEvent>>>,
    supervisor_handle: Mutex<Option<JoinHandle<()>>>,
    shutting_down: AtomicBool,
}

struct EvalPermit<'a>(&'a AtomicUsize);

impl Drop for EvalPermit<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_eval_slot(counter: &AtomicUsize) -> Option<EvalPermit<'_>> {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur >= MAX_CONCURRENT_EXECUTION_EVALUATIONS {
            return None;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(EvalPermit(counter)),
            Err(observed) => cur = observed,
        }
    }
}

fn consented_capabilities(
    validated: &ValidatedManifest,
    consent: &ConsentRecord,
) -> Vec<PluginCapability> {
    validated
        .capabilities
        .iter()
        .copied()
        .filter(|cap| {
            consent
                .granted_capabilities
                .iter()
                .any(|granted| granted == cap.as_str())
        })
        .collect()
}

fn consented_events(
    validated: &ValidatedManifest,
    consent: &ConsentRecord,
    granted_caps: &[PluginCapability],
) -> Vec<PluginEventKind> {
    validated
        .events
        .iter()
        .copied()
        .filter(|ev| {
            ev.is_authorized_by(granted_caps)
                && consent
                    .granted_events
                    .iter()
                    .any(|granted| granted == ev.as_topic())
        })
        .collect()
}

fn compute_manifest_fingerprint(
    validated: &ValidatedManifest,
    entrypoint_sha256: &str,
    app_config: &HostAppConfig,
) -> String {
    let events: Vec<String> = validated
        .events
        .iter()
        .map(|e| e.as_topic().to_owned())
        .collect();
    let host_binding = if validated.negotiated_protocol >= (1, 1) {
        Some(app_config.app_id.as_str())
    } else {
        None
    };
    let kind_tag = if validated.manifest.kind == PluginKind::UtilityPlugin {
        None
    } else {
        Some(validated.manifest.kind.as_str())
    };
    compute_execution_capability_fingerprint(
        &validated.resolved_entrypoint,
        entrypoint_sha256,
        &validated.manifest.entrypoints.args,
        &validated.capabilities,
        &events,
        &validated.execution_policies,
        ExecutionFingerprintBinding {
            plugin_kind_tag: kind_tag,
            host_app_id: host_binding,
        },
    )
}

fn recompute_on_event_counts(
    plugins: &BTreeMap<String, ManagedPlugin>,
    counts: &[AtomicUsize; PluginEventKind::ALL.len()],
) {
    let mut next = [0usize; PluginEventKind::ALL.len()];
    for plugin in plugins.values() {
        if !plugin.enabled || !matches!(plugin.state, PluginState::Available) {
            continue;
        }
        let Some(validated) = plugin.validated.as_ref() else {
            continue;
        };
        for &ev in &validated.activation_events {
            if ev.is_authorized_by(&validated.capabilities) {
                next[ev.index()] += 1;
            }
        }
    }
    for (idx, val) in next.into_iter().enumerate() {
        counts[idx].store(val, Ordering::Release);
    }
}

struct HostRpcBridge {
    shared: Arc<HostShared>,
}

impl HostRpcBridge {
    fn evaluate_execution_with_host(&self, req: &ExecutionRequest) -> ExecutionEvaluationVerdict {
        let coord = {
            let guard = self
                .shared
                .coordinator
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(&guard)
        };
        let evaluator = HostSharedEvaluator(&self.shared);
        let mut primary = coord.evaluate(req, &[], &[], Some(&evaluator));
        let check_tool_call = req.hook == ExecutionHookKind::BeforeCommand
            || (req.hook != ExecutionHookKind::BeforeToolCall
                && coord.is_hook_interested(ExecutionHookKind::BeforeToolCall));
        if check_tool_call {
            let mut sec_req = req.clone();
            sec_req.request_id = ExecutionRequestId::next();
            sec_req.hook = ExecutionHookKind::BeforeToolCall;
            sec_req.action = ExecutionAction::ToolCall;
            sec_req.coverage_domain = CoverageDomain::ToolCall;
            let secondary = coord.evaluate(&sec_req, &[], &[], Some(&evaluator));
            primary.decision = primary.decision.max(secondary.decision);
            primary.host_decision = primary.host_decision.max(secondary.host_decision);
            primary.blocked_by_host_mandatory |= secondary.blocked_by_host_mandatory;
            primary.coverage_deficit |= secondary.coverage_deficit;
            if secondary.coverage_at_eval.strength_rank() < primary.coverage_at_eval.strength_rank()
            {
                primary.coverage_at_eval = secondary.coverage_at_eval;
            }
            primary.reasons.extend(secondary.reasons);
        }
        primary
    }
}

impl RpcHostHandler for HostRpcBridge {
    fn handle_request(
        &self,
        plugin_id: &str,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        let (granted, plugin_name, plugin_kind) = {
            let guard = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(plugin) = guard.plugins.get(plugin_id) else {
                return Err(RpcErrorObject::new(
                    ERR_CAPABILITY_DENIED,
                    format!("unknown plugin '{plugin_id}'"),
                ));
            };
            if !plugin.enabled
                || !matches!(plugin.state, PluginState::Active | PluginState::Available)
            {
                return Err(RpcErrorObject::new(
                    ERR_CAPABILITY_DENIED,
                    format!(
                        "plugin '{plugin_id}' is not enabled or consented (state={:?})",
                        plugin.state.kind()
                    ),
                ));
            }
            let Some(validated) = plugin.validated.as_ref() else {
                return Err(RpcErrorObject::new(
                    ERR_CAPABILITY_DENIED,
                    format!("plugin '{plugin_id}' manifest is invalid"),
                ));
            };
            let Some(consent) = guard.config.consented_plugins.get(plugin_id) else {
                return Err(RpcErrorObject::new(
                    ERR_CAPABILITY_DENIED,
                    format!("plugin '{plugin_id}' lacks persisted consent"),
                ));
            };
            (
                consented_capabilities(validated, consent),
                plugin.name.clone(),
                validated.manifest.kind,
            )
        };

        if let Err(denied) = authorize_host_method(&granted, method) {
            return Err(RpcErrorObject::new(
                ERR_CAPABILITY_DENIED,
                denied.to_string(),
            ));
        }

        let provider = {
            let guard = self
                .shared
                .context_provider
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(&guard)
        };
        let host_provider = {
            let guard = self
                .shared
                .host_context_provider
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(&guard)
        };

        match method.trim() {
            "context.get_active" | "context.get_snapshot" | "context/get_snapshot" => {
                let snap = provider.snapshot();
                serde_json::to_value(&snap)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            "context/get_host_snapshot" => {
                let snap = host_provider.host_snapshot();
                serde_json::to_value(&snap)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            "terminal.read_buffer" => {
                let pane_id = params
                    .get("pane_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        RpcErrorObject::new(ERR_INVALID_PARAMS, "pane_id string required")
                    })?;
                let max_lines = params
                    .get("max_lines")
                    .and_then(|v| v.as_u64())
                    .map(|n| (n as usize).clamp(1, MAX_READ_BUFFER_LINES))
                    .unwrap_or(DEFAULT_READ_BUFFER_LINES);
                let raw = provider
                    .read_terminal_buffer(pane_id, max_lines)
                    .map_err(map_host_action_error)?;
                let redacted = redact_terminal_buffer_for_plugin(&raw);
                Ok(serde_json::json!({
                    "pane_id": pane_id,
                    "text": redacted.text,
                    "redaction_count": redacted.redaction_count,
                }))
            }
            "terminal.send" | "terminal.propose_send" => {
                let pane_id = params
                    .get("pane_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        RpcErrorObject::new(ERR_INVALID_PARAMS, "pane_id string required")
                    })?;
                let text = params.get("text").and_then(|v| v.as_str()).ok_or_else(|| {
                    RpcErrorObject::new(ERR_INVALID_PARAMS, "text string required")
                })?;
                if text.is_empty() {
                    return Err(RpcErrorObject::new(
                        ERR_INVALID_PARAMS,
                        "text cannot be empty",
                    ));
                }
                let propose_only = method.trim() == "terminal.propose_send";
                let outcome = provider
                    .send_terminal_input(plugin_id, pane_id, text, propose_only)
                    .map_err(map_host_action_error)?;
                Ok(serde_json::json!({
                    "pane_id": pane_id,
                    "outcome": outcome,
                }))
            }
            "ui.notify" => {
                let level = match params
                    .get("level")
                    .and_then(|v| v.as_str())
                    .unwrap_or("info")
                {
                    "warn" | "warning" => NotificationLevel::Warn,
                    "danger" | "error" => NotificationLevel::Danger,
                    _ => NotificationLevel::Info,
                };
                let title = params
                    .get("title")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        RpcErrorObject::new(ERR_INVALID_PARAMS, "title string required")
                    })?
                    .to_owned();
                let body = params
                    .get("body")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_owned();
                let notif = PluginNotification {
                    plugin_id: plugin_id.to_owned(),
                    plugin_name,
                    level,
                    title,
                    body,
                };
                {
                    let mut guard = self
                        .shared
                        .inner
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if guard.notifications.len() >= MAX_NOTIFICATION_QUEUE {
                        guard.notifications.pop_front();
                    }
                    guard.notifications.push_back(notif.clone());
                }
                provider.notify_ui(notif.clone());
                host_provider.notify_ui(notif);
                Ok(serde_json::json!({ "ok": true }))
            }
            METHOD_AGENT_REGISTER | "agent.register" => {
                let req: AgentRegisterParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                let coord = {
                    let guard = self
                        .shared
                        .coordinator
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    Arc::clone(&guard)
                };
                if coord.is_hook_interested(ExecutionHookKind::BeforeAdapterActivation) {
                    let host_snap = host_provider.host_snapshot();
                    let mut scopes: Vec<ScopeRef> =
                        host_snap.scopes.iter().map(|n| n.scope.clone()).collect();
                    scopes.push(ScopeRef::agent(&req.adapter_id));
                    let act_req = ExecutionRequest {
                        request_id: ExecutionRequestId::next(),
                        hook: ExecutionHookKind::BeforeAdapterActivation,
                        action: ExecutionAction::AdapterActivation,
                        session_id: edda_security_core::execution::ExecutionSessionId::new(
                            format!("register:{}", req.adapter_id),
                        ),
                        actor: ExecutionActor::new(
                            format!("adapter:{}", req.adapter_id),
                            ExecutionActorKind::AgentAdapter,
                        ),
                        identity: ExecutionIdentity::declared(
                            format!("adapter:{}", req.adapter_id),
                            ExecutionActorKind::AgentAdapter,
                        ),
                        context: ExecutionContext {
                            host_app_id: self.shared.app_config.app_id.clone(),
                            host_capabilities: self.shared.app_config.host_capabilities.clone(),
                            origin: edda_security_core::execution::ExecutionOrigin::AgentHook,
                            scopes,
                            active_scope: host_snap.active_scope.clone(),
                            scope_target_digest: host_snap.scope_digest(),
                            policy_epoch: host_snap.policy_epoch,
                            snapshot: Some(host_snap),
                        },
                        targets: vec![edda_security_core::execution::ExecutionTarget::Adapter {
                            adapter_id: req.adapter_id.clone(),
                        }],
                        resources: vec![],
                        required_capability: Some(
                            edda_security_core::execution::ExecutionCapability::RegisterAdapter,
                        ),
                        payload_hash: ExecutionRequest::hash_payload(req.adapter_id.as_bytes()),
                        payload_bytes: req.adapter_id.len(),
                        preview: Some(format!("{} ({})", req.agent_name, req.adapter_id)),
                        coverage_domain: CoverageDomain::ToolCall,
                        observed_coverage: if plugin_kind == PluginKind::Adapter
                            && req.reported_coverage == ExecutionCoverage::Enforced
                        {
                            ExecutionCoverage::Cooperative
                        } else {
                            req.reported_coverage
                        },
                        policy_hash: String::new(),
                        any_protected: false,
                        shell_capable_preexec: true,
                        is_protection_downgrade: false,
                        legacy_policy_request: None,
                    };
                    let verdict = self.evaluate_execution_with_host(&act_req);
                    if verdict.decision != ExecutionDecision::Allow {
                        let reason = verdict
                            .reasons
                            .first()
                            .map(|r| r.reason.clone())
                            .unwrap_or_else(|| {
                                format!(
                                    "BeforeAdapterActivation blocked adapter '{}' ({:?})",
                                    req.adapter_id, verdict.decision
                                )
                            });
                        return Err(RpcErrorObject::new(ERR_CAPABILITY_DENIED, reason));
                    }
                }
                let res = self
                    .shared
                    .adapters
                    .register_adapter(plugin_kind, &req)
                    .map_err(|e| RpcErrorObject::new(ERR_CAPABILITY_DENIED, e.to_string()))?;
                let host_app_id = self.shared.app_config.app_id.as_str().to_owned();
                self.shared
                    .bus
                    .publish_with(PluginEventKind::AdapterLifecycleChanged, || {
                        PluginEventPayload::AdapterLifecycleChanged {
                            schema_version: 1,
                            host_app_id,
                            adapter_id: req.adapter_id,
                            session_id: None,
                            phase: AdapterLifecyclePhase::Registered,
                            coverage: res.coverage,
                            detail: None,
                        }
                    });
                serde_json::to_value(&res)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            METHOD_AGENT_SESSION | "agent.session" => {
                let req: AgentSessionParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                let coord = {
                    let guard = self
                        .shared
                        .coordinator
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    Arc::clone(&guard)
                };
                let (res, cov_events) = self
                    .shared
                    .adapters
                    .handle_session(&req, coord.coverage_registry())
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                let host_app_id = self.shared.app_config.app_id.as_str().to_owned();
                for ev in cov_events {
                    self.shared
                        .bus
                        .publish_with(PluginEventKind::ExecutionCoverageChanged, || {
                            PluginEventPayload::ExecutionCoverageChanged {
                                schema_version: 1,
                                host_app_id: host_app_id.clone(),
                                session_id: ev.session_id.as_str().to_owned(),
                                domain: ev.transition.domain,
                                previous: ev.transition.previous,
                                current: ev.transition.current,
                                is_downgrade: ev.transition.is_downgrade,
                                reason: ev.transition.reason,
                            }
                        });
                }
                serde_json::to_value(&res)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            METHOD_AGENT_OBSERVE | "agent.observe" => {
                let req: AgentObserveParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                let coord = {
                    let guard = self
                        .shared
                        .coordinator
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    Arc::clone(&guard)
                };
                if let Some(ev) = self
                    .shared
                    .adapters
                    .record_observation_with_coverage(
                        &req.adapter_id,
                        &req.session_id,
                        coord.coverage_registry(),
                    )
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?
                {
                    let host_app_id = self.shared.app_config.app_id.as_str().to_owned();
                    self.shared
                        .bus
                        .publish_with(PluginEventKind::ExecutionCoverageChanged, || {
                            PluginEventPayload::ExecutionCoverageChanged {
                                schema_version: 1,
                                host_app_id,
                                session_id: ev.session_id.as_str().to_owned(),
                                domain: ev.transition.domain,
                                previous: ev.transition.previous,
                                current: ev.transition.current,
                                is_downgrade: ev.transition.is_downgrade,
                                reason: ev.transition.reason,
                            }
                        });
                }
                let host_app_id = self.shared.app_config.app_id.as_str().to_owned();
                self.shared
                    .bus
                    .publish_with(PluginEventKind::ExecutionDecisionRecorded, || {
                        PluginEventPayload::ExecutionDecisionRecorded {
                            schema_version: 1,
                            host_app_id,
                            request_id: 0,
                            hook: req.hook,
                            action: req.action,
                            decision: ExecutionDecision::Allow,
                            coverage_at_eval: ExecutionCoverage::Observed,
                            outcome_code: req.outcome_code,
                        }
                    });
                serde_json::to_value(&AgentObserveResult { recorded: true })
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            METHOD_AGENT_AUTHORIZE | "agent.authorize" => {
                let req: AgentAuthorizeParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                if matches!(
                    req.request.hook,
                    ExecutionHookKind::BeforePolicyChange
                        | ExecutionHookKind::BeforeProtectionChange
                        | ExecutionHookKind::BeforePrivilegeChange
                ) || req.request.is_protection_downgrade
                {
                    return Err(RpcErrorObject::new(
                        ERR_CAPABILITY_DENIED,
                        "adapters cannot invoke policy, protection, or privilege mutation hooks",
                    ));
                }
                let mut norm_req = req.request;
                let host_snap = host_provider.host_snapshot();
                norm_req.any_protected = norm_req.any_protected || host_snap.any_protected();
                norm_req.context.host_app_id = self.shared.app_config.app_id.clone();
                norm_req.context.host_capabilities =
                    self.shared.app_config.host_capabilities.clone();
                norm_req.context.origin = edda_security_core::execution::ExecutionOrigin::AgentHook;
                norm_req.context.scope_target_digest = host_snap.scope_digest();
                norm_req.context.policy_epoch = host_snap.policy_epoch;
                norm_req.context.snapshot = Some(host_snap);
                if plugin_kind == PluginKind::Adapter
                    && norm_req.observed_coverage == ExecutionCoverage::Enforced
                {
                    norm_req.observed_coverage = ExecutionCoverage::Cooperative;
                }
                let verdict = self.evaluate_execution_with_host(&norm_req);
                let first_reason = verdict.reasons.first().map(|r| r.reason.clone());
                let first_code = verdict.reasons.first().and_then(|r| r.code.clone());
                let (authorized, reason, code) = match verdict.decision {
                    ExecutionDecision::Allow => (true, first_reason, first_code),
                    ExecutionDecision::Confirm => (
                        false,
                        first_reason.or_else(|| {
                            Some(
                                "Human confirmation required before executing operation".to_owned(),
                            )
                        }),
                        Some("confirmation_required".to_owned()),
                    ),
                    ExecutionDecision::Deny => (
                        false,
                        first_reason.or_else(|| Some("Blocked by execution policy".to_owned())),
                        first_code.or_else(|| Some("policy_denied".to_owned())),
                    ),
                };
                let res = AgentAuthorizeResult {
                    decision: verdict.decision,
                    authorized,
                    authorization_id: None,
                    reason,
                    code,
                    coverage: verdict.coverage_at_eval,
                };
                serde_json::to_value(&res)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            METHOD_AGENT_TOOL_CALL | "agent.tool_call" => {
                let req: AgentToolCallParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                let _permit = self
                    .shared
                    .adapters
                    .try_acquire_request_slot(&req.adapter_id)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))?;
                let host_snap = host_provider.host_snapshot();
                let scope_target_digest = host_snap.scope_digest();
                let any_protected = host_snap.any_protected()
                    || req.targets.iter().any(|t| {
                        matches!(
                            t,
                            edda_security_core::execution::ExecutionTarget::Scope {
                                protection,
                                ..
                            } | edda_security_core::execution::ExecutionTarget::Pane {
                                protection,
                                ..
                            } if protection.protected
                        )
                    });
                let mut scopes: Vec<ScopeRef> =
                    host_snap.scopes.iter().map(|n| n.scope.clone()).collect();
                let agent_scope = ScopeRef::agent(&req.adapter_id);
                if !scopes.contains(&agent_scope) {
                    scopes.push(agent_scope);
                }
                let (hook, action, coverage_domain, required_capability) =
                    classify_tool_call_hooks(&req.tool_name, &req.targets, &req.resources);
                let observed_coverage = if plugin_kind == PluginKind::Adapter
                    && req.coverage == ExecutionCoverage::Enforced
                {
                    ExecutionCoverage::Cooperative
                } else {
                    req.coverage
                };
                let exec_req = ExecutionRequest {
                    request_id: ExecutionRequestId::next(),
                    hook,
                    action,
                    session_id: req.session_id.clone(),
                    actor: ExecutionActor::new(
                        format!("adapter:{}", req.adapter_id),
                        ExecutionActorKind::AgentAdapter,
                    ),
                    identity: ExecutionIdentity::declared(
                        format!("adapter:{}", req.adapter_id),
                        ExecutionActorKind::AgentAdapter,
                    ),
                    context: ExecutionContext {
                        host_app_id: self.shared.app_config.app_id.clone(),
                        host_capabilities: self.shared.app_config.host_capabilities.clone(),
                        origin: edda_security_core::execution::ExecutionOrigin::AgentHook,
                        scopes,
                        active_scope: host_snap.active_scope.clone(),
                        scope_target_digest,
                        policy_epoch: host_snap.policy_epoch,
                        snapshot: Some(host_snap),
                    },
                    targets: req.targets,
                    resources: req.resources,
                    required_capability,
                    payload_hash: req.payload_hash,
                    payload_bytes: req.payload_bytes,
                    preview: Some(format!("{}: {}", req.tool_name, req.arguments_preview)),
                    coverage_domain,
                    observed_coverage,
                    policy_hash: String::new(),
                    any_protected,
                    shell_capable_preexec: true,
                    is_protection_downgrade: false,
                    legacy_policy_request: None,
                };
                let verdict = self.evaluate_execution_with_host(&exec_req);
                let first_reason = verdict.reasons.first().map(|r| r.reason.clone());
                let first_code = verdict.reasons.first().and_then(|r| r.code.clone());
                let (allowed, reason, code) = match verdict.decision {
                    ExecutionDecision::Allow => (true, first_reason, first_code),
                    ExecutionDecision::Confirm => (
                        false,
                        first_reason.or_else(|| {
                            Some(
                                "Human confirmation required before executing tool call".to_owned(),
                            )
                        }),
                        Some("confirmation_required".to_owned()),
                    ),
                    ExecutionDecision::Deny => (
                        false,
                        first_reason.or_else(|| Some("Blocked by execution policy".to_owned())),
                        first_code.or_else(|| Some("policy_denied".to_owned())),
                    ),
                };
                let res = AgentToolCallResult {
                    decision: verdict.decision,
                    allowed,
                    reason,
                    code,
                    coverage: verdict.coverage_at_eval,
                };
                serde_json::to_value(&res)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            METHOD_EXECUTION_EVALUATE | "execution.evaluate" => {
                let req: ExecutionEvaluateParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                let verdict = self.evaluate_execution_with_host(&req.request);
                let res = ExecutionVerdictResult {
                    decision: verdict.decision,
                    reason: verdict.reasons.first().map(|r| r.reason.clone()),
                    code: verdict.reasons.first().and_then(|r| r.code.clone()),
                    coverage_at_eval: Some(verdict.coverage_at_eval),
                };
                serde_json::to_value(&res)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            METHOD_EXECUTION_COVERAGE | "execution.coverage" => {
                let req: ExecutionCoverageParams = serde_json::from_value(params)
                    .map_err(|e| RpcErrorObject::new(ERR_INVALID_PARAMS, e.to_string()))?;
                let coord = {
                    let guard = self
                        .shared
                        .coordinator
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    Arc::clone(&guard)
                };
                let cov_reg = coord.coverage_registry();
                if let (Some(sid), Some(domain), Some(new_cov)) =
                    (&req.session_id, req.domain, req.coverage)
                {
                    let reason = req.reason.as_deref().unwrap_or("adapter coverage update");
                    if let Ok(Some(ev)) = self
                        .shared
                        .adapters
                        .update_session_coverage(sid, domain, new_cov, reason, cov_reg)
                    {
                        let host_app_id = self.shared.app_config.app_id.as_str().to_owned();
                        self.shared.bus.publish_with(
                            PluginEventKind::ExecutionCoverageChanged,
                            || PluginEventPayload::ExecutionCoverageChanged {
                                schema_version: 1,
                                host_app_id,
                                session_id: ev.session_id.as_str().to_owned(),
                                domain: ev.transition.domain,
                                previous: ev.transition.previous,
                                current: ev.transition.current,
                                is_downgrade: ev.transition.is_downgrade,
                                reason: ev.transition.reason,
                            },
                        );
                    }
                }
                let (snapshot, aggregate_coverage) = if let Some(sid) = &req.session_id {
                    let snap = cov_reg.snapshot(sid);
                    let min = snap.minimum_coverage();
                    (Some(snap), min)
                } else {
                    (None, ExecutionCoverage::Unknown)
                };
                let res = ExecutionCoverageResult {
                    session_id: req.session_id,
                    snapshot,
                    aggregate_coverage,
                };
                serde_json::to_value(&res)
                    .map_err(|e| RpcErrorObject::new(ERR_INTERNAL, e.to_string()))
            }
            _ => Err(RpcErrorObject::new(
                ERR_METHOD_NOT_FOUND,
                format!("unknown host method '{method}'"),
            )),
        }
    }

    fn on_transport_closed(&self, plugin_id: &str, generation: u64) {
        if self.shared.shutting_down.load(Ordering::Acquire) {
            return;
        }
        let guard = self
            .shared
            .supervisor_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(tx) = guard.as_ref() {
            let _ = tx.send(SupervisorEvent::TransportClosed {
                plugin_id: plugin_id.to_owned(),
                generation,
            });
        }
    }
}

fn map_host_action_error(err: HostActionError) -> RpcErrorObject {
    match err {
        HostActionError::ProtectedDenied(msg) | HostActionError::RequiresConfirmation(msg) => {
            RpcErrorObject::new(ERR_PROTECTED_REJECTED, msg)
        }
        HostActionError::NotFound(msg) | HostActionError::InvalidTarget(msg) => {
            RpcErrorObject::new(ERR_INVALID_PARAMS, msg)
        }
        HostActionError::Internal(msg) => RpcErrorObject::new(ERR_INTERNAL, msg),
    }
}

/// Process-wide or per-host external plugin host managing discovery, consent, lazy activation,
/// event bus subscriptions, crash-loop supervision, adapter registry, and policy hooks.
pub struct PluginHost {
    shared: Arc<HostShared>,
}

impl Default for PluginHost {
    fn default() -> Self {
        Self::new()
    }
}

impl PluginHost {
    /// Creates a `PluginHost` using `HostAppConfig::edda_default()`.
    pub fn new() -> Self {
        Self::with_app_config(HostAppConfig::edda_default())
    }

    /// Creates an isolated `PluginHost` parameterized by `app_config` (per-host consent,
    /// settings, plugin data, audit dirs, and host capabilities).
    pub fn with_app_config(app_config: HostAppConfig) -> Self {
        let host_app_id = app_config.app_id.clone();
        let host_caps = app_config.host_capabilities.clone();
        Self {
            shared: Arc::new(HostShared {
                adapters: AdapterRegistry::new(
                    host_app_id.clone(),
                    AdapterRegistryConfig::default(),
                ),
                app_config,
                inner: Mutex::new(HostInner::new()),
                policy_mask: AtomicUsize::new(0),
                execution_hooks_mask: AtomicUsize::new(0),
                policy_epoch: AtomicU64::new(0),
                inflight_evaluations: AtomicUsize::new(0),
                bus: PluginEventBus::new(),
                coordinator: Mutex::new(Arc::new(ExecutionCoordinator::new())),
                on_event_available_counts: std::array::from_fn(|_| AtomicUsize::new(0)),
                context_provider: Mutex::new(Arc::new(NullContextProvider)),
                host_context_provider: Mutex::new(Arc::new(NullHostContextProvider {
                    app_id: host_app_id,
                    host_capabilities: host_caps,
                })),
                supervisor_tx: Mutex::new(None),
                supervisor_handle: Mutex::new(None),
                shutting_down: AtomicBool::new(false),
            }),
        }
    }

    pub fn app_config(&self) -> &HostAppConfig {
        &self.shared.app_config
    }

    pub fn adapters(&self) -> &AdapterRegistry {
        &self.shared.adapters
    }

    pub fn event_bus(&self) -> &PluginEventBus {
        &self.shared.bus
    }

    pub fn set_context_provider(&self, provider: Arc<dyn PluginHostContextProvider>) {
        let mut guard = self
            .shared
            .context_provider
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = provider;
    }

    pub fn set_host_context_provider(&self, provider: Arc<dyn HostContextProvider>) {
        let mut guard = self
            .shared
            .host_context_provider
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = provider;
    }

    pub fn host_snapshot(&self) -> HostContextSnapshot {
        let provider = {
            let guard = self
                .shared
                .host_context_provider
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(&guard)
        };
        provider.host_snapshot()
    }

    pub fn set_execution_coordinator(&self, coordinator: Arc<ExecutionCoordinator>) {
        let mask = self.shared.execution_hooks_mask.load(Ordering::Acquire);
        coordinator.set_interested_hooks_mask(mask);
        let mut guard = self
            .shared
            .coordinator
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = coordinator;
    }

    pub fn execution_coordinator(&self) -> Arc<ExecutionCoordinator> {
        let guard = self
            .shared
            .coordinator
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(&guard)
    }

    pub fn drain_notifications(&self) -> Vec<PluginNotification> {
        let mut guard = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.notifications.drain(..).collect()
    }

    /// Lock-free check indicating whether any enabled, consented `Available` plugin declares
    /// `activation.on_event` for `kind`.
    #[inline]
    pub fn has_available_on_event_triggers(&self, kind: PluginEventKind) -> bool {
        self.shared.on_event_available_counts[kind.index()].load(Ordering::Relaxed) > 0
    }

    /// Lock-free check combining active [`PluginEventBus`] subscribers and lazy `Available`
    /// `activation.on_event` triggers. Callers can skip constructing [`PluginEventPayload`]
    /// completely when this returns `false`.
    #[inline]
    pub fn needs_event_dispatch(&self, kind: PluginEventKind) -> bool {
        self.shared.bus.has_subscribers(kind) || self.has_available_on_event_triggers(kind)
    }

    /// Publishes an event to active subscribers immediately and, if any `Available` plugin
    /// declares `activation.on_event` for its topic, spawns a background lazy activation without
    /// blocking the caller or duplicating delivery to already-active subscribers.
    pub fn emit_event_or_activate(&self, event: PluginEventPayload) {
        let kind = event.kind();
        if !self.needs_event_dispatch(kind) || self.shared.shutting_down.load(Ordering::Acquire) {
            return;
        }
        if self.shared.bus.has_subscribers(kind) {
            self.shared.bus.publish(event.clone());
        }
        if self.has_available_on_event_triggers(kind) {
            let shared = Arc::clone(&self.shared);
            let _ = thread::Builder::new()
                .name("edda-plugin-lazy-ev".to_owned())
                .spawn(move || {
                    shared.activate_on_event_with_payload(kind, &event);
                });
        }
    }

    /// Discovers manifests from `config.search_dirs`, reconciles consent fingerprints, role separation,
    /// and lifecycle states, and stops any plugins that were disabled, removed, or require reconsent.
    pub fn reload(&self, config: PluginHostConfig) {
        self.shared.shutting_down.store(false, Ordering::Release);
        self.shared.bus.reopen();
        self.shared.ensure_supervisor_started();

        let discovered = discover_manifests_in_dirs(&config.search_dirs);
        let mut to_stop: Vec<(String, RunningProcess)> = Vec::new();
        let mut new_plugins: BTreeMap<String, ManagedPlugin> = BTreeMap::new();

        {
            let mut guard = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut old_plugins = std::mem::take(&mut guard.plugins);

            for entry in discovered {
                match entry {
                    DiscoveredManifestEntry::Valid(validated_box) => {
                        let validated = *validated_box;
                        let id = validated.manifest.id.clone();

                        if let Err(role_err) = validate_plugin_role(
                            validated.manifest.kind,
                            &validated.capabilities,
                            &validated.execution_policies,
                        ) {
                            if let Some(mut prev) = old_plugins.remove(&id)
                                && let Some(mut run) = prev.running.take()
                            {
                                run.expected_shutdown = true;
                                to_stop.push((id.clone(), run));
                            }
                            new_plugins.insert(
                                id.clone(),
                                ManagedPlugin {
                                    activation: Arc::default(),
                                    id,
                                    kind: validated.manifest.kind,
                                    name: validated.manifest.name,
                                    version: validated.manifest.version,
                                    author: validated.manifest.author,
                                    description: validated.manifest.description,
                                    plugin_root: validated.plugin_root,
                                    validated: None,
                                    capability_fingerprint: None,
                                    state: PluginState::Incompatible {
                                        reason: role_err.to_string(),
                                    },
                                    enabled: false,
                                    generation: 1,
                                    diagnostics: DiagnosticRingBuffer::new(),
                                    running: None,
                                    recent_crashes: VecDeque::new(),
                                    total_outbound_dropped: 0,
                                    total_frame_too_large: 0,
                                },
                            );
                            continue;
                        }

                        let fp = compute_manifest_fingerprint(
                            &validated,
                            &validated.entrypoint_sha256,
                            &self.shared.app_config,
                        );
                        let enabled = config.enabled_plugins.contains(&id);
                        let consent_eval = evaluate_execution_consent(
                            config.consented_plugins.get(&id),
                            &validated.resolved_entrypoint,
                            &validated.entrypoint_sha256,
                            &fp,
                            &validated.capabilities,
                            &validated
                                .events
                                .iter()
                                .map(|e| e.as_topic().to_owned())
                                .collect::<Vec<_>>(),
                            &validated.execution_policies,
                        );

                        let prev = old_plugins.remove(&id);
                        let diagnostics = prev
                            .as_ref()
                            .map(|p| p.diagnostics.clone())
                            .unwrap_or_default();
                        let recent_crashes = prev
                            .as_ref()
                            .map(|p| p.recent_crashes.clone())
                            .unwrap_or_default();
                        let total_outbound_dropped =
                            prev.as_ref().map_or(0, |p| p.total_outbound_dropped);
                        let total_frame_too_large =
                            prev.as_ref().map_or(0, |p| p.total_frame_too_large);
                        let prev_generation = prev.as_ref().map_or(1, |p| p.generation);
                        let prev_running = prev.and_then(|mut p| p.running.take());

                        let desired_state = match consent_eval {
                            ConsentEvaluation::MissingConsent => {
                                if guard.disabled_unconsented.contains(&id) {
                                    PluginState::Disabled
                                } else {
                                    PluginState::PendingConsent
                                }
                            }
                            ConsentEvaluation::Valid => {
                                if enabled {
                                    PluginState::Available
                                } else {
                                    PluginState::Disabled
                                }
                            }
                            ConsentEvaluation::ReconsentRequired { reasons } => {
                                if enabled {
                                    PluginState::PendingReconsent { reasons }
                                } else {
                                    PluginState::Disabled
                                }
                            }
                        };

                        let settings_unchanged = match (
                            guard.config.plugin_settings.get(&id),
                            config.plugin_settings.get(&id),
                        ) {
                            (None, None) => true,
                            (Some(a), Some(b)) => a == b,
                            (Some(m), None) | (None, Some(m)) => m.is_empty(),
                        };
                        let prev_locale = if guard.config.locale.trim().is_empty() {
                            "en"
                        } else {
                            guard.config.locale.trim()
                        };
                        let next_locale = if config.locale.trim().is_empty() {
                            "en"
                        } else {
                            config.locale.trim()
                        };
                        let init_env_unchanged = settings_unchanged
                            && prev_locale == next_locale
                            && guard.config.data_root == config.data_root;

                        let keep_running = match (&desired_state, &prev_running) {
                            (PluginState::Available, Some(run))
                                if run.conn.is_alive() && init_env_unchanged =>
                            {
                                guard
                                    .config
                                    .consented_plugins
                                    .get(&id)
                                    .is_some_and(|c| c.capability_fingerprint == fp)
                            }
                            _ => false,
                        };

                        let (final_state, running, plugin_generation) = if keep_running {
                            (PluginState::Active, prev_running, prev_generation)
                        } else {
                            if let Some(mut run) = prev_running {
                                run.expected_shutdown = true;
                                to_stop.push((id.clone(), run));
                            }
                            (desired_state, None, prev_generation.saturating_add(1))
                        };

                        new_plugins.insert(
                            id.clone(),
                            ManagedPlugin {
                                activation: Arc::default(),
                                id,
                                kind: validated.manifest.kind,
                                name: validated.manifest.name.clone(),
                                version: validated.manifest.version.clone(),
                                author: validated.manifest.author.clone(),
                                description: validated.manifest.description.clone(),
                                plugin_root: validated.plugin_root.clone(),
                                validated: Some(validated),
                                capability_fingerprint: Some(fp),
                                state: final_state,
                                enabled,
                                generation: plugin_generation,
                                diagnostics,
                                running,
                                recent_crashes,
                                total_outbound_dropped,
                                total_frame_too_large,
                            },
                        );
                    }
                    DiscoveredManifestEntry::Invalid(invalid_box) => {
                        let InvalidManifestEntry {
                            plugin_dir,
                            id_hint,
                            name_hint,
                            version_hint,
                            author_hint,
                            error,
                            ..
                        } = *invalid_box;
                        let id = id_hint.unwrap_or_else(|| {
                            plugin_dir
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or("invalid-plugin")
                                .to_owned()
                        });
                        if let Some(mut prev) = old_plugins.remove(&id)
                            && let Some(mut run) = prev.running.take()
                        {
                            run.expected_shutdown = true;
                            to_stop.push((id.clone(), run));
                        }
                        let state = if error.is_incompatible() {
                            PluginState::Incompatible {
                                reason: error.to_string(),
                            }
                        } else {
                            PluginState::Error {
                                message: error.to_string(),
                                crash_loop: false,
                            }
                        };
                        let unique_key = if new_plugins.contains_key(&id) {
                            format!("{id}#{}", plugin_dir.display())
                        } else {
                            id.clone()
                        };
                        new_plugins.insert(
                            unique_key,
                            ManagedPlugin {
                                activation: Arc::default(),
                                id,
                                kind: PluginKind::UtilityPlugin,
                                name: name_hint.unwrap_or_else(|| "Invalid Plugin".to_owned()),
                                version: version_hint.unwrap_or_else(|| "0.0.0".to_owned()),
                                author: author_hint.unwrap_or_else(|| "Unknown".to_owned()),
                                description: error.to_string(),
                                plugin_root: plugin_dir,
                                validated: None,
                                capability_fingerprint: None,
                                state,
                                enabled: false,
                                generation: 1,
                                diagnostics: DiagnosticRingBuffer::new(),
                                running: None,
                                recent_crashes: VecDeque::new(),
                                total_outbound_dropped: 0,
                                total_frame_too_large: 0,
                            },
                        );
                    }
                }
            }

            for (old_id, mut old_plugin) in old_plugins {
                if let Some(mut run) = old_plugin.running.take() {
                    run.expected_shutdown = true;
                    to_stop.push((old_id, run));
                }
            }

            guard.config = config;
            guard.plugins = new_plugins;
            self.refresh_policy_routes(&mut guard);
            recompute_on_event_counts(&guard.plugins, &self.shared.on_event_available_counts);
        }

        for (id, run) in to_stop {
            self.shared.bus.unsubscribe(&id);
            reap_running_process(run);
        }
    }

    fn refresh_policy_routes(&self, inner: &mut HostInner) {
        let mut legacy_mask = 0usize;
        let mut exec_mask = 0usize;
        inner.policy_routes.clear();
        inner.execution_routes.clear();

        for p in inner.plugins.values().filter(|p| p.enabled) {
            let (Some(manifest), Some(consent)) =
                (&p.validated, inner.config.consented_plugins.get(&p.id))
            else {
                continue;
            };
            let has_eval_cap = (manifest
                .capabilities
                .contains(&PluginCapability::PolicyHook)
                && consent
                    .granted_capabilities
                    .iter()
                    .any(|c| c == PluginCapability::PolicyHook.as_str()))
                || (manifest
                    .capabilities
                    .contains(&PluginCapability::ExecutionEvaluate)
                    && consent
                        .granted_capabilities
                        .iter()
                        .any(|c| c == PluginCapability::ExecutionEvaluate.as_str()));
            if !has_eval_cap {
                continue;
            }
            let granted_hooks = consent.effective_execution_hooks();
            for &hook in &manifest.execution_policies {
                if !granted_hooks.contains(&hook) {
                    continue;
                }
                let overrides = &inner.config.policy_overrides;
                let cfg = overrides
                    .get(&format!("{}:{}", p.id, hook.as_str()))
                    .or_else(|| overrides.get(&p.id))
                    .copied()
                    .unwrap_or_default();
                if cfg.enabled {
                    inner
                        .execution_routes
                        .entry(hook)
                        .or_default()
                        .push((p.id.clone(), cfg.enforcement));
                    exec_mask |= hook.bit();
                    if let Some(legacy) = hook.to_legacy_policy_hook() {
                        inner
                            .policy_routes
                            .entry(legacy)
                            .or_default()
                            .push((p.id.clone(), cfg.enforcement));
                        legacy_mask |= legacy.bit();
                    }
                }
            }
        }
        self.shared
            .policy_mask
            .store(legacy_mask, Ordering::Release);
        self.shared
            .execution_hooks_mask
            .store(exec_mask, Ordering::Release);
        self.shared.policy_epoch.fetch_add(1, Ordering::Release);

        let coord = self
            .shared
            .coordinator
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        coord.set_interested_hooks_mask(exec_mask);
    }

    pub fn has_policy(&self, hook: PolicyHookKind) -> bool {
        self.shared.policy_mask.load(Ordering::Acquire) & (1usize << hook as usize) != 0
    }

    #[inline]
    pub fn has_execution_policy(&self, hook: ExecutionHookKind) -> bool {
        (self.shared.execution_hooks_mask.load(Ordering::Acquire) & hook.bit()) != 0
    }

    #[inline]
    pub fn interested_execution_hooks_mask(&self) -> usize {
        self.shared.execution_hooks_mask.load(Ordering::Acquire)
    }

    pub fn policy_epoch(&self) -> u64 {
        self.shared.policy_epoch.load(Ordering::Acquire)
    }

    pub fn list_plugins(&self) -> Vec<PluginRecordSnapshot> {
        let guard = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .plugins
            .values()
            .map(|p| {
                let (drop_live, ftl_live) = p.running.as_ref().map_or((0, 0), |r| {
                    (
                        r.conn.outbound_dropped_count(),
                        r.conn.frame_too_large_count(),
                    )
                });
                PluginRecordSnapshot {
                    id: p.id.clone(),
                    kind: p.kind,
                    name: p.name.clone(),
                    version: p.version.clone(),
                    author: p.author.clone(),
                    description: p.description.clone(),
                    plugin_root: p.plugin_root.clone(),
                    resolved_entrypoint: p
                        .validated
                        .as_ref()
                        .map(|v| v.resolved_entrypoint.clone()),
                    entrypoint_sha256: p.validated.as_ref().map(|v| v.entrypoint_sha256.clone()),
                    capability_fingerprint: p.capability_fingerprint.clone(),
                    negotiated_protocol: p
                        .validated
                        .as_ref()
                        .map(|v| v.negotiated_protocol_str.clone()),
                    capabilities: p
                        .validated
                        .as_ref()
                        .map(|v| v.capabilities.clone())
                        .unwrap_or_default(),
                    events: p
                        .validated
                        .as_ref()
                        .map(|v| v.events.clone())
                        .unwrap_or_default(),
                    policies: p
                        .validated
                        .as_ref()
                        .map(|v| v.policies.clone())
                        .unwrap_or_default(),
                    execution_policies: p
                        .validated
                        .as_ref()
                        .map(|v| v.execution_policies.clone())
                        .unwrap_or_default(),
                    state: p.state.clone(),
                    enabled: p.enabled,
                    stderr_lines: p.diagnostics.snapshot(),
                    outbound_dropped: p.total_outbound_dropped + drop_live,
                    frame_too_large_count: p.total_frame_too_large + ftl_live,
                    manifest: p.validated.as_ref().map(|v| v.manifest.clone()),
                }
            })
            .collect()
    }

    pub fn plugin_snapshot(&self, plugin_id: &str) -> Option<PluginRecordSnapshot> {
        self.list_plugins().into_iter().find(|p| p.id == plugin_id)
    }

    /// Approves the current manifest capabilities & binary fingerprint for `plugin_id`
    /// within this host application's isolated consent scope.
    pub fn approve_consent(&self, plugin_id: &str) -> Result<ConsentRecord, PluginHostError> {
        let mut guard = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (record, enable_now) = {
            let plugin = guard
                .plugins
                .get_mut(plugin_id)
                .ok_or_else(|| PluginHostError::NotFound(plugin_id.to_owned()))?;
            let validated = plugin.validated.as_ref().ok_or_else(|| {
                PluginHostError::Incompatible(format!("plugin '{plugin_id}' has invalid manifest"))
            })?;
            let fp = plugin
                .capability_fingerprint
                .clone()
                .ok_or_else(|| PluginHostError::Incompatible("missing fingerprint".to_owned()))?;
            let rec = ConsentRecord {
                capability_fingerprint: fp,
                granted_capabilities: validated
                    .capabilities
                    .iter()
                    .map(|c| c.as_str().to_owned())
                    .collect(),
                granted_events: validated
                    .events
                    .iter()
                    .map(|e| e.as_topic().to_owned())
                    .collect(),
                granted_policies: validated.policies.clone(),
                granted_execution_hooks: validated.execution_policies.clone(),
                entrypoint_sha256: validated.entrypoint_sha256.clone(),
                entrypoint_path: Some(validated.resolved_entrypoint.to_string_lossy().into_owned()),
            };
            plugin.enabled = true;
            plugin.state = PluginState::Available;
            plugin.recent_crashes.clear();
            (rec, true)
        };
        if enable_now {
            guard.disabled_unconsented.remove(plugin_id);
            guard.config.enabled_plugins.insert(plugin_id.to_owned());
            guard
                .config
                .consented_plugins
                .insert(plugin_id.to_owned(), record.clone());
        }
        self.refresh_policy_routes(&mut guard);
        recompute_on_event_counts(&guard.plugins, &self.shared.on_event_available_counts);
        Ok(record)
    }

    /// Revokes consent for `plugin_id`, stopping any running child process immediately.
    pub fn revoke_consent(&self, plugin_id: &str) {
        let stopped = {
            let mut guard = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.config.consented_plugins.remove(plugin_id);
            guard.config.enabled_plugins.remove(plugin_id);
            guard.disabled_unconsented.remove(plugin_id);
            if let Some(plugin) = guard.plugins.get_mut(plugin_id) {
                plugin.enabled = false;
                plugin.generation = plugin.generation.saturating_add(1);
                plugin.state = if plugin.validated.is_some() {
                    PluginState::PendingConsent
                } else {
                    plugin.state.clone()
                };
                let stopped = plugin.running.take().map(|mut r| {
                    r.expected_shutdown = true;
                    r
                });
                self.refresh_policy_routes(&mut guard);
                recompute_on_event_counts(&guard.plugins, &self.shared.on_event_available_counts);
                stopped
            } else {
                None
            }
        };
        self.shared.bus.unsubscribe(plugin_id);
        if let Some(run) = stopped {
            reap_running_process(run);
        }
    }

    pub fn disable_plugin(&self, plugin_id: &str) {
        let stopped = {
            let mut guard = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.config.enabled_plugins.remove(plugin_id);
            if !guard.config.consented_plugins.contains_key(plugin_id) {
                guard.disabled_unconsented.insert(plugin_id.to_owned());
            }
            if let Some(plugin) = guard.plugins.get_mut(plugin_id) {
                plugin.enabled = false;
                plugin.generation = plugin.generation.saturating_add(1);
                if plugin.validated.is_some() {
                    plugin.state = PluginState::Disabled;
                }
                let stopped = plugin.running.take().map(|mut r| {
                    r.expected_shutdown = true;
                    r
                });
                self.refresh_policy_routes(&mut guard);
                recompute_on_event_counts(&guard.plugins, &self.shared.on_event_available_counts);
                stopped
            } else {
                None
            }
        };
        self.shared.bus.unsubscribe(plugin_id);
        if let Some(run) = stopped {
            reap_running_process(run);
        }
    }

    pub fn enable_plugin(&self, plugin_id: &str) -> Result<PluginState, PluginHostError> {
        let mut guard = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let config_consent = guard.config.consented_plugins.get(plugin_id).cloned();
        guard.disabled_unconsented.remove(plugin_id);
        guard.config.enabled_plugins.insert(plugin_id.to_owned());
        let plugin = guard
            .plugins
            .get_mut(plugin_id)
            .ok_or_else(|| PluginHostError::NotFound(plugin_id.to_owned()))?;
        let Some(validated) = plugin.validated.as_ref() else {
            return Err(PluginHostError::Incompatible(
                "plugin manifest is invalid or incompatible".to_owned(),
            ));
        };
        let fp = plugin.capability_fingerprint.as_deref().unwrap_or("");
        plugin.enabled = true;
        plugin.recent_crashes.clear();
        let next_state = match evaluate_execution_consent(
            config_consent.as_ref(),
            &validated.resolved_entrypoint,
            &validated.entrypoint_sha256,
            fp,
            &validated.capabilities,
            &validated
                .events
                .iter()
                .map(|e| e.as_topic().to_owned())
                .collect::<Vec<_>>(),
            &validated.execution_policies,
        ) {
            ConsentEvaluation::Valid => PluginState::Available,
            ConsentEvaluation::MissingConsent => PluginState::PendingConsent,
            ConsentEvaluation::ReconsentRequired { reasons } => {
                PluginState::PendingReconsent { reasons }
            }
        };
        plugin.state = next_state.clone();
        self.refresh_policy_routes(&mut guard);
        recompute_on_event_counts(&guard.plugins, &self.shared.on_event_available_counts);
        Ok(next_state)
    }

    /// Manually stops and restarts a consented, enabled plugin (also resetting any `CrashLoop` fault).
    pub fn restart_plugin(&self, plugin_id: &str) -> Result<(), PluginHostError> {
        let stopped = {
            let mut guard = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let consent = guard.config.consented_plugins.get(plugin_id).cloned();
            let plugin = guard
                .plugins
                .get_mut(plugin_id)
                .ok_or_else(|| PluginHostError::NotFound(plugin_id.to_owned()))?;
            if !plugin.enabled {
                return Err(PluginHostError::NotPermitted(
                    "plugin is disabled".to_owned(),
                ));
            }
            let validated = plugin.validated.as_ref().ok_or_else(|| {
                PluginHostError::Incompatible("plugin manifest is invalid".to_owned())
            })?;
            let fp = plugin.capability_fingerprint.as_deref().unwrap_or("");
            match evaluate_execution_consent(
                consent.as_ref(),
                &validated.resolved_entrypoint,
                &validated.entrypoint_sha256,
                fp,
                &validated.capabilities,
                &validated
                    .events
                    .iter()
                    .map(|e| e.as_topic().to_owned())
                    .collect::<Vec<_>>(),
                &validated.execution_policies,
            ) {
                ConsentEvaluation::Valid => {}
                ConsentEvaluation::MissingConsent => {
                    plugin.state = PluginState::PendingConsent;
                    return Err(PluginHostError::NotPermitted(
                        "plugin requires user consent".to_owned(),
                    ));
                }
                ConsentEvaluation::ReconsentRequired { reasons } => {
                    plugin.state = PluginState::PendingReconsent { reasons };
                    return Err(PluginHostError::NotPermitted(
                        "plugin requires re-consent".to_owned(),
                    ));
                }
            }
            plugin.recent_crashes.clear();
            plugin.generation = plugin.generation.saturating_add(1);
            plugin.state = PluginState::Available;
            let stopped = plugin.running.take().map(|mut r| {
                r.expected_shutdown = true;
                r
            });
            recompute_on_event_counts(&guard.plugins, &self.shared.on_event_available_counts);
            stopped
        };
        self.shared.bus.unsubscribe(plugin_id);
        if let Some(run) = stopped {
            reap_running_process(run);
        }
        self.activate_plugin(plugin_id).map(|_| ())
    }

    pub fn start_startup_plugins(&self) {
        let ids: Vec<String> = {
            let guard = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .plugins
                .values()
                .filter(|p| {
                    p.enabled
                        && matches!(p.state, PluginState::Available)
                        && p.validated
                            .as_ref()
                            .is_some_and(|v| v.manifest.activation.on_startup)
                })
                .map(|p| p.id.clone())
                .collect()
        };
        for id in ids {
            let _ = self.activate_plugin(&id);
        }
    }

    pub fn trigger_workspace(&self, workspace_name: &str) {
        let ids: Vec<String> = {
            let guard = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .plugins
                .values()
                .filter(|p| {
                    p.enabled
                        && matches!(p.state, PluginState::Available)
                        && p.validated.as_ref().is_some_and(|v| {
                            v.manifest
                                .activation
                                .on_workspace
                                .iter()
                                .any(|ws| ws == workspace_name)
                        })
                })
                .map(|p| p.id.clone())
                .collect()
        };
        for id in ids {
            let _ = self.activate_plugin(&id);
        }
    }

    pub fn trigger_protected_mode(&self, any_protected: bool) {
        if !any_protected {
            return;
        }
        let ids: Vec<String> = {
            let guard = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .plugins
                .values()
                .filter(|p| {
                    p.enabled
                        && matches!(p.state, PluginState::Available)
                        && p.validated
                            .as_ref()
                            .is_some_and(|v| v.manifest.activation.on_protected_mode)
                })
                .map(|p| p.id.clone())
                .collect()
        };
        for id in ids {
            let _ = self.activate_plugin(&id);
        }
    }

    pub fn trigger_event(
        &self,
        kind: PluginEventKind,
        build_payload: impl FnOnce() -> PluginEventPayload,
    ) {
        if self.shared.shutting_down.load(Ordering::Acquire) {
            return;
        }
        let ids = self.shared.available_on_event_plugin_ids(kind);
        for id in ids {
            let _ = self.shared.activate_plugin(&id);
        }
        self.shared.bus.publish_with(kind, build_payload);
    }

    pub fn trigger_command(
        &self,
        plugin_id: &str,
        command_id: &str,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, PluginHostError> {
        {
            let guard = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let plugin = guard
                .plugins
                .get(plugin_id)
                .ok_or_else(|| PluginHostError::NotFound(plugin_id.to_owned()))?;
            let validated = plugin.validated.as_ref().ok_or_else(|| {
                PluginHostError::Incompatible("plugin manifest invalid".to_owned())
            })?;
            if !validated
                .capabilities
                .contains(&PluginCapability::CommandsRegister)
            {
                return Err(PluginHostError::NotPermitted(
                    "plugin lacks 'commands.register' capability".to_owned(),
                ));
            }
            if matches!(plugin.state, PluginState::Available)
                && !validated.manifest.activation.on_command
            {
                return Err(PluginHostError::NotPermitted(
                    "plugin is not active and does not declare on_command activation".to_owned(),
                ));
            }
        }
        let conn = self.shared.activate_plugin(plugin_id)?;
        conn.request(
            "command.execute",
            serde_json::json!({
                "command_id": command_id,
                "args": args,
            }),
            COMMAND_EXECUTE_TIMEOUT,
        )
        .map_err(PluginHostError::Rpc)
    }

    /// Spawns and completes the `initialize` -> `initialized` handshake for an `Available` plugin,
    /// or returns the active [`RpcConnection`] if already running.
    pub fn activate_plugin(&self, plugin_id: &str) -> Result<Arc<RpcConnection>, PluginHostError> {
        self.shared.activate_plugin(plugin_id)
    }

    pub fn shutdown_all(&self) {
        let running_list: Vec<(String, RunningProcess)> = {
            let mut guard = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.shared.shutting_down.store(true, Ordering::Release);
            guard.host_generation = guard.host_generation.saturating_add(1);
            let mut out = Vec::new();
            for (id, plugin) in &mut guard.plugins {
                if let Some(mut run) = plugin.running.take() {
                    run.expected_shutdown = true;
                    out.push((id.clone(), run));
                }
                if matches!(plugin.state, PluginState::Active) {
                    plugin.state = PluginState::Available;
                }
            }
            recompute_on_event_counts(&guard.plugins, &self.shared.on_event_available_counts);
            out
        };

        self.shared.bus.shutdown();

        for (_, run) in running_list {
            reap_running_process(run);
        }

        let sup_tx = {
            let mut guard = self
                .shared
                .supervisor_tx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.take()
        };
        if let Some(tx) = sup_tx {
            let _ = tx.send(SupervisorEvent::Shutdown);
        }
        let sup_handle = {
            let mut guard = self
                .shared
                .supervisor_handle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.take()
        };
        if let Some(handle) = sup_handle {
            let _ = handle.join();
        }
    }
}

impl HostShared {
    fn available_on_event_plugin_ids(&self, kind: PluginEventKind) -> Vec<String> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .plugins
            .values()
            .filter(|p| {
                p.enabled
                    && matches!(p.state, PluginState::Available)
                    && p.validated.as_ref().is_some_and(|v| {
                        v.activation_events.contains(&kind)
                            && kind.is_authorized_by(&v.capabilities)
                    })
            })
            .map(|p| p.id.clone())
            .collect()
    }

    fn activate_on_event_with_payload(
        self: &Arc<Self>,
        kind: PluginEventKind,
        payload: &PluginEventPayload,
    ) {
        if self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        let ids = self.available_on_event_plugin_ids(kind);
        for id in ids {
            if self.shutting_down.load(Ordering::Acquire) {
                break;
            }
            if let Ok(conn) = self.activate_plugin(&id) {
                let subscribed = {
                    let guard = self
                        .inner
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.plugins.get(&id).is_some_and(|p| {
                        p.validated.as_ref().is_some_and(|v| {
                            v.events.contains(&kind) && kind.is_authorized_by(&v.capabilities)
                        }) && guard.config.consented_plugins.get(&id).is_some_and(|c| {
                            c.granted_events.iter().any(|ev| ev == kind.as_topic())
                        })
                    })
                };
                if subscribed {
                    let dispatched = crate::bus::DispatchedEvent {
                        seq: 0,
                        topic: kind,
                        payload: payload.clone(),
                    };
                    if let Ok(params) = serde_json::to_value(&dispatched) {
                        let _ = conn.notify("event.emit", params);
                    }
                }
            }
        }
    }

    fn activate_plugin(
        self: &Arc<Self>,
        plugin_id: &str,
    ) -> Result<Arc<RpcConnection>, PluginHostError> {
        self.ensure_supervisor_started();
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(PluginHostError::NotPermitted(
                "plugin host is shutting down".to_owned(),
            ));
        }

        // A lazy event and a policy request can both be the first user of
        // this process. Serialize their handshakes without holding HostInner.
        let activation = {
            let guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(
                &guard
                    .plugins
                    .get(plugin_id)
                    .ok_or_else(|| PluginHostError::NotFound(plugin_id.to_owned()))?
                    .activation,
            )
        };
        let _activation = activation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let (
            validated,
            generation,
            host_gen,
            plugin_gen,
            diagnostics,
            data_dir,
            locale,
            settings,
            consent_record,
            expected_fp,
        ) = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.shutting_down.load(Ordering::Acquire) {
                return Err(PluginHostError::NotPermitted(
                    "plugin host is shutting down".to_owned(),
                ));
            }
            let host_gen = guard.host_generation;
            let next_gen = guard.next_generation;
            guard.next_generation = guard.next_generation.saturating_add(1);
            let locale = if guard.config.locale.trim().is_empty() {
                "en".to_owned()
            } else {
                guard.config.locale.clone()
            };
            let data_root = guard
                .config
                .data_root
                .clone()
                .unwrap_or_else(|| self.app_config.plugin_data_dir());
            let settings = guard
                .config
                .plugin_settings
                .get(plugin_id)
                .cloned()
                .unwrap_or_default();
            let consent_record = guard.config.consented_plugins.get(plugin_id).cloned();

            let plugin = guard
                .plugins
                .get_mut(plugin_id)
                .ok_or_else(|| PluginHostError::NotFound(plugin_id.to_owned()))?;

            if !Arc::ptr_eq(&activation, &plugin.activation) {
                return Err(PluginHostError::NotPermitted(
                    "plugin changed while waiting for activation".into(),
                ));
            }
            if let Some(run) = &plugin.running
                && run.conn.is_alive()
                && matches!(plugin.state, PluginState::Active)
            {
                return Ok(Arc::clone(&run.conn));
            }

            if !plugin.enabled {
                return Err(PluginHostError::NotPermitted(format!(
                    "plugin '{plugin_id}' is disabled"
                )));
            }
            if matches!(
                plugin.state,
                PluginState::Error {
                    crash_loop: true,
                    ..
                }
            ) {
                return Err(PluginHostError::NotPermitted(format!(
                    "plugin '{plugin_id}' is in CrashLoop state; manual restart required"
                )));
            }
            if let PluginState::Incompatible { reason } = &plugin.state {
                return Err(PluginHostError::Incompatible(reason.clone()));
            }
            if !matches!(
                plugin.state,
                PluginState::Available
                    | PluginState::Error {
                        crash_loop: false,
                        ..
                    }
            ) {
                return Err(PluginHostError::NotPermitted(format!(
                    "plugin '{plugin_id}' is not available (state={:?})",
                    plugin.state.kind()
                )));
            }
            let validated = plugin.validated.clone().ok_or_else(|| {
                PluginHostError::Incompatible("plugin manifest is invalid".to_owned())
            })?;
            let expected_fp = plugin.capability_fingerprint.clone().unwrap_or_default();

            (
                validated,
                next_gen,
                host_gen,
                plugin.generation,
                plugin.diagnostics.clone(),
                data_root.join(plugin_id),
                locale,
                settings,
                consent_record,
                expected_fp,
            )
        };

        let current_sha256 = hash_file_sha256(&validated.resolved_entrypoint)
            .map_err(PluginHostError::SpawnFailed)?;
        let current_events: Vec<String> = validated
            .events
            .iter()
            .map(|e| e.as_topic().to_owned())
            .collect();
        let current_fp =
            compute_manifest_fingerprint(&validated, &current_sha256, &self.app_config);
        if current_fp != expected_fp {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(plugin) = guard.plugins.get_mut(plugin_id) {
                plugin.state = PluginState::PendingReconsent {
                    reasons: vec!["plugin binary or fingerprint changed on disk".to_owned()],
                };
            }
            return Err(PluginHostError::NotPermitted(
                "plugin binary changed on disk; re-consent required".to_owned(),
            ));
        }
        match evaluate_execution_consent(
            consent_record.as_ref(),
            &validated.resolved_entrypoint,
            &current_sha256,
            &current_fp,
            &validated.capabilities,
            &current_events,
            &validated.execution_policies,
        ) {
            ConsentEvaluation::Valid => {}
            ConsentEvaluation::MissingConsent => {
                let mut guard = self
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(plugin) = guard.plugins.get_mut(plugin_id) {
                    plugin.state = PluginState::PendingConsent;
                }
                return Err(PluginHostError::NotPermitted(
                    "plugin has not been granted user consent".to_owned(),
                ));
            }
            ConsentEvaluation::ReconsentRequired { reasons } => {
                let mut guard = self
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(plugin) = guard.plugins.get_mut(plugin_id) {
                    plugin.state = PluginState::PendingReconsent {
                        reasons: reasons.clone(),
                    };
                }
                return Err(PluginHostError::NotPermitted(format!(
                    "plugin requires re-consent: {}",
                    reasons.join("; ")
                )));
            }
        }

        let Some(active_consent) = consent_record.as_ref() else {
            return Err(PluginHostError::NotPermitted(
                "plugin has not been granted user consent".to_owned(),
            ));
        };
        let granted_caps = consented_capabilities(&validated, active_consent);
        let authorized_events = consented_events(&validated, active_consent, &granted_caps);
        let authorized_event_topics: Vec<String> = authorized_events
            .iter()
            .map(|e| e.as_topic().to_owned())
            .collect();

        let _ = std::fs::create_dir_all(&data_dir);
        let host_app_id_env = if validated.negotiated_protocol >= (1, 1) {
            Some(self.app_config.app_id.as_str())
        } else {
            None
        };
        let clean_env = current_clean_env(
            plugin_id,
            &data_dir,
            &locale,
            &validated.negotiated_protocol_str,
            host_app_id_env,
        );

        let mut cmd = Command::new(&validated.resolved_entrypoint);
        cmd.args(&validated.manifest.entrypoints.args)
            .current_dir(&validated.plugin_root)
            .env_clear()
            .envs(&clean_env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| PluginHostError::SpawnFailed(e.to_string()))?;

        #[cfg(windows)]
        let job = win_job::WindowsJobObject::attach(&child);

        let Some(stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(PluginHostError::SpawnFailed(
                "missing child stdin pipe".to_owned(),
            ));
        };
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(PluginHostError::SpawnFailed(
                "missing child stdout pipe".to_owned(),
            ));
        };
        let Some(stderr) = child.stderr.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(PluginHostError::SpawnFailed(
                "missing child stderr pipe".to_owned(),
            ));
        };

        let bridge = Arc::new(HostRpcBridge {
            shared: Arc::clone(self),
        });
        let conn = RpcConnection::spawn_io(
            plugin_id.to_owned(),
            generation,
            stdin,
            stdout,
            stderr,
            bridge,
            diagnostics,
        );

        let (host_app_id, host_capabilities) = if validated.negotiated_protocol >= (1, 1) {
            (
                Some(self.app_config.app_id.as_str().to_owned()),
                self.app_config.host_capabilities.clone(),
            )
        } else {
            (None, Vec::new())
        };

        let init_params = InitializeParams {
            protocol_version: validated.negotiated_protocol_str.clone(),
            edda_version: env!("CARGO_PKG_VERSION").to_owned(),
            plugin_id: plugin_id.to_owned(),
            granted_capabilities: granted_caps.iter().map(|c| c.as_str().to_owned()).collect(),
            subscribed_events: authorized_event_topics,
            settings,
            locale,
            host_app_id,
            host_capabilities,
        };

        if let Err(err) = conn.initialize(&init_params) {
            let run = RunningProcess {
                generation,
                child,
                #[cfg(windows)]
                job,
                conn,
                expected_shutdown: true,
            };
            reap_running_process(run);
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !self.shutting_down.load(Ordering::Acquire)
                && guard.host_generation == host_gen
                && let Some(plugin) = guard.plugins.get_mut(plugin_id)
                && plugin.generation == plugin_gen
                && plugin.enabled
            {
                let crash_loop = record_crash_and_check_loop(plugin, Instant::now());
                if crash_loop {
                    plugin.state = PluginState::Error {
                        message: format!("crash loop during initialize: {err}"),
                        crash_loop: true,
                    };
                } else {
                    plugin.state = PluginState::Error {
                        message: format!("initialize failed: {err}"),
                        crash_loop: false,
                    };
                }
                recompute_on_event_counts(&guard.plugins, &self.on_event_available_counts);
            }
            return Err(PluginHostError::Rpc(err));
        }

        let mut old_run = None;
        let mut abort_run: Option<RunningProcess> = None;
        {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let still_valid = !self.shutting_down.load(Ordering::Acquire)
                && guard.host_generation == host_gen
                && guard.plugins.get(plugin_id).is_some_and(|p| {
                    p.generation == plugin_gen
                        && p.enabled
                        && matches!(
                            p.state,
                            PluginState::Available
                                | PluginState::Error {
                                    crash_loop: false,
                                    ..
                                }
                        )
                });
            if still_valid {
                let bus_ok = if authorized_events.is_empty() {
                    true
                } else {
                    let sink = Arc::new(RpcEventSink::new(Arc::clone(&conn)));
                    self.bus
                        .try_subscribe(plugin_id, &authorized_events, sink)
                        .is_ok()
                };
                if bus_ok {
                    if let Some(plugin) = guard.plugins.get_mut(plugin_id) {
                        old_run = plugin.running.take().map(|mut r| {
                            r.expected_shutdown = true;
                            r
                        });
                        plugin.running = Some(RunningProcess {
                            generation,
                            child,
                            #[cfg(windows)]
                            job,
                            conn: Arc::clone(&conn),
                            expected_shutdown: false,
                        });
                        plugin.state = PluginState::Active;
                        recompute_on_event_counts(&guard.plugins, &self.on_event_available_counts);
                    }
                } else {
                    abort_run = Some(RunningProcess {
                        generation,
                        child,
                        #[cfg(windows)]
                        job,
                        conn: Arc::clone(&conn),
                        expected_shutdown: true,
                    });
                }
            } else {
                abort_run = Some(RunningProcess {
                    generation,
                    child,
                    #[cfg(windows)]
                    job,
                    conn: Arc::clone(&conn),
                    expected_shutdown: true,
                });
            }
        }
        if let Some(old) = old_run {
            reap_running_process(old);
        }
        if let Some(abort) = abort_run {
            self.bus.unsubscribe(plugin_id);
            reap_running_process(abort);
            return Err(PluginHostError::NotPermitted(
                "host shut down or plugin state changed during activation".to_owned(),
            ));
        }

        Ok(conn)
    }

    fn ensure_supervisor_started(self: &Arc<Self>) {
        let mut handle_guard = self
            .supervisor_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if handle_guard.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel::<SupervisorEvent>();
        {
            let mut tx_guard = self
                .supervisor_tx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *tx_guard = Some(tx.clone());
        }

        let shared = Arc::clone(self);
        if let Ok(handle) = thread::Builder::new()
            .name("edda-plugin-supervisor".to_owned())
            .spawn(move || {
                run_supervisor_loop(shared, tx, rx);
            })
        {
            *handle_guard = Some(handle);
        }
    }
}

impl Drop for PluginHost {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

#[derive(Clone)]
struct TargetPlugin {
    id: String,
    name: String,
    enforcement: PolicyEnforcement,
    state_snapshot: PluginState,
    negotiated_protocol: (u32, u32),
    supports_execution_evaluate: bool,
}

/// Non-`Drop` evaluator view over `&Arc<HostShared>` used internally by `HostRpcBridge`
/// and `PluginHost` without bypassing `PluginHost::drop`.
struct HostSharedEvaluator<'a>(&'a Arc<HostShared>);

impl HostSharedEvaluator<'_> {
    fn evaluate_execution_target(
        &self,
        target: &TargetPlugin,
        req: &ExecutionRequest,
        legacy_fallback: Option<&PolicyEvaluationRequest>,
    ) -> PolicyPluginVerdict {
        if matches!(
            target.state_snapshot,
            PluginState::Error { .. }
                | PluginState::Incompatible { .. }
                | PluginState::PendingConsent
                | PluginState::PendingReconsent { .. }
        ) {
            return PolicyPluginVerdict {
                plugin_id: target.id.clone(),
                plugin_name: target.name.clone(),
                enforcement: target.enforcement,
                decision: PolicyDecisionKind::Confirm,
                reason: Some(format!(
                    "Policy plugin '{}' is unavailable ({:?})",
                    target.name,
                    target.state_snapshot.kind()
                )),
                code: Some("policy_plugin_unavailable".to_owned()),
                timed_out: false,
                failed: true,
            };
        }

        let Some(_permit) = try_acquire_eval_slot(&self.0.inflight_evaluations) else {
            return PolicyPluginVerdict {
                plugin_id: target.id.clone(),
                plugin_name: target.name.clone(),
                enforcement: target.enforcement,
                decision: PolicyDecisionKind::Confirm,
                reason: Some("Policy evaluation backpressure limit reached".to_owned()),
                code: Some("policy_backpressure_saturated".to_owned()),
                timed_out: false,
                failed: true,
            };
        };

        let conn = match self.0.activate_plugin(&target.id) {
            Ok(c) => c,
            Err(err) => {
                return PolicyPluginVerdict {
                    plugin_id: target.id.clone(),
                    plugin_name: target.name.clone(),
                    enforcement: target.enforcement,
                    decision: PolicyDecisionKind::Confirm,
                    reason: Some(format!("Failed to start policy plugin: {err}")),
                    code: Some("policy_plugin_start_failed".to_owned()),
                    timed_out: false,
                    failed: true,
                };
            }
        };

        let use_v11 = target.negotiated_protocol >= (1, 1) || target.supports_execution_evaluate;
        if use_v11 {
            let params = match serde_json::to_value(&ExecutionEvaluateParams {
                request: req.sanitized_for_external(),
                timeout_ms: Some(POLICY_EVALUATE_TIMEOUT.as_millis() as u64),
            }) {
                Ok(v) => v,
                Err(_) => {
                    return PolicyPluginVerdict {
                        plugin_id: target.id.clone(),
                        plugin_name: target.name.clone(),
                        enforcement: target.enforcement,
                        decision: PolicyDecisionKind::Confirm,
                        reason: Some("Failed to serialize execution evaluation request".to_owned()),
                        code: Some("policy_serialize_error".to_owned()),
                        timed_out: false,
                        failed: true,
                    };
                }
            };
            match conn.request(METHOD_EXECUTION_EVALUATE, params, POLICY_EVALUATE_TIMEOUT) {
                Ok(val) => parse_execution_verdict_response(
                    &target.id,
                    &target.name,
                    target.enforcement,
                    &val,
                ),
                Err(RpcTransportError::Timeout) => PolicyPluginVerdict {
                    plugin_id: target.id.clone(),
                    plugin_name: target.name.clone(),
                    enforcement: target.enforcement,
                    decision: PolicyDecisionKind::Confirm,
                    reason: Some(format!(
                        "Policy plugin '{}' timed out after {}ms",
                        target.name,
                        POLICY_EVALUATE_TIMEOUT.as_millis()
                    )),
                    code: Some("policy_timeout".to_owned()),
                    timed_out: true,
                    failed: false,
                },
                Err(err) => PolicyPluginVerdict {
                    plugin_id: target.id.clone(),
                    plugin_name: target.name.clone(),
                    enforcement: target.enforcement,
                    decision: PolicyDecisionKind::Confirm,
                    reason: Some(format!("Policy RPC error: {err}")),
                    code: Some("policy_rpc_error".to_owned()),
                    timed_out: false,
                    failed: true,
                },
            }
        } else if let Some(legacy_req) = legacy_fallback {
            let sanitized_legacy = sanitize_legacy_policy_request(legacy_req);
            let Ok(params) = serde_json::to_value(&sanitized_legacy) else {
                return PolicyPluginVerdict {
                    plugin_id: target.id.clone(),
                    plugin_name: target.name.clone(),
                    enforcement: target.enforcement,
                    decision: PolicyDecisionKind::Confirm,
                    reason: Some("Failed to serialize legacy policy request".to_owned()),
                    code: Some("policy_serialize_error".to_owned()),
                    timed_out: false,
                    failed: true,
                };
            };
            match conn.request("policy.evaluate", params, POLICY_EVALUATE_TIMEOUT) {
                Ok(val) => {
                    parse_policy_response(&target.id, &target.name, target.enforcement, &val)
                }
                Err(RpcTransportError::Timeout) => PolicyPluginVerdict {
                    plugin_id: target.id.clone(),
                    plugin_name: target.name.clone(),
                    enforcement: target.enforcement,
                    decision: PolicyDecisionKind::Confirm,
                    reason: Some(format!(
                        "Policy plugin '{}' timed out after {}ms",
                        target.name,
                        POLICY_EVALUATE_TIMEOUT.as_millis()
                    )),
                    code: Some("policy_timeout".to_owned()),
                    timed_out: true,
                    failed: false,
                },
                Err(err) => PolicyPluginVerdict {
                    plugin_id: target.id.clone(),
                    plugin_name: target.name.clone(),
                    enforcement: target.enforcement,
                    decision: PolicyDecisionKind::Confirm,
                    reason: Some(format!("Policy RPC error: {err}")),
                    code: Some("policy_rpc_error".to_owned()),
                    timed_out: false,
                    failed: true,
                },
            }
        } else {
            PolicyPluginVerdict {
                plugin_id: target.id.clone(),
                plugin_name: target.name.clone(),
                enforcement: target.enforcement,
                decision: PolicyDecisionKind::Confirm,
                reason: Some(format!(
                    "Plugin '{}' uses RPC v1.0 and cannot evaluate v1.1 hook '{}'",
                    target.name,
                    req.hook.as_str()
                )),
                code: Some("policy_protocol_v1_0_unsupported_hook".to_owned()),
                timed_out: false,
                failed: true,
            }
        }
    }
}

impl ExecutionPluginEvaluator for HostSharedEvaluator<'_> {
    fn evaluate_execution_hook(&self, req: &ExecutionRequest) -> Vec<PolicyPluginVerdict> {
        let targets: Vec<TargetPlugin> = {
            let guard = self
                .0
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .execution_routes
                .get(&req.hook)
                .into_iter()
                .flatten()
                .filter_map(|(id, enforcement)| {
                    let p = guard.plugins.get(id)?;
                    let (negotiated_protocol, supports_execution_evaluate) =
                        p.validated.as_ref().map_or(((1, 0), false), |v| {
                            (
                                v.negotiated_protocol,
                                v.capabilities
                                    .contains(&PluginCapability::ExecutionEvaluate),
                            )
                        });
                    Some(TargetPlugin {
                        id: id.clone(),
                        name: p.name.clone(),
                        enforcement: *enforcement,
                        state_snapshot: p.state.clone(),
                        negotiated_protocol,
                        supports_execution_evaluate,
                    })
                })
                .collect()
        };

        if targets.is_empty() {
            return Vec::new();
        }

        let sanitized = req.sanitized_for_external();
        let legacy_fallback = sanitized.legacy_policy_request.as_ref();

        if targets.len() == 1 {
            return vec![self.evaluate_execution_target(&targets[0], &sanitized, legacy_fallback)];
        }

        thread::scope(|s| {
            let handles: Vec<_> = targets
                .iter()
                .map(|target| {
                    s.spawn(|| self.evaluate_execution_target(target, &sanitized, legacy_fallback))
                })
                .collect();
            let mut out = Vec::with_capacity(handles.len());
            for (idx, handle) in handles.into_iter().enumerate() {
                match handle.join() {
                    Ok(verdict) => out.push(verdict),
                    Err(_) => out.push(PolicyPluginVerdict {
                        plugin_id: targets[idx].id.clone(),
                        plugin_name: targets[idx].name.clone(),
                        enforcement: targets[idx].enforcement,
                        decision: PolicyDecisionKind::Confirm,
                        reason: Some("Policy evaluation thread failed".to_owned()),
                        code: Some("policy_thread_error".to_owned()),
                        timed_out: false,
                        failed: true,
                    }),
                }
            }
            out
        })
    }
}

impl ExecutionPluginEvaluator for PluginHost {
    fn evaluate_execution_hook(&self, req: &ExecutionRequest) -> Vec<PolicyPluginVerdict> {
        HostSharedEvaluator(&self.shared).evaluate_execution_hook(req)
    }
}

fn sanitize_legacy_policy_request(req: &PolicyEvaluationRequest) -> PolicyEvaluationRequest {
    let mut outbound = req.clone();
    if let Some(scan) = &mut outbound.paste_scan {
        if scan.truncated_preview || scan.truncated_scan {
            scan.preview.clear();
        } else {
            scan.preview = edda_security_core::redact::redact_secrets(&scan.preview).0;
        }
    }
    if let Some(text) = &mut outbound.command_preview {
        if outbound
            .paste_scan
            .as_ref()
            .is_some_and(|s| s.truncated_preview || s.truncated_scan)
            || text.len() > 4 * edda_security_core::policy::PASTE_PREVIEW_MAX_CHARS
        {
            text.clear();
        } else {
            *text = edda_security_core::redact::redact_secrets(text).0;
        }
    }
    outbound
}

impl PolicyPluginEvaluator for PluginHost {
    fn evaluate_hook(&self, req: &PolicyEvaluationRequest) -> Vec<PolicyPluginVerdict> {
        let targets: Vec<TargetPlugin> = {
            let guard = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .policy_routes
                .get(&req.hook)
                .into_iter()
                .flatten()
                .filter_map(|(id, enforcement)| {
                    let p = guard.plugins.get(id)?;
                    let (negotiated_protocol, supports_execution_evaluate) =
                        p.validated.as_ref().map_or(((1, 0), false), |v| {
                            (
                                v.negotiated_protocol,
                                v.capabilities
                                    .contains(&PluginCapability::ExecutionEvaluate),
                            )
                        });
                    Some(TargetPlugin {
                        id: id.clone(),
                        name: p.name.clone(),
                        enforcement: *enforcement,
                        state_snapshot: p.state.clone(),
                        negotiated_protocol,
                        supports_execution_evaluate,
                    })
                })
                .collect()
        };

        if targets.is_empty() {
            return Vec::new();
        }

        let outbound = sanitize_legacy_policy_request(req);
        let params = serde_json::to_value(&outbound);
        let eval_one = |target: &TargetPlugin| -> PolicyPluginVerdict {
            if matches!(
                target.state_snapshot,
                PluginState::Error { .. }
                    | PluginState::Incompatible { .. }
                    | PluginState::PendingConsent
                    | PluginState::PendingReconsent { .. }
            ) {
                return PolicyPluginVerdict {
                    plugin_id: target.id.clone(),
                    plugin_name: target.name.clone(),
                    enforcement: target.enforcement,
                    decision: PolicyDecisionKind::Confirm,
                    reason: Some(format!(
                        "Policy plugin '{}' is unavailable ({:?})",
                        target.name,
                        target.state_snapshot.kind()
                    )),
                    code: Some("policy_plugin_unavailable".to_owned()),
                    timed_out: false,
                    failed: true,
                };
            }

            let Some(_permit) = try_acquire_eval_slot(&self.shared.inflight_evaluations) else {
                return PolicyPluginVerdict {
                    plugin_id: target.id.clone(),
                    plugin_name: target.name.clone(),
                    enforcement: target.enforcement,
                    decision: PolicyDecisionKind::Confirm,
                    reason: Some("Policy evaluation backpressure limit reached".to_owned()),
                    code: Some("policy_backpressure_saturated".to_owned()),
                    timed_out: false,
                    failed: true,
                };
            };

            let conn = match self.activate_plugin(&target.id) {
                Ok(c) => c,
                Err(err) => {
                    return PolicyPluginVerdict {
                        plugin_id: target.id.clone(),
                        plugin_name: target.name.clone(),
                        enforcement: target.enforcement,
                        decision: PolicyDecisionKind::Confirm,
                        reason: Some(format!("Failed to start policy plugin: {err}")),
                        code: Some("policy_plugin_start_failed".to_owned()),
                        timed_out: false,
                        failed: true,
                    };
                }
            };

            let Ok(params) = &params else {
                return PolicyPluginVerdict {
                    plugin_id: target.id.clone(),
                    plugin_name: target.name.clone(),
                    enforcement: target.enforcement,
                    decision: PolicyDecisionKind::Confirm,
                    reason: Some("Failed to serialize policy request".to_owned()),
                    code: Some("policy_serialize_error".to_owned()),
                    timed_out: false,
                    failed: true,
                };
            };

            match conn.request("policy.evaluate", params.clone(), POLICY_EVALUATE_TIMEOUT) {
                Ok(val) => {
                    parse_policy_response(&target.id, &target.name, target.enforcement, &val)
                }
                Err(RpcTransportError::Timeout) => PolicyPluginVerdict {
                    plugin_id: target.id.clone(),
                    plugin_name: target.name.clone(),
                    enforcement: target.enforcement,
                    decision: PolicyDecisionKind::Confirm,
                    reason: Some(format!(
                        "Policy plugin '{}' timed out after {}ms",
                        target.name,
                        POLICY_EVALUATE_TIMEOUT.as_millis()
                    )),
                    code: Some("policy_timeout".to_owned()),
                    timed_out: true,
                    failed: false,
                },
                Err(err) => PolicyPluginVerdict {
                    plugin_id: target.id.clone(),
                    plugin_name: target.name.clone(),
                    enforcement: target.enforcement,
                    decision: PolicyDecisionKind::Confirm,
                    reason: Some(format!("Policy RPC error: {err}")),
                    code: Some("policy_rpc_error".to_owned()),
                    timed_out: false,
                    failed: true,
                },
            }
        };

        if targets.len() == 1 {
            return vec![eval_one(&targets[0])];
        }

        thread::scope(|s| {
            let handles: Vec<_> = targets
                .iter()
                .map(|target| s.spawn(|| eval_one(target)))
                .collect();
            let mut out = Vec::with_capacity(handles.len());
            for (idx, handle) in handles.into_iter().enumerate() {
                match handle.join() {
                    Ok(verdict) => out.push(verdict),
                    Err(_) => out.push(PolicyPluginVerdict {
                        plugin_id: targets[idx].id.clone(),
                        plugin_name: targets[idx].name.clone(),
                        enforcement: targets[idx].enforcement,
                        decision: PolicyDecisionKind::Confirm,
                        reason: Some("Policy evaluation thread failed".to_owned()),
                        code: Some("policy_thread_error".to_owned()),
                        timed_out: false,
                        failed: true,
                    }),
                }
            }
            out
        })
    }
}

/// Bridges an arbitrary `ExecutionRequest` from a legacy `PolicyEvaluationRequest` when needed.
pub fn execution_request_from_legacy(
    host_config: &HostAppConfig,
    req: &PolicyEvaluationRequest,
) -> ExecutionRequest {
    let hook = ExecutionHookKind::from(req.hook);
    let action = match req.hook {
        PolicyHookKind::BeforePaste => ExecutionAction::Paste,
        PolicyHookKind::BeforeBroadcast => ExecutionAction::Broadcast,
        PolicyHookKind::BeforeAgentWrite => ExecutionAction::AgentWrite,
        PolicyHookKind::BeforeExternalWrite => ExecutionAction::ExternalWrite,
        PolicyHookKind::BeforeClose => ExecutionAction::CloseSession,
        PolicyHookKind::BeforeProtectionChange => ExecutionAction::ProtectionChange,
        PolicyHookKind::BeforeCommand => ExecutionAction::ShellCommand,
    };
    let origin = match req.source {
        WriteSource::ControlApi => edda_security_core::execution::ExecutionOrigin::ControlSocket,
        WriteSource::Mcp => edda_security_core::execution::ExecutionOrigin::McpStdio,
        WriteSource::Plugin => edda_security_core::execution::ExecutionOrigin::PluginRpc,
        _ => edda_security_core::execution::ExecutionOrigin::InteractiveUi,
    };
    let scopes: Vec<ScopeRef> = req.targets.iter().map(|t| t.to_scope_ref()).collect();
    let active_scope = scopes.first().cloned();
    let scope_target_digest = req.target_digest.to_scope_digest(&req.targets);
    let actor_id = req.plugin_id_actor.as_deref().unwrap_or("human:local");
    let actor_kind = if req.plugin_id_actor.is_some() {
        ExecutionActorKind::Plugin
    } else {
        ExecutionActorKind::HumanUser
    };
    ExecutionRequest {
        request_id: ExecutionRequestId::next(),
        hook,
        action,
        session_id: edda_security_core::execution::ExecutionSessionId::new("edda-legacy"),
        actor: ExecutionActor::new(actor_id, actor_kind),
        identity: ExecutionIdentity::declared(actor_id, actor_kind),
        context: ExecutionContext {
            host_app_id: host_config.app_id.clone(),
            host_capabilities: host_config.host_capabilities.clone(),
            origin,
            scopes,
            active_scope,
            scope_target_digest,
            policy_epoch: req.target_digest.epoch,
            snapshot: None,
        },
        targets: req
            .targets
            .iter()
            .map(|t| edda_security_core::execution::ExecutionTarget::Pane {
                window_id: t.window_id,
                tab_id: t.tab_id,
                pane_id: t.pane_id,
                protection: t.protection,
            })
            .collect(),
        resources: Vec::new(),
        required_capability: None,
        payload_hash: req.payload_hash.clone(),
        payload_bytes: req.payload_bytes,
        preview: req.command_preview.clone(),
        coverage_domain: CoverageDomain::CommandExec,
        observed_coverage: if req.shell_capable_preexec {
            ExecutionCoverage::Cooperative
        } else {
            ExecutionCoverage::Observed
        },
        policy_hash: ProtectionTargetDigest::compute(req.target_digest.epoch, &req.targets)
            .sha256_hex,
        any_protected: req.any_target_protected(),
        shell_capable_preexec: req.shell_capable_preexec,
        is_protection_downgrade: req.protection_change.is_some_and(|c| c.is_downgrade),
        legacy_policy_request: Some(req.clone()),
    }
}

fn parse_execution_verdict_response(
    plugin_id: &str,
    plugin_name: &str,
    enforcement: PolicyEnforcement,
    val: &serde_json::Value,
) -> PolicyPluginVerdict {
    match serde_json::from_value::<ExecutionVerdictResult>(val.clone()) {
        Ok(parsed) => PolicyPluginVerdict {
            plugin_id: plugin_id.to_owned(),
            plugin_name: plugin_name.to_owned(),
            enforcement,
            decision: parsed.decision.into(),
            reason: parsed.reason,
            code: parsed.code,
            timed_out: false,
            failed: false,
        },
        Err(err) => PolicyPluginVerdict {
            plugin_id: plugin_id.to_owned(),
            plugin_name: plugin_name.to_owned(),
            enforcement,
            decision: PolicyDecisionKind::Confirm,
            reason: Some(format!("Malformed execution verdict response: {err}")),
            code: Some("policy_malformed_response".to_owned()),
            timed_out: false,
            failed: true,
        },
    }
}

fn parse_policy_response(
    plugin_id: &str,
    plugin_name: &str,
    enforcement: PolicyEnforcement,
    val: &serde_json::Value,
) -> PolicyPluginVerdict {
    #[derive(Deserialize)]
    struct RawVerdict {
        decision: PolicyDecisionKind,
        #[serde(default)]
        reason: Option<String>,
        #[serde(default)]
        code: Option<String>,
    }

    match serde_json::from_value::<RawVerdict>(val.clone()) {
        Ok(parsed) => PolicyPluginVerdict {
            plugin_id: plugin_id.to_owned(),
            plugin_name: plugin_name.to_owned(),
            enforcement,
            decision: parsed.decision,
            reason: parsed.reason,
            code: parsed.code,
            timed_out: false,
            failed: false,
        },
        Err(err) => PolicyPluginVerdict {
            plugin_id: plugin_id.to_owned(),
            plugin_name: plugin_name.to_owned(),
            enforcement,
            decision: PolicyDecisionKind::Confirm,
            reason: Some(format!("Malformed policy response: {err}")),
            code: Some("policy_malformed_response".to_owned()),
            timed_out: false,
            failed: true,
        },
    }
}

fn record_crash_and_check_loop(plugin: &mut ManagedPlugin, now: Instant) -> bool {
    while let Some(front) = plugin.recent_crashes.front() {
        if now.saturating_duration_since(*front) > CRASH_LOOP_WINDOW {
            plugin.recent_crashes.pop_front();
        } else {
            break;
        }
    }
    plugin.recent_crashes.push_back(now);
    plugin.recent_crashes.len() >= CRASH_LOOP_MAX_CRASHES
}

fn run_supervisor_loop(
    shared: Arc<HostShared>,
    tx: mpsc::Sender<SupervisorEvent>,
    rx: mpsc::Receiver<SupervisorEvent>,
) {
    let mut pending_restarts: Vec<PendingRestart> = Vec::new();

    loop {
        let next_deadline = pending_restarts.iter().map(|p| p.at).min();
        let event = match next_deadline {
            Some(deadline) => {
                let now = Instant::now();
                if deadline <= now {
                    process_due_restarts(&shared, &mut pending_restarts, now);
                    continue;
                }
                match rx.recv_timeout(deadline.saturating_duration_since(now)) {
                    Ok(ev) => ev,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        process_due_restarts(&shared, &mut pending_restarts, Instant::now());
                        continue;
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            None => match rx.recv() {
                Ok(ev) => ev,
                Err(_) => break,
            },
        };

        match event {
            SupervisorEvent::Shutdown => break,
            SupervisorEvent::ScheduleRestart { plugin_id, delay } => {
                pending_restarts.retain(|p| p.plugin_id != plugin_id);
                pending_restarts.push(PendingRestart {
                    plugin_id,
                    at: Instant::now() + delay,
                });
            }
            SupervisorEvent::TransportClosed {
                plugin_id,
                generation,
            } => {
                if shared.shutting_down.load(Ordering::Acquire) {
                    continue;
                }
                shared.bus.unsubscribe(&plugin_id);

                let (reap_target, restart_delay) = {
                    let mut guard = shared
                        .inner
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let Some(plugin) = guard.plugins.get_mut(&plugin_id) else {
                        continue;
                    };
                    let matches_gen = plugin
                        .running
                        .as_ref()
                        .is_some_and(|r| r.generation == generation);
                    if !matches_gen {
                        continue;
                    }
                    let Some(run) = plugin.running.take() else {
                        continue;
                    };
                    plugin.total_outbound_dropped = plugin
                        .total_outbound_dropped
                        .saturating_add(run.conn.outbound_dropped_count());
                    plugin.total_frame_too_large = plugin
                        .total_frame_too_large
                        .saturating_add(run.conn.frame_too_large_count());

                    if run.expected_shutdown || !plugin.enabled {
                        recompute_on_event_counts(
                            &guard.plugins,
                            &shared.on_event_available_counts,
                        );
                        (Some(run), None)
                    } else {
                        let crash_loop = record_crash_and_check_loop(plugin, Instant::now());
                        if crash_loop {
                            plugin.state = PluginState::Error {
                                message: format!(
                                    "crash loop: plugin exited unexpectedly {} times within {}s",
                                    CRASH_LOOP_MAX_CRASHES,
                                    CRASH_LOOP_WINDOW.as_secs()
                                ),
                                crash_loop: true,
                            };
                            recompute_on_event_counts(
                                &guard.plugins,
                                &shared.on_event_available_counts,
                            );
                            (Some(run), None)
                        } else {
                            let idx = plugin
                                .recent_crashes
                                .len()
                                .saturating_sub(1)
                                .min(CRASH_BACKOFFS.len() - 1);
                            plugin.state = PluginState::Available;
                            let should_auto_restart = plugin
                                .validated
                                .as_ref()
                                .is_some_and(|v| v.manifest.activation.on_startup);
                            let delay = should_auto_restart.then_some(CRASH_BACKOFFS[idx]);
                            recompute_on_event_counts(
                                &guard.plugins,
                                &shared.on_event_available_counts,
                            );
                            (Some(run), delay)
                        }
                    }
                };

                if let Some(run) = reap_target {
                    reap_running_process(run);
                }
                if let Some(delay) = restart_delay {
                    let _ = tx.send(SupervisorEvent::ScheduleRestart { plugin_id, delay });
                }
            }
        }
    }
}

fn process_due_restarts(
    shared: &Arc<HostShared>,
    pending_restarts: &mut Vec<PendingRestart>,
    now: Instant,
) {
    let mut due = Vec::new();
    let mut remaining = Vec::new();
    for item in pending_restarts.drain(..) {
        if item.at <= now {
            due.push(item.plugin_id);
        } else {
            remaining.push(item);
        }
    }
    *pending_restarts = remaining;

    for plugin_id in due {
        if shared.shutting_down.load(Ordering::Acquire) {
            break;
        }
        let should_run = {
            let guard = shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.plugins.get(&plugin_id).is_some_and(|p| {
                p.enabled && matches!(p.state, PluginState::Available) && p.running.is_none()
            })
        };
        if should_run {
            let _ = shared.activate_plugin(&plugin_id);
        }
    }
}

fn reap_running_process(mut run: RunningProcess) {
    let _ = run.conn.shutdown_graceful();
    run.conn.close_and_clear_waiters();

    #[cfg(unix)]
    {
        let pid = run.child.id() as libc::pid_t;
        if let Ok(Some(_)) = run.child.try_wait() {
            if pid > 0 {
                unsafe {
                    libc::killpg(pid, libc::SIGKILL);
                }
            }
            return;
        }

        let deadline_soft = Instant::now() + Duration::from_millis(250);
        while Instant::now() < deadline_soft {
            if let Ok(Some(_)) = run.child.try_wait() {
                if pid > 0 {
                    unsafe {
                        libc::killpg(pid, libc::SIGKILL);
                    }
                }
                return;
            }
            thread::sleep(Duration::from_millis(15));
        }

        if pid > 0 {
            unsafe {
                libc::killpg(pid, libc::SIGTERM);
            }
        }
        let deadline_term = Instant::now() + Duration::from_millis(400);
        while Instant::now() < deadline_term {
            if let Ok(Some(_)) = run.child.try_wait() {
                if pid > 0 {
                    unsafe {
                        libc::killpg(pid, libc::SIGKILL);
                    }
                }
                return;
            }
            thread::sleep(Duration::from_millis(15));
        }
        if pid > 0 {
            unsafe {
                libc::killpg(pid, libc::SIGKILL);
            }
        }
        let _ = run.child.kill();
        let _ = run.child.wait();
    }

    #[cfg(not(unix))]
    {
        if let Ok(Some(_)) = run.child.try_wait() {
            #[cfg(windows)]
            drop(run.job.take());
            return;
        }
        let deadline_soft = Instant::now() + Duration::from_millis(250);
        while Instant::now() < deadline_soft {
            if let Ok(Some(_)) = run.child.try_wait() {
                #[cfg(windows)]
                drop(run.job.take());
                return;
            }
            thread::sleep(Duration::from_millis(15));
        }
        let _ = run.child.kill();
        let _ = run.child.wait();
        #[cfg(windows)]
        drop(run.job.take());
    }
}

static GLOBAL_PLUGIN_HOST: OnceLock<PluginHost> = OnceLock::new();

/// Returns the process-wide `PluginHost` singleton shared across all Edda windows.
pub fn global_plugin_host() -> &'static PluginHost {
    GLOBAL_PLUGIN_HOST.get_or_init(PluginHost::new)
}

/// Gracefully shuts down the global `PluginHost` if it was initialized (zero-cost no-op otherwise).
pub fn shutdown_global_host() {
    if let Some(host) = GLOBAL_PLUGIN_HOST.get() {
        host.shutdown_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use edda_security_core::execution::ExecutionPolicy;
    #[cfg(unix)]
    use edda_security_core::policy::PolicyScopeLevel;
    #[cfg(unix)]
    use edda_security_core::protection::ScopeTargetDigest;
    #[cfg(unix)]
    use edda_security_core::scopes::HostCapability;

    #[test]
    fn clean_env_strips_secrets_and_internal_tokens() {
        let vars = [
            ("PATH", "/usr/bin:/bin"),
            ("HOME", "/home/tester"),
            ("TMPDIR", "/tmp"),
            ("SystemDrive", "C:"),
            ("WINDIR", "C:\\Windows"),
            ("COMSPEC", "C:\\Windows\\System32\\cmd.exe"),
            ("PATHEXT", ".COM;.EXE;.BAT"),
            ("TEMP", "C:\\Temp"),
            ("TMP", "C:\\Temp"),
            ("USERPROFILE", "C:\\Users\\tester"),
            ("APPDATA", "C:\\Users\\tester\\AppData\\Roaming"),
            ("LOCALAPPDATA", "C:\\Users\\tester\\AppData\\Local"),
            ("SYSTEMROOT", "C:\\Windows"),
            ("AWS_SECRET_ACCESS_KEY", "supersecret"),
            ("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE"),
            ("GITHUB_TOKEN", "ghp_secret"),
            ("OPENAI_API_KEY", "sk-secret"),
            ("ANTHROPIC_API_KEY", "sk-ant-secret"),
            ("SSH_AUTH_SOCK", "/tmp/ssh-agent.sock"),
            ("EDDA_SOCKET", "/tmp/edda.sock"),
            ("EDDA_TOKEN", "internal-token"),
        ];
        let clean = build_clean_plugin_env(
            vars,
            "com.example.test",
            Path::new("/tmp/data/com.example.test"),
            "es",
        );

        assert_eq!(
            clean.get("EDDA_PLUGIN_PROTOCOL").map(String::as_str),
            Some("1.0")
        );
        assert_eq!(
            clean.get("EDDA_PLUGIN_ID").map(String::as_str),
            Some("com.example.test")
        );
        assert_eq!(clean.get("EDDA_LOCALE").map(String::as_str), Some("es"));
        assert!(clean.contains_key("EDDA_PLUGIN_DATA_DIR"));

        for forbidden in [
            "AWS_SECRET_ACCESS_KEY",
            "AWS_ACCESS_KEY_ID",
            "GITHUB_TOKEN",
            "OPENAI_API_KEY",
            "ANTHROPIC_API_KEY",
            "SSH_AUTH_SOCK",
            "EDDA_SOCKET",
            "EDDA_TOKEN",
        ] {
            assert!(
                !clean.contains_key(forbidden),
                "secret env {forbidden} leaked into clean plugin env"
            );
        }
    }

    #[cfg(unix)]
    fn fresh_temp_dir(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("edda-sup-test-{label}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn v11_policy_plugin_negotiates_host_caps_enforces_deadlines_and_syncs_bitmask() {
        let python = ["python3", "python"].into_iter().find(|bin| {
            Command::new(bin)
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        });
        let Some(python_bin) = python else {
            return;
        };

        let root = fresh_temp_dir("v11-exec");
        let plugins_dir = root.join("plugins");
        std::fs::create_dir_all(plugins_dir.join("v11-policy/bin")).unwrap();

        let script = format!(
            r#"#!/usr/bin/env {python_bin}
import json, sys, time

init_seen = {{}}
for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    m = msg.get("method")
    if m == "initialize":
        init_seen = msg["params"]
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":msg["id"],"result":{{"protocol_version":"1.1","name":"V11Policy","version":"1.1.0"}}}}) + "\n")
        sys.stdout.flush()
    elif m == "command.execute":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":msg["id"],"result":{{"init":init_seen}}}}) + "\n")
        sys.stdout.flush()
    elif m == "execution/evaluate":
        req = msg["params"]["request"]
        preview = req.get("preview") or ""
        if "SLEEP_TIMEOUT" in preview:
            time.sleep(2.2)
            continue
        if "DENY_IT" in preview:
            verdict = {{"decision":"deny","reason":"Blocked by v1.1 policy","code":"v11_deny"}}
        else:
            verdict = {{"decision":"allow"}}
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":msg["id"],"result":verdict}}) + "\n")
        sys.stdout.flush()
    elif m == "shutdown":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":msg["id"],"result":{{"ok":True}}}}) + "\n")
        sys.stdout.flush()
        break
"#
        );

        let bin_path = plugins_dir.join("v11-policy/bin/plugin");
        std::fs::write(&bin_path, script).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(
            plugins_dir.join("v11-policy/plugin.toml"),
            r#"
schema_version = 1
id = "com.example.v11policy"
name = "V11 Policy"
version = "1.1.0"
author = "Edda"
description = "RPC v1.1 policy evaluator"
kind = "policy_plugin"
min_edda_protocol = "1.0"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "bin/plugin"

[activation]
on_startup = false
on_command = true

[capabilities]
requested = ["execution.evaluate", "commands.register"]
policies = ["before_tool_call"]

[contributions]
[[contributions.commands]]
id = "probe_init"
title_en = "Probe Init"
title_es = "Sondar Init"
"#,
        )
        .unwrap();

        let host_cfg = HostAppConfig::isolated_in(
            &root,
            "headless-workspace-host",
            "Headless Host",
            vec![
                HostCapability::WORKSPACE.to_owned(),
                HostCapability::AGENT.to_owned(),
            ],
        );
        let coord = Arc::new(ExecutionCoordinator::new());
        let host = PluginHost::with_app_config(host_cfg.clone());
        host.set_execution_coordinator(Arc::clone(&coord));
        host.reload(PluginHostConfig {
            search_dirs: vec![plugins_dir.clone()],
            data_root: None,
            locale: "en".to_owned(),
            ..Default::default()
        });

        // Unconsented: coordinator bitmask is 0.
        assert!(!coord.is_hook_interested(ExecutionHookKind::BeforeToolCall));
        let v11_consent = host.approve_consent("com.example.v11policy").unwrap();
        assert!(coord.is_hook_interested(ExecutionHookKind::BeforeToolCall));
        assert!(!coord.is_hook_interested(ExecutionHookKind::BeforeFileRead));

        // Second isolated host ("other-host") still has zero consent for the same plugin!
        let other_cfg = HostAppConfig::isolated_in(
            &root,
            "other-host",
            "Other Host",
            vec![HostCapability::WORKSPACE.to_owned()],
        );
        let other_host = PluginHost::with_app_config(other_cfg);
        other_host.reload(PluginHostConfig {
            search_dirs: vec![plugins_dir.clone()],
            data_root: None,
            locale: "en".to_owned(),
            ..Default::default()
        });
        assert!(matches!(
            other_host
                .plugin_snapshot("com.example.v11policy")
                .unwrap()
                .state,
            PluginState::PendingConsent
        ));
        other_host.shutdown_all();

        let init_probe = host
            .trigger_command("com.example.v11policy", "probe_init", serde_json::json!({}))
            .unwrap();
        assert_eq!(init_probe["init"]["protocol_version"], "1.1");
        assert_eq!(init_probe["init"]["host_app_id"], "headless-workspace-host");
        assert_eq!(
            init_probe["init"]["host_capabilities"],
            serde_json::json!(["workspace", "agent"])
        );

        let make_req = |preview: &str| ExecutionRequest {
            request_id: ExecutionRequestId::next(),
            hook: ExecutionHookKind::BeforeToolCall,
            action: ExecutionAction::ToolCall,
            session_id: "ses-1".into(),
            actor: ExecutionActor::new("adapter:codex", ExecutionActorKind::AgentAdapter),
            identity: ExecutionIdentity::declared(
                "adapter:codex",
                ExecutionActorKind::AgentAdapter,
            ),
            context: ExecutionContext {
                host_app_id: host_cfg.app_id.clone(),
                host_capabilities: host_cfg.host_capabilities.clone(),
                origin: edda_security_core::execution::ExecutionOrigin::HeadlessHost,
                scopes: vec![ScopeRef::workspace("ws-1")],
                active_scope: Some(ScopeRef::workspace("ws-1")),
                scope_target_digest: ScopeTargetDigest::compute(1, &[]),
                policy_epoch: 1,
                snapshot: None,
            },
            targets: Vec::new(),
            resources: Vec::new(),
            required_capability: None,
            payload_hash: ExecutionRequest::hash_payload(preview.as_bytes()),
            payload_bytes: preview.len(),
            preview: Some(preview.to_owned()),
            coverage_domain: CoverageDomain::ToolCall,
            observed_coverage: ExecutionCoverage::Cooperative,
            policy_hash: "p1".to_owned(),
            any_protected: false,
            shell_capable_preexec: true,
            is_protection_downgrade: false,
            legacy_policy_request: None,
        };

        let deny_verdict = coord.evaluate(&make_req("DENY_IT"), &[], &[], Some(&host));
        assert_eq!(deny_verdict.decision, ExecutionDecision::Deny);

        // Mandatory timeout fails closed (Confirm, never Allow).
        let timeout_verdict = coord.evaluate(&make_req("SLEEP_TIMEOUT"), &[], &[], Some(&host));
        assert_eq!(timeout_verdict.decision, ExecutionDecision::Confirm);
        assert!(
            timeout_verdict
                .reasons
                .iter()
                .any(|r| r.code.as_deref() == Some("policy_timeout"))
        );

        // Backpressure saturation fails closed.
        let mut held_permits = Vec::new();
        for _ in 0..MAX_CONCURRENT_EXECUTION_EVALUATIONS {
            held_permits.push(try_acquire_eval_slot(&host.shared.inflight_evaluations).unwrap());
        }
        let bp_verdict = coord.evaluate(
            &make_req("ok"),
            &[ExecutionPolicy::new(
                "p1",
                edda_security_core::execution::ExecutionScope::Global,
                edda_security_core::execution::EnforcementLevel::Mandatory,
                None,
            )],
            &[],
            Some(&host),
        );
        assert_eq!(bp_verdict.decision, ExecutionDecision::Confirm);
        assert!(
            bp_verdict
                .reasons
                .iter()
                .any(|r| r.code.as_deref() == Some("policy_backpressure_saturated"))
        );
        drop(held_permits);

        // Advisory mode caps Deny -> Confirm and does not block on policy_backpressure / rules.
        let adv_rules = [edda_security_core::policy::ScopedPolicyRule {
            rule_id: "adv".to_owned(),
            scope_level: PolicyScopeLevel::Plugin,
            scope_id: None,
            enforcement: PolicyEnforcement::Advisory,
            decision: PolicyDecisionKind::Deny,
            reason: "advisory".to_owned(),
            reason_es: None,
            code: None,
        }];
        let adv_verdict = coord.evaluate(&make_req("ok"), &[], &adv_rules, None);
        assert_eq!(adv_verdict.decision, ExecutionDecision::Confirm);

        // Reloading with only an unrelated plugin's settings changed keeps this plugin Active.
        let mut unrelated_cfg = PluginHostConfig {
            search_dirs: vec![plugins_dir.clone()],
            data_root: None,
            locale: "en".to_owned(),
            enabled_plugins: ["com.example.v11policy".to_owned()].into_iter().collect(),
            consented_plugins: [("com.example.v11policy".to_owned(), v11_consent.clone())]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        unrelated_cfg.plugin_settings.insert(
            "com.example.unrelated".to_owned(),
            [("foo".to_owned(), serde_json::json!("bar"))]
                .into_iter()
                .collect(),
        );
        host.reload(unrelated_cfg);
        assert!(
            host.plugin_snapshot("com.example.v11policy")
                .unwrap()
                .state
                .is_active(),
            "unrelated plugin settings change must not restart active plugin"
        );

        // Reloading with updated plugin_settings restarts the active plugin so initialize
        // delivers the new settings cleanly.
        let mut updated_cfg = PluginHostConfig {
            search_dirs: vec![plugins_dir],
            data_root: None,
            locale: "en".to_owned(),
            enabled_plugins: ["com.example.v11policy".to_owned()].into_iter().collect(),
            consented_plugins: [("com.example.v11policy".to_owned(), v11_consent)]
                .into_iter()
                .collect(),
            ..Default::default()
        };
        updated_cfg.plugin_settings.insert(
            "com.example.v11policy".to_owned(),
            [("sandbox_strict".to_owned(), serde_json::json!(true))]
                .into_iter()
                .collect(),
        );
        host.reload(updated_cfg);
        assert!(matches!(
            host.plugin_snapshot("com.example.v11policy").unwrap().state,
            PluginState::Available
        ));
        let post_reload = host
            .trigger_command("com.example.v11policy", "probe_init", serde_json::json!({}))
            .unwrap();
        assert_eq!(
            post_reload["init"]["settings"]["sandbox_strict"],
            serde_json::json!(true)
        );

        host.shutdown_all();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    struct MockContextProvider {
        buffer: String,
    }

    #[cfg(unix)]
    impl PluginHostContextProvider for MockContextProvider {
        fn snapshot(&self) -> crate::ContextSnapshotV1 {
            crate::ContextSnapshotV1 {
                schema_version: 1,
                protection_epoch: 7,
                active_window_id: Some("win:1".to_owned()),
                active_tab_id: Some("win:1:tab:2".to_owned()),
                active_pane_id: Some("win:1:pane:3".to_owned()),
                windows: Vec::new(),
            }
        }

        fn read_terminal_buffer(
            &self,
            _pane_external_id: &str,
            _max_lines: usize,
        ) -> Result<String, HostActionError> {
            Ok(self.buffer.clone())
        }

        fn send_terminal_input(
            &self,
            _plugin_id: &str,
            _pane_external_id: &str,
            _text: &str,
            propose_only: bool,
        ) -> Result<crate::TerminalWriteOutcome, HostActionError> {
            if propose_only {
                Ok(crate::TerminalWriteOutcome::ProposalQueued)
            } else {
                Err(HostActionError::RequiresConfirmation(
                    "protected tab".to_owned(),
                ))
            }
        }

        fn notify_ui(&self, _notification: PluginNotification) {}
    }

    #[cfg(unix)]
    fn write_unix_plugin(
        plugins_dir: &Path,
        dir_name: &str,
        id: &str,
        caps: &str,
        policies: &str,
        on_startup: bool,
        script_body: &str,
    ) {
        use std::os::unix::fs::PermissionsExt;
        let pdir = plugins_dir.join(dir_name);
        std::fs::create_dir_all(pdir.join("bin")).unwrap();
        let bin_path = pdir.join("bin/plugin");
        std::fs::write(&bin_path, script_body).unwrap();
        std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let toml = format!(
            r#"
schema_version = 1
id = "{id}"
name = "Test Plugin {id}"
version = "0.1.0"
author = "Test Suite"
description = "Mock stdio JSON-RPC plugin"
min_edda_protocol = "1.0"
max_edda_protocol = "1.0"

[entrypoints]
entrypoint = "bin/plugin"
args = []

[activation]
on_startup = {on_startup}
on_command = true

[capabilities]
requested = [{caps}]
events = ["tab.protection_changed"]
policies = [{policies}]

[contributions]
[[contributions.commands]]
id = "inspect"
title_en = "Inspect"
title_es = "Inspeccionar"
"#
        );
        std::fs::write(pdir.join("plugin.toml"), toml).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn real_child_rpc_handshake_secret_redaction_env_isolation_stderr_and_policy_hook() {
        let python = ["python3", "python"].into_iter().find(|bin| {
            Command::new(bin)
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        });
        let Some(python_bin) = python else {
            return;
        };

        let root = fresh_temp_dir("ipc");
        let plugins_dir = root.join("plugins");
        let data_dir = root.join("data");
        std::fs::create_dir_all(&plugins_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();

        let script = format!(
            r#"#!/usr/bin/env {python_bin}
import json, os, sys

sys.stderr.write("plugin booting cleanly\n")
sys.stderr.flush()

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

next_host_req = 100
def read_msg():
    line = sys.stdin.readline()
    if not line:
        return None
    return json.loads(line)

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    msg = json.loads(raw)
    method = msg.get("method")
    if method == "initialize":
        send({{"jsonrpc":"2.0","id":msg["id"],"result":{{"protocol_version":"1.0","name":"PyMock","version":"0.1.0"}}}})
    elif method == "initialized":
        continue
    elif method == "command.execute":
        cmd_id = msg.get("params", {{}}).get("command_id")
        if cmd_id == "oversize":
            sys.stdout.write('{{"jsonrpc":"2.0","method":"huge","params":"' + ('x' * 1100000) + '"}}\n')
            sys.stdout.flush()
            send({{"jsonrpc":"2.0","id":msg["id"],"result":{{"ok":True}}}})
            continue
        send({{"jsonrpc":"2.0","id":next_host_req,"method":"terminal.read_buffer","params":{{"pane_id":"win:1:pane:3","max_lines":50}}}})
        next_host_req += 1
        resp = read_msg()
        has_aws = "AWS_SECRET_ACCESS_KEY" in os.environ
        send({{"jsonrpc":"2.0","id":msg["id"],"result":{{"redacted":resp["result"],"has_aws_env":has_aws,"proto":os.environ.get("EDDA_PLUGIN_PROTOCOL"),"env_keys":sorted(list(os.environ.keys()))}}}})
    elif method == "policy.evaluate":
        assert "test-sensitive-value" not in json.dumps(msg)
        assert "[REDACTED]" in msg["params"]["paste_scan"]["preview"]
        assert "[REDACTED]" in msg["params"]["command_preview"]
        send({{"jsonrpc":"2.0","id":msg["id"],"result":{{"decision":"confirm","reason":"Mock policy check","code":"mock_confirm"}}}})
    elif method == "shutdown":
        send({{"jsonrpc":"2.0","id":msg["id"],"result":{{"ok":True}}}})
        break
"#
        );

        write_unix_plugin(
            &plugins_dir,
            "py-mock",
            "com.example.pymock",
            r#""context.read", "terminal.read_buffer", "commands.register", "policy.evaluate""#,
            r#""before_paste""#,
            false,
            &script,
        );

        let host = PluginHost::new();
        host.set_context_provider(Arc::new(MockContextProvider {
            buffer:
                "export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\nhello\n"
                    .to_owned(),
        }));

        let cfg = PluginHostConfig {
            search_dirs: vec![plugins_dir.clone()],
            data_root: Some(data_dir),
            locale: "en".to_owned(),
            ..Default::default()
        };
        host.reload(cfg.clone());

        let snap = host.plugin_snapshot("com.example.pymock").unwrap();
        assert!(matches!(snap.state, PluginState::PendingConsent));
        assert!(
            host.trigger_command("com.example.pymock", "inspect", serde_json::json!({}))
                .is_err()
        );

        let consent = host.approve_consent("com.example.pymock").unwrap();
        let snap = host.plugin_snapshot("com.example.pymock").unwrap();
        assert!(matches!(snap.state, PluginState::Available));

        std::thread::scope(|scope| {
            let callers: Vec<_> = (0..6)
                .map(|_| scope.spawn(|| host.activate_plugin("com.example.pymock").unwrap()))
                .collect();
            let connections: Vec<_> = callers.into_iter().map(|t| t.join().unwrap()).collect();
            assert!(connections.iter().all(|c| Arc::ptr_eq(c, &connections[0])));
        });

        let cmd_res = host
            .trigger_command("com.example.pymock", "inspect", serde_json::json!({}))
            .expect("command.execute should succeed");
        assert_eq!(cmd_res["has_aws_env"], serde_json::json!(false));
        assert_eq!(cmd_res["proto"], serde_json::json!("1.0"));
        let buf_text = cmd_res["redacted"]["text"].as_str().unwrap();
        assert!(!buf_text.contains("wJalrXUtnFEMI"));
        assert!(buf_text.contains("[REDACTED]"));

        let snap = host.plugin_snapshot("com.example.pymock").unwrap();
        assert!(snap.state.is_active());
        assert!(
            snap.stderr_lines
                .iter()
                .any(|l| l.contains("plugin booting cleanly"))
        );

        let oversize_res = host
            .trigger_command("com.example.pymock", "oversize", serde_json::json!({}))
            .expect("post-oversize command should succeed");
        assert_eq!(oversize_res["ok"], serde_json::json!(true));
        let snap_after_ftl = host.plugin_snapshot("com.example.pymock").unwrap();
        assert_eq!(snap_after_ftl.frame_too_large_count, 1);

        let prot = edda_security_core::protection::resolve_protection(
            edda_security_core::protection::ProtectionOverride::Protected,
            edda_security_core::protection::ProtectionOrigin::TabOverride,
            false,
        );
        let target = edda_security_core::protection::ProtectionTarget {
            window_id: 1,
            tab_id: 1,
            pane_id: 1,
            protection: prot,
        };
        let req = PolicyEvaluationRequest {
            hook: PolicyHookKind::BeforePaste,
            source: WriteSource::Paste,
            target_digest: ProtectionTargetDigest::compute(1, &[target]),
            targets: vec![target],
            payload_hash: PolicyEvaluationRequest::hash_payload(b"line1\nline2"),
            payload_bytes: 11,
            paste_scan: Some(edda_security_core::policy::scan_and_format_paste_preview(
                "API_TOKEN=test-sensitive-value",
            )),
            has_running_process: false,
            explicit_broadcast_opt_in: false,
            has_protected_grant: false,
            protection_change: None,
            command_preview: Some("PASSWORD=test-sensitive-value".into()),
            shell_capable_preexec: false,
            plugin_id_actor: None,
        };
        assert!(host.has_policy(req.hook));
        assert!(!host.has_policy(PolicyHookKind::BeforeClose));
        let verdicts = host.evaluate_hook(&req);
        assert_eq!(verdicts.len(), 1);
        assert_eq!(verdicts[0].decision, PolicyDecisionKind::Confirm);
        assert_eq!(verdicts[0].code.as_deref(), Some("mock_confirm"));

        let mut cfg_consented = cfg;
        cfg_consented
            .enabled_plugins
            .insert("com.example.pymock".to_owned());
        cfg_consented
            .consented_plugins
            .insert("com.example.pymock".to_owned(), consent);
        std::fs::write(
            plugins_dir.join("py-mock/bin/plugin"),
            format!("#!{python_bin}\n# modified binary\n"),
        )
        .unwrap();
        host.reload(cfg_consented);
        let snap_reconsent = host.plugin_snapshot("com.example.pymock").unwrap();
        assert!(matches!(
            snap_reconsent.state,
            PluginState::PendingReconsent { .. }
        ));

        host.shutdown_all();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn crash_loop_protection_triggers_after_three_unexpected_exits() {
        let root = fresh_temp_dir("crashloop");
        let plugins_dir = root.join("plugins");
        let data_dir = root.join("data");
        std::fs::create_dir_all(&plugins_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();

        write_unix_plugin(
            &plugins_dir,
            "crasher",
            "com.example.crasher",
            r#""context.read""#,
            "",
            false,
            "#!/bin/sh\necho 'fatal crash' >&2\nexit 1\n",
        );

        let host = PluginHost::new();
        host.reload(PluginHostConfig {
            search_dirs: vec![plugins_dir],
            data_root: Some(data_dir),
            locale: "en".to_owned(),
            ..Default::default()
        });
        host.approve_consent("com.example.crasher").unwrap();

        assert!(host.activate_plugin("com.example.crasher").is_err());
        assert!(host.activate_plugin("com.example.crasher").is_err());
        assert!(host.activate_plugin("com.example.crasher").is_err());
        let snap = host.plugin_snapshot("com.example.crasher").unwrap();
        assert!(snap.state.is_crash_loop());
        assert!(snap.stderr_lines.iter().any(|l| l.contains("fatal crash")));
        assert!(matches!(
            host.activate_plugin("com.example.crasher"),
            Err(PluginHostError::NotPermitted(_))
        ));

        host.shutdown_all();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn needs_event_dispatch_and_emit_event_or_activate_lazily_spawns() {
        let python = ["python3", "python"].into_iter().find(|bin| {
            Command::new(bin)
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        });
        let Some(python_bin) = python else {
            return;
        };

        let root = fresh_temp_dir("lazy-ev");
        let plugins_dir = root.join("plugins");
        let data_dir = root.join("data");
        std::fs::create_dir_all(&plugins_dir).unwrap();
        std::fs::create_dir_all(&data_dir).unwrap();

        let pdir = plugins_dir.join("lazy-ev");
        std::fs::create_dir_all(pdir.join("bin")).unwrap();
        let bin_path = pdir.join("bin/plugin");
        let script = format!(
            r#"#!/usr/bin/env {python_bin}
import json, os, sys
for raw in sys.stdin:
    msg = json.loads(raw)
    m = msg.get("method")
    if m == "initialize":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":msg["id"],"result":{{"protocol_version":"1.0"}}}}) + "\n")
        sys.stdout.flush()
    elif m == "event.emit":
        with open(os.path.join(os.environ["EDDA_PLUGIN_DATA_DIR"], "event.txt"), "a") as f:
            f.write(msg["params"]["topic"] + "\n")
    elif m == "shutdown":
        sys.stdout.write(json.dumps({{"jsonrpc":"2.0","id":msg["id"],"result":{{"ok":True}}}}) + "\n")
        sys.stdout.flush()
        break
"#
        );
        std::fs::write(&bin_path, script).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(
            pdir.join("plugin.toml"),
            r#"
schema_version = 1
id = "com.example.lazyev"
name = "Lazy Event Plugin"
version = "0.1.0"
author = "Test"
description = "Tests on_event lazy activation"
min_edda_protocol = "1.0"
max_edda_protocol = "1.0"

[entrypoints]
entrypoint = "bin/plugin"

[activation]
on_startup = false
on_command = false
on_event = ["tab.protection_changed"]

[capabilities]
requested = ["context.read"]
events = ["tab.protection_changed"]
policies = []
"#,
        )
        .unwrap();

        let host = PluginHost::new();
        assert!(!host.needs_event_dispatch(PluginEventKind::TabProtectionChanged));
        host.reload(PluginHostConfig {
            search_dirs: vec![plugins_dir],
            data_root: Some(data_dir.clone()),
            locale: "en".to_owned(),
            ..Default::default()
        });
        assert!(!host.needs_event_dispatch(PluginEventKind::TabProtectionChanged));

        host.approve_consent("com.example.lazyev").unwrap();
        assert!(host.needs_event_dispatch(PluginEventKind::TabProtectionChanged));
        assert!(!host.needs_event_dispatch(PluginEventKind::TabClosed));

        let unprot = edda_security_core::protection::resolve_protection(
            edda_security_core::protection::ProtectionOverride::Inherit,
            edda_security_core::protection::ProtectionOrigin::None,
            false,
        );
        let prot = edda_security_core::protection::resolve_protection(
            edda_security_core::protection::ProtectionOverride::Protected,
            edda_security_core::protection::ProtectionOrigin::TabOverride,
            false,
        );
        host.emit_event_or_activate(PluginEventPayload::TabProtectionChanged {
            schema_version: 1,
            window_id: "win:1".to_owned(),
            tab_id: "win:1:tab:1".to_owned(),
            old: unprot,
            new: prot,
            origin: edda_security_core::protection::ProtectionOrigin::TabOverride,
        });

        let event_file = data_dir.join("com.example.lazyev/event.txt");
        let deadline = Instant::now() + Duration::from_secs(3);
        while !event_file.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(15));
        }
        assert!(event_file.exists());
        assert!(
            host.plugin_snapshot("com.example.lazyev")
                .unwrap()
                .state
                .is_active()
        );

        host.shutdown_all();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    fn write_raw_unix_plugin(plugin_dir: &Path, script_body: &str, manifest_toml: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(plugin_dir.join("bin")).unwrap();
        let bin_path = plugin_dir.join("bin/plugin");
        std::fs::write(&bin_path, format!("#!/usr/bin/env python3\n{script_body}")).unwrap();
        std::fs::set_permissions(&bin_path, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(plugin_dir.join("plugin.toml"), manifest_toml).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn plugin_host_drop_cleans_up_without_mem_forget_after_rpc_lazy_events_and_restarts() {
        use std::sync::Weak;

        let root =
            std::env::temp_dir().join(format!("edda_plugin_drop_cleanup_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let plugins_dir = root.join("plugins");
        let data_dir = root.join("data");

        let policy_dir = plugins_dir.join("policy_eval");
        write_raw_unix_plugin(
            &policy_dir,
            r#"
import json, os, sys

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {"protocol_version": "1.1", "capabilities": []}})
    elif method == "execution/evaluate":
        send({"jsonrpc": "2.0", "id": mid, "result": {"decision": "allow"}})
    elif method == "shutdown":
        send({"jsonrpc": "2.0", "id": mid, "result": {}})
        break
"#,
            r#"schema_version = 1
id = "com.example.droppolicy"
name = "Drop Policy"
version = "0.1.0"
author = "Test Suite"
description = "Drop cleanup test policy plugin"
kind = "policy_plugin"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "bin/plugin"
args = []

[activation]
on_startup = false

[capabilities]
requested = ["execution.evaluate"]
events = []
policies = ["before_tool_call"]
"#,
        );

        let lazy_dir = plugins_dir.join("lazy_ev");
        write_raw_unix_plugin(
            &lazy_dir,
            r#"
import json, os, sys

data_dir = os.environ["EDDA_PLUGIN_DATA_DIR"]
os.makedirs(data_dir, exist_ok=True)

for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocol_version": "1.1", "capabilities": []}}) + "\n")
        sys.stdout.flush()
    elif method == "event.emit":
        with open(os.path.join(data_dir, "event.txt"), "w", encoding="utf-8") as f:
            f.write("seen")
    elif method == "shutdown":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {}}) + "\n")
        sys.stdout.flush()
        break
"#,
            r#"schema_version = 1
id = "com.example.lazyevdrop"
name = "Lazy Event Drop"
version = "0.1.0"
author = "Test Suite"
description = "Drop cleanup test lazy plugin"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "bin/plugin"
args = []

[activation]
on_event = ["tab.protection_changed"]

[capabilities]
requested = ["context.read"]
events = ["tab.protection_changed"]
policies = []
"#,
        );

        let restart_dir = plugins_dir.join("restart_target");
        write_raw_unix_plugin(
            &restart_dir,
            r#"
import json, os, sys

data_dir = os.environ["EDDA_PLUGIN_DATA_DIR"]
os.makedirs(data_dir, exist_ok=True)
with open(os.path.join(data_dir, "started.txt"), "w", encoding="utf-8") as f:
    f.write("ok")

for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocol_version": "1.1", "capabilities": []}}) + "\n")
        sys.stdout.flush()
    elif method == "shutdown":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {}}) + "\n")
        sys.stdout.flush()
        break
"#,
            r#"schema_version = 1
id = "com.example.restartdrop"
name = "Restart Target"
version = "0.1.0"
author = "Test Suite"
description = "Drop cleanup test restart plugin"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "bin/plugin"
args = []

[activation]
on_startup = false

[capabilities]
requested = ["context.read"]
events = []
policies = []
"#,
        );

        let host = PluginHost::new();
        let weak_shared: Weak<HostShared> = Arc::downgrade(&host.shared);
        host.reload(PluginHostConfig {
            search_dirs: vec![plugins_dir],
            data_root: Some(data_dir.clone()),
            locale: "en".to_owned(),
            ..Default::default()
        });
        host.approve_consent("com.example.droppolicy").unwrap();
        host.approve_consent("com.example.lazyevdrop").unwrap();
        host.approve_consent("com.example.restartdrop").unwrap();

        // 1) Exercise HostRpcBridge::evaluate_execution_with_host (former std::mem::forget #1).
        let snap = host.app_config().app_id.clone();
        let exec_req = ExecutionRequest {
            request_id: ExecutionRequestId::next(),
            hook: ExecutionHookKind::BeforeToolCall,
            action: ExecutionAction::ToolCall,
            session_id: edda_security_core::execution::ExecutionSessionId::new("drop-sess"),
            actor: ExecutionActor::new("tester", ExecutionActorKind::AgentAdapter),
            identity: ExecutionIdentity::declared("tester", ExecutionActorKind::AgentAdapter),
            context: ExecutionContext {
                host_app_id: snap,
                host_capabilities: vec![],
                origin: edda_security_core::execution::ExecutionOrigin::AgentHook,
                scopes: vec![],
                active_scope: None,
                scope_target_digest: ScopeTargetDigest::compute(1, &[]),
                policy_epoch: 0,
                snapshot: None,
            },
            targets: vec![],
            resources: vec![],
            required_capability: None,
            payload_hash: "sha256:00".to_owned(),
            payload_bytes: 0,
            preview: None,
            coverage_domain: CoverageDomain::ToolCall,
            observed_coverage: ExecutionCoverage::Observed,
            policy_hash: String::new(),
            any_protected: false,
            shell_capable_preexec: false,
            is_protection_downgrade: false,
            legacy_policy_request: None,
        };
        let bridge = HostRpcBridge {
            shared: Arc::clone(&host.shared),
        };
        let verdict = bridge.evaluate_execution_with_host(&exec_req);
        assert_eq!(verdict.decision, ExecutionDecision::Allow);
        drop(bridge);

        // 2) Exercise emit_event_or_activate (former std::mem::forget #2).
        let unprot = edda_security_core::protection::resolve_protection(
            edda_security_core::protection::ProtectionOverride::Inherit,
            edda_security_core::protection::ProtectionOrigin::None,
            false,
        );
        let prot = edda_security_core::protection::resolve_protection(
            edda_security_core::protection::ProtectionOverride::Protected,
            edda_security_core::protection::ProtectionOrigin::TabOverride,
            false,
        );
        host.emit_event_or_activate(PluginEventPayload::TabProtectionChanged {
            schema_version: 1,
            window_id: "win:1".to_owned(),
            tab_id: "win:1:tab:1".to_owned(),
            old: unprot,
            new: prot,
            origin: edda_security_core::protection::ProtectionOrigin::TabOverride,
        });

        let event_file = data_dir.join("com.example.lazyevdrop/event.txt");
        let deadline = Instant::now() + Duration::from_secs(3);
        while !event_file.exists() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(15));
        }
        assert!(
            event_file.exists(),
            "lazy event plugin should have received tab.protection_changed"
        );

        // 3) Exercise process_due_restarts (former std::mem::forget #3).
        let mut pending = vec![PendingRestart {
            plugin_id: "com.example.restartdrop".to_owned(),
            at: Instant::now(),
        }];
        process_due_restarts(&host.shared, &mut pending, Instant::now());
        assert!(
            data_dir
                .join("com.example.restartdrop/started.txt")
                .exists(),
            "process_due_restarts should have activated restartdrop"
        );

        // Strong count accounts ONLY for `host` (1) + supervisor loop (1) + 3 active plugins'
        // HostRpcBridge instances (3) = 5; no extra Arc<HostShared> leaked by std::mem::forget.
        assert_eq!(
            Arc::strong_count(&host.shared),
            5,
            "unexpected Arc<HostShared> count after RPC evaluation, lazy activation, and restart"
        );

        // Dropping `PluginHost` without calling `shutdown_all()` explicitly must run Drop cleanup
        // (stopping all 3 child plugins + their HostRpcBridge threads and joining the supervisor)
        // so the final strong count hits 0.
        drop(host);
        let drop_deadline = Instant::now() + Duration::from_secs(3);
        while weak_shared.upgrade().is_some() && Instant::now() < drop_deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            weak_shared.upgrade().is_none(),
            "HostShared was not freed after dropping PluginHost"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn agent_tool_call_bridge_propagates_protected_scope_digest_and_any_protected() {
        use crate::rpc::{
            AgentRegisterParams, AgentSessionAction, AgentSessionParams, AgentToolCallParams,
            AgentToolCallResult, METHOD_AGENT_REGISTER, METHOD_AGENT_SESSION,
            METHOD_AGENT_TOOL_CALL, RpcHostHandler,
        };
        use edda_security_core::execution::{ExecutionSessionId, SessionCoverageSnapshot};
        use edda_security_core::protection::{
            ProtectionOrigin, ProtectionOverride, resolve_protection,
        };
        use edda_security_core::scopes::{HostApplicationId, HostContextSnapshot, HostScopeNode};

        struct ProtectedHostProvider {
            snapshot: HostContextSnapshot,
        }
        impl HostContextProvider for ProtectedHostProvider {
            fn host_snapshot(&self) -> HostContextSnapshot {
                self.snapshot.clone()
            }

            fn notify_ui(&self, _notification: PluginNotification) {}
        }

        let root =
            std::env::temp_dir().join(format!("edda_agent_tool_call_prot_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let plugins_dir = root.join("plugins");
        let data_dir = root.join("data");
        let capture_file = root.join("eval_capture.json");

        let ws_scope = ScopeRef::workspace("prod-ws");
        let snapshot = HostContextSnapshot {
            schema_version: 1,
            host_app_id: HostApplicationId::new("headless-workspace-host"),
            host_capabilities: vec![
                HostCapability::WORKSPACE.to_owned(),
                HostCapability::AGENT.to_owned(),
            ],
            policy_epoch: 11,
            active_scope: Some(ws_scope.clone()),
            scopes: vec![HostScopeNode {
                scope: ws_scope.clone(),
                parent: None,
                label: "prod-ws".to_owned(),
                is_active: true,
                protection: resolve_protection(
                    ProtectionOverride::Protected,
                    ProtectionOrigin::WorkspaceRule,
                    false,
                ),
                metadata: BTreeMap::new(),
            }],
        };
        let expected_digest = snapshot.scope_digest();
        let expected_digest_json = serde_json::to_value(&expected_digest).unwrap();
        let expected_digest_str = expected_digest_json.to_string();

        let adapter_dir = plugins_dir.join("test_adapter");
        write_raw_unix_plugin(
            &adapter_dir,
            r#"
import json, sys

for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocol_version": "1.1", "capabilities": []}}) + "\n")
        sys.stdout.flush()
    elif method == "shutdown":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {}}) + "\n")
        sys.stdout.flush()
        break
"#,
            r#"schema_version = 1
id = "com.example.testadapter"
name = "Test Adapter"
version = "0.1.0"
author = "Test Suite"
description = "Protected tool_call test adapter"
kind = "adapter"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "bin/plugin"
args = []

[activation]
on_startup = false

[capabilities]
requested = ["agent.register", "agent.session", "agent.tool_call"]
events = []
policies = []
"#,
        );

        let policy_dir = plugins_dir.join("prot_policy");
        let policy_script = format!(
            r#"
import json, sys

capture_path = {capture_path:?}
expected_digest = json.loads({expected_digest_str:?})

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        send({{"jsonrpc": "2.0", "id": mid, "result": {{"protocol_version": "1.1", "capabilities": []}}}})
    elif method == "execution/evaluate":
        req = msg.get("params", {{}}).get("request", {{}})
        with open(capture_path, "w", encoding="utf-8") as f:
            json.dump(req, f)
        any_prot = req.get("any_protected") is True
        got_digest = req.get("context", {{}}).get("scope_target_digest")
        if any_prot and got_digest == expected_digest:
            send({{"jsonrpc": "2.0", "id": mid, "result": {{"decision": "deny", "reason": "protected-scope-verified"}}}})
        else:
            send({{"jsonrpc": "2.0", "id": mid, "result": {{"decision": "allow"}}}})
    elif method == "shutdown":
        send({{"jsonrpc": "2.0", "id": mid, "result": {{}}}})
        break
"#,
            capture_path = capture_file.display().to_string(),
            expected_digest_str = expected_digest_str,
        );
        write_raw_unix_plugin(
            &policy_dir,
            &policy_script,
            r#"schema_version = 1
id = "com.example.protpolicy"
name = "Protection Policy"
version = "0.1.0"
author = "Test Suite"
description = "Protected tool_call test policy"
kind = "policy_plugin"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "bin/plugin"
args = []

[activation]
on_startup = false

[capabilities]
requested = ["execution.evaluate"]
events = []
policies = ["before_tool_call"]
"#,
        );

        let host = PluginHost::new();
        host.set_host_context_provider(Arc::new(ProtectedHostProvider { snapshot }));
        host.reload(PluginHostConfig {
            search_dirs: vec![plugins_dir],
            data_root: Some(data_dir),
            locale: "en".to_owned(),
            ..Default::default()
        });
        host.approve_consent("com.example.testadapter").unwrap();
        host.approve_consent("com.example.protpolicy").unwrap();

        let bridge = HostRpcBridge {
            shared: Arc::clone(&host.shared),
        };
        let session_id = ExecutionSessionId::new("sess-prot-1");

        bridge
            .handle_request(
                "com.example.testadapter",
                METHOD_AGENT_REGISTER,
                serde_json::to_value(AgentRegisterParams {
                    adapter_id: "com.example.testadapter".to_owned(),
                    agent_name: "TestAgent".to_owned(),
                    agent_version: "1.0.0".to_owned(),
                    supported_hooks: vec![ExecutionHookKind::BeforeToolCall],
                    reported_coverage: ExecutionCoverage::Enforced,
                    capabilities: vec![],
                    os_pid: None,
                    executable_path: None,
                })
                .unwrap(),
            )
            .unwrap();

        bridge
            .handle_request(
                "com.example.testadapter",
                METHOD_AGENT_SESSION,
                serde_json::to_value(AgentSessionParams {
                    session_id: session_id.clone(),
                    adapter_id: "com.example.testadapter".to_owned(),
                    action: AgentSessionAction::Start,
                    primary_scope: ws_scope.clone(),
                    scopes: vec![ws_scope.clone()],
                    identity: ExecutionIdentity::declared(
                        "adapter:com.example.testadapter",
                        ExecutionActorKind::AgentAdapter,
                    ),
                    coverage: SessionCoverageSnapshot::default(),
                })
                .unwrap(),
            )
            .unwrap();

        // Pass empty `targets` so `any_protected` and `scope_target_digest` must come from
        // `HostContextSnapshot` rather than per-target overrides.
        let tool_res_val = bridge
            .handle_request(
                "com.example.testadapter",
                METHOD_AGENT_TOOL_CALL,
                serde_json::to_value(AgentToolCallParams {
                    session_id,
                    adapter_id: "com.example.testadapter".to_owned(),
                    tool_name: "shell_exec".to_owned(),
                    arguments_preview: "rm -rf /tmp/x".to_owned(),
                    payload_hash: "sha256:abc".to_owned(),
                    payload_bytes: 11,
                    targets: vec![],
                    resources: vec![],
                    coverage: ExecutionCoverage::Enforced,
                })
                .unwrap(),
            )
            .unwrap();
        let tool_res: AgentToolCallResult = serde_json::from_value(tool_res_val).unwrap();
        assert_eq!(tool_res.decision, ExecutionDecision::Deny);
        assert!(!tool_res.allowed);
        assert_eq!(tool_res.reason.as_deref(), Some("protected-scope-verified"));
        assert_eq!(tool_res.code.as_deref(), Some("policy_denied"));

        let captured: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&capture_file).unwrap()).unwrap();
        assert_eq!(captured["any_protected"], serde_json::json!(true));
        assert_eq!(
            captured["context"]["scope_target_digest"],
            expected_digest_json
        );
        let scopes = captured["context"]["scopes"].as_array().unwrap();
        assert!(scopes.contains(&serde_json::to_value(&ws_scope).unwrap()));

        host.shutdown_all();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn agent_tool_call_preserves_confirm_vs_deny_nuance() {
        use crate::rpc::{
            AgentRegisterParams, AgentSessionAction, AgentSessionParams, AgentToolCallParams,
            AgentToolCallResult, METHOD_AGENT_REGISTER, METHOD_AGENT_SESSION,
            METHOD_AGENT_TOOL_CALL, RpcHostHandler,
        };
        use edda_security_core::execution::{ExecutionSessionId, SessionCoverageSnapshot};

        let root = std::env::temp_dir().join(format!(
            "edda_agent_tool_call_confirm_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let plugins_dir = root.join("plugins");
        let data_dir = root.join("data");

        write_raw_unix_plugin(
            &plugins_dir.join("test_adapter"),
            r#"
import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get("id")
    m = msg.get("method")
    if m == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocol_version": "1.1", "capabilities": []}}) + "\n")
        sys.stdout.flush()
    elif m == "shutdown":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {}}) + "\n")
        sys.stdout.flush()
        break
"#,
            r#"schema_version = 1
id = "com.example.confirmadapter"
name = "Confirm Adapter"
version = "0.1.0"
author = "Test Suite"
description = "Confirm nuance test adapter"
kind = "adapter"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "bin/plugin"
args = []

[activation]
on_startup = false

[capabilities]
requested = ["agent.register", "agent.session", "agent.tool_call"]
events = []
policies = []
"#,
        );

        write_raw_unix_plugin(
            &plugins_dir.join("confirm_policy"),
            r#"
import json, sys
def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()
for line in sys.stdin:
    msg = json.loads(line)
    mid = msg.get("id")
    m = msg.get("method")
    if m == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {"protocol_version": "1.1", "capabilities": []}})
    elif m == "execution/evaluate":
        req = msg.get("params", {}).get("request", {})
        preview = req.get("preview") or ""
        if "destroy" in preview:
            send({"jsonrpc": "2.0", "id": mid, "result": {"decision": "deny", "reason": "blocked-destroy", "code": "destroy_denied"}})
        else:
            send({"jsonrpc": "2.0", "id": mid, "result": {"decision": "confirm", "reason": "ask-human"}})
    elif m == "shutdown":
        send({"jsonrpc": "2.0", "id": mid, "result": {}})
        break
"#,
            r#"schema_version = 1
id = "com.example.confirmpolicy"
name = "Confirm Policy"
version = "0.1.0"
author = "Test Suite"
description = "Confirm vs Deny test policy"
kind = "policy_plugin"
min_edda_protocol = "1.1"
max_edda_protocol = "1.1"

[entrypoints]
entrypoint = "bin/plugin"
args = []

[activation]
on_startup = false

[capabilities]
requested = ["execution.evaluate"]
events = []
policies = ["before_command", "before_tool_call"]
"#,
        );

        let host = PluginHost::new();
        host.reload(PluginHostConfig {
            search_dirs: vec![plugins_dir],
            data_root: Some(data_dir),
            locale: "en".to_owned(),
            ..Default::default()
        });
        host.approve_consent("com.example.confirmadapter").unwrap();
        host.approve_consent("com.example.confirmpolicy").unwrap();

        let bridge = HostRpcBridge {
            shared: Arc::clone(&host.shared),
        };
        let session_id = ExecutionSessionId::new("sess-confirm-1");
        bridge
            .handle_request(
                "com.example.confirmadapter",
                METHOD_AGENT_REGISTER,
                serde_json::to_value(AgentRegisterParams {
                    adapter_id: "com.example.confirmadapter".to_owned(),
                    agent_name: "ConfirmAgent".to_owned(),
                    agent_version: "1.0.0".to_owned(),
                    supported_hooks: vec![ExecutionHookKind::BeforeCommand],
                    reported_coverage: ExecutionCoverage::Cooperative,
                    capabilities: vec![],
                    os_pid: None,
                    executable_path: None,
                })
                .unwrap(),
            )
            .unwrap();
        bridge
            .handle_request(
                "com.example.confirmadapter",
                METHOD_AGENT_SESSION,
                serde_json::to_value(AgentSessionParams {
                    session_id: session_id.clone(),
                    adapter_id: "com.example.confirmadapter".to_owned(),
                    action: AgentSessionAction::Start,
                    primary_scope: ScopeRef::agent("com.example.confirmadapter"),
                    scopes: vec![],
                    identity: ExecutionIdentity::declared(
                        "adapter:com.example.confirmadapter",
                        ExecutionActorKind::AgentAdapter,
                    ),
                    coverage: SessionCoverageSnapshot::default(),
                })
                .unwrap(),
            )
            .unwrap();

        let confirm_val = bridge
            .handle_request(
                "com.example.confirmadapter",
                METHOD_AGENT_TOOL_CALL,
                serde_json::to_value(AgentToolCallParams {
                    session_id: session_id.clone(),
                    adapter_id: "com.example.confirmadapter".to_owned(),
                    tool_name: "Bash".to_owned(),
                    arguments_preview: "terraform apply".to_owned(),
                    payload_hash: "sha256:111".to_owned(),
                    payload_bytes: 15,
                    targets: vec![],
                    resources: vec![],
                    coverage: ExecutionCoverage::Cooperative,
                })
                .unwrap(),
            )
            .unwrap();
        let confirm_res: AgentToolCallResult = serde_json::from_value(confirm_val).unwrap();
        assert_eq!(confirm_res.decision, ExecutionDecision::Confirm);
        assert!(!confirm_res.allowed);
        assert_eq!(confirm_res.code.as_deref(), Some("confirmation_required"));
        assert_eq!(confirm_res.reason.as_deref(), Some("ask-human"));

        let deny_val = bridge
            .handle_request(
                "com.example.confirmadapter",
                METHOD_AGENT_TOOL_CALL,
                serde_json::to_value(AgentToolCallParams {
                    session_id,
                    adapter_id: "com.example.confirmadapter".to_owned(),
                    tool_name: "Bash".to_owned(),
                    arguments_preview: "terraform destroy".to_owned(),
                    payload_hash: "sha256:222".to_owned(),
                    payload_bytes: 17,
                    targets: vec![],
                    resources: vec![],
                    coverage: ExecutionCoverage::Cooperative,
                })
                .unwrap(),
            )
            .unwrap();
        let deny_res: AgentToolCallResult = serde_json::from_value(deny_val).unwrap();
        assert_eq!(deny_res.decision, ExecutionDecision::Deny);
        assert!(!deny_res.allowed);
        assert_eq!(deny_res.code.as_deref(), Some("destroy_denied"));

        host.shutdown_all();
        let _ = std::fs::remove_dir_all(&root);
    }
}
