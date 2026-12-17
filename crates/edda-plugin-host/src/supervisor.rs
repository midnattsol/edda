//! Cross-platform external plugin process supervisor, clean environment builder,
//! lazy activation triggers, crash-loop protection, atomic hook bitmask syncing,
//! and `PolicyPluginEvaluator` + `ExecutionPluginEvaluator` implementations.

mod environment;
pub use environment::*;
mod evaluation;
mod legacy_policy;
mod rpc_handler;
pub use legacy_policy::*;
mod recovery;
use recovery::*;
mod activation;
mod consent;
mod launch;
mod reload;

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

#[cfg(windows)]
mod win_job;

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

impl ExecutionPluginEvaluator for PluginHost {
    fn evaluate_execution_hook(&self, req: &ExecutionRequest) -> Vec<PolicyPluginVerdict> {
        HostSharedEvaluator(&self.shared).evaluate_execution_hook(req)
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
mod tests;
