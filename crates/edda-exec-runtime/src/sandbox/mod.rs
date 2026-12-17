//! Multiplatform `ExecutionSandbox` (`Off`, `Observe`, `Restricted`, `Strict`).
//!
//! Security invariants:
//! - **Never claims retroactive isolation**: sandboxes apply strictly at child process launch
//!   (`pre_exec` / spawn). Upgrading an active session returns
//!   [`SandboxError::RetroactiveIsolationUnsupported`] containing [`RelaunchConsentRequired`].
//! - **`Strict` fails closed**: refuses launch (`Err(SandboxError::StrictRequirementsUnavailable)`)
//!   if any requested mandatory OS guarantee (FS enforcement, network disablement/loopback,
//!   process containment) cannot be satisfied by runtime OS primitives.
//! - **Zero admin/root requirement**: all probing and enforcement operate unprivileged.
//! - **Honest cross-platform reporting**: OS backends are strictly encapsulated behind
//!   `#[cfg(target_os = "...")]` modules and never fake `Enforced` coverage.

pub mod net;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(any(target_os = "macos", test))]
pub mod macos;
#[cfg(any(target_os = "windows", test))]
pub mod windows;

use std::any::Any;
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus, Output};
use std::sync::Arc;

use edda_security_core::execution::{
    CoverageDomain, CoverageRegistry, ExecutionCoverage, ExecutionSessionId,
    SessionCoverageSnapshot,
};
use edda_security_core::scopes::HostApplicationId;
use serde::{Deserialize, Serialize};

use crate::audit::{AuditEventKind, AuditLog, AuditRecord};
use net::NetworkMode;

/// Isolation tier requested for a child process or session.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum SandboxLevel {
    #[default]
    Off,
    Observe,
    Restricted,
    Strict,
}

impl SandboxLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Observe => "observe",
            Self::Restricted => "restricted",
            Self::Strict => "strict",
        }
    }
}

impl fmt::Display for SandboxLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Runtime availability classification for an individual OS sandbox primitive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", content = "detail", rename_all = "snake_case")]
pub enum CapabilitySupport {
    Supported,
    Partial(String),
    Unavailable(String),
    Unsupported(String),
    Deprecated(String),
}

impl CapabilitySupport {
    pub fn is_supported(&self) -> bool {
        matches!(self, Self::Supported)
    }

    pub fn is_usable(&self) -> bool {
        matches!(self, Self::Supported | Self::Partial(_))
    }

    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::Supported => None,
            Self::Partial(d)
            | Self::Unavailable(d)
            | Self::Unsupported(d)
            | Self::Deprecated(d) => Some(d.as_str()),
        }
    }
}

/// Probed runtime OS sandbox capabilities on the current host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxCapabilities {
    pub os: String,
    /// Always `false`: OS kernel sandboxes cannot be applied retroactively to running processes.
    pub retroactive_isolation_possible: bool,
    pub landlock: CapabilitySupport,
    pub landlock_abi: Option<u32>,
    pub user_namespaces: CapabilitySupport,
    pub mount_namespace: CapabilitySupport,
    pub network_namespace: CapabilitySupport,
    pub pid_namespace: CapabilitySupport,
    pub seccomp_bpf: CapabilitySupport,
    pub no_new_privs: CapabilitySupport,
    pub cgroup_v2_user_slice: CapabilitySupport,
    pub process_group_pidfd: CapabilitySupport,
    pub windows_job_object: CapabilitySupport,
    pub windows_restricted_token: CapabilitySupport,
    pub windows_app_container: CapabilitySupport,
    pub macos_seatbelt_deprecated: CapabilitySupport,
    pub macos_app_sandbox_entitled: CapabilitySupport,
    pub macos_endpoint_security: CapabilitySupport,
    pub wsl_guest_isolation: CapabilitySupport,
    pub notes: Vec<String>,
}

impl SandboxCapabilities {
    pub fn base_for_os(os: impl Into<String>) -> Self {
        Self {
            os: os.into(),
            retroactive_isolation_possible: false,
            landlock: CapabilitySupport::Unsupported("Linux-only primitive".to_owned()),
            landlock_abi: None,
            user_namespaces: CapabilitySupport::Unsupported("Linux-only primitive".to_owned()),
            mount_namespace: CapabilitySupport::Unsupported("Linux-only primitive".to_owned()),
            network_namespace: CapabilitySupport::Unsupported("Linux-only primitive".to_owned()),
            pid_namespace: CapabilitySupport::Unsupported("Linux-only primitive".to_owned()),
            seccomp_bpf: CapabilitySupport::Unsupported("Linux-only primitive".to_owned()),
            no_new_privs: CapabilitySupport::Unsupported("Linux-only primitive".to_owned()),
            cgroup_v2_user_slice: CapabilitySupport::Unsupported("Linux-only primitive".to_owned()),
            process_group_pidfd: CapabilitySupport::Unsupported("Linux-only primitive".to_owned()),
            windows_job_object: CapabilitySupport::Unsupported("Windows-only primitive".to_owned()),
            windows_restricted_token: CapabilitySupport::Unsupported(
                "Windows-only primitive".to_owned(),
            ),
            windows_app_container: CapabilitySupport::Unsupported(
                "Windows-only primitive".to_owned(),
            ),
            macos_seatbelt_deprecated: CapabilitySupport::Unsupported(
                "macOS-only primitive".to_owned(),
            ),
            macos_app_sandbox_entitled: CapabilitySupport::Unsupported(
                "macOS-only primitive".to_owned(),
            ),
            macos_endpoint_security: CapabilitySupport::Unsupported(
                "macOS-only primitive".to_owned(),
            ),
            wsl_guest_isolation: CapabilitySupport::Unsupported(
                "WSL2 guest internals run inside a separate Linux VM and are not confined by host sandbox"
                    .to_owned(),
            ),
            notes: Vec::new(),
        }
    }
}

/// Policy configuring how [`ExecutionSandbox`] confines a spawned child process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPolicy {
    pub level: SandboxLevel,
    pub network_mode: NetworkMode,
    pub readable_paths: Vec<PathBuf>,
    pub writable_paths: Vec<PathBuf>,
    /// Grants read/exec access to standard OS runtime directories (`/usr`, `/lib*`, `/bin`, etc.)
    /// when Landlock FS isolation is active so dynamically linked binaries can start.
    pub include_system_read_paths: bool,
    pub require_fs_enforcement: bool,
    pub require_net_enforcement: bool,
    /// When `true` and `level == SandboxLevel::Strict`, requires `CLONE_NEWNET` specifically
    /// rather than Landlock/seccomp socket disablement.
    pub require_network_namespace: bool,
    pub require_process_containment: bool,
    pub seccomp_block_dangerous: bool,
    pub max_memory_bytes: Option<u64>,
    pub max_open_files: Option<u64>,
    pub max_processes: Option<u64>,
    /// Must be set `true` when launching inside a WSL guest so coverage honestly degrades
    /// rather than falsely claiming host isolation across the VM boundary.
    pub target_is_wsl_guest: bool,
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self {
            level: SandboxLevel::Off,
            network_mode: NetworkMode::default(),
            readable_paths: Vec::new(),
            writable_paths: Vec::new(),
            include_system_read_paths: true,
            require_fs_enforcement: true,
            require_net_enforcement: true,
            require_network_namespace: false,
            require_process_containment: true,
            seccomp_block_dangerous: true,
            max_memory_bytes: None,
            max_open_files: None,
            max_processes: None,
            target_is_wsl_guest: false,
        }
    }
}

impl SandboxPolicy {
    pub fn strict_offline_workspace(workspace: PathBuf) -> Self {
        Self {
            level: SandboxLevel::Strict,
            network_mode: NetworkMode::Disabled,
            readable_paths: vec![workspace.clone()],
            writable_paths: vec![workspace],
            include_system_read_paths: true,
            require_fs_enforcement: true,
            require_net_enforcement: true,
            require_network_namespace: false,
            require_process_containment: true,
            seccomp_block_dangerous: true,
            ..Self::default()
        }
    }

    /// Configures `network_mode` and sets `require_net_enforcement` consistently: `Disabled`
    /// and `LoopbackOnly` require kernel network enforcement in `Strict` mode, whereas
    /// `BrokeredEndpoints` provides cooperative loopback proxy mediation (`Cooperative`).
    pub fn with_network_mode(mut self, network_mode: NetworkMode) -> Self {
        self.require_net_enforcement = self.level == SandboxLevel::Strict
            && !matches!(network_mode, NetworkMode::BrokeredEndpoints { .. });
        self.network_mode = network_mode;
        self
    }

    /// Builds a canonical workspace policy for `level` and `network_mode` shared across runtime
    /// launch and capability preview UIs.
    pub fn for_workspace(
        workspace: PathBuf,
        level: SandboxLevel,
        network_mode: NetworkMode,
    ) -> Self {
        let mut policy = Self::strict_offline_workspace(workspace);
        policy.level = level;
        policy.with_network_mode(network_mode)
    }
}

/// Descriptor returned when a session attempts to upgrade sandbox level without relaunching.
/// Hosts should present this to the user to obtain explicit consent before relaunching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelaunchConsentRequired {
    pub session_id: Option<ExecutionSessionId>,
    pub current_level: SandboxLevel,
    pub requested_level: SandboxLevel,
    /// Always `false`.
    pub retroactive_isolation_possible: bool,
    pub reason: String,
    pub current_coverage: SessionCoverageSnapshot,
    pub projected_coverage: SessionCoverageSnapshot,
}

/// Errors returned by [`ExecutionSandbox`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    StrictRequirementsUnavailable {
        missing: Vec<String>,
        capabilities: Box<SandboxCapabilities>,
    },
    RetroactiveIsolationUnsupported(Box<RelaunchConsentRequired>),
    InvalidPolicy(String),
    SpawnFailed(String),
    BackendError(String),
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StrictRequirementsUnavailable { missing, .. } => write!(
                f,
                "Strict sandbox launch refused; missing mandatory OS primitives: {}",
                missing.join(", ")
            ),
            Self::RetroactiveIsolationUnsupported(req) => write!(
                f,
                "Cannot retroactively upgrade sandbox from {} to {}; relaunch consent required: {}",
                req.current_level, req.requested_level, req.reason
            ),
            Self::InvalidPolicy(msg) => write!(f, "invalid sandbox policy: {msg}"),
            Self::SpawnFailed(msg) => write!(f, "sandboxed process spawn failed: {msg}"),
            Self::BackendError(msg) => write!(f, "sandbox backend error: {msg}"),
        }
    }
}

impl std::error::Error for SandboxError {}

/// Pre-flight evaluation of a [`SandboxPolicy`] against probed runtime [`SandboxCapabilities`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxPlan {
    pub level: SandboxLevel,
    pub capabilities: SandboxCapabilities,
    pub can_launch: bool,
    pub missing_requirements: Vec<String>,
    pub projected_coverage: SessionCoverageSnapshot,
    pub notes: Vec<String>,
}

/// Environment variable injected into sandboxed children when `NetworkMode::BrokeredEndpoints`
/// runs via a local loopback broker proxy.
pub const EDDA_NET_BROKER_ENV: &str = "EDDA_NET_BROKER";

/// Adapter bridge environment variables scrubbed from non-adapter PTY spawns so ordinary
/// interactive user shells and descendants never inherit adapter credentials.
pub const ADAPTER_BRIDGE_ENV_SCRUB_KEYS: [&str; 4] = [
    "EDDA_ADAPTER_BRIDGE",
    "EDDA_ADAPTER_TOKEN",
    "EDDA_EXECUTION_SESSION_ID",
    "EDDA_HOST_APP_ID",
];

/// Classification of the launched child target for environment scoping and coverage accounting.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LaunchTarget {
    UserShell,
    AgentAdapter { adapter_id: String },
    PluginCommand { plugin_id: String },
    SshSession { destination: String },
    DaemonPty,
}

impl LaunchTarget {
    /// Returns `true` only when the target is an explicit consented agent adapter launch
    /// eligible to receive scoped `EDDA_ADAPTER_*` credentials.
    pub const fn allows_adapter_bridge_env(&self) -> bool {
        matches!(self, Self::AgentAdapter { .. })
    }
}

/// Endpoint metadata for an active [`net::LocalBrokerProxy`] attached to a sandboxed launch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalBrokerProxyEndpoint {
    pub addr: SocketAddr,
    pub mode: NetworkMode,
}

impl LocalBrokerProxyEndpoint {
    pub fn new(addr: SocketAddr, mode: NetworkMode) -> Self {
        Self { addr, mode }
    }

    pub fn from_proxy(proxy: &net::LocalBrokerProxy, mode: NetworkMode) -> Self {
        Self {
            addr: proxy.addr(),
            mode,
        }
    }

    pub fn env_value(&self) -> String {
        format!("tcp://{}", self.addr)
    }
}

/// Honest post-spawn report describing the OS sandbox primitives actually applied to a child.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxAppliedReport {
    pub session_id: ExecutionSessionId,
    pub target: LaunchTarget,
    pub requested_level: SandboxLevel,
    pub applied_level: SandboxLevel,
    pub applied_primitives: Vec<String>,
    pub degraded_reasons: Vec<String>,
    pub coverage: SessionCoverageSnapshot,
    pub broker_addr: Option<SocketAddr>,
}

impl SandboxAppliedReport {
    pub fn from_spawn(
        session_id: ExecutionSessionId,
        target: LaunchTarget,
        requested_level: SandboxLevel,
        spawned: &SandboxedSpawn,
        broker_addr: Option<SocketAddr>,
    ) -> Self {
        Self {
            session_id,
            target,
            requested_level,
            applied_level: spawned.applied_level,
            applied_primitives: spawned.applied_primitives.clone(),
            degraded_reasons: spawned.degraded_reasons.clone(),
            coverage: spawned.coverage.clone(),
            broker_addr,
        }
    }

    /// Returns `true` when OS kernel confinement (`Restricted`/`Strict`) actually applied
    /// enforcement primitives on the child process.
    pub fn is_os_enforced(&self) -> bool {
        self.applied_level >= SandboxLevel::Restricted
            && !self.applied_primitives.is_empty()
            && (self
                .coverage
                .get(CoverageDomain::CommandExec)
                .is_os_enforced()
                || self
                    .coverage
                    .get(CoverageDomain::FileSystem)
                    .is_os_enforced())
    }
}

/// Common launch contract shared across interactive PTY, daemon PTY, plugin, SSH, and
/// headless supervised launches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxLaunchPlan {
    pub target: LaunchTarget,
    pub policy: SandboxPolicy,
    pub plan: SandboxPlan,
    pub session_id: ExecutionSessionId,
    pub extra_env: BTreeMap<String, String>,
    pub scrub_env_keys: Vec<String>,
    pub broker_endpoint: Option<LocalBrokerProxyEndpoint>,
}

impl SandboxLaunchPlan {
    pub fn new(
        target: LaunchTarget,
        session_id: ExecutionSessionId,
        policy: SandboxPolicy,
        plan: SandboxPlan,
    ) -> Self {
        let scrub_env_keys = if target.allows_adapter_bridge_env() {
            Vec::new()
        } else {
            ADAPTER_BRIDGE_ENV_SCRUB_KEYS
                .iter()
                .map(|k| (*k).to_owned())
                .collect()
        };
        Self {
            target,
            policy,
            plan,
            session_id,
            extra_env: BTreeMap::new(),
            scrub_env_keys,
            broker_endpoint: None,
        }
    }

    pub fn with_extra_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        let key = key.into();
        if !self.target.allows_adapter_bridge_env()
            && ADAPTER_BRIDGE_ENV_SCRUB_KEYS
                .iter()
                .any(|scrub| scrub.eq_ignore_ascii_case(&key))
        {
            return self;
        }
        self.extra_env.insert(key, value.into());
        self
    }

    pub fn with_broker_endpoint(mut self, endpoint: LocalBrokerProxyEndpoint) -> Self {
        self.extra_env
            .insert(EDDA_NET_BROKER_ENV.to_owned(), endpoint.env_value());
        self.broker_endpoint = Some(endpoint);
        self
    }

    pub fn can_launch(&self) -> bool {
        self.policy.level != SandboxLevel::Strict || self.plan.can_launch
    }

    pub fn into_applied_report(
        &self,
        applied_primitives: Vec<String>,
        degraded_reasons: Vec<String>,
        coverage: SessionCoverageSnapshot,
    ) -> SandboxAppliedReport {
        SandboxAppliedReport {
            session_id: self.session_id.clone(),
            target: self.target.clone(),
            requested_level: self.policy.level,
            applied_level: self.plan.level,
            applied_primitives,
            degraded_reasons,
            coverage,
            broker_addr: self.broker_endpoint.as_ref().map(|ep| ep.addr),
        }
    }
}

/// Command specification passed to [`ExecutionSandbox::spawn_command`].
#[derive(Debug, Clone)]
pub struct SandboxCommand<'a> {
    pub program: &'a OsStr,
    pub args: &'a [OsString],
    pub cwd: Option<&'a Path>,
    pub env_clear: bool,
    pub envs: &'a [(OsString, OsString)],
}

impl<'a> SandboxCommand<'a> {
    pub fn new(program: &'a OsStr, args: &'a [OsString]) -> Self {
        Self {
            program,
            args,
            cwd: None,
            env_clear: false,
            envs: &[],
        }
    }
}

/// Cross-platform child process handle produced by [`ExecutionSandbox::spawn_command`].
pub enum SandboxedChild {
    Std(Child),
    #[cfg(target_os = "windows")]
    Win32(windows::Win32SandboxedChild),
}

impl SandboxedChild {
    pub fn id(&self) -> u32 {
        match self {
            Self::Std(c) => c.id(),
            #[cfg(target_os = "windows")]
            Self::Win32(w) => w.id(),
        }
    }

    pub fn wait(&mut self) -> io::Result<ExitStatus> {
        match self {
            Self::Std(c) => c.wait(),
            #[cfg(target_os = "windows")]
            Self::Win32(w) => w.wait(),
        }
    }

    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match self {
            Self::Std(c) => c.try_wait(),
            #[cfg(target_os = "windows")]
            Self::Win32(w) => w.try_wait(),
        }
    }

    pub fn kill(&mut self) -> io::Result<()> {
        match self {
            Self::Std(c) => c.kill(),
            #[cfg(target_os = "windows")]
            Self::Win32(w) => w.kill(),
        }
    }

    pub fn wait_with_output(self) -> io::Result<Output> {
        match self {
            Self::Std(c) => c.wait_with_output(),
            #[cfg(target_os = "windows")]
            Self::Win32(w) => w.wait_with_output(),
        }
    }

    pub fn as_std_mut(&mut self) -> Option<&mut Child> {
        match self {
            Self::Std(c) => Some(c),
            #[cfg(target_os = "windows")]
            Self::Win32(_) => None,
        }
    }
}

/// Launched child process plus honest report of applied OS primitives and resulting coverage.
pub struct SandboxedSpawn {
    pub child: SandboxedChild,
    pub applied_level: SandboxLevel,
    pub applied_primitives: Vec<String>,
    pub degraded_reasons: Vec<String>,
    pub coverage: SessionCoverageSnapshot,
    pub capabilities: SandboxCapabilities,
    pub(crate) _backend_guard: Option<Box<dyn Any + Send + Sync>>,
}

impl fmt::Debug for SandboxedSpawn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SandboxedSpawn")
            .field("pid", &self.child.id())
            .field("applied_level", &self.applied_level)
            .field("applied_primitives", &self.applied_primitives)
            .field("degraded_reasons", &self.degraded_reasons)
            .field("coverage", &self.coverage)
            .finish()
    }
}

/// Host-agnostic execution sandbox orchestrating capability probing, fail-closed `Strict`
/// verification, relaunch-consent enforcement, and OS-confined child launching.
#[derive(Clone)]
pub struct ExecutionSandbox {
    host_app_id: HostApplicationId,
    audit_log: Option<Arc<AuditLog>>,
    coverage_registry: Option<Arc<CoverageRegistry>>,
}

impl fmt::Debug for ExecutionSandbox {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecutionSandbox")
            .field("host_app_id", &self.host_app_id)
            .finish()
    }
}

impl ExecutionSandbox {
    pub fn new(host_app_id: impl Into<HostApplicationId>) -> Self {
        Self {
            host_app_id: host_app_id.into(),
            audit_log: None,
            coverage_registry: None,
        }
    }

    pub fn with_audit_log(mut self, audit_log: Arc<AuditLog>) -> Self {
        self.audit_log = Some(audit_log);
        self
    }

    pub fn with_coverage_registry(mut self, coverage_registry: Arc<CoverageRegistry>) -> Self {
        self.coverage_registry = Some(coverage_registry);
        self
    }

    pub fn attach_coverage_registry(&mut self, coverage_registry: Arc<CoverageRegistry>) {
        self.coverage_registry = Some(coverage_registry);
    }

    pub fn coverage_registry(&self) -> Option<&Arc<CoverageRegistry>> {
        self.coverage_registry.as_ref()
    }

    pub fn audit_log(&self) -> Option<&Arc<AuditLog>> {
        self.audit_log.as_ref()
    }

    /// Always returns `false`: OS kernel sandboxes apply strictly at child process launch and
    /// can never be applied retroactively to an already-running process.
    pub const fn retroactive_isolation_possible() -> bool {
        false
    }

    /// Convenience helper probing unprivileged runtime sandbox capabilities on the host.
    pub fn probe_host_capabilities() -> SandboxCapabilities {
        backend::probe_capabilities()
    }

    /// Probes unprivileged runtime sandbox capabilities on the current OS without mutating
    /// global host state.
    pub fn probe_capabilities(&self) -> SandboxCapabilities {
        backend::probe_capabilities()
    }

    /// Evaluates `policy` against probed runtime capabilities, projecting honest
    /// [`SessionCoverageSnapshot`] and identifying any missing `Strict` prerequisites.
    pub fn evaluate_policy(&self, policy: &SandboxPolicy) -> SandboxPlan {
        let caps = self.probe_capabilities();
        backend::evaluate_policy(policy, &caps)
    }

    /// Builds a [`SandboxLaunchPlan`] for `target`, failing closed before spawn when
    /// `policy.level == SandboxLevel::Strict` and mandatory OS primitives are missing.
    pub fn prepare_launch_plan(
        &self,
        session_id: ExecutionSessionId,
        target: LaunchTarget,
        policy: SandboxPolicy,
    ) -> Result<SandboxLaunchPlan, SandboxError> {
        let plan = self.evaluate_policy(&policy);
        if policy.level == SandboxLevel::Strict && !plan.can_launch {
            self.record_refusal(Some(&session_id), &plan.missing_requirements);
            if let Some(reg) = &self.coverage_registry {
                reg.set_session_snapshot(session_id, plan.projected_coverage.clone());
            }
            return Err(SandboxError::StrictRequirementsUnavailable {
                missing: plan.missing_requirements,
                capabilities: Box::new(plan.capabilities),
            });
        }
        Ok(SandboxLaunchPlan::new(target, session_id, policy, plan))
    }

    /// Records a [`SandboxAppliedReport`] into the attached [`CoverageRegistry`] and [`AuditLog`].
    pub fn record_applied_report(&self, report: &SandboxAppliedReport) {
        if let Some(reg) = &self.coverage_registry {
            reg.set_session_snapshot(report.session_id.clone(), report.coverage.clone());
        }
        if let Some(log) = &self.audit_log {
            let mut rec =
                AuditRecord::new(self.host_app_id.clone(), AuditEventKind::SandboxApplied);
            rec.session_id = Some(report.session_id.clone());
            rec.coverage = Some(report.coverage.aggregate_coverage_headline().headline);
            rec.outcome_code = Some("sandbox_applied".to_owned());
            rec.metadata.insert(
                "sandbox_level".to_owned(),
                report.applied_level.as_str().to_owned(),
            );
            rec.metadata
                .insert("primitives".to_owned(), report.applied_primitives.join(","));
            if !report.degraded_reasons.is_empty() {
                rec.reason = Some(report.degraded_reasons.join("; "));
            }
            let _ = log.record(rec);
        }
    }

    /// Records an explicit pre-spawn sandbox refusal into the attached [`AuditLog`].
    pub fn record_launch_refusal(
        &self,
        session_id: Option<&ExecutionSessionId>,
        missing: &[String],
    ) {
        self.record_refusal(session_id, missing);
    }

    /// Refuses retroactive isolation upgrades on an already-running session, emitting
    /// `CoverageDegraded` and returning [`SandboxError::RetroactiveIsolationUnsupported`]
    /// with a [`RelaunchConsentRequired`] descriptor so the host can prompt for relaunch.
    pub fn request_upgrade_on_running_session(
        &self,
        session_id: Option<ExecutionSessionId>,
        current_level: SandboxLevel,
        requested_level: SandboxLevel,
        current_coverage: SessionCoverageSnapshot,
        requested_policy: &SandboxPolicy,
    ) -> Result<(), SandboxError> {
        if requested_level <= current_level {
            return Ok(());
        }
        let plan = self.evaluate_policy(requested_policy);
        let reason = format!(
            "OS sandbox primitives cannot isolate an already-running process retroactively; \
             consented relaunch is required to apply '{requested_level}'"
        );
        if let (Some(reg), Some(sid)) = (&self.coverage_registry, &session_id) {
            let _ = reg.update_domain(
                sid,
                CoverageDomain::ProcessTree,
                ExecutionCoverage::Degraded,
                &reason,
            );
        }
        if let Some(log) = &self.audit_log {
            let mut rec =
                AuditRecord::new(self.host_app_id.clone(), AuditEventKind::CoverageDegraded);
            rec.session_id = session_id.clone();
            rec.coverage = Some(ExecutionCoverage::Degraded);
            rec.reason = Some(reason.clone());
            rec.outcome_code = Some("relaunch_consent_required".to_owned());
            let _ = log.record(rec);
        }

        Err(SandboxError::RetroactiveIsolationUnsupported(Box::new(
            RelaunchConsentRequired {
                session_id,
                current_level,
                requested_level,
                retroactive_isolation_possible: false,
                reason,
                current_coverage,
                projected_coverage: plan.projected_coverage,
            },
        )))
    }

    /// Spawns a disposable or supervised child process applying OS sandbox restrictions
    /// according to `policy`.
    ///
    /// In [`SandboxLevel::Strict`], refuses launch before spawning if any mandatory OS
    /// primitive required by `policy` is unavailable on the current host.
    pub fn spawn_command(
        &self,
        session_id: Option<&ExecutionSessionId>,
        policy: &SandboxPolicy,
        command: &SandboxCommand<'_>,
    ) -> Result<SandboxedSpawn, SandboxError> {
        let plan = self.evaluate_policy(policy);
        if policy.level == SandboxLevel::Strict && !plan.can_launch {
            self.record_refusal(session_id, &plan.missing_requirements);
            return Err(SandboxError::StrictRequirementsUnavailable {
                missing: plan.missing_requirements,
                capabilities: Box::new(plan.capabilities),
            });
        }

        let spawned = backend::spawn_command(policy, &plan, command)?;

        if let (Some(reg), Some(sid)) = (&self.coverage_registry, session_id) {
            reg.set_session_snapshot(sid.clone(), spawned.coverage.clone());
        }
        self.record_applied(session_id, &spawned);
        Ok(spawned)
    }

    fn record_refusal(&self, session_id: Option<&ExecutionSessionId>, missing: &[String]) {
        if let Some(log) = &self.audit_log {
            let mut rec =
                AuditRecord::new(self.host_app_id.clone(), AuditEventKind::SandboxRefused);
            rec.session_id = session_id.cloned();
            rec.coverage = Some(ExecutionCoverage::Unavailable);
            rec.reason = Some(format!(
                "Strict sandbox launch refused: {}",
                missing.join(", ")
            ));
            rec.outcome_code = Some("sandbox_strict_refused".to_owned());
            let _ = log.record(rec);
        }
    }

    fn record_applied(&self, session_id: Option<&ExecutionSessionId>, spawned: &SandboxedSpawn) {
        if let Some(log) = &self.audit_log {
            let mut rec =
                AuditRecord::new(self.host_app_id.clone(), AuditEventKind::SandboxApplied);
            rec.session_id = session_id.cloned();
            rec.coverage = Some(spawned.coverage.minimum_coverage());
            rec.outcome_code = Some("sandbox_applied".to_owned());
            rec.metadata.insert(
                "sandbox_level".to_owned(),
                spawned.applied_level.as_str().to_owned(),
            );
            rec.metadata.insert(
                "primitives".to_owned(),
                spawned.applied_primitives.join(","),
            );
            if !spawned.degraded_reasons.is_empty() {
                rec.reason = Some(spawned.degraded_reasons.join("; "));
            }
            let _ = log.record(rec);
        }
    }
}

#[cfg(target_os = "linux")]
use linux as backend;
#[cfg(target_os = "macos")]
use macos as backend;
#[cfg(target_os = "windows")]
use windows as backend;

/// Returns `true` if the current process is executing inside a Windows Subsystem for Linux
/// (WSL) guest environment, where host-Windows sandbox isolation cannot cross the VM boundary.
pub fn is_running_in_wsl() -> bool {
    let env_hit =
        std::env::var_os("WSL_DISTRO_NAME").is_some() || std::env::var_os("WSL_INTEROP").is_some();
    #[cfg(target_os = "linux")]
    let proc_hit = std::fs::read_to_string("/proc/version").is_ok_and(|ver| {
        let lower = ver.to_ascii_lowercase();
        lower.contains("microsoft") || lower.contains("wsl")
    });
    #[cfg(not(target_os = "linux"))]
    let proc_hit = false;
    env_hit || proc_hit
}

/// Formats a concise, human-readable summary of probed OS sandbox capabilities.
pub fn sandbox_capabilities_summary(caps: &SandboxCapabilities) -> String {
    let fmt_cap = |label: &str, c: &CapabilitySupport| -> String {
        match c {
            CapabilitySupport::Supported => format!("{label}=supported"),
            CapabilitySupport::Partial(d) => format!("{label}=partial({d})"),
            CapabilitySupport::Unavailable(d) => format!("{label}=unavailable({d})"),
            CapabilitySupport::Unsupported(d) => format!("{label}=unsupported({d})"),
            CapabilitySupport::Deprecated(d) => format!("{label}=deprecated({d})"),
        }
    };
    match caps.os.as_str() {
        "linux" => format!(
            "os=linux landlock(abi={:?})={} userns={} netns={} seccomp={} cgroupv2={} pidfd={} retroactive={}",
            caps.landlock_abi,
            fmt_cap("status", &caps.landlock),
            fmt_cap("userns", &caps.user_namespaces),
            fmt_cap("netns", &caps.network_namespace),
            fmt_cap("seccomp", &caps.seccomp_bpf),
            fmt_cap("cgroupv2", &caps.cgroup_v2_user_slice),
            fmt_cap("pidfd", &caps.process_group_pidfd),
            caps.retroactive_isolation_possible
        ),
        "macos" => format!(
            "os=macos seatbelt={} app_sandbox={} endpoint_security={} retroactive={}",
            fmt_cap("seatbelt", &caps.macos_seatbelt_deprecated),
            fmt_cap("app_sandbox", &caps.macos_app_sandbox_entitled),
            fmt_cap("endpoint_security", &caps.macos_endpoint_security),
            caps.retroactive_isolation_possible
        ),
        "windows" => format!(
            "os=windows job={} restricted_token={} app_container={} wsl_guest={} retroactive={}",
            fmt_cap("job", &caps.windows_job_object),
            fmt_cap("token", &caps.windows_restricted_token),
            fmt_cap("app_container", &caps.windows_app_container),
            fmt_cap("wsl", &caps.wsl_guest_isolation),
            caps.retroactive_isolation_possible
        ),
        other => format!(
            "os={other} retroactive={}",
            caps.retroactive_isolation_possible
        ),
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
mod backend {
    use super::*;
    use std::process::{Command, Stdio};

    pub(super) fn probe_capabilities() -> SandboxCapabilities {
        let mut caps = SandboxCapabilities::base_for_os(std::env::consts::OS);
        caps.notes.push(
            "Unsupported target OS for native kernel sandbox; only Observe/Off are available."
                .to_owned(),
        );
        caps
    }

    pub(super) fn evaluate_policy(
        policy: &SandboxPolicy,
        caps: &SandboxCapabilities,
    ) -> SandboxPlan {
        let mut missing = Vec::new();
        if policy.level == SandboxLevel::Strict {
            missing.push("kernel_sandbox_backend".to_owned());
        }
        let cov = match policy.level {
            SandboxLevel::Off | SandboxLevel::Observe => {
                SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Observed)
            }
            SandboxLevel::Restricted | SandboxLevel::Strict => {
                SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Unavailable)
            }
        };
        SandboxPlan {
            level: policy.level,
            capabilities: caps.clone(),
            can_launch: missing.is_empty(),
            missing_requirements: missing,
            projected_coverage: cov,
            notes: caps.notes.clone(),
        }
    }

    pub(super) fn spawn_command(
        policy: &SandboxPolicy,
        plan: &SandboxPlan,
        command: &SandboxCommand<'_>,
    ) -> Result<SandboxedSpawn, SandboxError> {
        let mut cmd = Command::new(command.program);
        cmd.args(command.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(dir) = command.cwd {
            cmd.current_dir(dir);
        }
        if command.env_clear {
            cmd.env_clear();
        }
        for (k, v) in command.envs {
            cmd.env(k, v);
        }
        let child = cmd
            .spawn()
            .map_err(|e| SandboxError::SpawnFailed(format!("{e}")))?;
        Ok(SandboxedSpawn {
            child: SandboxedChild::Std(child),
            applied_level: policy.level,
            applied_primitives: Vec::new(),
            degraded_reasons: plan.missing_requirements.clone(),
            coverage: plan.projected_coverage.clone(),
            capabilities: plan.capabilities.clone(),
            _backend_guard: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_claims_retroactive_isolation_on_running_session() {
        assert!(!ExecutionSandbox::retroactive_isolation_possible());

        let sb = ExecutionSandbox::new("edda");
        let caps = sb.probe_capabilities();
        assert!(!caps.retroactive_isolation_possible);

        let err = sb
            .request_upgrade_on_running_session(
                Some(ExecutionSessionId::new("ses-running")),
                SandboxLevel::Observe,
                SandboxLevel::Strict,
                SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Observed),
                &SandboxPolicy::strict_offline_workspace(std::env::temp_dir()),
            )
            .unwrap_err();

        match err {
            SandboxError::RetroactiveIsolationUnsupported(consent) => {
                assert!(!consent.retroactive_isolation_possible);
                assert_eq!(consent.current_level, SandboxLevel::Observe);
                assert_eq!(consent.requested_level, SandboxLevel::Strict);
            }
            other => panic!("unexpected error: {other:?}"),
        }

        let host_caps = ExecutionSandbox::probe_host_capabilities();
        let summary = sandbox_capabilities_summary(&host_caps);
        assert!(summary.contains("retroactive=false"));
        let _ = is_running_in_wsl();
    }

    #[test]
    fn sandbox_launch_plan_scrubs_adapter_env_for_non_adapter_targets_and_records_report() {
        let reg = Arc::new(CoverageRegistry::new());
        let mut sb = ExecutionSandbox::new("edda");
        sb.attach_coverage_registry(Arc::clone(&reg));
        assert!(sb.coverage_registry().is_some());
        assert!(sb.audit_log().is_none());

        let policy = SandboxPolicy {
            level: SandboxLevel::Observe,
            ..SandboxPolicy::default()
        };
        let sid_shell = ExecutionSessionId::new("ses-shell");
        let shell_plan = sb
            .prepare_launch_plan(sid_shell.clone(), LaunchTarget::UserShell, policy.clone())
            .expect("observe shell plan");
        assert!(shell_plan.can_launch());
        assert!(!shell_plan.target.allows_adapter_bridge_env());
        assert!(
            shell_plan
                .scrub_env_keys
                .iter()
                .any(|k| k == "EDDA_ADAPTER_TOKEN")
        );

        let sid_adapter = ExecutionSessionId::new("ses-adapter");
        let adapter_plan = sb
            .prepare_launch_plan(
                sid_adapter,
                LaunchTarget::AgentAdapter {
                    adapter_id: "claude".to_owned(),
                },
                policy,
            )
            .expect("observe adapter plan");
        assert!(adapter_plan.target.allows_adapter_bridge_env());
        assert!(adapter_plan.scrub_env_keys.is_empty());
        let adapter_with_env = adapter_plan.with_extra_env("EDDA_ADAPTER_TOKEN", "allowed-secret");
        assert_eq!(
            adapter_with_env
                .extra_env
                .get("EDDA_ADAPTER_TOKEN")
                .map(String::as_str),
            Some("allowed-secret")
        );

        let proxy =
            net::LocalBrokerProxy::start(net::NetMediator::new(net::NetworkMode::LoopbackOnly))
                .expect("loopback proxy");
        let ep = LocalBrokerProxyEndpoint::from_proxy(&proxy, net::NetworkMode::LoopbackOnly);
        let with_ep = shell_plan
            .with_extra_env("EDDA_ADAPTER_TOKEN", "should-be-blocked")
            .with_broker_endpoint(ep.clone());
        assert!(!with_ep.extra_env.contains_key("EDDA_ADAPTER_TOKEN"));
        assert_eq!(
            with_ep.extra_env.get(EDDA_NET_BROKER_ENV),
            Some(&ep.env_value())
        );

        let ws_brokered = SandboxPolicy::for_workspace(
            std::env::temp_dir(),
            SandboxLevel::Strict,
            net::NetworkMode::BrokeredEndpoints {
                allow_loopback: true,
                allowed_endpoints: Vec::new(),
            },
        );
        assert!(!ws_brokered.require_net_enforcement);
        let ws_offline = SandboxPolicy::for_workspace(
            std::env::temp_dir(),
            SandboxLevel::Strict,
            net::NetworkMode::Disabled,
        );
        assert!(ws_offline.require_net_enforcement);

        let report = with_ep.into_applied_report(
            vec!["setpgid".to_owned()],
            Vec::new(),
            SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Observed),
        );
        assert!(!report.is_os_enforced());
        sb.record_applied_report(&report);
        assert_eq!(
            reg.snapshot(&sid_shell).get(CoverageDomain::CommandExec),
            ExecutionCoverage::Observed
        );
    }
}
