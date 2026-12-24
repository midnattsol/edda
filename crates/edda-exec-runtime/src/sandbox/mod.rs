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

mod launch;
mod runtime;

pub use launch::*;
pub use runtime::*;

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
mod tests;
