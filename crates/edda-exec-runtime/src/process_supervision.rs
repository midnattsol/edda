//! Cross-platform event-driven process tree supervision.
//!
//! Tracks spawned processes and their descendants using PID-reuse-safe
//! `ProcessFingerprint { pid, start_time }` identities, detects supervision loss
//! (`ExecutionCoverage::Degraded` / `Unsupported`), and performs clean process-group
//! or Job-Object tree termination without busy polling.
//!
//! OS-specific primitives are strictly encapsulated inside `#[cfg(target_os = "...")]`
//! modules; all public APIs are OS-independent.

#[cfg(target_os = "linux")]
mod procfs;
mod registration;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use edda_security_core::execution::{
    CoverageDomain, CoverageRegistry, ExecutionCoverage, ExecutionSessionId,
};
use edda_security_core::identity::{ProcessFingerprint, ProcessIdentityVerification};
use edda_security_core::scopes::HostApplicationId;
use serde::{Deserialize, Serialize};

use crate::audit::{AuditEventKind, AuditLog, AuditRecord};

const MAX_TREE_DEPTH: usize = 16;
const MAX_TREE_NODES: usize = 512;
const DEFAULT_MAX_RETAINED_EVENTS: usize = 512;

/// OS backend active for [`ProcessSupervisor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SupervisionBackendKind {
    LinuxPidfd,
    LinuxWaitFallback,
    MacosKqueue,
    WindowsJobObject,
    PortableFallback,
}

/// Transport / execution boundary hosting the supervised process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProcessTransport {
    DirectChild,
    LocalPty,
    DaemonPty,
    ConPty,
    TmuxGateway,
    SshRemote,
    WslGuest,
}

impl ProcessTransport {
    /// Returns the honest maximum process-tree coverage achievable over this transport.
    ///
    /// Remote SSH, `tmux -CC` gateway multiplexing, and WSL guest internals cannot
    /// be pre-execution mediated by the host OS kernel and are reported honestly as
    /// `Unsupported` rather than `Enforced` or `Observed`.
    pub const fn honest_coverage(self, sandbox_enforced: bool) -> ExecutionCoverage {
        match self {
            Self::DirectChild | Self::LocalPty | Self::DaemonPty | Self::ConPty => {
                if sandbox_enforced {
                    ExecutionCoverage::Enforced
                } else {
                    ExecutionCoverage::Observed
                }
            }
            Self::TmuxGateway | Self::SshRemote | Self::WslGuest => ExecutionCoverage::Unsupported,
        }
    }

    pub const fn is_opaque_boundary(self) -> bool {
        matches!(self, Self::TmuxGateway | Self::SshRemote | Self::WslGuest)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupervisionError {
    ProcessNotFound(u32),
    MissingStartTime(u32),
    IdentityVerificationFailed(String),
    SessionNotFound(ExecutionSessionId),
    DuplicateSession(ExecutionSessionId),
    BackendInit(String),
    TerminationFailed(String),
}

impl fmt::Display for SupervisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProcessNotFound(pid) => write!(f, "process {pid} not found"),
            Self::MissingStartTime(pid) => {
                write!(f, "process {pid} missing OS start_time (fail-closed)")
            }
            Self::IdentityVerificationFailed(msg) => {
                write!(f, "process identity verification failed: {msg}")
            }
            Self::SessionNotFound(sid) => write!(f, "supervised session '{sid}' not found"),
            Self::DuplicateSession(sid) => {
                write!(f, "supervised session '{sid}' is already registered")
            }
            Self::BackendInit(msg) => write!(f, "process supervision backend error: {msg}"),
            Self::TerminationFailed(msg) => write!(f, "process termination error: {msg}"),
        }
    }
}

impl std::error::Error for SupervisionError {}

/// Registration record for a supervised root process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRegistration {
    pub session_id: ExecutionSessionId,
    pub fingerprint: ProcessFingerprint,
    pub pgid: Option<u32>,
    pub program: String,
    pub transport: ProcessTransport,
    pub coverage: ExecutionCoverage,
    pub backend: SupervisionBackendKind,
}

/// Snapshot node in a parent-child process tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessTreeNode {
    pub fingerprint: ProcessFingerprint,
    pub parent_pid: Option<u32>,
    pub pgid: Option<u32>,
    pub program: String,
    pub children: Vec<ProcessTreeNode>,
}

/// Events emitted by [`ProcessSupervisor`] when supervised processes start, fork, exit,
/// lose supervision, or are terminated.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SupervisionEvent {
    ProcessRegistered {
        session_id: ExecutionSessionId,
        fingerprint: ProcessFingerprint,
        transport: ProcessTransport,
        coverage: ExecutionCoverage,
    },
    ProcessExited {
        session_id: ExecutionSessionId,
        fingerprint: ProcessFingerprint,
        exit_code: Option<i32>,
    },
    ChildDiscovered {
        session_id: ExecutionSessionId,
        parent_pid: u32,
        child: ProcessFingerprint,
        program: String,
    },
    SupervisionLost {
        session_id: ExecutionSessionId,
        fingerprint: ProcessFingerprint,
        reason: String,
        previous_coverage: ExecutionCoverage,
        new_coverage: ExecutionCoverage,
    },
    ProcessTreeTerminated {
        session_id: ExecutionSessionId,
        root_pid: u32,
        terminated_count: usize,
    },
}

#[derive(Debug, Clone)]
struct TrackedEntry {
    reg: ProcessRegistration,
    exited: bool,
    exit_code: Option<i32>,
    lost_notified: bool,
}

struct SupervisorShared {
    host_app_id: HostApplicationId,
    entries: Mutex<BTreeMap<ExecutionSessionId, TrackedEntry>>,
    events: Mutex<VecDeque<SupervisionEvent>>,
    state_cv: Condvar,
    coverage_registry: Mutex<Option<Arc<CoverageRegistry>>>,
    audit_log: Mutex<Option<Arc<AuditLog>>>,
    shutdown: AtomicBool,
}

impl SupervisorShared {
    fn push_event(&self, ev: SupervisionEvent) {
        {
            let mut q = self
                .events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if q.len() >= DEFAULT_MAX_RETAINED_EVENTS {
                q.pop_front();
            }
            q.push_back(ev);
        }
        self.state_cv.notify_all();
    }

    fn record_audit(&self, rec: AuditRecord) {
        if let Some(log) = self
            .audit_log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            let _ = log.record(rec);
        }
    }

    fn update_coverage(
        &self,
        session_id: &ExecutionSessionId,
        new_cov: ExecutionCoverage,
        reason: &str,
    ) {
        if let Some(reg) = self
            .coverage_registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            let _ = reg.update_domain(session_id, CoverageDomain::ProcessTree, new_cov, reason);
        }
    }

    fn mark_exited(&self, session_id: &ExecutionSessionId, exit_code: Option<i32>) {
        let fp = {
            let mut guard = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(entry) = guard.get_mut(session_id) else {
                return;
            };
            if entry.exited {
                return;
            }
            entry.exited = true;
            entry.exit_code = exit_code;
            entry.reg.fingerprint
        };

        self.push_event(SupervisionEvent::ProcessExited {
            session_id: session_id.clone(),
            fingerprint: fp,
            exit_code,
        });

        let mut rec = AuditRecord::new(self.host_app_id.clone(), AuditEventKind::ProcessExited);
        rec.session_id = Some(session_id.clone());
        rec.outcome_code = Some("process_exited".to_owned());
        rec.metadata.insert("pid".to_owned(), fp.pid.to_string());
        if let Some(code) = exit_code {
            rec.metadata
                .insert("exit_code".to_owned(), code.to_string());
        }
        self.record_audit(rec);
    }

    fn mark_supervision_lost(
        &self,
        session_id: &ExecutionSessionId,
        reason: String,
        new_cov: ExecutionCoverage,
    ) {
        let (fp, prev_cov) = {
            let mut guard = self
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(entry) = guard.get_mut(session_id) else {
                return;
            };
            if entry.lost_notified {
                return;
            }
            entry.lost_notified = true;
            let prev = entry.reg.coverage;
            entry.reg.coverage = new_cov;
            (entry.reg.fingerprint, prev)
        };

        self.update_coverage(session_id, new_cov, &reason);
        self.push_event(SupervisionEvent::SupervisionLost {
            session_id: session_id.clone(),
            fingerprint: fp,
            reason: reason.clone(),
            previous_coverage: prev_cov,
            new_coverage: new_cov,
        });

        let mut rec = AuditRecord::new(self.host_app_id.clone(), AuditEventKind::SupervisionLost);
        rec.session_id = Some(session_id.clone());
        rec.coverage = Some(new_cov);
        rec.reason = Some(reason);
        rec.outcome_code = Some("supervision_lost".to_owned());
        rec.metadata.insert("pid".to_owned(), fp.pid.to_string());
        self.record_audit(rec);
    }
}

/// Cross-platform event-driven process supervisor.
pub struct ProcessSupervisor {
    shared: Arc<SupervisorShared>,
    backend: platform::BackendHandle,
    watcher_thread: Mutex<Option<JoinHandle<()>>>,
}

impl ProcessSupervisor {
    /// Starts an event-driven [`ProcessSupervisor`] with its OS-native watcher thread.
    pub fn new(host_app_id: impl Into<HostApplicationId>) -> Result<Self, SupervisionError> {
        let shared = Arc::new(SupervisorShared {
            host_app_id: host_app_id.into(),
            entries: Mutex::new(BTreeMap::new()),
            events: Mutex::new(VecDeque::new()),
            state_cv: Condvar::new(),
            coverage_registry: Mutex::new(None),
            audit_log: Mutex::new(None),
            shutdown: AtomicBool::new(false),
        });

        let (backend, watcher_thread) = platform::start_watcher(Arc::clone(&shared))?;
        Ok(Self {
            shared,
            backend,
            watcher_thread: Mutex::new(Some(watcher_thread)),
        })
    }

    pub fn attach_coverage_registry(&self, registry: Arc<CoverageRegistry>) {
        *self
            .shared
            .coverage_registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(registry);
    }

    pub fn attach_audit_log(&self, audit_log: Arc<AuditLog>) {
        *self
            .shared
            .audit_log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(audit_log);
    }

    pub fn backend_kind(&self) -> SupervisionBackendKind {
        self.backend.kind()
    }

    /// Configures a `std::process::Command` prior to spawn so the child starts in its own
    /// isolated process group (`setpgid(0, 0)` on Unix).
    pub fn prepare_child_command(cmd: &mut std::process::Command) {
        platform::prepare_child_command(cmd);
    }

    /// Reads a live PID-reuse-safe [`ProcessFingerprint`] (`(pid, start_time)`) from the OS.
    pub fn read_fingerprint(pid: u32) -> Option<ProcessFingerprint> {
        platform::read_fingerprint(pid)
    }

    /// Returns `true` if the exact process identified by `fp` is currently alive
    /// (not exited, not zombie, and not replaced by PID reuse).
    pub fn is_process_alive(fp: ProcessFingerprint) -> bool {
        platform::is_process_alive(fp)
    }

    /// Captures a bounded parent-child process tree rooted at `root_pid`.
    pub fn snapshot_tree(&self, root_pid: u32) -> Option<ProcessTreeNode> {
        platform::snapshot_tree(root_pid)
    }

    /// Cleanly terminates the supervised process and all verified descendants (graceful
    /// signal followed by event-driven `Condvar` wait up to `grace_period`, then hard kill).
    pub fn terminate_tree(
        &self,
        session_id: &ExecutionSessionId,
        grace_period: Duration,
    ) -> Result<usize, SupervisionError> {
        let (reg, already_exited) = {
            let guard = self
                .shared
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let entry = guard
                .get(session_id)
                .ok_or_else(|| SupervisionError::SessionNotFound(session_id.clone()))?;
            (entry.reg.clone(), entry.exited)
        };

        if already_exited {
            return Ok(0);
        }

        // Verify root fingerprint before signaling so we never signal a reused PID.
        let observed = platform::read_fingerprint(reg.fingerprint.pid);
        if !reg.fingerprint.verify_against(observed).is_verified() {
            self.shared.mark_exited(session_id, None);
            return Ok(0);
        }

        let descendants = self.discover_descendants(None, reg.fingerprint.pid);
        let terminated_count = self.backend.terminate_tree(
            session_id,
            reg.fingerprint,
            reg.pgid,
            &descendants,
            grace_period,
            &self.shared,
        )?;

        self.shared
            .push_event(SupervisionEvent::ProcessTreeTerminated {
                session_id: session_id.clone(),
                root_pid: reg.fingerprint.pid,
                terminated_count,
            });
        Ok(terminated_count)
    }

    pub fn is_exited(&self, session_id: &ExecutionSessionId) -> Option<bool> {
        let guard = self
            .shared
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(session_id).map(|e| e.exited)
    }

    pub fn exit_code(&self, session_id: &ExecutionSessionId) -> Option<i32> {
        let guard = self
            .shared
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.get(session_id).and_then(|e| e.exit_code)
    }

    pub fn active_registrations(&self) -> Vec<ProcessRegistration> {
        let guard = self
            .shared
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .values()
            .filter(|e| !e.exited)
            .map(|e| e.reg.clone())
            .collect()
    }

    pub fn drain_events(&self) -> Vec<SupervisionEvent> {
        let mut q = self
            .shared
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.drain(..).collect()
    }

    /// Removes a completed or closed session entry so long-lived supervisors do
    /// not retain unbounded historical session records.
    pub fn unregister_session(&self, session_id: &ExecutionSessionId) -> bool {
        let mut entries = self
            .shared
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.remove(session_id).is_some()
    }

    /// Verifies identity and process-group/job boundaries for all active
    /// supervised sessions, downgrading coverage to `Degraded` on anomaly.
    pub fn verify_all_active(&self) -> Vec<(ExecutionSessionId, ProcessIdentityVerification)> {
        let active = self.active_registrations();
        let mut results = Vec::with_capacity(active.len());
        for reg in active {
            if let Ok(verification) = self.verify_supervised(&reg.session_id) {
                results.push((reg.session_id, verification));
            }
        }
        results
    }

    /// Terminates all active non-daemon local process trees (skipping
    /// [`ProcessTransport::DaemonPty`] so persistent daemon sessions survive GUI
    /// shutdown). Returns the total terminated process count.
    pub fn terminate_all_local_trees(&self, grace_period: Duration) -> usize {
        let local_sessions: Vec<ExecutionSessionId> = self
            .active_registrations()
            .into_iter()
            .filter(|reg| reg.transport != ProcessTransport::DaemonPty)
            .map(|reg| reg.session_id)
            .collect();
        let mut total = 0usize;
        for session_id in local_sessions {
            if let Ok(count) = self.terminate_tree(&session_id, grace_period) {
                total = total.saturating_add(count);
            }
        }
        total
    }

    /// Event-driven wait for the next [`SupervisionEvent`] up to `timeout` (zero busy polling).
    pub fn wait_for_event(&self, timeout: Duration) -> Option<SupervisionEvent> {
        let deadline = Instant::now() + timeout;
        let mut q = self
            .shared
            .events
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(ev) = q.pop_front() {
                return Some(ev);
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let (guard, wait_res) = self
                .shared
                .state_cv
                .wait_timeout(q, deadline.saturating_duration_since(now))
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            q = guard;
            if wait_res.timed_out() {
                return q.pop_front();
            }
        }
    }

    pub fn shutdown(&self) {
        if self.shared.shutdown.swap(true, Ordering::AcqRel) {
            return;
        }
        self.backend.wake();
        let handle = self
            .watcher_thread
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(h) = handle {
            let _ = h.join();
        }
        self.shared.state_cv.notify_all();
    }
}

impl Drop for ProcessSupervisor {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use unix::{decode_wait_status, drain_wake_pipe, safe_pid_t};

// ---------------------------------------------------------------------------
// Encapsulated Platform Backends
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
#[path = "process_supervision/linux.rs"]
mod platform;

#[cfg(target_os = "macos")]
#[path = "process_supervision/macos.rs"]
mod platform;

#[cfg(target_os = "windows")]
#[path = "process_supervision/windows.rs"]
mod platform;

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
#[path = "process_supervision/fallback.rs"]
mod platform;

#[cfg(not(target_os = "linux"))]
mod snapshot;
#[cfg(not(target_os = "linux"))]
use snapshot::snapshot_tree_via_sysinfo;

#[cfg(test)]
mod tests;
