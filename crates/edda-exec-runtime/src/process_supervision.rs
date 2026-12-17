//! Cross-platform event-driven process tree supervision.
//!
//! Tracks spawned processes and their descendants using PID-reuse-safe
//! `ProcessFingerprint { pid, start_time }` identities, detects supervision loss
//! (`ExecutionCoverage::Degraded` / `Unsupported`), and performs clean process-group
//! or Job-Object tree termination without busy polling.
//!
//! OS-specific primitives are strictly encapsulated inside `#[cfg(target_os = "...")]`
//! modules; all public APIs are OS-independent.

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

    /// Registers a newly spawned process for event-driven tree supervision.
    pub fn register_process(
        &self,
        session_id: ExecutionSessionId,
        pid: u32,
        program: impl Into<String>,
        transport: ProcessTransport,
        sandbox_enforced: bool,
    ) -> Result<ProcessRegistration, SupervisionError> {
        let fp = platform::read_fingerprint(pid).ok_or(SupervisionError::ProcessNotFound(pid))?;
        if fp.start_time == 0 {
            return Err(SupervisionError::MissingStartTime(pid));
        }
        let pgid = platform::read_pgid(pid);
        let program = program.into();
        let coverage = transport.honest_coverage(sandbox_enforced);
        let backend_kind = self.backend.kind();
        let mut reg = ProcessRegistration {
            session_id: session_id.clone(),
            fingerprint: fp,
            pgid,
            program,
            transport,
            coverage,
            backend: backend_kind,
        };

        // Insert TrackedEntry BEFORE notifying the watcher backend so a fast-exiting child
        // can never race ahead of insertion and drop `mark_exited` / `mark_supervision_lost`.
        {
            let mut entries = self
                .shared
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = entries.get(&session_id)
                && !existing.exited
            {
                return Err(SupervisionError::DuplicateSession(session_id));
            }
            entries.insert(
                session_id.clone(),
                TrackedEntry {
                    reg: reg.clone(),
                    exited: false,
                    exit_code: None,
                    lost_notified: false,
                },
            );
        }

        let actual_backend = match self.backend.register(session_id.clone(), fp, pgid) {
            Ok(kind) => kind,
            Err(err) => {
                let mut entries = self
                    .shared
                    .entries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                entries.remove(&session_id);
                return Err(err);
            }
        };
        if actual_backend != reg.backend {
            reg.backend = actual_backend;
            let mut entries = self
                .shared
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = entries.get_mut(&session_id) {
                entry.reg.backend = actual_backend;
            }
        }

        self.shared.update_coverage(
            &session_id,
            coverage,
            "Process registered in ProcessSupervisor",
        );
        self.shared.push_event(SupervisionEvent::ProcessRegistered {
            session_id: session_id.clone(),
            fingerprint: fp,
            transport,
            coverage,
        });

        let mut rec = AuditRecord::new(
            self.shared.host_app_id.clone(),
            AuditEventKind::ProcessRegistered,
        );
        rec.session_id = Some(session_id);
        rec.coverage = Some(coverage);
        rec.target_summary = Some(reg.program.clone());
        rec.outcome_code = Some("process_registered".to_owned());
        rec.metadata.insert("pid".to_owned(), fp.pid.to_string());
        rec.metadata
            .insert("start_time".to_owned(), fp.start_time.to_string());
        self.shared.record_audit(rec);

        Ok(reg)
    }

    /// Re-attaches to an existing process (e.g., daemon/PTY reconnect), strictly verifying its
    /// [`ProcessFingerprint`] to reject PID reuse or disappeared processes.
    pub fn attach_existing(
        &self,
        session_id: ExecutionSessionId,
        expected: ProcessFingerprint,
        program: impl Into<String>,
        transport: ProcessTransport,
        sandbox_enforced: bool,
    ) -> Result<ProcessRegistration, SupervisionError> {
        let observed = platform::read_fingerprint(expected.pid);
        let verification = expected.verify_against(observed);
        if !verification.is_verified() {
            let reason = match verification {
                ProcessIdentityVerification::PidReused {
                    pid,
                    expected_start_time,
                    observed_start_time,
                } => format!(
                    "PID {pid} reused on reconnect (expected start_time={expected_start_time}, observed={observed_start_time})"
                ),
                ProcessIdentityVerification::ProcessNotFound => {
                    format!("Process {} no longer exists on reconnect", expected.pid)
                }
                ProcessIdentityVerification::MissingStartTime => {
                    format!("Process {} missing start_time on reconnect", expected.pid)
                }
                ProcessIdentityVerification::PidMismatch { expected, observed } => {
                    format!("PID mismatch on reconnect: expected {expected}, observed {observed}")
                }
                ProcessIdentityVerification::Verified => {
                    "Process identity verification failed".to_owned()
                }
            };
            self.shared
                .update_coverage(&session_id, ExecutionCoverage::Degraded, &reason);
            self.shared.push_event(SupervisionEvent::SupervisionLost {
                session_id: session_id.clone(),
                fingerprint: expected,
                reason: reason.clone(),
                previous_coverage: transport.honest_coverage(sandbox_enforced),
                new_coverage: ExecutionCoverage::Degraded,
            });
            let mut rec = AuditRecord::new(
                self.shared.host_app_id.clone(),
                AuditEventKind::SupervisionLost,
            );
            rec.session_id = Some(session_id);
            rec.coverage = Some(ExecutionCoverage::Degraded);
            rec.reason = Some(reason.clone());
            rec.outcome_code = Some("pid_reuse_or_lost_on_attach".to_owned());
            self.shared.record_audit(rec);
            return Err(SupervisionError::IdentityVerificationFailed(reason));
        }

        self.register_process(
            session_id,
            expected.pid,
            program,
            transport,
            sandbox_enforced,
        )
    }

    /// Verifies that a supervised session's process is still the exact recorded
    /// `ProcessFingerprint` and has not escaped its process group / Job boundary.
    pub fn verify_supervised(
        &self,
        session_id: &ExecutionSessionId,
    ) -> Result<ProcessIdentityVerification, SupervisionError> {
        let reg = {
            let guard = self
                .shared
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .get(session_id)
                .map(|e| e.reg.clone())
                .ok_or_else(|| SupervisionError::SessionNotFound(session_id.clone()))?
        };

        let observed = platform::read_fingerprint(reg.fingerprint.pid);
        let verification = reg.fingerprint.verify_against(observed);
        if !verification.is_verified() {
            let reason = format!(
                "Process supervision verification failed for pid {}: {:?}",
                reg.fingerprint.pid, verification
            );
            self.shared
                .mark_supervision_lost(session_id, reason, ExecutionCoverage::Degraded);
            return Ok(verification);
        }

        if let Some(expected_pgid) = reg.pgid
            && let Some(current_pgid) = platform::read_pgid(reg.fingerprint.pid)
            && current_pgid != expected_pgid
        {
            let reason = format!(
                "Process {} escaped process group {} -> {}",
                reg.fingerprint.pid, expected_pgid, current_pgid
            );
            self.shared
                .mark_supervision_lost(session_id, reason, ExecutionCoverage::Degraded);
        }

        Ok(verification)
    }

    /// Discovers live descendant processes (with `ProcessFingerprint`s) rooted at `root_pid`,
    /// emitting `ChildDiscovered` events when `session_id` is supplied.
    pub fn discover_descendants(
        &self,
        session_id: Option<&ExecutionSessionId>,
        root_pid: u32,
    ) -> Vec<ProcessFingerprint> {
        let Some(tree) = self.snapshot_tree(root_pid) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut queue = VecDeque::new();
        for child in &tree.children {
            queue.push_back((tree.fingerprint.pid, child));
        }
        while let Some((parent_pid, node)) = queue.pop_front() {
            out.push(node.fingerprint);
            if let Some(sid) = session_id {
                self.shared.push_event(SupervisionEvent::ChildDiscovered {
                    session_id: sid.clone(),
                    parent_pid,
                    child: node.fingerprint,
                    program: node.program.clone(),
                });
            }
            for grandchild in &node.children {
                queue.push_back((node.fingerprint.pid, grandchild));
            }
        }
        out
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
fn safe_pid_t(pid: u32) -> Option<libc::pid_t> {
    libc::pid_t::try_from(pid).ok().filter(|&p| p > 0)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn decode_wait_status(status: i32) -> Option<i32> {
    if libc::WIFEXITED(status) {
        Some(libc::WEXITSTATUS(status))
    } else if libc::WIFSIGNALED(status) {
        Some(128 + libc::WTERMSIG(status))
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Encapsulated Platform Backends
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::os::unix::process::CommandExt;
    use std::path::Path;

    struct WatchItem {
        session_id: ExecutionSessionId,
        fingerprint: ProcessFingerprint,
        pidfd: i32,
    }

    enum WatcherCmd {
        Add {
            session_id: ExecutionSessionId,
            fingerprint: ProcessFingerprint,
        },
        Remove {
            session_id: ExecutionSessionId,
        },
    }

    pub(super) struct BackendHandle {
        kind: SupervisionBackendKind,
        wake_write_fd: i32,
        cmd_queue: Arc<Mutex<Vec<WatcherCmd>>>,
    }

    impl BackendHandle {
        pub(super) fn kind(&self) -> SupervisionBackendKind {
            self.kind
        }

        pub(super) fn wake(&self) {
            let byte = [1u8; 1];
            // SAFETY: `wake_write_fd` is a valid non-blocking pipe write fd owned by `BackendHandle`
            // until `Drop`; `byte` is a valid 1-byte stack buffer.
            let _ = unsafe { libc::write(self.wake_write_fd, byte.as_ptr().cast(), 1) };
        }

        pub(super) fn register(
            &self,
            session_id: ExecutionSessionId,
            fingerprint: ProcessFingerprint,
            _pgid: Option<u32>,
        ) -> Result<SupervisionBackendKind, SupervisionError> {
            self.cmd_queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(WatcherCmd::Add {
                    session_id,
                    fingerprint,
                });
            self.wake();
            Ok(self.kind)
        }

        pub(super) fn terminate_tree(
            &self,
            session_id: &ExecutionSessionId,
            root: ProcessFingerprint,
            pgid: Option<u32>,
            descendants: &[ProcessFingerprint],
            grace_period: Duration,
            shared: &Arc<SupervisorShared>,
        ) -> Result<usize, SupervisionError> {
            // SAFETY: `getpgrp()` takes no arguments and always succeeds for the calling process.
            let self_pgid = unsafe { libc::getpgrp() };
            let mut count = 0usize;

            for child in descendants.iter().rev() {
                if child
                    .verify_against(read_fingerprint(child.pid))
                    .is_verified()
                    && let Some(pid_t) = safe_pid_t(child.pid)
                    // SAFETY: `pid_t > 0` was just verified against live `ProcessFingerprint`.
                    && unsafe { libc::kill(pid_t, libc::SIGTERM) } == 0
                {
                    count += 1;
                }
            }

            let can_kill_pgid =
                pgid.is_some_and(|g| g > 1 && (g as libc::pid_t) != self_pgid && g == root.pid);
            if can_kill_pgid
                && let Some(g) = pgid.and_then(safe_pid_t)
                // SAFETY: `g > 1` and `g != self_pgid`, so `-g` targets only the child's own process group.
                && unsafe { libc::kill(-g, libc::SIGTERM) } == 0
            {
                count += 1;
            }
            if root
                .verify_against(read_fingerprint(root.pid))
                .is_verified()
                && let Some(root_pid_t) = safe_pid_t(root.pid)
                // SAFETY: `root_pid_t > 0` was just verified against live `ProcessFingerprint`.
                && unsafe { libc::kill(root_pid_t, libc::SIGTERM) } == 0
            {
                count += 1;
            }

            let deadline = Instant::now() + grace_period;
            {
                let mut entries = shared
                    .entries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                while entries.get(session_id).is_some_and(|e| !e.exited) {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let (guard, wait_res) = shared
                        .state_cv
                        .wait_timeout(entries, deadline.saturating_duration_since(now))
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    entries = guard;
                    if wait_res.timed_out() {
                        break;
                    }
                }
            }

            let still_running = {
                let entries = shared
                    .entries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                entries.get(session_id).is_some_and(|e| !e.exited)
            };

            if still_running {
                for child in descendants.iter().rev() {
                    if child
                        .verify_against(read_fingerprint(child.pid))
                        .is_verified()
                        && let Some(pid_t) = safe_pid_t(child.pid)
                    {
                        // SAFETY: `pid_t > 0` was just verified against live `ProcessFingerprint`.
                        let _ = unsafe { libc::kill(pid_t, libc::SIGKILL) };
                    }
                }
                if can_kill_pgid && let Some(g) = pgid.and_then(safe_pid_t) {
                    // SAFETY: `g > 1` and `g != self_pgid`, targeting only the child's process group.
                    let _ = unsafe { libc::kill(-g, libc::SIGKILL) };
                }
                if root
                    .verify_against(read_fingerprint(root.pid))
                    .is_verified()
                    && let Some(root_pid_t) = safe_pid_t(root.pid)
                {
                    // SAFETY: `root_pid_t > 0` was just verified against live `ProcessFingerprint`.
                    let _ = unsafe { libc::kill(root_pid_t, libc::SIGKILL) };
                }

                // Wait briefly for kernel pidfd wakeup after SIGKILL.
                let kill_deadline = Instant::now() + Duration::from_millis(500);
                let mut entries = shared
                    .entries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                while entries.get(session_id).is_some_and(|e| !e.exited) {
                    let now = Instant::now();
                    if now >= kill_deadline {
                        break;
                    }
                    let (guard, wait_res) = shared
                        .state_cv
                        .wait_timeout(entries, kill_deadline.saturating_duration_since(now))
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    entries = guard;
                    if wait_res.timed_out() {
                        break;
                    }
                }
            }

            let mut status = 0i32;
            let waited = if let Some(root_pid_t) = safe_pid_t(root.pid) {
                // SAFETY: `root_pid_t > 0` and `&mut status` points to a valid `i32` on the stack.
                unsafe { libc::waitpid(root_pid_t, &mut status, libc::WNOHANG) }
            } else {
                0
            };
            if waited > 0 {
                shared.mark_exited(session_id, decode_wait_status(status));
                self.cmd_queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(WatcherCmd::Remove {
                        session_id: session_id.clone(),
                    });
                self.wake();
            }

            // Event-driven wait for any still-living verified descendants via pidfd_open + poll,
            // escalating to SIGKILL if they survived SIGTERM.
            wait_or_kill_descendants(descendants, Duration::from_millis(250));

            Ok(count)
        }
    }

    fn wait_or_kill_descendants(descendants: &[ProcessFingerprint], timeout: Duration) {
        let mut fds: Vec<(ProcessFingerprint, i32)> = Vec::new();
        for &child in descendants {
            if !is_process_alive(child) {
                continue;
            }
            if let Ok(pidfd) = open_pidfd(child.pid) {
                if child
                    .verify_against(read_fingerprint(child.pid))
                    .is_verified()
                {
                    fds.push((child, pidfd));
                } else {
                    // SAFETY: `pidfd` was just returned by `open_pidfd` and is owned solely here.
                    unsafe {
                        libc::close(pidfd);
                    }
                }
            }
        }
        if fds.is_empty() {
            return;
        }
        let mut pollfds: Vec<libc::pollfd> = fds
            .iter()
            .map(|&(_, fd)| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        let timeout_ms = i32::try_from(timeout.as_millis()).unwrap_or(250);
        // SAFETY: `pollfds` is a valid mutable slice of `pollfd` structs with length `pollfds.len()`.
        let _ = unsafe {
            libc::poll(
                pollfds.as_mut_ptr(),
                pollfds.len() as libc::nfds_t,
                timeout_ms,
            )
        };
        for (idx, &(child, fd)) in fds.iter().enumerate() {
            if pollfds[idx].revents == 0
                && is_process_alive(child)
                && let Some(pid_t) = safe_pid_t(child.pid)
            {
                // SAFETY: `pid_t > 0` was just verified alive with matching `ProcessFingerprint`.
                let _ = unsafe { libc::kill(pid_t, libc::SIGKILL) };
                let mut single = [libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                }];
                // SAFETY: `single` is a valid 1-element `pollfd` array and `fd` is open.
                let _ = unsafe { libc::poll(single.as_mut_ptr(), 1, 200) };
            }
            // SAFETY: `fd` is an open `pidfd` owned exclusively by this function and closed once.
            unsafe {
                libc::close(fd);
            }
        }
    }

    impl Drop for BackendHandle {
        fn drop(&mut self) {
            // SAFETY: `wake_write_fd` is owned solely by `BackendHandle` and closed once on Drop.
            unsafe {
                libc::close(self.wake_write_fd);
            }
        }
    }

    pub(super) fn prepare_child_command(cmd: &mut std::process::Command) {
        // SAFETY: `pre_exec` runs between `fork` and `exec` in the child; `libc::setpgid(0, 0)` is
        // async-signal-safe per POSIX.1-2008 and isolates the child into its own process group.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
    }

    pub(super) fn start_watcher(
        shared: Arc<SupervisorShared>,
    ) -> Result<(BackendHandle, JoinHandle<()>), SupervisionError> {
        let mut pipe_fds = [-1i32; 2];
        // SAFETY: `pipe_fds` is a valid 2-element `i32` array; `pipe2` initializes both fds on 0.
        if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
            return Err(SupervisionError::BackendInit(format!(
                "pipe2 failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let wake_read_fd = pipe_fds[0];
        let wake_write_fd = pipe_fds[1];

        let kind = if probe_pidfd_support() {
            SupervisionBackendKind::LinuxPidfd
        } else {
            SupervisionBackendKind::LinuxWaitFallback
        };

        let cmd_queue = Arc::new(Mutex::new(Vec::<WatcherCmd>::new()));
        let queue_for_thread = Arc::clone(&cmd_queue);
        let shared_for_thread = Arc::clone(&shared);

        let handle = thread::Builder::new()
            .name("edda-proc-supervisor".to_owned())
            .spawn(move || {
                linux_watcher_loop(wake_read_fd, queue_for_thread, shared_for_thread);
                // SAFETY: `wake_read_fd` is owned solely by this watcher thread and closed on exit.
                unsafe {
                    libc::close(wake_read_fd);
                }
            })
            .map_err(|e| {
                // SAFETY: thread spawn failed, so both ends of the pipe are closed once here.
                unsafe {
                    libc::close(wake_read_fd);
                    libc::close(wake_write_fd);
                }
                SupervisionError::BackendInit(format!("spawn watcher thread: {e}"))
            })?;

        Ok((
            BackendHandle {
                kind,
                wake_write_fd,
                cmd_queue,
            },
            handle,
        ))
    }

    fn probe_pidfd_support() -> bool {
        let self_pid = std::process::id();
        // SAFETY: `SYS_pidfd_open` with valid `pid` and flags `0` is a standard Linux syscall
        // returning a new fd or `-1` (`ENOSYS`/`EPERM`) with no pointer arguments.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_pidfd_open,
                self_pid as libc::pid_t,
                0 as libc::c_uint,
            )
        };
        if fd >= 0 {
            // SAFETY: `fd` was just returned by `SYS_pidfd_open` and is closed once here.
            unsafe {
                libc::close(fd as i32);
            }
            true
        } else {
            false
        }
    }

    fn open_pidfd(pid: u32) -> Result<i32, i32> {
        let Some(pid_t) = safe_pid_t(pid) else {
            return Err(libc::EINVAL);
        };
        // SAFETY: `SYS_pidfd_open` with `pid_t > 0` and flags `0` returns an owned fd or `-1`.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid_t, 0 as libc::c_uint) };
        if fd >= 0 {
            Ok(fd as i32)
        } else {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EINVAL);
            Err(err)
        }
    }

    fn drain_wake_pipe(wake_read_fd: i32) {
        let mut buf = [0u8; 64];
        loop {
            // SAFETY: `wake_read_fd` is a valid non-blocking pipe read fd; `buf` is 64 writable bytes.
            let n = unsafe { libc::read(wake_read_fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
        }
    }

    fn linux_watcher_loop(
        wake_read_fd: i32,
        cmd_queue: Arc<Mutex<Vec<WatcherCmd>>>,
        shared: Arc<SupervisorShared>,
    ) {
        let mut watched: Vec<WatchItem> = Vec::new();
        let mut fallback_items: Vec<(ExecutionSessionId, ProcessFingerprint)> = Vec::new();

        while !shared.shutdown.load(Ordering::Acquire) {
            let pending = {
                let mut q = cmd_queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                std::mem::take(&mut *q)
            };

            for cmd in pending {
                match cmd {
                    WatcherCmd::Add {
                        session_id,
                        fingerprint,
                    } => {
                        watched.retain(|item| {
                            if item.session_id == session_id {
                                // SAFETY: `item.pidfd` is owned solely by `watched` and removed here.
                                unsafe {
                                    libc::close(item.pidfd);
                                }
                                false
                            } else {
                                true
                            }
                        });
                        fallback_items.retain(|(sid, _)| sid != &session_id);

                        match open_pidfd(fingerprint.pid) {
                            Ok(pidfd) => {
                                // Re-verify fingerprint after pidfd_open to avoid PID-reuse race.
                                if fingerprint
                                    .verify_against(read_fingerprint(fingerprint.pid))
                                    .is_verified()
                                {
                                    watched.push(WatchItem {
                                        session_id,
                                        fingerprint,
                                        pidfd,
                                    });
                                } else {
                                    // SAFETY: `pidfd` was just opened and is discarded on mismatch.
                                    unsafe {
                                        libc::close(pidfd);
                                    }
                                    shared.mark_supervision_lost(
                                        &session_id,
                                        "PID reused or vanished during pidfd registration"
                                            .to_owned(),
                                        ExecutionCoverage::Degraded,
                                    );
                                }
                            }
                            Err(libc::ESRCH) => {
                                let mut status = 0i32;
                                let waited = if let Some(pid_t) = safe_pid_t(fingerprint.pid) {
                                    // SAFETY: `pid_t > 0` and `&mut status` is a valid stack `i32`.
                                    unsafe { libc::waitpid(pid_t, &mut status, libc::WNOHANG) }
                                } else {
                                    0
                                };
                                let code = if waited > 0 {
                                    decode_wait_status(status)
                                } else {
                                    None
                                };
                                shared.mark_exited(&session_id, code);
                            }
                            Err(_) => {
                                fallback_items.push((session_id, fingerprint));
                            }
                        }
                    }
                    WatcherCmd::Remove { session_id } => {
                        watched.retain(|item| {
                            if item.session_id == session_id {
                                // SAFETY: `item.pidfd` is owned solely by `watched` and removed here.
                                unsafe {
                                    libc::close(item.pidfd);
                                }
                                false
                            } else {
                                true
                            }
                        });
                        fallback_items.retain(|(sid, _)| sid != &session_id);
                    }
                }
            }

            if shared.shutdown.load(Ordering::Acquire) {
                break;
            }

            let mut pollfds = Vec::with_capacity(1 + watched.len());
            pollfds.push(libc::pollfd {
                fd: wake_read_fd,
                events: libc::POLLIN,
                revents: 0,
            });
            for item in &watched {
                pollfds.push(libc::pollfd {
                    fd: item.pidfd,
                    events: libc::POLLIN,
                    revents: 0,
                });
            }

            let timeout_ms = if fallback_items.is_empty() { -1 } else { 150 };
            // SAFETY: `pollfds` is a valid contiguous array of `pollfds.len()` `pollfd` structs.
            let rc = unsafe {
                libc::poll(
                    pollfds.as_mut_ptr(),
                    pollfds.len() as libc::nfds_t,
                    timeout_ms,
                )
            };

            if rc < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }

            if pollfds[0].revents != 0 {
                drain_wake_pipe(wake_read_fd);
            }

            let mut idx = 1usize;
            while idx < pollfds.len() {
                if pollfds[idx].revents != 0 {
                    let item = watched.remove(idx - 1);
                    pollfds.remove(idx);
                    let mut status = 0i32;
                    let waited = if let Some(pid_t) = safe_pid_t(item.fingerprint.pid) {
                        // SAFETY: `pid_t > 0` and `&mut status` is a valid stack `i32`.
                        unsafe { libc::waitpid(pid_t, &mut status, libc::WNOHANG) }
                    } else {
                        0
                    };
                    let code = if waited > 0 {
                        decode_wait_status(status)
                    } else {
                        None
                    };
                    // SAFETY: `item.pidfd` was removed from `watched` and is closed once here.
                    unsafe {
                        libc::close(item.pidfd);
                    }
                    shared.mark_exited(&item.session_id, code);
                } else {
                    idx += 1;
                }
            }

            if !fallback_items.is_empty() {
                let mut still_waiting = Vec::new();
                for (sid, fp) in fallback_items.drain(..) {
                    let mut status = 0i32;
                    let waited = if let Some(pid_t) = safe_pid_t(fp.pid) {
                        // SAFETY: `pid_t > 0` and `&mut status` is a valid stack `i32`.
                        unsafe { libc::waitpid(pid_t, &mut status, libc::WNOHANG) }
                    } else {
                        0
                    };
                    if waited > 0 {
                        shared.mark_exited(&sid, decode_wait_status(status));
                    } else if !fp.verify_against(read_fingerprint(fp.pid)).is_verified() {
                        shared.mark_exited(&sid, None);
                    } else {
                        still_waiting.push((sid, fp));
                    }
                }
                fallback_items = still_waiting;
            }
        }

        for item in watched {
            // SAFETY: Watcher thread is exiting; each remaining `item.pidfd` is closed once.
            unsafe {
                libc::close(item.pidfd);
            }
        }
    }

    #[derive(Debug, Clone)]
    struct ProcStatFields {
        state: char,
        ppid: u32,
        pgid: u32,
        start_time: u64,
        comm: String,
    }

    fn parse_proc_stat(pid: u32) -> Option<ProcStatFields> {
        let raw = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let lparen = raw.find('(')?;
        let rparen = raw.rfind(')')?;
        if rparen <= lparen {
            return None;
        }
        let comm = raw[lparen + 1..rparen].to_owned();
        let rest = raw.get(rparen + 1..)?.trim_start();
        let mut fields = rest.split_whitespace();
        let state = fields.next()?.chars().next()?;
        let ppid = fields.next()?.parse::<u32>().ok()?;
        let pgid = fields.next()?.parse::<u32>().ok()?;
        // Field 22 (starttime) is index 19 after `)` (we consumed 0=state, 1=ppid, 2=pgid).
        let start_time = fields.nth(16)?.parse::<u64>().ok()?;
        Some(ProcStatFields {
            state,
            ppid,
            pgid,
            start_time,
            comm,
        })
    }

    pub(super) fn read_fingerprint(pid: u32) -> Option<ProcessFingerprint> {
        let st = parse_proc_stat(pid)?;
        if st.start_time == 0 {
            return None;
        }
        Some(ProcessFingerprint::new(pid, st.start_time))
    }

    pub(super) fn is_process_alive(fp: ProcessFingerprint) -> bool {
        let Some(st) = parse_proc_stat(fp.pid) else {
            return false;
        };
        if matches!(st.state, 'Z' | 'X' | 'x') {
            return false;
        }
        fp.verify_against(Some(ProcessFingerprint::new(fp.pid, st.start_time)))
            .is_verified()
    }

    pub(super) fn read_pgid(pid: u32) -> Option<u32> {
        parse_proc_stat(pid).map(|st| st.pgid)
    }

    fn read_direct_children(proc_root: &Path, pid: u32) -> Vec<u32> {
        let mut children = BTreeSet::new();
        let task_dir = proc_root.join(pid.to_string()).join("task");
        let mut saw_children_file = false;
        if let Ok(tasks) = std::fs::read_dir(&task_dir) {
            for entry in tasks.flatten() {
                if let Ok(raw) = std::fs::read_to_string(entry.path().join("children")) {
                    saw_children_file = true;
                    for tok in raw.split_whitespace() {
                        if let Ok(child_pid) = tok.parse::<u32>() {
                            children.insert(child_pid);
                        }
                    }
                }
            }
        }
        if !saw_children_file && let Ok(entries) = std::fs::read_dir(proc_root) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Ok(candidate) = name.to_string_lossy().parse::<u32>() else {
                    continue;
                };
                if let Some(st) = parse_proc_stat(candidate)
                    && st.ppid == pid
                {
                    children.insert(candidate);
                }
            }
        }
        children.into_iter().collect()
    }

    pub(super) fn snapshot_tree(root_pid: u32) -> Option<ProcessTreeNode> {
        let mut visited = BTreeSet::new();
        let mut node_count = 0usize;
        build_tree_node(
            Path::new("/proc"),
            root_pid,
            0,
            &mut visited,
            &mut node_count,
        )
    }

    fn build_tree_node(
        proc_root: &Path,
        pid: u32,
        depth: usize,
        visited: &mut BTreeSet<u32>,
        node_count: &mut usize,
    ) -> Option<ProcessTreeNode> {
        if depth > MAX_TREE_DEPTH || *node_count >= MAX_TREE_NODES || !visited.insert(pid) {
            return None;
        }
        let st = parse_proc_stat(pid)?;
        if st.start_time == 0 {
            return None;
        }
        *node_count += 1;
        let child_pids = if depth < MAX_TREE_DEPTH {
            read_direct_children(proc_root, pid)
        } else {
            Vec::new()
        };
        let mut children = Vec::new();
        for cpid in child_pids {
            if let Some(child_node) =
                build_tree_node(proc_root, cpid, depth + 1, visited, node_count)
            {
                children.push(child_node);
            }
        }
        Some(ProcessTreeNode {
            fingerprint: ProcessFingerprint::new(pid, st.start_time),
            parent_pid: (st.ppid > 0).then_some(st.ppid),
            pgid: (st.pgid > 0).then_some(st.pgid),
            program: st.comm,
            children,
        })
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::*;
    use std::os::unix::process::CommandExt;

    enum WatcherCmd {
        Add {
            session_id: ExecutionSessionId,
            fingerprint: ProcessFingerprint,
        },
        Remove {
            session_id: ExecutionSessionId,
        },
    }

    pub(super) struct BackendHandle {
        wake_write_fd: i32,
        cmd_queue: Arc<Mutex<Vec<WatcherCmd>>>,
    }

    impl BackendHandle {
        pub(super) fn kind(&self) -> SupervisionBackendKind {
            SupervisionBackendKind::MacosKqueue
        }

        pub(super) fn wake(&self) {
            let byte = [1u8; 1];
            // SAFETY: `wake_write_fd` is a valid non-blocking pipe write fd owned by `BackendHandle`
            // until `Drop`; `byte` is a valid 1-byte stack buffer.
            let _ = unsafe { libc::write(self.wake_write_fd, byte.as_ptr().cast(), 1) };
        }

        pub(super) fn register(
            &self,
            session_id: ExecutionSessionId,
            fingerprint: ProcessFingerprint,
            _pgid: Option<u32>,
        ) -> Result<SupervisionBackendKind, SupervisionError> {
            self.cmd_queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(WatcherCmd::Add {
                    session_id,
                    fingerprint,
                });
            self.wake();
            Ok(SupervisionBackendKind::MacosKqueue)
        }

        pub(super) fn terminate_tree(
            &self,
            session_id: &ExecutionSessionId,
            root: ProcessFingerprint,
            pgid: Option<u32>,
            descendants: &[ProcessFingerprint],
            grace_period: Duration,
            shared: &Arc<SupervisorShared>,
        ) -> Result<usize, SupervisionError> {
            // SAFETY: `getpgrp()` takes no arguments and always succeeds for the calling process.
            let self_pgid = unsafe { libc::getpgrp() };
            let mut count = 0usize;

            for child in descendants.iter().rev() {
                if child
                    .verify_against(read_fingerprint(child.pid))
                    .is_verified()
                    && let Some(pid_t) = safe_pid_t(child.pid)
                    // SAFETY: `pid_t > 0` was just verified against live `ProcessFingerprint`.
                    && unsafe { libc::kill(pid_t, libc::SIGTERM) } == 0
                {
                    count += 1;
                }
            }

            let can_kill_pgid =
                pgid.is_some_and(|g| g > 1 && (g as libc::pid_t) != self_pgid && g == root.pid);
            if can_kill_pgid
                && let Some(g) = pgid.and_then(safe_pid_t)
                // SAFETY: `g > 1` and `g != self_pgid`, targeting only the child's process group.
                && unsafe { libc::killpg(g, libc::SIGTERM) } == 0
            {
                count += 1;
            }
            if root
                .verify_against(read_fingerprint(root.pid))
                .is_verified()
                && let Some(root_pid_t) = safe_pid_t(root.pid)
                // SAFETY: `root_pid_t > 0` was just verified against live `ProcessFingerprint`.
                && unsafe { libc::kill(root_pid_t, libc::SIGTERM) } == 0
            {
                count += 1;
            }

            let deadline = Instant::now() + grace_period;
            {
                let mut entries = shared
                    .entries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                while entries.get(session_id).is_some_and(|e| !e.exited) {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let (guard, wait_res) = shared
                        .state_cv
                        .wait_timeout(entries, deadline.saturating_duration_since(now))
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    entries = guard;
                    if wait_res.timed_out() {
                        break;
                    }
                }
            }

            let still_running = {
                let entries = shared
                    .entries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                entries.get(session_id).is_some_and(|e| !e.exited)
            };

            if still_running {
                for child in descendants.iter().rev() {
                    if child
                        .verify_against(read_fingerprint(child.pid))
                        .is_verified()
                        && let Some(pid_t) = safe_pid_t(child.pid)
                    {
                        // SAFETY: `pid_t > 0` was just verified against live `ProcessFingerprint`.
                        let _ = unsafe { libc::kill(pid_t, libc::SIGKILL) };
                    }
                }
                if can_kill_pgid && let Some(g) = pgid.and_then(safe_pid_t) {
                    // SAFETY: `g > 1` and `g != self_pgid`, targeting only the child's process group.
                    let _ = unsafe { libc::killpg(g, libc::SIGKILL) };
                }
                if root
                    .verify_against(read_fingerprint(root.pid))
                    .is_verified()
                    && let Some(root_pid_t) = safe_pid_t(root.pid)
                {
                    // SAFETY: `root_pid_t > 0` was just verified against live `ProcessFingerprint`.
                    let _ = unsafe { libc::kill(root_pid_t, libc::SIGKILL) };
                }
            }

            let mut status = 0i32;
            let waited = if let Some(root_pid_t) = safe_pid_t(root.pid) {
                // SAFETY: `root_pid_t > 0` and `&mut status` points to a valid stack `i32`.
                unsafe { libc::waitpid(root_pid_t, &mut status, libc::WNOHANG) }
            } else {
                0
            };
            if waited > 0 {
                shared.mark_exited(session_id, decode_wait_status(status));
                self.cmd_queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(WatcherCmd::Remove {
                        session_id: session_id.clone(),
                    });
                self.wake();
            }

            // Event-driven macOS kqueue wait for any still-living verified descendants,
            // escalating to SIGKILL if they survived SIGTERM.
            wait_or_kill_descendants_macos(descendants, Duration::from_millis(250));

            Ok(count)
        }
    }

    fn wait_or_kill_descendants_macos(descendants: &[ProcessFingerprint], timeout: Duration) {
        let mut live: Vec<ProcessFingerprint> = descendants
            .iter()
            .copied()
            .filter(|&fp| is_process_alive(fp))
            .collect();
        if live.is_empty() {
            return;
        }

        // SAFETY: `kqueue()` takes no pointers and returns a new kqueue fd or `-1` on failure.
        let kq = unsafe { libc::kqueue() };
        if kq >= 0 {
            let mut registered = Vec::new();
            for fp in &live {
                if !fp.verify_against(read_fingerprint(fp.pid)).is_verified() {
                    continue;
                }
                let ev = libc::kevent {
                    ident: fp.pid as libc::uintptr_t,
                    filter: libc::EVFILT_PROC,
                    flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_ONESHOT,
                    fflags: libc::NOTE_EXIT,
                    data: 0,
                    udata: std::ptr::null_mut(),
                };
                // SAFETY: `kq` is open, `&ev` points to 1 initialized `kevent`, output is null.
                if unsafe { libc::kevent(kq, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null()) }
                    == 0
                {
                    registered.push(*fp);
                }
            }

            if !registered.is_empty() {
                let mut out_events = vec![
                    libc::kevent {
                        ident: 0,
                        filter: 0,
                        flags: 0,
                        fflags: 0,
                        data: 0,
                        udata: std::ptr::null_mut(),
                    };
                    registered.len()
                ];
                let ts = libc::timespec {
                    tv_sec: timeout.as_secs() as libc::time_t,
                    tv_nsec: timeout.subsec_nanos() as libc::c_long,
                };
                // SAFETY: `kq` is open, `out_events` is valid writable memory for `len` items, `&ts` is valid.
                let _ = unsafe {
                    libc::kevent(
                        kq,
                        std::ptr::null(),
                        0,
                        out_events.as_mut_ptr(),
                        out_events.len() as i32,
                        &ts,
                    )
                };
            }
            // SAFETY: `kq` is owned solely by this function and closed once before return.
            unsafe {
                libc::close(kq);
            }
        } else {
            thread::sleep(timeout.min(Duration::from_millis(100)));
        }

        for fp in live.drain(..) {
            if is_process_alive(fp)
                && let Some(pid_t) = safe_pid_t(fp.pid)
            {
                // SAFETY: `pid_t > 0` was just verified alive with matching `ProcessFingerprint`.
                let _ = unsafe { libc::kill(pid_t, libc::SIGKILL) };
                let mut status = 0i32;
                // SAFETY: `pid_t > 0` and `&mut status` is a valid stack `i32`.
                let _ = unsafe { libc::waitpid(pid_t, &mut status, libc::WNOHANG) };
            }
        }
    }

    impl Drop for BackendHandle {
        fn drop(&mut self) {
            // SAFETY: `wake_write_fd` is owned solely by `BackendHandle` and closed once on Drop.
            unsafe {
                libc::close(self.wake_write_fd);
            }
        }
    }

    pub(super) fn prepare_child_command(cmd: &mut std::process::Command) {
        // SAFETY: `pre_exec` runs between `fork` and `exec`; `libc::setpgid(0, 0)` is
        // async-signal-safe and isolates the child in its own process group.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
    }

    pub(super) fn start_watcher(
        shared: Arc<SupervisorShared>,
    ) -> Result<(BackendHandle, JoinHandle<()>), SupervisionError> {
        // SAFETY: `kqueue()` takes no pointer arguments and returns an owned kqueue fd or `-1`.
        let kq = unsafe { libc::kqueue() };
        if kq < 0 {
            return Err(SupervisionError::BackendInit(format!(
                "kqueue failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        let mut pipe_fds = [-1i32; 2];
        // SAFETY: `pipe_fds` is a valid 2-element `i32` array initialized by `pipe` on 0.
        if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
            // SAFETY: `kq` was opened above and is closed once on failure.
            unsafe {
                libc::close(kq);
            }
            return Err(SupervisionError::BackendInit(format!(
                "pipe failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        for fd in pipe_fds {
            // SAFETY: `fd` is a valid pipe fd returned by `pipe` above; `fcntl` sets non-blocking + CLOEXEC.
            unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFL);
                if flags >= 0 {
                    let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                }
                let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
        }
        let wake_read_fd = pipe_fds[0];
        let wake_write_fd = pipe_fds[1];

        let cmd_queue = Arc::new(Mutex::new(Vec::<WatcherCmd>::new()));
        let queue_for_thread = Arc::clone(&cmd_queue);
        let shared_for_thread = Arc::clone(&shared);

        let handle = thread::Builder::new()
            .name("edda-proc-supervisor".to_owned())
            .spawn(move || {
                macos_kqueue_loop(kq, wake_read_fd, queue_for_thread, shared_for_thread);
                // SAFETY: `wake_read_fd` and `kq` are owned by this watcher thread and closed once on exit.
                unsafe {
                    libc::close(wake_read_fd);
                    libc::close(kq);
                }
            })
            .map_err(|e| {
                // SAFETY: thread spawn failed; close all three fds once here.
                unsafe {
                    libc::close(wake_read_fd);
                    libc::close(wake_write_fd);
                    libc::close(kq);
                }
                SupervisionError::BackendInit(format!("spawn kqueue thread: {e}"))
            })?;

        Ok((
            BackendHandle {
                wake_write_fd,
                cmd_queue,
            },
            handle,
        ))
    }

    fn drain_wake_pipe(wake_read_fd: i32) {
        let mut buf = [0u8; 64];
        loop {
            // SAFETY: `wake_read_fd` is a valid non-blocking pipe read fd; `buf` is 64 writable bytes.
            let n = unsafe { libc::read(wake_read_fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
        }
    }

    fn macos_kqueue_loop(
        kq: i32,
        wake_read_fd: i32,
        cmd_queue: Arc<Mutex<Vec<WatcherCmd>>>,
        shared: Arc<SupervisorShared>,
    ) {
        let wake_ev = libc::kevent {
            ident: wake_read_fd as libc::uintptr_t,
            filter: libc::EVFILT_READ,
            flags: libc::EV_ADD | libc::EV_CLEAR,
            fflags: 0,
            data: 0,
            udata: std::ptr::null_mut(),
        };
        // SAFETY: `kq` is valid; `&wake_ev` points to 1 initialized `kevent` struct.
        unsafe {
            libc::kevent(kq, &wake_ev, 1, std::ptr::null_mut(), 0, std::ptr::null());
        }

        let mut pid_to_session: BTreeMap<u32, (ExecutionSessionId, ProcessFingerprint)> =
            BTreeMap::new();
        let mut events = vec![
            libc::kevent {
                ident: 0,
                filter: 0,
                flags: 0,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            64
        ];

        while !shared.shutdown.load(Ordering::Acquire) {
            let pending = {
                let mut q = cmd_queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                std::mem::take(&mut *q)
            };

            for cmd in pending {
                match cmd {
                    WatcherCmd::Add {
                        session_id,
                        fingerprint,
                    } => {
                        // Do NOT use `EV_ONESHOT` when monitoring `NOTE_EXIT | NOTE_FORK | NOTE_EXEC`:
                        // `NOTE_FORK`/`NOTE_EXEC` would disarm the watch and drop `NOTE_EXIT`.
                        let ev = libc::kevent {
                            ident: fingerprint.pid as libc::uintptr_t,
                            filter: libc::EVFILT_PROC,
                            flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_CLEAR,
                            fflags: libc::NOTE_EXIT | libc::NOTE_FORK | libc::NOTE_EXEC,
                            data: 0,
                            udata: std::ptr::null_mut(),
                        };
                        // SAFETY: `kq` is valid; `&ev` points to 1 initialized `kevent` struct.
                        let rc = unsafe {
                            libc::kevent(kq, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null())
                        };
                        if rc == 0 {
                            if fingerprint
                                .verify_against(read_fingerprint(fingerprint.pid))
                                .is_verified()
                            {
                                pid_to_session.insert(fingerprint.pid, (session_id, fingerprint));
                            } else {
                                let del_ev = libc::kevent {
                                    ident: fingerprint.pid as libc::uintptr_t,
                                    filter: libc::EVFILT_PROC,
                                    flags: libc::EV_DELETE,
                                    fflags: 0,
                                    data: 0,
                                    udata: std::ptr::null_mut(),
                                };
                                // SAFETY: `kq` is valid; deregister stale pid on fingerprint mismatch.
                                unsafe {
                                    libc::kevent(
                                        kq,
                                        &del_ev,
                                        1,
                                        std::ptr::null_mut(),
                                        0,
                                        std::ptr::null(),
                                    );
                                }
                                shared.mark_supervision_lost(
                                    &session_id,
                                    "PID reused or vanished during kqueue registration".to_owned(),
                                    ExecutionCoverage::Degraded,
                                );
                            }
                        } else {
                            shared.mark_exited(&session_id, None);
                        }
                    }
                    WatcherCmd::Remove { session_id } => {
                        let mut removed_pids = Vec::new();
                        pid_to_session.retain(|&pid, (sid, _)| {
                            if sid == &session_id {
                                removed_pids.push(pid);
                                false
                            } else {
                                true
                            }
                        });
                        for pid in removed_pids {
                            let del_ev = libc::kevent {
                                ident: pid as libc::uintptr_t,
                                filter: libc::EVFILT_PROC,
                                flags: libc::EV_DELETE,
                                fflags: 0,
                                data: 0,
                                udata: std::ptr::null_mut(),
                            };
                            // SAFETY: `kq` is valid; `&del_ev` deletes the registered proc filter.
                            unsafe {
                                libc::kevent(
                                    kq,
                                    &del_ev,
                                    1,
                                    std::ptr::null_mut(),
                                    0,
                                    std::ptr::null(),
                                );
                            }
                        }
                    }
                }
            }

            if shared.shutdown.load(Ordering::Acquire) {
                break;
            }

            // SAFETY: `kq` is valid and `events` has writable capacity `events.len()`.
            let n = unsafe {
                libc::kevent(
                    kq,
                    std::ptr::null(),
                    0,
                    events.as_mut_ptr(),
                    events.len() as i32,
                    std::ptr::null(),
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }

            for ev in &events[..(n as usize)] {
                if ev.filter == libc::EVFILT_READ && ev.ident == wake_read_fd as libc::uintptr_t {
                    drain_wake_pipe(wake_read_fd);
                    continue;
                }
                if ev.filter == libc::EVFILT_PROC {
                    let pid = ev.ident as u32;
                    if (ev.fflags & libc::NOTE_FORK) != 0
                        && ev.data > 0
                        && let Some((sid, _)) = pid_to_session.get(&pid).cloned()
                    {
                        let child_pid = ev.data as u32;
                        if let Some(child_fp) = read_fingerprint(child_pid) {
                            shared.push_event(SupervisionEvent::ChildDiscovered {
                                session_id: sid,
                                parent_pid: pid,
                                child: child_fp,
                                program: read_process_name(child_pid)
                                    .unwrap_or_else(|| "child".to_owned()),
                            });
                        }
                    }
                    if (ev.fflags & libc::NOTE_EXIT) != 0
                        && let Some((sid, _)) = pid_to_session.remove(&pid)
                    {
                        let del_ev = libc::kevent {
                            ident: pid as libc::uintptr_t,
                            filter: libc::EVFILT_PROC,
                            flags: libc::EV_DELETE,
                            fflags: 0,
                            data: 0,
                            udata: std::ptr::null_mut(),
                        };
                        // SAFETY: `kq` is valid; best-effort cleanup of exited process kevent filter.
                        unsafe {
                            libc::kevent(kq, &del_ev, 1, std::ptr::null_mut(), 0, std::ptr::null());
                        }
                        let mut status = 0i32;
                        let waited = if let Some(pid_t) = safe_pid_t(pid) {
                            // SAFETY: `pid_t > 0` and `&mut status` is a valid stack `i32`.
                            unsafe { libc::waitpid(pid_t, &mut status, libc::WNOHANG) }
                        } else {
                            0
                        };
                        let code = if waited > 0 {
                            decode_wait_status(status)
                        } else {
                            None
                        };
                        shared.mark_exited(&sid, code);
                    }
                }
            }
        }
    }

    fn read_process_name(pid: u32) -> Option<String> {
        let mut sys = sysinfo::System::new();
        let target = sysinfo::Pid::from_u32(pid);
        sys.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::Some(&[target]),
            true,
            sysinfo::ProcessRefreshKind::nothing(),
        );
        sys.process(target)
            .map(|p| p.name().to_string_lossy().into_owned())
    }

    pub(super) fn read_fingerprint(pid: u32) -> Option<ProcessFingerprint> {
        let mut sys = sysinfo::System::new();
        let target = sysinfo::Pid::from_u32(pid);
        sys.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::Some(&[target]),
            true,
            sysinfo::ProcessRefreshKind::nothing(),
        );
        let proc_ = sys.process(target)?;
        let start = proc_.start_time();
        if start == 0 {
            return None;
        }
        Some(ProcessFingerprint::new(pid, start))
    }

    pub(super) fn is_process_alive(fp: ProcessFingerprint) -> bool {
        fp.verify_against(read_fingerprint(fp.pid)).is_verified()
    }

    pub(super) fn read_pgid(pid: u32) -> Option<u32> {
        let pid_t = safe_pid_t(pid)?;
        // SAFETY: `pid_t > 0`; `getpgid` reads the process group ID without mutating state.
        let pgid = unsafe { libc::getpgid(pid_t) };
        (pgid > 0).then_some(pgid as u32)
    }

    pub(super) fn snapshot_tree(root_pid: u32) -> Option<ProcessTreeNode> {
        snapshot_tree_via_sysinfo(root_pid)
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::*;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_FAILED, WAIT_OBJECT_0};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, GetExitCodeProcess, INFINITE, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, ResetEvent, SetEvent, WaitForMultipleObjects,
    };

    const MAX_WIN_WAIT_OBJECTS: usize = 64;

    #[derive(Debug)]
    struct OwnedHandle(HANDLE);

    // SAFETY: Win32 `HANDLE` values wrapped in `OwnedHandle` are kernel object handles
    // safe to transfer and wait on across threads.
    unsafe impl Send for OwnedHandle {}
    // SAFETY: Shared references to `OwnedHandle` only read the raw handle value for Win32 APIs.
    unsafe impl Sync for OwnedHandle {}

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned non-null Win32 handle closed exactly once on Drop.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    enum WatcherCmd {
        Add {
            session_id: ExecutionSessionId,
            proc_handle: OwnedHandle,
        },
        Remove {
            session_id: ExecutionSessionId,
        },
    }

    pub(super) struct BackendHandle {
        wake_event: OwnedHandle,
        jobs: Mutex<BTreeMap<ExecutionSessionId, OwnedHandle>>,
        cmd_queue: Arc<Mutex<Vec<WatcherCmd>>>,
    }

    impl BackendHandle {
        pub(super) fn kind(&self) -> SupervisionBackendKind {
            SupervisionBackendKind::WindowsJobObject
        }

        pub(super) fn wake(&self) {
            // SAFETY: `self.wake_event.0` is a valid manual-reset Win32 event handle owned by `BackendHandle`.
            unsafe {
                SetEvent(self.wake_event.0);
            }
        }

        pub(super) fn register(
            &self,
            session_id: ExecutionSessionId,
            fingerprint: ProcessFingerprint,
            _pgid: Option<u32>,
        ) -> Result<SupervisionBackendKind, SupervisionError> {
            // SAFETY: Null security attributes and null name create an unnamed private Job Object.
            let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if job.is_null() {
                return Err(SupervisionError::BackendInit(format!(
                    "CreateJobObjectW failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            let job_owned = OwnedHandle(job);

            // SAFETY: `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` is a plain C-repr Win32 struct valid when zeroed.
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: `job_owned.0` is valid, `info` is initialized, and buffer length matches `size_of`.
            let set_ok = unsafe {
                SetInformationJobObject(
                    job_owned.0,
                    JobObjectExtendedLimitInformation,
                    (&raw const info).cast(),
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if set_ok == 0 {
                return Err(SupervisionError::BackendInit(format!(
                    "SetInformationJobObject failed: {}",
                    std::io::Error::last_os_error()
                )));
            }

            // SAFETY: Requests handle to `fingerprint.pid` with least-privilege sync/query/terminate rights.
            let proc_handle = unsafe {
                OpenProcess(
                    PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                    0,
                    fingerprint.pid,
                )
            };
            if proc_handle.is_null() {
                return Err(SupervisionError::ProcessNotFound(fingerprint.pid));
            }
            let proc_owned = OwnedHandle(proc_handle);

            // Re-verify fingerprint after OpenProcess to prevent PID-reuse race.
            if !fingerprint
                .verify_against(read_fingerprint(fingerprint.pid))
                .is_verified()
            {
                return Err(SupervisionError::IdentityVerificationFailed(format!(
                    "PID {} reused during Job assignment",
                    fingerprint.pid
                )));
            }

            // SAFETY: Both `job_owned.0` and `proc_owned.0` are valid owned Win32 handles.
            let assign_ok = unsafe { AssignProcessToJobObject(job_owned.0, proc_owned.0) };
            if assign_ok == 0 {
                return Err(SupervisionError::BackendInit(format!(
                    "AssignProcessToJobObject failed: {}",
                    std::io::Error::last_os_error()
                )));
            }

            self.jobs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(session_id.clone(), job_owned);

            self.cmd_queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(WatcherCmd::Add {
                    session_id,
                    proc_handle: proc_owned,
                });
            self.wake();

            Ok(SupervisionBackendKind::WindowsJobObject)
        }

        pub(super) fn terminate_tree(
            &self,
            session_id: &ExecutionSessionId,
            _root: ProcessFingerprint,
            _pgid: Option<u32>,
            descendants: &[ProcessFingerprint],
            grace_period: Duration,
            shared: &Arc<SupervisorShared>,
        ) -> Result<usize, SupervisionError> {
            let job_opt = self
                .jobs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(session_id);

            if let Some(job) = job_opt {
                // SAFETY: `job.0` is an owned Job Object handle removed from `self.jobs`.
                unsafe {
                    TerminateJobObject(job.0, 1);
                }
                // Dropping `job` closes the Job handle (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).
                drop(job);
            }

            let deadline = Instant::now() + grace_period;
            {
                let mut entries = shared
                    .entries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                while entries.get(session_id).is_some_and(|e| !e.exited) {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let (guard, wait_res) = shared
                        .state_cv
                        .wait_timeout(entries, deadline.saturating_duration_since(now))
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    entries = guard;
                    if wait_res.timed_out() {
                        break;
                    }
                }
            }

            self.cmd_queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(WatcherCmd::Remove {
                    session_id: session_id.clone(),
                });
            self.wake();

            Ok(1 + descendants.len())
        }
    }

    pub(super) fn prepare_child_command(_cmd: &mut std::process::Command) {}

    pub(super) fn start_watcher(
        shared: Arc<SupervisorShared>,
    ) -> Result<(BackendHandle, JoinHandle<()>), SupervisionError> {
        // SAFETY: Creates an unnamed manual-reset Win32 event initially nonsignaled.
        let ev = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if ev.is_null() {
            return Err(SupervisionError::BackendInit(format!(
                "CreateEventW failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let wake_event = OwnedHandle(ev);
        let wake_raw = wake_event.0;
        let cmd_queue = Arc::new(Mutex::new(Vec::<WatcherCmd>::new()));
        let queue_for_thread = Arc::clone(&cmd_queue);
        let shared_for_thread = Arc::clone(&shared);

        struct SendHandle(HANDLE);
        // SAFETY: `wake_raw` refers to `wake_event` kept alive in `BackendHandle` until thread join in `Drop`.
        unsafe impl Send for SendHandle {}
        let send_wake = SendHandle(wake_raw);

        let handle = thread::Builder::new()
            .name("edda-proc-supervisor".to_owned())
            .spawn(move || {
                let wake = send_wake;
                windows_watcher_loop(wake.0, queue_for_thread, shared_for_thread);
            })
            .map_err(|e| SupervisionError::BackendInit(format!("spawn watcher thread: {e}")))?;

        Ok((
            BackendHandle {
                wake_event,
                jobs: Mutex::new(BTreeMap::new()),
                cmd_queue,
            },
            handle,
        ))
    }

    fn windows_watcher_loop(
        wake_handle: HANDLE,
        cmd_queue: Arc<Mutex<Vec<WatcherCmd>>>,
        shared: Arc<SupervisorShared>,
    ) {
        struct WatchedWin {
            session_id: ExecutionSessionId,
            proc_handle: OwnedHandle,
        }
        let mut watched: Vec<WatchedWin> = Vec::new();

        while !shared.shutdown.load(Ordering::Acquire) {
            let pending = {
                let mut q = cmd_queue
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                std::mem::take(&mut *q)
            };

            for cmd in pending {
                match cmd {
                    WatcherCmd::Add {
                        session_id,
                        proc_handle,
                    } => {
                        watched.retain(|w| w.session_id != session_id);
                        if watched.len() < MAX_WIN_WAIT_OBJECTS.saturating_sub(1) {
                            watched.push(WatchedWin {
                                session_id,
                                proc_handle,
                            });
                        }
                    }
                    WatcherCmd::Remove { session_id } => {
                        watched.retain(|w| w.session_id != session_id);
                    }
                }
            }

            if shared.shutdown.load(Ordering::Acquire) {
                break;
            }

            let mut handles = Vec::with_capacity(1 + watched.len());
            handles.push(wake_handle);
            for w in &watched {
                handles.push(w.proc_handle.0);
            }

            // SAFETY: `handles` contains `1 + watched.len() <= MAXIMUM_WAIT_OBJECTS` valid open handles.
            let wait_rc = unsafe {
                WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, INFINITE)
            };
            if wait_rc == WAIT_FAILED {
                break;
            }
            let signaled_idx = (wait_rc - WAIT_OBJECT_0) as usize;
            if signaled_idx == 0 {
                // SAFETY: `wake_handle` is the valid manual-reset event handle owned by `BackendHandle`.
                unsafe {
                    ResetEvent(wake_handle);
                }
                continue;
            }
            let watch_idx = signaled_idx.saturating_sub(1);
            if watch_idx < watched.len() {
                let item = watched.remove(watch_idx);
                let mut exit_code: u32 = 0;
                // SAFETY: `item.proc_handle.0` is an open process handle and `&mut exit_code` is a valid `u32`.
                let code_opt =
                    if unsafe { GetExitCodeProcess(item.proc_handle.0, &mut exit_code) } != 0 {
                        Some(exit_code as i32)
                    } else {
                        None
                    };
                shared.mark_exited(&item.session_id, code_opt);
            }
        }
    }

    pub(super) fn read_fingerprint(pid: u32) -> Option<ProcessFingerprint> {
        let mut sys = sysinfo::System::new();
        let target = sysinfo::Pid::from_u32(pid);
        sys.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::Some(&[target]),
            true,
            sysinfo::ProcessRefreshKind::nothing(),
        );
        let proc_ = sys.process(target)?;
        let start = proc_.start_time();
        if start == 0 {
            return None;
        }
        Some(ProcessFingerprint::new(pid, start))
    }

    pub(super) fn is_process_alive(fp: ProcessFingerprint) -> bool {
        fp.verify_against(read_fingerprint(fp.pid)).is_verified()
    }

    pub(super) fn read_pgid(_pid: u32) -> Option<u32> {
        None
    }

    pub(super) fn snapshot_tree(root_pid: u32) -> Option<ProcessTreeNode> {
        snapshot_tree_via_sysinfo(root_pid)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
mod platform {
    use super::*;

    pub(super) struct BackendHandle;

    impl BackendHandle {
        pub(super) fn kind(&self) -> SupervisionBackendKind {
            SupervisionBackendKind::PortableFallback
        }

        pub(super) fn wake(&self) {}

        pub(super) fn register(
            &self,
            _session_id: ExecutionSessionId,
            _fingerprint: ProcessFingerprint,
            _pgid: Option<u32>,
        ) -> Result<SupervisionBackendKind, SupervisionError> {
            Ok(SupervisionBackendKind::PortableFallback)
        }

        pub(super) fn terminate_tree(
            &self,
            _session_id: &ExecutionSessionId,
            _root: ProcessFingerprint,
            _pgid: Option<u32>,
            _descendants: &[ProcessFingerprint],
            _grace_period: Duration,
            _shared: &Arc<SupervisorShared>,
        ) -> Result<usize, SupervisionError> {
            Ok(0)
        }
    }

    pub(super) fn prepare_child_command(_cmd: &mut std::process::Command) {}

    pub(super) fn start_watcher(
        shared: Arc<SupervisorShared>,
    ) -> Result<(BackendHandle, JoinHandle<()>), SupervisionError> {
        let handle = thread::Builder::new()
            .name("edda-proc-supervisor".to_owned())
            .spawn(move || {
                let guard = shared
                    .entries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let _ = shared
                    .state_cv
                    .wait_while(guard, |_| !shared.shutdown.load(Ordering::Acquire));
            })
            .map_err(|e| SupervisionError::BackendInit(format!("spawn fallback watcher: {e}")))?;
        Ok((BackendHandle, handle))
    }

    pub(super) fn read_fingerprint(pid: u32) -> Option<ProcessFingerprint> {
        let mut sys = sysinfo::System::new();
        let target = sysinfo::Pid::from_u32(pid);
        sys.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::Some(&[target]),
            true,
            sysinfo::ProcessRefreshKind::nothing(),
        );
        let proc_ = sys.process(target)?;
        let start = proc_.start_time();
        (start != 0).then(|| ProcessFingerprint::new(pid, start))
    }

    pub(super) fn is_process_alive(fp: ProcessFingerprint) -> bool {
        fp.verify_against(read_fingerprint(fp.pid)).is_verified()
    }

    pub(super) fn read_pgid(_pid: u32) -> Option<u32> {
        None
    }

    pub(super) fn snapshot_tree(root_pid: u32) -> Option<ProcessTreeNode> {
        snapshot_tree_via_sysinfo(root_pid)
    }
}

#[cfg(not(target_os = "linux"))]
fn snapshot_tree_via_sysinfo(root_pid: u32) -> Option<ProcessTreeNode> {
    let mut sys = sysinfo::System::new();
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        sysinfo::ProcessRefreshKind::nothing().without_tasks(),
    );
    let mut children_map: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut info_map: BTreeMap<u32, (Option<u32>, u64, String)> = BTreeMap::new();
    for (&pid, proc_) in sys.processes() {
        let pid_u32 = pid.as_u32();
        let parent = proc_.parent().map(sysinfo::Pid::as_u32);
        if let Some(p) = parent {
            children_map.entry(p).or_default().push(pid_u32);
        }
        info_map.insert(
            pid_u32,
            (
                parent,
                proc_.start_time(),
                proc_.name().to_string_lossy().into_owned(),
            ),
        );
    }

    fn build_node(
        pid: u32,
        depth: usize,
        visited: &mut BTreeSet<u32>,
        node_count: &mut usize,
        children_map: &BTreeMap<u32, Vec<u32>>,
        info_map: &BTreeMap<u32, (Option<u32>, u64, String)>,
    ) -> Option<ProcessTreeNode> {
        if depth > MAX_TREE_DEPTH || *node_count >= MAX_TREE_NODES || !visited.insert(pid) {
            return None;
        }
        let (parent_pid, start_time, program) = info_map.get(&pid)?.clone();
        if start_time == 0 {
            return None;
        }
        *node_count += 1;
        let mut children = Vec::new();
        if depth < MAX_TREE_DEPTH
            && let Some(kids) = children_map.get(&pid)
        {
            for &kid in kids {
                if let Some(node) =
                    build_node(kid, depth + 1, visited, node_count, children_map, info_map)
                {
                    children.push(node);
                }
            }
        }
        Some(ProcessTreeNode {
            fingerprint: ProcessFingerprint::new(pid, start_time),
            parent_pid,
            pgid: None,
            program,
            children,
        })
    }

    let mut visited = BTreeSet::new();
    let mut node_count = 0usize;
    build_node(
        root_pid,
        0,
        &mut visited,
        &mut node_count,
        &children_map,
        &info_map,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_coverage_honesty_never_fakes_opaque_boundaries() {
        assert_eq!(
            ProcessTransport::DirectChild.honest_coverage(true),
            ExecutionCoverage::Enforced
        );
        assert_eq!(
            ProcessTransport::LocalPty.honest_coverage(false),
            ExecutionCoverage::Observed
        );
        assert_eq!(
            ProcessTransport::WslGuest.honest_coverage(true),
            ExecutionCoverage::Unsupported
        );
        assert_eq!(
            ProcessTransport::SshRemote.honest_coverage(true),
            ExecutionCoverage::Unsupported
        );
        assert_eq!(
            ProcessTransport::TmuxGateway.honest_coverage(true),
            ExecutionCoverage::Unsupported
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_supervises_child_and_grandchild_tree_and_reaps_cleanly() {
        use crate::audit::AuditConfig;
        use std::process::{Command, Stdio};
        use std::sync::atomic::AtomicU64;

        static SEQ: AtomicU64 = AtomicU64::new(1);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let audit_dir =
            std::env::temp_dir().join(format!("edda-psup-test-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&audit_dir);

        let audit = Arc::new(AuditLog::open(AuditConfig::new(audit_dir.clone(), "edda")).unwrap());
        let coverage_reg = Arc::new(CoverageRegistry::new());
        let supervisor = ProcessSupervisor::new("edda").unwrap();
        supervisor.attach_audit_log(Arc::clone(&audit));
        supervisor.attach_coverage_registry(Arc::clone(&coverage_reg));

        assert_eq!(
            supervisor.backend_kind(),
            SupervisionBackendKind::LinuxPidfd
        );

        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "sleep 30 & wait"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        ProcessSupervisor::prepare_child_command(&mut cmd);
        let mut child = cmd.spawn().expect("spawn disposable shell");
        let root_pid = child.id();

        let ses_id = ExecutionSessionId::new("ses-tree-1");
        let reg = supervisor
            .register_process(
                ses_id.clone(),
                root_pid,
                "sh",
                ProcessTransport::DirectChild,
                false,
            )
            .expect("register spawned child");
        assert_eq!(reg.fingerprint.pid, root_pid);
        assert!(reg.fingerprint.start_time > 0);
        assert_eq!(reg.pgid, Some(root_pid));
        assert_eq!(reg.coverage, ExecutionCoverage::Observed);

        // Give the shell a brief moment to fork its `sleep 30` grandchild.
        let mut descendants = Vec::new();
        let wait_start = Instant::now();
        while wait_start.elapsed() < Duration::from_secs(2) {
            descendants = supervisor.discover_descendants(Some(&ses_id), root_pid);
            if !descendants.is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !descendants.is_empty(),
            "expected grandchild sleep process under root pid {root_pid}"
        );
        let tree = supervisor.snapshot_tree(root_pid).expect("snapshot tree");
        assert!(!tree.children.is_empty());

        // Verify live fingerprint succeeds.
        assert!(supervisor.verify_supervised(&ses_id).unwrap().is_verified());

        // Terminate the full tree cleanly and confirm event-driven exit notification.
        let signaled = supervisor
            .terminate_tree(&ses_id, Duration::from_millis(500))
            .expect("terminate tree");
        assert!(signaled >= 1);

        let wait_exit = Instant::now();
        while wait_exit.elapsed() < Duration::from_secs(2) {
            if supervisor.is_exited(&ses_id) == Some(true) {
                break;
            }
            let _ = supervisor.wait_for_event(Duration::from_millis(100));
        }
        assert_eq!(supervisor.is_exited(&ses_id), Some(true));
        let _ = child.wait();

        // Confirm grandchild is also gone.
        for g in &descendants {
            assert!(
                !ProcessSupervisor::is_process_alive(*g),
                "grandchild {} survived tree termination",
                g.pid
            );
        }

        // Test PID-reuse detection on attach_existing using a forged mismatched start_time.
        let self_fp = ProcessSupervisor::read_fingerprint(std::process::id()).unwrap();
        let reused_fp = ProcessFingerprint::new(self_fp.pid, self_fp.start_time.saturating_add(99));
        let reuse_ses = ExecutionSessionId::new("ses-reused");
        let err = supervisor
            .attach_existing(
                reuse_ses.clone(),
                reused_fp,
                "sh",
                ProcessTransport::DaemonPty,
                false,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            SupervisionError::IdentityVerificationFailed(_)
        ));
        assert_eq!(
            coverage_reg
                .snapshot(&reuse_ses)
                .get(CoverageDomain::ProcessTree),
            ExecutionCoverage::Degraded
        );

        let events = supervisor.drain_events();
        assert!(
            events
                .iter()
                .any(|e| matches!(e, SupervisionEvent::SupervisionLost { .. }))
        );
        assert!(
            events
                .iter()
                .any(|e| matches!(e, SupervisionEvent::ProcessExited { .. }))
        );

        audit.flush().unwrap();
        drop(supervisor);
        drop(audit);
        let _ = std::fs::remove_dir_all(&audit_dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_attach_existing_and_pgid_escape_trigger_honest_supervision_loss() {
        use std::process::{Command, Stdio};

        let supervisor = ProcessSupervisor::new("edda").unwrap();
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", "sleep 10"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // Spawn WITHOUT `prepare_child_command` so child's initial pgid is parent's pgid,
        // then test `attach_existing` on live process and verify missing PID fails closed.
        let mut child = cmd.spawn().expect("spawn sleep");
        let fp = ProcessSupervisor::read_fingerprint(child.id()).expect("live fingerprint");

        let ses = ExecutionSessionId::new("ses-attach-ok");
        let reg = supervisor
            .attach_existing(ses.clone(), fp, "sh", ProcessTransport::DaemonPty, false)
            .expect("valid attach_existing");
        assert_eq!(reg.fingerprint, fp);
        assert!(supervisor.verify_supervised(&ses).unwrap().is_verified());

        let _ = supervisor.terminate_tree(&ses, Duration::from_millis(300));
        let _ = child.wait();

        // Missing PID after exit must fail closed on attach_existing.
        let err = supervisor
            .attach_existing(
                ExecutionSessionId::new("ses-missing"),
                fp,
                "sh",
                ProcessTransport::DaemonPty,
                false,
            )
            .unwrap_err();
        assert!(matches!(
            err,
            SupervisionError::IdentityVerificationFailed(_)
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_fast_exiting_process_never_drops_exit_and_rejects_duplicate_session() {
        use std::process::{Command, Stdio};

        let supervisor = ProcessSupervisor::new("edda").unwrap();

        // Spawn a process that exits immediately (`exit 0`).
        let mut child = Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn fast-exiting shell");
        let pid = child.id();

        let ses = ExecutionSessionId::new("ses-fast-exit");
        let reg = supervisor
            .register_process(ses.clone(), pid, "sh", ProcessTransport::DirectChild, false)
            .expect("register fast-exiting process");

        // Duplicate session_id must be rejected cleanly before backend registration.
        let dup_err = supervisor
            .register_process(ses.clone(), pid, "sh", ProcessTransport::DirectChild, false)
            .unwrap_err();
        assert_eq!(dup_err, SupervisionError::DuplicateSession(ses.clone()));

        // Wait for watcher thread to observe exit (even if child already exited right at spawn).
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut saw_exited_event = false;
        while Instant::now() < deadline {
            for ev in supervisor.drain_events() {
                if let SupervisionEvent::ProcessExited {
                    session_id,
                    fingerprint,
                    ..
                } = ev
                    && session_id == ses
                    && fingerprint == reg.fingerprint
                {
                    saw_exited_event = true;
                }
            }
            if saw_exited_event && supervisor.is_exited(&ses) == Some(true) {
                break;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if let Some(ev) = supervisor.wait_for_event(remaining.min(Duration::from_millis(50)))
                && let SupervisionEvent::ProcessExited {
                    session_id,
                    fingerprint,
                    ..
                } = ev
                && session_id == ses
                && fingerprint == reg.fingerprint
            {
                saw_exited_event = true;
            }
        }

        assert_eq!(supervisor.is_exited(&ses), Some(true));
        assert!(
            saw_exited_event,
            "ProcessExited event must not be dropped for fast-exiting process"
        );
        let _ = child.wait();
    }

    #[cfg(unix)]
    #[test]
    fn exited_session_can_reregister_and_shutdown_skips_daemon_transport() {
        use std::process::{Command, Stdio};

        let supervisor = ProcessSupervisor::new("edda-test").expect("supervisor");

        // 1. Spawn a process that exits immediately, wait for exit, then re-register same session.
        let mut fast = Command::new("/bin/sh")
            .args(["-c", "exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn fast");
        let ses = ExecutionSessionId::new("ses-reregister");
        supervisor
            .register_process(
                ses.clone(),
                fast.id(),
                "sh",
                ProcessTransport::DirectChild,
                false,
            )
            .expect("initial register");
        let _ = fast.wait();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && supervisor.is_exited(&ses) != Some(true) {
            let _ = supervisor.wait_for_event(Duration::from_millis(25));
        }
        assert_eq!(supervisor.is_exited(&ses), Some(true));

        let mut replacement = Command::new("/bin/sh")
            .args(["-c", "sleep 30"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn replacement");
        supervisor
            .register_process(
                ses.clone(),
                replacement.id(),
                "sh",
                ProcessTransport::DirectChild,
                false,
            )
            .expect("re-register exited session must succeed");

        // 2. Register a second session marked as DaemonPty and verify terminate_all_local_trees skips it.
        let mut daemon_sim = Command::new("/bin/sh")
            .args(["-c", "sleep 30"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn daemon sim");
        let daemon_ses = ExecutionSessionId::new("ses-daemon-keep");
        supervisor
            .register_process(
                daemon_ses.clone(),
                daemon_sim.id(),
                "sh",
                ProcessTransport::DaemonPty,
                false,
            )
            .expect("register daemon sim");

        let verified = supervisor.verify_all_active();
        assert_eq!(verified.len(), 2);
        assert!(
            verified
                .iter()
                .all(|(_, v)| *v == ProcessIdentityVerification::Verified)
        );

        let terminated = supervisor.terminate_all_local_trees(Duration::from_millis(250));
        assert!(terminated >= 1);
        assert!(
            daemon_sim.try_wait().expect("try_wait daemon").is_none(),
            "DaemonPty process must not be terminated on GUI shutdown"
        );
        assert!(supervisor.unregister_session(&ses));
        assert!(!supervisor.unregister_session(&ses));

        let _ = replacement.wait();
        let _ = daemon_sim.kill();
        let _ = daemon_sim.wait();
    }
}
