//! Persistent PTY daemon server (`edda daemon`) — owns live OS PTYs across Edda restarts.

use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(test)]
use portable_pty::native_pty_system;
use portable_pty::{Child, MasterPty, PtySize};

use edda_exec_runtime::audit::{AuditConfig, AuditLog};
use edda_exec_runtime::process_supervision::{
    ProcessRegistration, ProcessSupervisor, ProcessTransport,
};
use edda_exec_runtime::sandbox::{
    ExecutionSandbox, LaunchTarget, SandboxAppliedReport, SandboxLevel, SandboxPolicy,
};
use edda_security_core::execution::{
    CoverageDomain, CoverageRegistry, ExecutionCoverage, ExecutionSessionId,
    SessionCoverageSnapshot,
};
use edda_security_core::protection::{ProtectionOrigin, ProtectionOverride};

use crate::writer::PtyWriter;

use super::protocol::{
    ClientReq, DaemonInfo, DaemonPaneInfo, DaemonResp, Frame, PROTOCOL_VERSION, TAG_DATA, TAG_JSON,
    read_frame,
};

mod connection;
mod listener;
mod outbox;
mod spawn;

use connection::handle_client;
#[cfg(test)]
use listener::create_wake_pipe;
pub use listener::run_daemon_server;
use outbox::{Delivery, Outbox, Outgoing};
/// Raw VT bytes kept per PTY so re-attaching Edda windows recover screen + scrollback + modes.
const REPLAY_CAP_BYTES: usize = 256 * 1024;
/// Auto-exit daemon after this long with zero live panes and zero connected clients.
const IDLE_SHUTDOWN_SECS: u64 = 60;
pub(super) struct PtyDimensions {
    pub(super) cols: u16,
    pub(super) rows: u16,
    pub(super) width_px: u16,
    pub(super) height_px: u16,
}

pub(super) struct PtyCommand<'a> {
    pub(super) direct_command: bool,
    pub(super) program: &'a str,
    pub(super) args: &'a [String],
    pub(super) env: &'a [(String, String)],
}

pub(super) struct PtySandboxOptions {
    pub(super) session_id: Option<ExecutionSessionId>,
    pub(super) sandbox_policy: Option<SandboxPolicy>,
    pub(super) launch_target: Option<LaunchTarget>,
    pub(super) client_coverage: Option<SessionCoverageSnapshot>,
}

fn trim_allocator() {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::malloc_trim(0);
    }
}

struct Subscriber {
    sub_id: u64,
    stream: Arc<Mutex<Outbox>>,
}

#[derive(Default)]
struct ReplayBuffer {
    bytes: VecDeque<u8>,
    end: u64,
}

struct DaemonPty {
    profile: Option<String>,
    id: u64,
    session_id: Option<ExecutionSessionId>,
    shell_pid: Option<u32>,
    direct_command: bool,
    alive: Arc<AtomicBool>,
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    writer: PtyWriter,
    child: Mutex<Box<dyn Child + Send + Sync>>,
    replay: Arc<Mutex<ReplayBuffer>>,
    subscribers: Arc<Mutex<Vec<Subscriber>>>,
    detached_since: Arc<Mutex<Option<Instant>>>,
    protection: Mutex<(ProtectionOverride, ProtectionOrigin, bool)>,
    coverage: Mutex<SessionCoverageSnapshot>,
    sandbox_applied: Option<SandboxAppliedReport>,
    process_registration: Option<ProcessRegistration>,
}

impl DaemonPty {
    fn kill(&self) {
        self.alive.store(false, Ordering::Release);
        if let Ok(mut child) = self.child.lock()
            && matches!(child.try_wait(), Ok(None))
            && child.kill().is_ok()
        {
            let _ = child.wait();
        }
        let drained: Vec<Subscriber> = self
            .subscribers
            .lock()
            .map(|mut subs| std::mem::take(&mut *subs))
            .unwrap_or_default();
        for sub in drained {
            if let Ok(mut s) = sub.stream.lock() {
                let _ = s.send(Outgoing::Response(Box::new(DaemonResp::Exited {
                    id: self.id,
                })));
            }
        }
    }

    /// Atomically snapshots the replay buffer and registers `sub_id` while holding `replay.lock()`
    /// so zero live bytes can slip into a gap between the replay snapshot and live fan-out.
    fn snapshot_and_attach(&self, sub_id: u64, stream: Arc<Mutex<Outbox>>) -> (Vec<u8>, u64, bool) {
        let ring = self
            .replay
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (a, b) = ring.bytes.as_slices();
        let mut buf = Vec::with_capacity(a.len() + b.len());
        buf.extend_from_slice(a);
        buf.extend_from_slice(b);
        let mut subs = self
            .subscribers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let alive = self.alive.load(Ordering::Acquire);
        if alive {
            subs.push(Subscriber { sub_id, stream });
            if let Ok(mut d) = self.detached_since.lock() {
                *d = None;
            }
        }
        (buf, ring.end, alive)
    }

    fn detach_subscriber(&self, sub_id: u64) {
        let now_empty = self
            .subscribers
            .lock()
            .map(|mut subs| {
                subs.retain(|s| s.sub_id != sub_id);
                subs.is_empty()
            })
            .unwrap_or(false);
        if now_empty && let Ok(mut d) = self.detached_since.lock() {
            d.get_or_insert_with(Instant::now);
        }
    }

    fn attached_count(&self) -> usize {
        self.subscribers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }

    fn detached_elapsed(&self) -> Option<Duration> {
        self.detached_since
            .lock()
            .ok()
            .and_then(|d| d.map(|t| t.elapsed()))
    }
}

#[derive(Clone, Copy)]
struct PendingConfirmClaim {
    window_id: u64,
    pane_id: u64,
    claimed_at: Instant,
}

fn default_daemon_pty_coverage() -> SessionCoverageSnapshot {
    let mut snap = SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Unavailable);
    let _ = snap.update(
        CoverageDomain::ProcessTree,
        ExecutionCoverage::Observed,
        "Daemon PTY host tracking",
    );
    snap
}

struct DaemonSecurityRuntime {
    sandbox: ExecutionSandbox,
    process_supervisor: Option<ProcessSupervisor>,
    coverage_registry: Arc<CoverageRegistry>,
    audit_log: Option<Arc<AuditLog>>,
    #[cfg(test)]
    temp_audit_dir: Option<PathBuf>,
}

impl DaemonSecurityRuntime {
    fn open(audit_dir: Option<PathBuf>, #[cfg(test)] temp_audit_dir: Option<PathBuf>) -> Self {
        let coverage_registry = Arc::new(CoverageRegistry::new());
        let mut sandbox = ExecutionSandbox::new("edda-daemon")
            .with_coverage_registry(Arc::clone(&coverage_registry));

        let process_supervisor = ProcessSupervisor::new("edda-daemon").ok();
        if let Some(ref sup) = process_supervisor {
            sup.attach_coverage_registry(Arc::clone(&coverage_registry));
        }

        let audit_log = audit_dir.and_then(|dir| {
            let mut cfg = AuditConfig::new(dir, "edda-daemon");
            cfg.channel_capacity = 256;
            AuditLog::open(cfg).ok().map(Arc::new)
        });
        if let Some(ref log) = audit_log {
            sandbox = sandbox.with_audit_log(Arc::clone(log));
            if let Some(ref sup) = process_supervisor {
                sup.attach_audit_log(Arc::clone(log));
            }
        }

        Self {
            sandbox,
            process_supervisor,
            coverage_registry,
            audit_log,
            #[cfg(test)]
            temp_audit_dir,
        }
    }

    #[cfg(test)]
    fn ephemeral_for_test() -> Self {
        static TEST_SEQ: AtomicU64 = AtomicU64::new(1);
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "edda-daemon-audit-test-{}-{seq}",
            std::process::id()
        ));
        Self::open(Some(dir.clone()), Some(dir))
    }

    fn terminate_pane(&self, pty: &DaemonPty) {
        if let (Some(sup), Some(sid)) = (&self.process_supervisor, &pty.session_id) {
            let _ = sup.terminate_tree(sid, Duration::from_millis(150));
        }
        pty.kill();
    }

    fn terminate_panes(&self, panes: &[Arc<DaemonPty>]) {
        if panes.is_empty() {
            return;
        }
        if let Some(sup) = &self.process_supervisor {
            sup.terminate_trees(
                panes.iter().filter_map(|pty| pty.session_id.as_ref()),
                Duration::from_millis(150),
            );
        }
        for pane in panes {
            pane.kill();
        }
    }

    fn shutdown(&self) {
        if let Some(ref sup) = self.process_supervisor {
            sup.shutdown();
        }
        if let Some(ref log) = self.audit_log {
            let _ = log.flush();
        }
    }
}

#[cfg(test)]
impl Drop for DaemonSecurityRuntime {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(ref dir) = self.temp_audit_dir {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

struct ServerState {
    panes: Mutex<HashMap<u64, Arc<DaemonPty>>>,
    pending_confirm_prompts: Mutex<HashMap<String, PendingConfirmClaim>>,
    next_pane_id: AtomicU64,
    next_sub_id: AtomicU64,
    active_conns: AtomicUsize,
    shutdown: AtomicBool,
    retire_when_idle: AtomicBool,
    wake_write: OwnedFd,
    spawn_gate: RwLock<()>,
    shutdown_done: (Mutex<Option<Result<(), String>>>, Condvar),
    shutdown_replies_pending: (Mutex<usize>, Condvar),
    security: DaemonSecurityRuntime,
}

struct ShutdownReplyGuard<'a>(&'a ServerState);

impl Drop for ShutdownReplyGuard<'_> {
    fn drop(&mut self) {
        let (lock, cvar) = &self.0.shutdown_replies_pending;
        if let Ok(mut pending) = lock.lock() {
            *pending = pending.saturating_sub(1);
        }
        cvar.notify_all();
    }
}

struct ActiveConnGuard(Arc<ServerState>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.active_conns.fetch_sub(1, Ordering::AcqRel);
    }
}

impl ServerState {
    fn new(wake_write: OwnedFd, security: DaemonSecurityRuntime) -> Self {
        Self {
            panes: Mutex::new(HashMap::new()),
            pending_confirm_prompts: Mutex::new(HashMap::new()),
            // Session files outlive daemon processes. Give each daemon its own
            // ID range while keeping IDs representable as exact JSON numbers.
            next_pane_id: AtomicU64::new({
                use std::hash::{BuildHasher, RandomState};
                (RandomState::new().hash_one(std::process::id()) & ((1 << 51) - 1)) | (1 << 51)
            }),
            next_sub_id: AtomicU64::new(1),
            active_conns: AtomicUsize::new(0),
            shutdown: AtomicBool::new(false),
            retire_when_idle: AtomicBool::new(false),
            wake_write,
            spawn_gate: RwLock::new(()),
            shutdown_done: (Mutex::new(None), Condvar::new()),
            shutdown_replies_pending: (Mutex::new(0), Condvar::new()),
            security,
        }
    }

    fn wake(&self) {
        let byte = [1u8; 1];
        loop {
            let n = unsafe {
                libc::write(
                    self.wake_write.as_raw_fd(),
                    byte.as_ptr().cast::<libc::c_void>(),
                    1,
                )
            };
            if n >= 0 {
                break;
            }
            if std::io::Error::last_os_error().kind() == ErrorKind::Interrupted {
                continue;
            }
            break;
        }
    }

    fn signal_shutdown_done(&self, result: Result<(), String>) {
        let (lock, cvar) = &self.shutdown_done;
        *lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(result);
        cvar.notify_all();
    }

    fn wait_shutdown_done(&self, timeout: Duration) -> Result<(), String> {
        let (lock, cvar) = &self.shutdown_done;
        let guard = lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (done, _) = cvar
            .wait_timeout_while(guard, timeout, |done| done.is_none())
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        done.clone()
            .unwrap_or_else(|| Err("daemon shutdown timed out".to_owned()))
    }

    fn enter_spawn(&self) -> Result<std::sync::RwLockReadGuard<'_, ()>, String> {
        let guard = self
            .spawn_gate
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if self.shutdown.load(Ordering::Acquire) {
            return Err("daemon is shutting down".to_owned());
        }
        Ok(guard)
    }

    fn begin_shutdown_reply(&self) -> ShutdownReplyGuard<'_> {
        let (lock, _) = &self.shutdown_replies_pending;
        if let Ok(mut pending) = lock.lock() {
            *pending += 1;
        }
        ShutdownReplyGuard(self)
    }

    fn wait_shutdown_replies(&self, timeout: Duration) {
        let (lock, cvar) = &self.shutdown_replies_pending;
        if let Ok(guard) = lock.lock() {
            let _ = cvar.wait_timeout_while(guard, timeout, |n| *n > 0);
        }
    }

    // An inventory snapshot is never permission to stop. Serialize the final
    // empty check with Spawn, including children still being registered.
    fn retire_if_empty(&self, allowed_connections: usize) -> bool {
        let Ok(_gate) = self.spawn_gate.try_write() else {
            return false;
        };
        if self.active_conns.load(Ordering::Acquire) > allowed_connections
            || !self.panes.lock().is_ok_and(|panes| panes.is_empty())
        {
            return false;
        }
        self.shutdown.store(true, Ordering::Release);
        self.wake();
        true
    }

    fn has_live_panes(&self) -> bool {
        self.panes
            .lock()
            .is_ok_and(|map| map.values().any(|p| p.alive.load(Ordering::Acquire)))
    }

    fn prune_dead_and_expired_panes(&self, detached_ttl: Option<Duration>) {
        let mut to_kill = Vec::new();
        let mut reaped = false;
        if let Ok(mut map) = self.panes.lock() {
            let before = map.len();
            map.retain(|_, p| {
                let alive = p.alive.load(Ordering::Acquire);
                let has_clients = p.attached_count() > 0;
                // Child exit and PTY EOF are independent. Reap even if a descendant
                // still holds the slave, and keep draining output until EOF.
                let running = p
                    .child
                    .lock()
                    .is_ok_and(|mut child| matches!(child.try_wait(), Ok(None)));
                if !alive && !has_clients {
                    return running;
                }
                if alive
                    && !has_clients
                    && let Some(ttl) = detached_ttl
                    && p.detached_elapsed().is_some_and(|e| e >= ttl)
                {
                    to_kill.push(Arc::clone(p));
                    return false;
                }
                true
            });
            reaped = map.len() < before;
        }
        self.security.terminate_panes(&to_kill);
        drop(to_kill);
        if reaped {
            trim_allocator();
        }
    }

    fn release_confirm_prompts_for_pane(&self, pane_id: u64) {
        if let Ok(mut map) = self.pending_confirm_prompts.lock() {
            map.retain(|_, claim| claim.pane_id != pane_id);
        }
    }

    fn kill_all_panes(&self) {
        if let Ok(mut map) = self.pending_confirm_prompts.lock() {
            map.clear();
        }
        let all = {
            let mut panes = self
                .panes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *panes)
        };
        self.security
            .terminate_panes(&all.into_values().collect::<Vec<_>>());
    }
}

#[cfg(test)]
pub(super) struct TestServerHarness {
    state: Arc<ServerState>,
    _wake_read: OwnedFd,
}

#[cfg(test)]
impl TestServerHarness {
    pub(super) fn new() -> Self {
        let (wake_read, wake_write) = create_wake_pipe().expect("wake pipe");
        Self {
            state: Arc::new(ServerState::new(
                wake_write,
                DaemonSecurityRuntime::ephemeral_for_test(),
            )),
            _wake_read: wake_read,
        }
    }

    pub(super) fn insert_custom_pane(&self, child: Box<dyn Child + Send + Sync>) -> u64 {
        let pair = native_pty_system()
            .openpty(PtySize {
                rows: 24,
                cols: 80,
                pixel_width: 0,
                pixel_height: 0,
            })
            .expect("openpty");
        let sink = pair.master.take_writer().expect("take_writer");
        let master = Arc::new(Mutex::new(pair.master));
        let writer = PtyWriter::for_master(sink, None, &master).expect("PtyWriter");
        drop(pair.slave);

        let id = self.state.next_pane_id.fetch_add(1, Ordering::Relaxed);
        let pty = Arc::new(DaemonPty {
            id,
            session_id: None,
            profile: None,
            shell_pid: child.process_id(),
            direct_command: true,
            alive: Arc::new(AtomicBool::new(true)),
            master,
            writer,
            child: Mutex::new(child),
            replay: Arc::new(Mutex::new(ReplayBuffer::default())),
            subscribers: Arc::new(Mutex::new(Vec::new())),
            detached_since: Arc::new(Mutex::new(None)),
            protection: Mutex::new((ProtectionOverride::Inherit, ProtectionOrigin::None, false)),
            coverage: Mutex::new(default_daemon_pty_coverage()),
            sandbox_applied: None,
            process_registration: None,
        });
        self.state.panes.lock().unwrap().insert(id, pty);
        id
    }

    pub(super) fn serve_one(&self, stream: UnixStream) {
        handle_client(self.state.as_ref(), stream);
    }
}

#[cfg(test)]
mod tests;
