//! Active unified `tieline/1` IPC server, `EventBus` pub-sub, streaming wait loop, and client.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak, mpsc};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::protocol::{
    ControlConfirmResolution, ControlErrorCode, ControlExecutionMetadata, ControlRequest,
    ControlResponse, PendingConfirmSnapshot, PendingControlRequest,
    build_control_metadata_from_request, control_request_to_tieline_with_metadata,
    control_to_tieline_response, tieline_to_control_envelope,
};
use super::{CLIENT_TIMEOUT, MAX_REQUEST_BYTES, WAIT_PROGRESS_INTERVAL, runtime_dir};

const GRANT_OWNER_CACHE_TTL: Duration = Duration::from_secs(2);
const GRANT_OWNER_CACHE_CAP: usize = 256;
const PANE_WINDOW_CACHE_CAP: usize = 1024;
const PENDING_CONFIRM_CAP: usize = 256;
const PENDING_CONFIRM_RESOLVED_RETENTION: Duration = Duration::from_secs(300);
const MAX_EINTR_RETRIES: usize = 16;

mod client;
mod events;
mod peer;
mod queries;
mod routing;
mod wait;
pub(super) use client::*;
use events::{EventWindows, visible_event};
use peer::{grant_owner, resolve_control_peer};
use wait::{PendingConfirmRegistry, execute_wait_loop};
#[cfg(all(test, unix))]
mod routing_tests;
#[cfg(all(test, unix))]
mod tests;
struct SharedControlServer {
    capabilities: tieline::Capabilities,
    access: EventWindows,
    retries: Arc<tieline::IdempotencyCache>,
    server: Mutex<Option<tieline::Server>>,
    socket_path: PathBuf,
    #[cfg(unix)]
    symlink_dir: PathBuf,
    #[cfg(unix)]
    tieline_dir: PathBuf,
    event_bus: tieline::EventBus,
    wait_signal: (Mutex<u64>, Condvar),
    output_signal: (Mutex<u64>, Condvar),
    windows: Mutex<Vec<(u64, async_channel::Sender<PendingControlRequest>)>>,
    next_window_id: AtomicU64,
    pane_window_cache: Mutex<HashMap<u64, u64>>,
    pending_confirms: Mutex<PendingConfirmRegistry>,
}

impl SharedControlServer {
    fn register_window(
        &self,
        tx: async_channel::Sender<PendingControlRequest>,
        requested: Option<u64>,
    ) -> Result<u64, String> {
        let mut windows = self
            .windows
            .lock()
            .map_err(|_| "window registry unavailable")?;
        let id = requested.unwrap_or_else(|| self.next_window_id.load(Ordering::Relaxed));
        if id == 0 || id == u64::MAX || windows.iter().any(|(wid, _)| *wid == id) {
            return Err(format!("invalid or duplicate window ID {id}"));
        }
        self.next_window_id.fetch_max(id + 1, Ordering::Relaxed);
        windows.push((id, tx));
        Ok(id)
    }

    fn unregister_window(&self, window_id: u64) {
        if let Ok(mut access) = self.access.lock() {
            access.remove(&window_id);
        }
        let empty = if let Ok(mut guard) = self.windows.lock() {
            guard.retain(|(id, _)| *id != window_id);
            guard.is_empty()
        } else {
            false
        };
        if let Ok(mut cache) = self.pane_window_cache.lock() {
            cache.retain(|_, wid| *wid != window_id);
        }
        if empty && let Ok(mut reg) = self.pending_confirms.lock() {
            reg.cancel_all_pending("edda window closed", Instant::now());
        }
        self.notify_state_changed();
    }

    fn notify_state_changed(&self) {
        Self::signal(&self.wait_signal);
        Self::signal(&self.output_signal);
    }

    fn signal((lock, cvar): &(Mutex<u64>, Condvar)) {
        if let Ok(mut seq) = lock.lock() {
            *seq = seq.wrapping_add(1);
            cvar.notify_all();
        }
    }

    fn window_senders(&self) -> Vec<(u64, async_channel::Sender<PendingControlRequest>)> {
        self.windows.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn cached_window_for_pane(&self, pane_id: u64) -> Option<u64> {
        self.pane_window_cache
            .lock()
            .ok()
            .and_then(|c| c.get(&pane_id).copied())
    }

    fn cache_pane_window(&self, pane_id: u64, window_id: u64) {
        if let Ok(mut cache) = self.pane_window_cache.lock() {
            if cache.len() >= PANE_WINDOW_CACHE_CAP && !cache.contains_key(&pane_id) {
                cache.clear();
            }
            cache.insert(pane_id, window_id);
        }
    }

    fn pending_confirmation_status(&self, pending_id: &str) -> Option<PendingConfirmSnapshot> {
        self.pending_confirms
            .lock()
            .ok()
            .and_then(|mut reg| reg.snapshot(pending_id, Instant::now()))
    }

    fn dispatch_with_streaming(
        &self,
        request: ControlRequest,
        peer_pid: Option<u32>,
        peer_identity: Option<edda_security_core::identity::ExecutionIdentity>,
        origin: edda_security_core::execution::ExecutionOrigin,
        metadata: ControlExecutionMetadata,
        events: &tieline::EventSender,
    ) -> ControlResponse {
        if let ControlRequest::Wait {
            pane_id,
            until,
            after_turn,
            timeout_secs,
        } = request
        {
            return execute_wait_loop(
                pane_id,
                &until,
                after_turn,
                timeout_secs.clamp(1, 300),
                (peer_pid, peer_identity, origin, metadata),
                self,
                events,
            );
        }
        self.dispatch_single(request, peer_pid, peer_identity, origin, metadata)
    }
}

impl Drop for SharedControlServer {
    fn drop(&mut self) {
        self.notify_state_changed();
        // A failed bind never owned the alias and must not try to repair it.
        let Some(server) = self
            .server
            .get_mut()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        else {
            return;
        };
        drop(server);
        #[cfg(unix)]
        restore_latest_symlink(&self.symlink_dir, &self.tieline_dir, &self.socket_path);
    }
}

pub struct ControlServer {
    statuses: tieline::ChangePublisher<
        u64,
        (
            &'static str,
            Option<edda_plugin_host::adapters::bridge::AgentTurnState>,
            u64,
        ),
    >,
    shared: Arc<SharedControlServer>,
    window_id: u64,
}

impl ControlServer {
    #[cfg(test)]
    fn attach(
        shared: Arc<SharedControlServer>,
        tx: async_channel::Sender<PendingControlRequest>,
    ) -> Self {
        Self::attach_window(shared, tx, None).unwrap()
    }

    fn attach_window(
        shared: Arc<SharedControlServer>,
        tx: async_channel::Sender<PendingControlRequest>,
        requested: Option<u64>,
    ) -> Result<Self, String> {
        // One independent observation stream per window. Match the routing
        // working set, not the much smaller event history.
        let statuses = shared.event_bus.changes(PANE_WINDOW_CACHE_CAP);
        let window_id = shared.register_window(tx, requested)?;
        Ok(Self {
            shared,
            window_id,
            statuses,
        })
    }

    /// Starts or attaches to the process-wide `tieline/1` server at `$XDG_RUNTIME_DIR/tieline/edda-<pid>.sock`
    /// with an atomic `$XDG_RUNTIME_DIR/edda.sock` symlink and `EventBus` pub-sub.
    pub fn start(tx: async_channel::Sender<PendingControlRequest>) -> Result<Self, String> {
        Self::start_inner(tx, None)
    }

    /// Keep events, retries and routing aligned with the UI even if control
    /// was enabled after the window opened, or disabled and enabled again.
    pub fn start_for_window(
        tx: async_channel::Sender<PendingControlRequest>,
        window_id: u64,
    ) -> Result<Self, String> {
        Self::start_inner(tx, Some(window_id))
    }

    fn start_inner(
        tx: async_channel::Sender<PendingControlRequest>,
        requested: Option<u64>,
    ) -> Result<Self, String> {
        static ROUTER: OnceLock<Mutex<Option<Weak<SharedControlServer>>>> = OnceLock::new();
        let slot_lock = ROUTER.get_or_init(|| Mutex::new(None));
        let mut slot = slot_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(shared) = slot.as_ref().and_then(Weak::upgrade) {
            return Self::attach_window(shared, tx, requested);
        }

        let dir = runtime_dir();
        ensure_secure_runtime_dir(&dir)?;
        let shared = Self::bind_shared(&dir, &tieline::tieline_runtime_dir())?;
        *slot = Some(Arc::downgrade(&shared));
        Self::attach_window(shared, tx, requested)
    }

    #[cfg(test)]
    pub(super) fn start_in_dir(
        symlink_dir: &Path,
        tieline_dir: &Path,
        tx: async_channel::Sender<PendingControlRequest>,
    ) -> Result<Self, String> {
        let shared = Self::bind_shared(symlink_dir, tieline_dir)?;
        Self::attach_window(shared, tx, None)
    }

    fn bind_shared(
        symlink_dir: &Path,
        tieline_dir: &Path,
    ) -> Result<Arc<SharedControlServer>, String> {
        #[cfg(windows)]
        let socket_path = tieline::tieline_pipe_path("edda", std::process::id());
        #[cfg(not(windows))]
        let socket_path = instance_socket(tieline_dir, std::process::id())?;

        let access = EventWindows::default();
        let filter = access.clone();
        let event_bus = tieline::EventBus::with_history(256)
            .with_delivery_queue(64)
            .with_event_filter(move |peer, _, event| visible_event(&filter, peer.pid, event));

        let mut cfg =
            tieline::ServerConfig::new(socket_path.clone()).with_event_bus(event_bus.clone());
        #[cfg(unix)]
        {
            cfg = cfg.with_latest_symlink(symlink_dir.join("edda.sock"));
        }
        #[cfg(windows)]
        let _ = (symlink_dir, tieline_dir);
        cfg.max_line_bytes = MAX_REQUEST_BYTES;

        let mut capabilities = cfg.capabilities();
        capabilities.idempotency = super::protocol::KEYED.map(String::from).into();
        capabilities.projection = super::protocol::PROJECTABLE.map(String::from).into();
        let shared = Arc::new(SharedControlServer {
            capabilities,
            server: Mutex::new(None),
            access,
            retries: Arc::new(tieline::IdempotencyCache::new(
                256,
                Duration::from_secs(300),
            )),
            socket_path: socket_path.clone(),
            #[cfg(unix)]
            symlink_dir: symlink_dir.to_path_buf(),
            #[cfg(unix)]
            tieline_dir: tieline_dir.to_path_buf(),
            event_bus,
            wait_signal: Default::default(),
            output_signal: Default::default(),
            windows: Mutex::new(Vec::new()),
            next_window_id: AtomicU64::new(1),
            pane_window_cache: Mutex::new(HashMap::new()),
            pending_confirms: Mutex::new(PendingConfirmRegistry::default()),
        });

        let shared_weak = Arc::downgrade(&shared);
        let server = tieline::Server::bind_streaming(cfg, move |req, peer, events| {
            let req_id = req.id;
            let Some(srv) = shared_weak.upgrade() else {
                return tieline::Response::err(
                    tieline::ErrorCode::InvalidRequest,
                    "edda window closed",
                )
                .with_id(req_id);
            };
            srv.handle_wire(req, peer.pid, events).with_id(req_id)
        })
        .map_err(|e| format!("failed to bind tieline control server: {e}"))?;

        *shared
            .server
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(server);
        Ok(shared)
    }

    /// Returns the bound `tieline/1` socket path.
    pub fn socket_path(&self) -> &Path {
        &self.shared.socket_path
    }

    /// Wakes any blocked `wait` clients immediately when pane state or output changes.
    pub fn notify_state_changed(&self) {
        self.shared.notify_state_changed();
    }

    pub fn notify_output_changed(&self) {
        SharedControlServer::signal(&self.shared.output_signal);
    }

    pub fn retry_cache(&self) -> (u64, Arc<tieline::IdempotencyCache>) {
        (self.window_id, self.shared.retries.clone())
    }

    /// Returns the number of currently active `EventBus` subscriptions.
    pub fn subscriber_count(&self) -> usize {
        self.shared.event_bus.subscriber_count()
    }

    /// Registers a deferred confirmation entry for `ControlRequest::Wait { until: "confirmed:<id>" }`.
    pub fn register_pending_confirmation(&self, summary: impl AsRef<str>, ttl: Duration) -> String {
        let now = Instant::now();
        let pending_id = self
            .shared
            .pending_confirms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .register(summary.as_ref(), ttl, now);
        self.shared.notify_state_changed();
        pending_id
    }

    /// Resolves a registered pending confirmation entry and wakes any blocked `wait` callers.
    pub fn resolve_pending_confirmation(
        &self,
        pending_id: &str,
        resolution: ControlConfirmResolution,
        detail: Option<String>,
    ) -> bool {
        let ok = self
            .shared
            .pending_confirms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .resolve(pending_id, resolution, detail, Instant::now());
        if ok {
            self.shared.notify_state_changed();
        }
        ok
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.shared.unregister_window(self.window_id);
    }
}

#[cfg(not(windows))]
fn instance_socket(dir: &Path, pid: u32) -> Result<PathBuf, String> {
    // Decimal padding preserves both the tool name and the PID in Tieline discovery.
    // Even dangling symlinks and stale sockets belong to their original creator.
    let mut name = format!("edda-{pid}.sock");
    loop {
        let path = dir.join(&name);
        match path.symlink_metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(path),
            Err(e) => return Err(format!("stat control socket {}: {e}", path.display())),
            Ok(_) => name.insert("edda-".len(), '0'),
        }
    }
}

#[cfg(unix)]
fn sole_live_socket(dir: &Path, exclude: Option<&Path>) -> Result<Option<PathBuf>, String> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let mut live = None;
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        if Some(path.as_path()) == exclude {
            continue;
        }
        let Some(pid) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|s| s.strip_prefix("edda-")?.strip_suffix(".sock"))
        else {
            continue;
        };
        // Accept the older PID_sequence filenames while older windows are open.
        if !pid
            .splitn(2, '_')
            .all(|part| !part.is_empty() && part.bytes().all(|c| c.is_ascii_digit()))
        {
            continue;
        }
        let meta = match path.symlink_metadata() {
            Ok(meta) => meta,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("cannot inspect {}: {e}", path.display())),
        };
        if !meta.file_type().is_socket() || meta.uid() != unsafe { libc::geteuid() } {
            continue;
        }
        match connect_session_retry_eintr(&path, Duration::from_millis(100)) {
            Ok(_) if live.is_some() => {
                return Err("multiple Edda instances available, select one with --socket".into());
            }
            Ok(_) => live = Some(path),
            Err(tieline::TransportError::Io(e))
                if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound) => {}
            Err(e) => return Err(format!("cannot identify a unique Edda instance: {e}")),
        }
    }
    Ok(live)
}

#[cfg(unix)]
fn restore_latest_symlink(symlink_dir: &Path, tieline_dir: &Path, dropped_socket: &Path) {
    let latest = symlink_dir.join("edda.sock");
    if latest
        .symlink_metadata()
        .is_err_and(|e| e.kind() == ErrorKind::NotFound)
        && let Ok(Some(live)) = sole_live_socket(tieline_dir, Some(dropped_socket))
    {
        // Exclusive creation also preserves a file published after the check.
        let _ = std::os::unix::fs::symlink(live, latest);
    }
}

fn ensure_secure_runtime_dir(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

        match std::fs::symlink_metadata(dir) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(dir)
                    .map_err(|e| format!("create control runtime dir {}: {e}", dir.display()))?;
            }
            Err(e) => {
                return Err(format!("stat control runtime dir {}: {e}", dir.display()));
            }
            Ok(_) => {}
        }

        let meta = std::fs::symlink_metadata(dir)
            .map_err(|e| format!("stat control runtime dir {}: {e}", dir.display()))?;
        if !meta.is_dir() {
            return Err(format!(
                "control runtime path {} is not a directory",
                dir.display()
            ));
        }
        let uid = unsafe { libc::geteuid() };
        if meta.uid() != uid {
            return Err(format!(
                "control runtime dir {} owned by uid {} (expected {uid})",
                dir.display(),
                meta.uid()
            ));
        }
        if (meta.permissions().mode() & 0o777) != 0o700 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod 0700 {}: {e}", dir.display()))?;
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("create control runtime dir {}: {e}", dir.display()))
    }
}

#[cfg(all(test, unix))]
mod interop;
