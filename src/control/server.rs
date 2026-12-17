//! Active unified `tieline/1` IPC server, `EventBus` pub-sub, streaming wait loop, and client.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak, mpsc};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::protocol::{
    ControlErrorCode, ControlExecutionMetadata, ControlRequest, ControlResponse,
    PendingConfirmSnapshot, PendingConfirmStatus, PendingControlRequest,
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

struct PendingConfirmEntry {
    pending_id: String,
    status: PendingConfirmStatus,
    summary: String,
    detail: Option<String>,
    expires_at: Instant,
    updated_at: Instant,
}

#[derive(Default)]
struct PendingConfirmRegistry {
    entries: HashMap<String, PendingConfirmEntry>,
    next_seq: u64,
}

impl PendingConfirmRegistry {
    fn prune(&mut self, now: Instant) {
        for entry in self.entries.values_mut() {
            if entry.status == PendingConfirmStatus::Pending && now > entry.expires_at {
                entry.status = PendingConfirmStatus::Expired;
                entry.updated_at = now;
            }
        }
        self.entries.retain(|_, entry| {
            entry.status == PendingConfirmStatus::Pending
                || now.saturating_duration_since(entry.updated_at)
                    < PENDING_CONFIRM_RESOLVED_RETENTION
        });
        while self.entries.len() >= PENDING_CONFIRM_CAP {
            let oldest_key = self
                .entries
                .iter()
                .min_by_key(|(_, e)| (e.status == PendingConfirmStatus::Pending, e.updated_at))
                .map(|(k, _)| k.clone());
            match oldest_key {
                Some(k) => {
                    self.entries.remove(&k);
                }
                None => break,
            }
        }
    }

    fn register(&mut self, summary: &str, ttl: Duration, now: Instant) -> String {
        self.prune(now);
        self.next_seq = self.next_seq.saturating_add(1);
        let pending_id = format!("pending-ctrl-{}", self.next_seq);
        self.entries.insert(
            pending_id.clone(),
            PendingConfirmEntry {
                pending_id: pending_id.clone(),
                status: PendingConfirmStatus::Pending,
                summary: summary.to_owned(),
                detail: None,
                expires_at: now + ttl,
                updated_at: now,
            },
        );
        pending_id
    }

    fn resolve(
        &mut self,
        pending_id: &str,
        status: PendingConfirmStatus,
        detail: Option<String>,
        now: Instant,
    ) -> bool {
        self.prune(now);
        let Some(entry) = self.entries.get_mut(pending_id) else {
            return false;
        };
        entry.status = status;
        entry.detail = detail;
        entry.updated_at = now;
        true
    }

    fn cancel_all_pending(&mut self, reason: &str, now: Instant) -> bool {
        let mut changed = false;
        for entry in self.entries.values_mut() {
            if entry.status == PendingConfirmStatus::Pending {
                entry.status = PendingConfirmStatus::Cancelled;
                entry.detail = Some(reason.to_owned());
                entry.updated_at = now;
                changed = true;
            }
        }
        changed
    }

    fn snapshot(&mut self, pending_id: &str, now: Instant) -> Option<PendingConfirmSnapshot> {
        self.prune(now);
        let entry = self.entries.get(pending_id)?;
        Some(PendingConfirmSnapshot {
            pending_id: entry.pending_id.clone(),
            status: entry.status,
            summary: entry.summary.clone(),
            detail: entry.detail.clone(),
        })
    }
}

#[derive(Clone, Copy)]
struct CachedGrantOwner {
    starttime: u64,
    owner: u32,
    cached_at: Instant,
}

#[derive(Default)]
struct GrantOwnerCache {
    entries: HashMap<u32, CachedGrantOwner>,
}

impl GrantOwnerCache {
    fn get_if_fresh(&self, pid: u32, starttime: u64, now: Instant) -> Option<u32> {
        let entry = self.entries.get(&pid)?;
        if entry.starttime == starttime
            && now.saturating_duration_since(entry.cached_at) < GRANT_OWNER_CACHE_TTL
        {
            Some(entry.owner)
        } else {
            None
        }
    }

    fn insert(&mut self, pid: u32, starttime: u64, owner: u32, now: Instant) {
        if self.entries.len() >= GRANT_OWNER_CACHE_CAP && !self.entries.contains_key(&pid) {
            self.entries
                .retain(|_, v| now.saturating_duration_since(v.cached_at) < GRANT_OWNER_CACHE_TTL);
            if self.entries.len() >= GRANT_OWNER_CACHE_CAP {
                self.entries.clear();
            }
        }
        self.entries.insert(
            pid,
            CachedGrantOwner {
                starttime,
                owner,
                cached_at: now,
            },
        );
    }
}

#[cfg(target_os = "linux")]
fn parse_proc_stat(raw: &str) -> Option<(u32, u64)> {
    let rparen = raw.rfind(')')?;
    let rest = raw.get(rparen + 1..)?.trim_start();
    let mut fields = rest.split_ascii_whitespace();
    let _state = fields.next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    // Fields after `)`: 0=state, 1=ppid, ..., 19=starttime.
    let starttime = fields.nth(17)?.parse::<u64>().ok()?;
    Some((ppid, starttime))
}

#[cfg(target_os = "linux")]
fn parse_proc_cmdline_arg1_is_ctl(bytes: &[u8]) -> bool {
    bytes.split(|&b| b == 0).nth(1) == Some(b"ctl")
}

#[cfg(target_os = "linux")]
fn parse_proc_cmdline_arg1_is_mcp(bytes: &[u8]) -> bool {
    bytes.split(|&b| b == 0).nth(1) == Some(b"mcp")
}

fn is_mcp_peer_pid(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        if std::fs::read(format!("/proc/{pid}/cmdline"))
            .is_ok_and(|bytes| parse_proc_cmdline_arg1_is_mcp(&bytes))
            && std::env::current_exe().is_ok_and(|own| {
                std::fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|exe| exe == own)
            })
        {
            return true;
        }
    }
    let _ = pid;
    false
}

fn resolve_control_peer(
    raw_pid: Option<u32>,
) -> (
    Option<u32>,
    Option<edda::identity::ExecutionIdentity>,
    edda::execution::ExecutionOrigin,
) {
    let Some(pid) = raw_pid else {
        return (None, None, edda::execution::ExecutionOrigin::ControlSocket);
    };
    let is_mcp = is_mcp_peer_pid(pid);
    let owner_pid = if is_mcp { pid } else { grant_owner(pid) };
    let fp = edda::process_supervision::ProcessSupervisor::read_fingerprint(owner_pid);
    let name = super::protocol::resolve_peer_name(owner_pid);
    let origin = if is_mcp {
        edda::execution::ExecutionOrigin::McpStdio
    } else {
        edda::execution::ExecutionOrigin::ControlSocket
    };
    let (actor_kind, prefix) = if is_mcp {
        (edda::identity::ExecutionActorKind::McpClient, "mcp")
    } else {
        (edda::identity::ExecutionActorKind::ControlClient, "ctl")
    };
    let actor_label = name.clone().unwrap_or_else(|| format!("pid-{owner_pid}"));
    let identity = edda::identity::ExecutionIdentity {
        actor_id: edda::identity::ActorId::new(format!("{prefix}:{actor_label}:{owner_pid}")),
        actor_kind,
        trust: edda::identity::IdentityTrust::VerifiedOs,
        os_pid: Some(owner_pid),
        process_start_time: fp.map(|f| f.start_time),
        parent_pid: None,
        executable_path: name,
        channel_id: Some("tieline".to_owned()),
        adapter_id: None,
    };
    (Some(owner_pid), Some(identity), origin)
}

// ctl is short lived. Bind its grants to the invoking process, while MCP and
// other persistent clients keep their own identity. Never trust a PID in JSON.
#[cfg(target_os = "linux")]
fn grant_owner(pid: u32) -> u32 {
    static CACHE: OnceLock<Mutex<GrantOwnerCache>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(GrantOwnerCache::default()));
    grant_owner_linux_with_cache(pid, cache, Instant::now())
}

#[cfg(target_os = "linux")]
fn grant_owner_linux_with_cache(pid: u32, cache: &Mutex<GrantOwnerCache>, now: Instant) -> u32 {
    let Ok(stat_raw) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return pid;
    };
    let Some((ppid, starttime)) = parse_proc_stat(&stat_raw) else {
        return pid;
    };
    if let Some(cached) = cache
        .lock()
        .ok()
        .and_then(|g| g.get_if_fresh(pid, starttime, now))
    {
        return cached;
    }

    let owner = if ppid > 1
        && std::fs::read(format!("/proc/{pid}/cmdline"))
            .is_ok_and(|bytes| parse_proc_cmdline_arg1_is_ctl(&bytes))
        && std::env::current_exe().is_ok_and(|own| {
            std::fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|exe| exe == own)
        }) {
        ppid
    } else {
        pid
    };

    if let Ok(mut g) = cache.lock() {
        g.insert(pid, starttime, owner, now);
    }
    owner
}

#[cfg(not(target_os = "linux"))]
fn grant_owner(pid: u32) -> u32 {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

    struct SysGrantCache {
        system: System,
        owners: GrantOwnerCache,
    }
    static CACHE: OnceLock<Mutex<SysGrantCache>> = OnceLock::new();

    let cache = CACHE.get_or_init(|| {
        Mutex::new(SysGrantCache {
            system: System::new(),
            owners: GrantOwnerCache::default(),
        })
    });
    let Ok(mut guard) = cache.lock() else {
        return pid;
    };
    let now = Instant::now();
    let peer = Pid::from_u32(pid);
    guard.system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[peer]),
        true,
        ProcessRefreshKind::nothing()
            .with_cmd(UpdateKind::Always)
            .with_exe(UpdateKind::Always),
    );
    let Some(process) = guard.system.process(peer) else {
        return pid;
    };
    let starttime = process.start_time();
    if let Some(cached) = guard.owners.get_if_fresh(pid, starttime, now) {
        return cached;
    }
    let owner = if process.cmd().get(1).is_some_and(|arg| arg == "ctl")
        && let Some(exe) = process.exe()
        && std::env::current_exe().is_ok_and(|own| own == exe)
        && let Some(parent) = process.parent()
        && parent.as_u32() > 1
    {
        parent.as_u32()
    } else {
        pid
    };
    guard.owners.insert(pid, starttime, owner, now);
    owner
}

struct SharedControlServer {
    server: Mutex<Option<tieline::Server>>,
    socket_path: PathBuf,
    #[cfg(unix)]
    symlink_dir: PathBuf,
    #[cfg(unix)]
    tieline_dir: PathBuf,
    event_bus: tieline::EventBus,
    wait_signal: Arc<(Mutex<u64>, Condvar)>,
    windows: Mutex<Vec<(u64, async_channel::Sender<PendingControlRequest>)>>,
    next_window_id: AtomicU64,
    pane_window_cache: Mutex<HashMap<u64, u64>>,
    pending_confirms: Mutex<PendingConfirmRegistry>,
}

impl SharedControlServer {
    fn register_window(&self, tx: async_channel::Sender<PendingControlRequest>) -> u64 {
        let id = self.next_window_id.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut guard) = self.windows.lock() {
            guard.push((id, tx));
        }
        id
    }

    fn unregister_window(&self, window_id: u64) {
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
        let (lock, cvar) = &*self.wait_signal;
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

    fn dispatch_to_window(
        request: ControlRequest,
        peer_pid: Option<u32>,
        peer_identity: Option<edda::identity::ExecutionIdentity>,
        origin: edda::execution::ExecutionOrigin,
        metadata: ControlExecutionMetadata,
        tx: &async_channel::Sender<PendingControlRequest>,
    ) -> ControlResponse {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        if tx
            .send_blocking(PendingControlRequest {
                request,
                peer_pid,
                peer_identity,
                origin,
                metadata,
                reply: reply_tx,
            })
            .is_err()
        {
            ControlResponse::err("edda window closed")
        } else {
            reply_rx
                .recv_timeout(CLIENT_TIMEOUT)
                .unwrap_or_else(|_| ControlResponse::err("request timed out"))
        }
    }

    fn ordered_candidates(
        &self,
        pane_id: Option<u64>,
    ) -> Vec<(u64, async_channel::Sender<PendingControlRequest>)> {
        let mut windows = self.window_senders();
        if windows.len() > 1
            && let Some(pid) = pane_id
            && let Some(preferred_wid) = self.cached_window_for_pane(pid)
            && let Some(pos) = windows.iter().position(|(wid, _)| *wid == preferred_wid)
            && pos > 0
        {
            windows.swap(0, pos);
        }
        windows
    }

    fn dispatch_single(
        &self,
        request: ControlRequest,
        peer_pid: Option<u32>,
        peer_identity: Option<edda::identity::ExecutionIdentity>,
        origin: edda::execution::ExecutionOrigin,
        metadata: ControlExecutionMetadata,
    ) -> ControlResponse {
        let windows = self.window_senders();
        if windows.is_empty() {
            return ControlResponse::err("edda window closed");
        }
        if windows.len() == 1 {
            return Self::dispatch_to_window(
                request,
                peer_pid,
                peer_identity,
                origin,
                metadata,
                &windows[0].1,
            );
        }

        match &request {
            ControlRequest::List => {
                let mut all_panes = Vec::new();
                let mut total_private = 0u64;
                let mut any_ok = false;
                let mut fallback_ok: Option<ControlResponse> = None;

                for (_wid, tx) in &windows {
                    let resp = Self::dispatch_to_window(
                        ControlRequest::List,
                        peer_pid,
                        peer_identity.clone(),
                        origin,
                        metadata.clone(),
                        tx,
                    );
                    if let ControlResponse::Ok { data, .. } = resp {
                        any_ok = true;
                        if let Some(panes) = data.get("panes").and_then(Value::as_array) {
                            all_panes.extend(panes.iter().cloned());
                            total_private += data
                                .get("private_panes")
                                .and_then(Value::as_u64)
                                .unwrap_or(0);
                        } else if fallback_ok.is_none() {
                            fallback_ok = Some(ControlResponse::Ok { ok: true, data });
                        }
                    }
                }
                if !any_ok {
                    return ControlResponse::err("edda window closed");
                }
                if all_panes.is_empty()
                    && total_private == 0
                    && let Some(fb) = fallback_ok
                {
                    return fb;
                }
                ControlResponse::ok(json!({
                    "panes": all_panes,
                    "private_panes": total_private,
                }))
            }
            ControlRequest::Read {
                pane_id: Some(id), ..
            }
            | ControlRequest::Status { pane_id: Some(id) }
            | ControlRequest::Send { pane_id: id, .. }
            | ControlRequest::ProposeSend { pane_id: id, .. }
            | ControlRequest::SpawnSplit {
                pane_id: Some(id), ..
            } => {
                let target_id = *id;
                let candidates = self.ordered_candidates(Some(target_id));
                let not_found_msg = format!("pane {target_id} not found");
                for (wid, tx) in candidates {
                    let resp = Self::dispatch_to_window(
                        request.clone(),
                        peer_pid,
                        peer_identity.clone(),
                        origin,
                        metadata.clone(),
                        &tx,
                    );
                    match &resp {
                        ControlResponse::Error { error, .. }
                            if error == &not_found_msg || error == "edda window closed" =>
                        {
                            continue;
                        }
                        _ => {
                            self.cache_pane_window(target_id, wid);
                            return resp;
                        }
                    }
                }
                ControlResponse::err(not_found_msg)
            }
            ControlRequest::Notify {
                pane_id: Some(id), ..
            } => {
                let target_id = *id;
                let candidates = self.ordered_candidates(Some(target_id));
                let not_found_msg = format!("pane {target_id} not found");
                let mut owner_tx = None;
                let mut first_live = None;
                for (wid, tx) in &candidates {
                    if first_live.is_none() {
                        first_live = Some(tx);
                    }
                    let probe = Self::dispatch_to_window(
                        ControlRequest::Status {
                            pane_id: Some(target_id),
                        },
                        peer_pid,
                        peer_identity.clone(),
                        origin,
                        ControlRequest::Status {
                            pane_id: Some(target_id),
                        }
                        .default_metadata(),
                        tx,
                    );
                    match &probe {
                        ControlResponse::Error { error, .. }
                            if error == &not_found_msg || error == "edda window closed" =>
                        {
                            continue;
                        }
                        _ => {
                            self.cache_pane_window(target_id, *wid);
                            owner_tx = Some(tx);
                            break;
                        }
                    }
                }
                if let Some(tx) = owner_tx.or(first_live) {
                    Self::dispatch_to_window(request, peer_pid, peer_identity, origin, metadata, tx)
                } else {
                    ControlResponse::err("edda window closed")
                }
            }
            ControlRequest::Read { pane_id: None, .. }
            | ControlRequest::Status { pane_id: None } => {
                let preferred_pane = metadata.target_panes.first().copied();
                let candidates = self.ordered_candidates(preferred_pane);
                let mut last_not_found: Option<ControlResponse> = None;
                for (wid, tx) in candidates {
                    let resp = Self::dispatch_to_window(
                        request.clone(),
                        peer_pid,
                        peer_identity.clone(),
                        origin,
                        metadata.clone(),
                        &tx,
                    );
                    match &resp {
                        ControlResponse::Error { error, .. }
                            if error == "no active pane" || error == "edda window closed" =>
                        {
                            continue;
                        }
                        ControlResponse::Error { error, .. }
                            if error.starts_with("pane ") && error.ends_with(" not found") =>
                        {
                            last_not_found = Some(resp);
                            continue;
                        }
                        _ => {
                            if let Some(pid) = preferred_pane {
                                self.cache_pane_window(pid, wid);
                            }
                            return resp;
                        }
                    }
                }
                last_not_found.unwrap_or_else(|| ControlResponse::err("no active pane"))
            }
            _ => {
                for (_wid, tx) in &windows {
                    let resp = Self::dispatch_to_window(
                        request.clone(),
                        peer_pid,
                        peer_identity.clone(),
                        origin,
                        metadata.clone(),
                        tx,
                    );
                    match &resp {
                        ControlResponse::Error { error, .. } if error == "edda window closed" => {
                            continue;
                        }
                        _ => return resp,
                    }
                }
                ControlResponse::err("edda window closed")
            }
        }
    }

    fn dispatch_with_streaming(
        &self,
        request: ControlRequest,
        peer_pid: Option<u32>,
        peer_identity: Option<edda::identity::ExecutionIdentity>,
        origin: edda::execution::ExecutionOrigin,
        metadata: ControlExecutionMetadata,
        events: Option<&tieline::EventSender>,
    ) -> ControlResponse {
        if let ControlRequest::Wait {
            pane_id,
            until,
            timeout_secs,
        } = request
        {
            return execute_wait_loop(
                pane_id,
                &until,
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
        if let Ok(mut guard) = self.server.lock() {
            // Drop `tieline::Server` first so its socket and symlink cleanup runs before fallback repair.
            drop(guard.take());
        }
        #[cfg(unix)]
        restore_latest_symlink(&self.symlink_dir, &self.tieline_dir, &self.socket_path);
    }
}

pub struct ControlServer {
    shared: Arc<SharedControlServer>,
    window_id: u64,
}

impl ControlServer {
    /// Starts or attaches to the process-wide `tieline/1` server at `$XDG_RUNTIME_DIR/tieline/edda-<pid>.sock`
    /// with an atomic `$XDG_RUNTIME_DIR/edda.sock` symlink and `EventBus` pub-sub.
    pub fn start(tx: async_channel::Sender<PendingControlRequest>) -> Result<Self, String> {
        static ROUTER: OnceLock<Mutex<Option<Weak<SharedControlServer>>>> = OnceLock::new();
        let slot_lock = ROUTER.get_or_init(|| Mutex::new(None));
        let mut slot = slot_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(shared) = slot.as_ref().and_then(Weak::upgrade) {
            let window_id = shared.register_window(tx);
            return Ok(Self { shared, window_id });
        }

        let dir = runtime_dir();
        ensure_secure_runtime_dir(&dir)?;
        let shared = Self::bind_shared(&dir, &tieline::tieline_runtime_dir())?;
        *slot = Some(Arc::downgrade(&shared));
        let window_id = shared.register_window(tx);
        Ok(Self { shared, window_id })
    }

    #[cfg(test)]
    pub(super) fn start_in_dir(
        symlink_dir: &Path,
        tieline_dir: &Path,
        tx: async_channel::Sender<PendingControlRequest>,
    ) -> Result<Self, String> {
        let shared = Self::bind_shared(symlink_dir, tieline_dir)?;
        let window_id = shared.register_window(tx);
        Ok(Self { shared, window_id })
    }

    fn bind_shared(
        symlink_dir: &Path,
        tieline_dir: &Path,
    ) -> Result<Arc<SharedControlServer>, String> {
        static NEXT_INSTANCE: AtomicU64 = AtomicU64::new(1);
        let pid = std::process::id();
        let primary_socket = tieline_dir.join(format!("edda-{pid}.sock"));
        #[cfg(unix)]
        let primary_in_use = primary_socket.exists()
            && std::os::unix::net::UnixStream::connect(&primary_socket).is_ok();
        #[cfg(not(unix))]
        let primary_in_use = primary_socket.exists();
        let socket_path = if !primary_in_use {
            primary_socket
        } else {
            let seq = NEXT_INSTANCE.fetch_add(1, Ordering::Relaxed);
            tieline_dir.join(format!("edda-{pid}_{seq}.sock"))
        };
        let latest_symlink = symlink_dir.join("edda.sock");

        let wait_signal = Arc::new((Mutex::new(0u64), Condvar::new()));
        let event_bus = tieline::EventBus::new();

        let shared = Arc::new(SharedControlServer {
            server: Mutex::new(None),
            socket_path: socket_path.clone(),
            #[cfg(unix)]
            symlink_dir: symlink_dir.to_path_buf(),
            #[cfg(unix)]
            tieline_dir: tieline_dir.to_path_buf(),
            event_bus: event_bus.clone(),
            wait_signal,
            windows: Mutex::new(Vec::new()),
            next_window_id: AtomicU64::new(1),
            pane_window_cache: Mutex::new(HashMap::new()),
            pending_confirms: Mutex::new(PendingConfirmRegistry::default()),
        });

        let mut cfg = tieline::ServerConfig::new(socket_path)
            .with_latest_symlink(latest_symlink)
            .with_event_bus(event_bus);
        cfg.max_line_bytes = MAX_REQUEST_BYTES;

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
            let (peer_pid, peer_identity, mut origin) = resolve_control_peer(peer.pid);
            match tieline_to_control_envelope(&req, peer_pid, peer_identity.as_ref(), origin) {
                Ok(env) => {
                    if env.metadata.origin.as_deref() == Some("mcp") {
                        origin = edda::execution::ExecutionOrigin::McpStdio;
                    }
                    let ctrl_resp = srv.dispatch_with_streaming(
                        env.request,
                        peer_pid,
                        peer_identity,
                        origin,
                        env.metadata,
                        Some(events),
                    );
                    control_to_tieline_response(ctrl_resp, req_id)
                }
                Err(e) => {
                    tieline::Response::err(tieline::ErrorCode::InvalidRequest, e).with_id(req_id)
                }
            }
        })
        .map_err(|e| format!("failed to bind tieline control server: {e}"))?;

        if let Ok(mut slot) = shared.server.lock() {
            *slot = Some(server);
        }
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

    /// Publishes an asynchronous `tieline/1` push event on `topic` to subscribed clients.
    pub fn publish_event(&self, topic: &str, data: Value) -> usize {
        self.shared.event_bus.publish(topic, data)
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
        status: PendingConfirmStatus,
        detail: Option<String>,
    ) -> bool {
        let ok = self
            .shared
            .pending_confirms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .resolve(pending_id, status, detail, Instant::now());
        if ok {
            self.shared.notify_state_changed();
        }
        ok
    }

    /// Queries the current status of a registered pending confirmation entry.
    pub fn pending_confirmation_status(&self, pending_id: &str) -> Option<PendingConfirmSnapshot> {
        self.shared.pending_confirmation_status(pending_id)
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.shared.unregister_window(self.window_id);
    }
}

#[cfg(unix)]
fn is_edda_instance_sock(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    name.starts_with("edda-") && name.ends_with(".sock")
}

#[cfg(unix)]
fn find_live_edda_socket(dir: &Path, exclude: Option<&Path>) -> Option<PathBuf> {
    use std::os::unix::net::UnixStream;

    let entries = std::fs::read_dir(dir).ok()?;
    let mut candidates: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| is_edda_instance_sock(p) && exclude.is_none_or(|ex| p != ex))
        .collect();
    candidates.sort();
    candidates
        .into_iter()
        .rev()
        .find(|p| UnixStream::connect(p).is_ok())
}

#[cfg(unix)]
fn restore_latest_symlink(symlink_dir: &Path, tieline_dir: &Path, dropped_socket: &Path) {
    use std::os::unix::net::UnixStream;

    let latest = symlink_dir.join("edda.sock");
    if UnixStream::connect(&latest).is_ok() {
        return;
    }
    let Some(live) = find_live_edda_socket(tieline_dir, Some(dropped_socket)) else {
        return;
    };
    let tmp = latest.with_extension(format!("tmp.repair.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    if std::os::unix::fs::symlink(&live, &tmp).is_ok() && std::fs::rename(&tmp, &latest).is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
}

fn execute_confirmed_wait_loop(
    pending_id: &str,
    timeout_secs: u64,
    router: &SharedControlServer,
    events: Option<&tieline::EventSender>,
) -> ControlResponse {
    let pid = pending_id.trim();
    if pid.is_empty() {
        return ControlResponse::err_with_code(
            ControlErrorCode::InvalidRequest,
            "confirmed:<pending_id> requires a non-empty pending_id",
        );
    }
    let started = Instant::now();
    let deadline = started + Duration::from_secs(timeout_secs);
    let (lock, cvar) = &*router.wait_signal;
    let mut last_progress_sent: Option<Instant> = None;

    loop {
        if events.is_some_and(tieline::EventSender::is_cancelled) {
            return ControlResponse::err_with_code(ControlErrorCode::Cancelled, "wait cancelled");
        }
        let seen_seq = lock.lock().map_or(0, |g| *g);
        let Some(snap) = router.pending_confirmation_status(pid) else {
            return ControlResponse::err_with_code(
                ControlErrorCode::NotFound,
                format!("pending confirmation '{pid}' not found"),
            );
        };
        match snap.status {
            PendingConfirmStatus::Approved => {
                return ControlResponse::ok(json!({
                    "pending_id": snap.pending_id,
                    "matched": true,
                    "status": "confirmed",
                    "outcome": "approved",
                    "detail": snap.detail,
                }));
            }
            PendingConfirmStatus::Denied => {
                return ControlResponse::protected_denied(
                    snap.detail
                        .unwrap_or_else(|| format!("pending confirmation '{pid}' denied")),
                );
            }
            PendingConfirmStatus::Cancelled | PendingConfirmStatus::Invalidated => {
                return ControlResponse::err_with_code(
                    ControlErrorCode::Cancelled,
                    snap.detail
                        .unwrap_or_else(|| format!("pending confirmation '{pid}' cancelled")),
                );
            }
            PendingConfirmStatus::Expired => {
                return ControlResponse::err_with_code(
                    ControlErrorCode::Timeout,
                    snap.detail
                        .unwrap_or_else(|| format!("pending confirmation '{pid}' expired")),
                );
            }
            PendingConfirmStatus::Pending => {}
        }

        let now = Instant::now();
        if now >= deadline {
            return ControlResponse::ok(json!({
                "pending_id": snap.pending_id,
                "matched": false,
                "timed_out": true,
                "status": "pending_confirmation",
            }));
        }

        if let Some(ev_tx) = events {
            let due = last_progress_sent
                .is_none_or(|prev| now.duration_since(prev) >= WAIT_PROGRESS_INTERVAL);
            if due {
                let elapsed_secs = now.duration_since(started).as_secs();
                let _ = ev_tx.send(&tieline::Event::new(
                    "progress",
                    json!({
                        "pending_id": snap.pending_id,
                        "status": "pending_confirmation",
                        "elapsed_secs": elapsed_secs,
                        "message": snap.summary,
                    }),
                ));
                last_progress_sent = Some(now);
            }
        }

        let wait_for = (deadline - now).min(Duration::from_millis(200));
        if let Ok(guard) = lock.lock()
            && *guard == seen_seq
        {
            let _ = cvar.wait_timeout(guard, wait_for);
        }
    }
}

fn execute_wait_loop(
    pane_id: Option<u64>,
    until: &str,
    timeout_secs: u64,
    peer: (
        Option<u32>,
        Option<edda::identity::ExecutionIdentity>,
        edda::execution::ExecutionOrigin,
        ControlExecutionMetadata,
    ),
    router: &SharedControlServer,
    events: Option<&tieline::EventSender>,
) -> ControlResponse {
    if let Some(pending_id) = until.strip_prefix("confirmed:") {
        return execute_confirmed_wait_loop(pending_id, timeout_secs, router, events);
    }
    let (peer_pid, peer_identity, origin, metadata) = peer;
    let started = Instant::now();
    let deadline = started + Duration::from_secs(timeout_secs);
    let match_pat = until.strip_prefix("match:").map(str::to_ascii_lowercase);
    let (lock, cvar) = &*router.wait_signal;

    let mut last_progress_sent: Option<Instant> = None;
    let mut last_status = String::new();
    let mut last_tail = String::new();

    loop {
        if events.is_some_and(tieline::EventSender::is_cancelled) {
            return ControlResponse::err("wait cancelled");
        }
        let seen_seq = lock.lock().map_or(0, |g| *g);
        let status_req = ControlRequest::Status { pane_id };
        let mut status_meta = status_req.default_metadata();
        if pane_id.is_none() {
            status_meta.target_panes = metadata.target_panes.clone();
            status_meta.target_groups = metadata.target_groups.clone();
            status_meta.target_profile = metadata.target_profile.clone();
            status_meta.target_tab = metadata.target_tab;
        }
        let resp = router.dispatch_single(
            status_req,
            peer_pid,
            peer_identity.clone(),
            origin,
            status_meta,
        );
        match resp {
            ControlResponse::Error { error, .. } => return ControlResponse::err(error),
            ControlResponse::Ok { data, .. } => {
                let status = data.get("status").and_then(Value::as_str).unwrap_or("idle");
                let tail = data.get("tail").and_then(Value::as_str).unwrap_or("");
                let matched = if let Some(ref pat) = match_pat {
                    tail.to_ascii_lowercase().contains(pat)
                } else if until.eq_ignore_ascii_case("needs_input") {
                    status == "needs_input"
                } else {
                    status != "working"
                };
                if matched {
                    return ControlResponse::ok(json!({
                        "pane_id": data.get("pane_id"),
                        "matched": true,
                        "status": status,
                        "tail": tail,
                    }));
                }

                let now = Instant::now();
                if now >= deadline {
                    return ControlResponse::ok(json!({
                        "pane_id": data.get("pane_id"),
                        "matched": false,
                        "timed_out": true,
                        "status": status,
                        "tail": tail,
                    }));
                }

                // Stream live `progress` events on status/output changes or periodic heartbeat.
                if let Some(ev_tx) = events {
                    let changed = status != last_status || tail != last_tail;
                    let due = last_progress_sent
                        .is_none_or(|prev| now.duration_since(prev) >= WAIT_PROGRESS_INTERVAL);
                    if changed || due {
                        let elapsed_secs = now.duration_since(started).as_secs();
                        let _ = ev_tx.send(&tieline::Event::new(
                            "progress",
                            json!({
                                "pane_id": data.get("pane_id"),
                                "status": status,
                                "elapsed_secs": elapsed_secs,
                                "tail": tail,
                            }),
                        ));
                        last_status.clear();
                        last_status.push_str(status);
                        last_tail.clear();
                        last_tail.push_str(tail);
                        last_progress_sent = Some(now);
                    }
                }

                // Sleep event-driven on `Condvar` (wakes immediately on any PTY output / state update,
                // capped at 200ms so time-based transitions and `CancelToken` resolve promptly).
                let wait_for = (deadline - now).min(Duration::from_millis(200));
                if let Ok(guard) = lock.lock()
                    && *guard == seen_seq
                {
                    let _ = cvar.wait_timeout(guard, wait_for);
                }
            }
        }
    }
}

pub(super) fn validate_request_size(tl_req: &tieline::Request) -> Result<(), String> {
    let serialized =
        serde_json::to_string(tl_req).map_err(|e| format!("serialize control request: {e}"))?;
    let line_bytes = serialized.len() + 1;
    if line_bytes > MAX_REQUEST_BYTES {
        return Err(format!(
            "request exceeds 64 KiB limit ({line_bytes} bytes > {MAX_REQUEST_BYTES})"
        ));
    }
    Ok(())
}

pub(super) fn is_eintr(err: &tieline::TransportError) -> bool {
    matches!(err, tieline::TransportError::Io(e) if e.kind() == ErrorKind::Interrupted)
}

#[cfg(unix)]
fn is_connect_recoverable(err: &tieline::TransportError) -> bool {
    matches!(
        err,
        tieline::TransportError::Io(e)
            if matches!(e.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound)
    )
}

pub(super) fn connect_session_retry_eintr(
    socket: &Path,
    timeout: Duration,
) -> Result<tieline::Session, tieline::TransportError> {
    let client = tieline::Client::new(socket).with_timeout(timeout);
    let mut attempts = 0usize;
    loop {
        match client.connect_session() {
            Ok(session) => return Ok(session),
            Err(err) if is_eintr(&err) && attempts < MAX_EINTR_RETRIES => {
                attempts += 1;
            }
            Err(err) => return Err(err),
        }
    }
}

fn connect_with_fallback(socket: &Path, timeout: Duration) -> Result<tieline::Session, String> {
    match connect_session_retry_eintr(socket, timeout) {
        Ok(session) => Ok(session),
        Err(first_err) => {
            #[cfg(unix)]
            if is_connect_recoverable(&first_err)
                && socket.file_name().is_some_and(|n| n == "edda.sock")
            {
                let mut search_dirs = Vec::new();
                if let Some(parent) = socket.parent() {
                    search_dirs.push(parent.join("tieline"));
                    search_dirs.push(parent.to_path_buf());
                }
                let global_tieline = tieline::tieline_runtime_dir();
                if !search_dirs.contains(&global_tieline) {
                    search_dirs.push(global_tieline);
                }
                for dir in search_dirs {
                    if let Some(live) = find_live_edda_socket(&dir, None)
                        && let Ok(session) = connect_session_retry_eintr(&live, timeout)
                    {
                        return Ok(session);
                    }
                }
            }
            Err(format!(
                "cannot connect to edda control socket ({}): {first_err}\n\
                 Hint: enable `[control] enabled = true` in ~/.config/edda/config.toml and restart edda.",
                socket.display()
            ))
        }
    }
}

pub(super) fn call_session_retry_eintr<F>(
    session: &mut tieline::Session,
    req: &tieline::Request,
    max_total_timeout: Duration,
    mut on_event: F,
) -> Result<tieline::Response, tieline::TransportError>
where
    F: FnMut(tieline::Event),
{
    let mut send_attempts = 0usize;
    loop {
        match session.send_request(req) {
            Ok(()) => break,
            Err(err) if is_eintr(&err) && send_attempts < MAX_EINTR_RETRIES => {
                send_attempts += 1;
            }
            Err(err) => return Err(err),
        }
    }

    let deadline = Instant::now() + max_total_timeout;
    let mut eintr_attempts = 0usize;
    loop {
        match session.read_frame() {
            Ok(Some(tieline::StreamFrame::Event(ev))) => on_event(ev),
            Ok(Some(tieline::StreamFrame::Response(resp))) => {
                if req.id.is_some() && resp.id != req.id {
                    return Err(tieline::TransportError::Io(std::io::Error::new(
                        ErrorKind::InvalidData,
                        format!(
                            "response id mismatch: expected {:?}, got {:?}",
                            req.id, resp.id
                        ),
                    )));
                }
                return Ok(resp);
            }
            Ok(None) => {
                return Err(tieline::TransportError::Io(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "server closed connection without response",
                )));
            }
            Err(err) if is_eintr(&err) && eintr_attempts < MAX_EINTR_RETRIES => {
                eintr_attempts += 1;
            }
            Err(tieline::TransportError::Io(e))
                if matches!(e.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) =>
            {
                if Instant::now() >= deadline {
                    return Err(tieline::TransportError::Io(std::io::Error::from(
                        ErrorKind::TimedOut,
                    )));
                }
            }
            Err(err) => return Err(err),
        }
    }
}

/// Sends a single `ControlRequest` to a running Edda instance over `tieline/1`.
pub fn send_request(socket: &Path, req: &ControlRequest) -> Result<ControlResponse, String> {
    static NEXT_CLI_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = NEXT_CLI_SEQ.fetch_add(1, Ordering::Relaxed);
    let corr_id = format!("cli:{}:{seq}", std::process::id());
    let cli_meta = build_control_metadata_from_request(
        req,
        None,
        "cli",
        Some("edda_ctl"),
        Some("edda-cli"),
        Some("edda-ctl"),
        Some(&corr_id),
    );
    let tl_req = control_request_to_tieline_with_metadata(req, &cli_meta).with_id(1);
    validate_request_size(&tl_req)?;
    let call_timeout = match req {
        ControlRequest::Wait { timeout_secs, .. } => {
            Duration::from_secs((*timeout_secs).clamp(1, 300) + 5)
        }
        _ => CLIENT_TIMEOUT,
    };
    let mut session = connect_with_fallback(socket, call_timeout)?;

    let resp = if matches!(req, ControlRequest::Wait { .. }) {
        call_session_retry_eintr(&mut session, &tl_req, call_timeout, |ev| {
            if ev.event == "progress" {
                let st = ev
                    .data
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("working");
                let secs = ev
                    .data
                    .get("elapsed_secs")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                eprintln!("[edda wait] {st} ({secs}s)...");
            }
        })
        .map_err(|e| format!("tieline call error: {e}"))?
    } else {
        call_session_retry_eintr(&mut session, &tl_req, call_timeout, |_| {})
            .map_err(|e| format!("tieline call error: {e}"))?
    };

    if resp.ok {
        Ok(ControlResponse::ok(resp.data.unwrap_or(Value::Null)))
    } else {
        let pending_id = resp
            .data
            .as_ref()
            .and_then(|d| d.get("pending_id"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let (tl_code, msg) = resp.error.map_or_else(
            || (tieline::ErrorCode::Internal, "unknown error".to_owned()),
            |e| (e.code, e.message),
        );
        if let Some(stripped) = msg.strip_prefix("[protected_denied] ") {
            Ok(ControlResponse::protected_denied(stripped))
        } else if let Some(stripped) = msg.strip_prefix("[requires_confirmation] ") {
            if let Some(pid) = pending_id {
                Ok(ControlResponse::requires_confirmation_with_pending(
                    stripped, pid,
                ))
            } else {
                Ok(ControlResponse::requires_confirmation(stripped))
            }
        } else {
            match tl_code {
                tieline::ErrorCode::NotFound => Ok(ControlResponse::err_with_code(
                    ControlErrorCode::NotFound,
                    msg,
                )),
                tieline::ErrorCode::Cancelled => Ok(ControlResponse::err_with_code(
                    ControlErrorCode::Cancelled,
                    msg,
                )),
                tieline::ErrorCode::Timeout => Ok(ControlResponse::err_with_code(
                    ControlErrorCode::Timeout,
                    msg,
                )),
                tieline::ErrorCode::InvalidRequest => Ok(ControlResponse::err_with_code(
                    ControlErrorCode::InvalidRequest,
                    msg,
                )),
                tieline::ErrorCode::Denied => {
                    let code = if msg.contains("private") {
                        ControlErrorCode::PrivatePane
                    } else {
                        ControlErrorCode::ProtectedDenied
                    };
                    Ok(ControlResponse::err_with_code(code, msg))
                }
                tieline::ErrorCode::Busy | tieline::ErrorCode::Internal => {
                    Ok(ControlResponse::err(msg))
                }
            }
        }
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
mod tests {
    use super::*;

    #[test]
    fn ensure_secure_runtime_dir_creates_0700_and_rejects_symlinks() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let root = std::env::temp_dir().join(format!("edda-ctrl-dir-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        let runtime = root.join("edda-runtime");
        ensure_secure_runtime_dir(&runtime).unwrap();
        let meta = std::fs::symlink_metadata(&runtime).unwrap();
        assert!(meta.is_dir());
        assert_eq!(meta.uid(), unsafe { libc::geteuid() });
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);

        // Tightens overly permissive existing dir back to 0700.
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_secure_runtime_dir(&runtime).unwrap();
        let meta2 = std::fs::symlink_metadata(&runtime).unwrap();
        assert_eq!(meta2.permissions().mode() & 0o777, 0o700);

        // Rejects symlinks to prevent /tmp symlink attacks.
        let link = root.join("symlink-runtime");
        std::os::unix::fs::symlink(&runtime, &link).unwrap();
        assert!(ensure_secure_runtime_dir(&link).is_err());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn grant_owner_linux_proc_stat_cmdline_and_cache() {
        let sample = "12345 (my (proc) name) S 999 123 123 0 -1 4194304 10 0 0 0 0 0 0 0 20 0 1 0 555666 100 10";
        assert_eq!(parse_proc_stat(sample), Some((999, 555666)));
        assert_eq!(parse_proc_stat("malformed"), None);

        assert!(parse_proc_cmdline_arg1_is_ctl(
            b"/usr/bin/edda\0ctl\0list\0"
        ));
        assert!(!parse_proc_cmdline_arg1_is_ctl(b"/usr/bin/edda\0mcp\0"));
        assert!(!parse_proc_cmdline_arg1_is_ctl(b"/usr/bin/edda\0"));

        let mut cache = GrantOwnerCache::default();
        let t0 = Instant::now();
        cache.insert(42, 1000, 999, t0);
        assert_eq!(
            cache.get_if_fresh(42, 1000, t0 + Duration::from_millis(500)),
            Some(999)
        );
        // PID reuse (different starttime) invalidates cache.
        assert_eq!(
            cache.get_if_fresh(42, 2000, t0 + Duration::from_millis(500)),
            None
        );
        // Expired TTL invalidates cache.
        assert_eq!(
            cache.get_if_fresh(
                42,
                1000,
                t0 + GRANT_OWNER_CACHE_TTL + Duration::from_millis(1)
            ),
            None
        );

        // Nonexistent PID resolves cleanly without panicking or allocating System.
        let mtx = Mutex::new(GrantOwnerCache::default());
        assert_eq!(grant_owner_linux_with_cache(u32::MAX, &mtx, t0), u32::MAX);
    }

    #[test]
    fn control_router_aggregates_list_and_routes_pane_targeted_requests() {
        let dir = std::env::temp_dir().join(format!("edda-router-test-{}", std::process::id()));
        let tieline_dir = dir.join("tieline");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (tx1, rx1) = async_channel::unbounded::<PendingControlRequest>();
        let (tx2, rx2) = async_channel::unbounded::<PendingControlRequest>();

        let h1 = std::thread::spawn(move || {
            while let Ok(p) = rx1.recv_blocking() {
                let resp = match p.request {
                    ControlRequest::List => ControlResponse::ok(json!({
                        "panes": [{ "pane_id": 1 }],
                        "private_panes": 1,
                    })),
                    ControlRequest::Read {
                        pane_id: Some(1), ..
                    } => ControlResponse::ok(json!({ "pane_id": 1, "text": "from win1" })),
                    ControlRequest::Read {
                        pane_id: Some(id), ..
                    } => ControlResponse::err(format!("pane {id} not found")),
                    _ => ControlResponse::ok(json!({})),
                };
                let _ = p.reply.send(resp);
            }
        });

        let h2 = std::thread::spawn(move || {
            while let Ok(p) = rx2.recv_blocking() {
                let resp = match p.request {
                    ControlRequest::List => ControlResponse::ok(json!({
                        "panes": [{ "pane_id": 2 }],
                        "private_panes": 2,
                    })),
                    ControlRequest::Read {
                        pane_id: Some(2), ..
                    } => ControlResponse::ok(json!({ "pane_id": 2, "text": "from win2" })),
                    ControlRequest::Read {
                        pane_id: Some(id), ..
                    } => ControlResponse::err(format!("pane {id} not found")),
                    _ => ControlResponse::ok(json!({})),
                };
                let _ = p.reply.send(resp);
            }
        });

        let srv1 = ControlServer::start_in_dir(&dir, &tieline_dir, tx1).unwrap();
        let wid2 = srv1.shared.register_window(tx2);
        let srv2 = ControlServer {
            shared: Arc::clone(&srv1.shared),
            window_id: wid2,
        };

        let list = send_request(&dir.join("edda.sock"), &ControlRequest::List).unwrap();
        match list {
            ControlResponse::Ok { data, .. } => {
                assert_eq!(data["panes"].as_array().unwrap().len(), 2);
                assert_eq!(data["private_panes"], 3);
            }
            other => panic!("unexpected list response: {other:?}"),
        }

        let r2 = send_request(
            &dir.join("edda.sock"),
            &ControlRequest::Read {
                pane_id: Some(2),
                lines: 10,
                redact: true,
                cursor: None,
                max_bytes: None,
            },
        )
        .unwrap();
        match r2 {
            ControlResponse::Ok { data, .. } => assert_eq!(data["text"], "from win2"),
            other => panic!("unexpected read response: {other:?}"),
        }

        // Unregister window 2 and verify List drops to window 1 only.
        drop(srv2);
        let list_after = send_request(&dir.join("edda.sock"), &ControlRequest::List).unwrap();
        match list_after {
            ControlResponse::Ok { data, .. } => {
                assert_eq!(data["panes"].as_array().unwrap().len(), 1);
                assert_eq!(data["private_panes"], 1);
            }
            other => panic!("unexpected list_after: {other:?}"),
        }

        drop(srv1);
        let _ = h1.join();
        let _ = h2.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn control_router_routes_shared_window2_pane_when_window1_uses_shared_grants() {
        let dir = std::env::temp_dir().join(format!("edda-router-shared-{}", std::process::id()));
        let tieline_dir = dir.join("tieline");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (tx1, rx1) = async_channel::unbounded::<PendingControlRequest>();
        let (tx2, rx2) = async_channel::unbounded::<PendingControlRequest>();

        // Simulate Window 1 owning only pane 1 (unshared) under ControlScope::Shared:
        // foreign pane 2 must return `pane 2 not found` (NOT `is private`), while owned
        // ungranted pane 1 returns `pane 1 is private`.
        let h1 = std::thread::spawn(move || {
            let grants1 = tieline::GrantTable::default();
            let owned1 = 1u64;
            let _ = grants1.scope_for_full("1", tieline::unix_now_secs(), None, None);
            while let Ok(p) = rx1.recv_blocking() {
                let peer = p.peer_pid;
                let resp = match p.request {
                    ControlRequest::Read {
                        pane_id: Some(id), ..
                    }
                    | ControlRequest::Status { pane_id: Some(id) } => {
                        if id != owned1 {
                            ControlResponse::err(format!("pane {id} not found"))
                        } else if !grants1
                            .scope_for_full(&id.to_string(), tieline::unix_now_secs(), None, peer)
                            .allows_read()
                        {
                            ControlResponse::err(format!("pane {id} is private"))
                        } else {
                            ControlResponse::ok(json!({ "pane_id": id, "text": "w1" }))
                        }
                    }
                    ControlRequest::Send { pane_id: id, .. }
                    | ControlRequest::ProposeSend { pane_id: id, .. } => {
                        if id != owned1 {
                            ControlResponse::err(format!("pane {id} not found"))
                        } else {
                            ControlResponse::err(format!("pane {id} is private"))
                        }
                    }
                    _ => ControlResponse::ok(json!({})),
                };
                let _ = p.reply.send(resp);
            }
        });

        // Simulate Window 2 owning pane 2 with a ReadWrite grant.
        let h2 = std::thread::spawn(move || {
            let mut grants2 = tieline::GrantTable::default();
            grants2.set(
                "2".to_owned(),
                tieline::Grant::permanent(tieline::CapabilityScope::ReadWrite),
            );
            let owned2 = 2u64;
            while let Ok(p) = rx2.recv_blocking() {
                let peer = p.peer_pid;
                let resp = match p.request {
                    ControlRequest::Read {
                        pane_id: Some(id), ..
                    } => {
                        if id != owned2 {
                            ControlResponse::err(format!("pane {id} not found"))
                        } else if !grants2
                            .scope_for_full(&id.to_string(), tieline::unix_now_secs(), None, peer)
                            .allows_read()
                        {
                            ControlResponse::err(format!("pane {id} is private"))
                        } else {
                            ControlResponse::ok(json!({ "pane_id": id, "text": "shared win2" }))
                        }
                    }
                    ControlRequest::Status { pane_id: Some(id) } => {
                        if id != owned2 {
                            ControlResponse::err(format!("pane {id} not found"))
                        } else {
                            ControlResponse::ok(
                                json!({ "pane_id": id, "status": "idle", "tail": "" }),
                            )
                        }
                    }
                    ControlRequest::Send { pane_id: id, text } => {
                        if id != owned2 {
                            ControlResponse::err(format!("pane {id} not found"))
                        } else if !grants2
                            .scope_for_full(&id.to_string(), tieline::unix_now_secs(), None, peer)
                            .allows_write()
                        {
                            ControlResponse::err(format!("pane {id} is private"))
                        } else {
                            ControlResponse::ok(json!({ "pane_id": id, "bytes": text.len() }))
                        }
                    }
                    ControlRequest::ProposeSend { pane_id: id, .. } => {
                        if id != owned2 {
                            ControlResponse::err(format!("pane {id} not found"))
                        } else {
                            ControlResponse::ok(json!({ "pane_id": id, "proposed": true }))
                        }
                    }
                    ControlRequest::Notify {
                        pane_id: Some(id), ..
                    } => {
                        if id != owned2 {
                            ControlResponse::err(format!("pane {id} not found"))
                        } else {
                            ControlResponse::ok(json!({ "notified": true, "owner": 2 }))
                        }
                    }
                    _ => ControlResponse::ok(json!({})),
                };
                let _ = p.reply.send(resp);
            }
        });

        let srv1 = ControlServer::start_in_dir(&dir, &tieline_dir, tx1).unwrap();
        let wid2 = srv1.shared.register_window(tx2);
        let srv2 = ControlServer {
            shared: Arc::clone(&srv1.shared),
            window_id: wid2,
        };
        let sock = dir.join("edda.sock");

        // All pane-targeted ops for pane 2 must route past Window 1 to Window 2.
        match send_request(
            &sock,
            &ControlRequest::Read {
                pane_id: Some(2),
                lines: 10,
                redact: true,
                cursor: None,
                max_bytes: None,
            },
        )
        .unwrap()
        {
            ControlResponse::Ok { data, .. } => assert_eq!(data["text"], "shared win2"),
            other => panic!("expected shared win2 read, got {other:?}"),
        }

        match send_request(
            &sock,
            &ControlRequest::Send {
                pane_id: 2,
                text: "echo ok\r".into(),
            },
        )
        .unwrap()
        {
            ControlResponse::Ok { data, .. } => assert_eq!(data["bytes"], 8),
            other => panic!("expected shared win2 send, got {other:?}"),
        }

        match send_request(
            &sock,
            &ControlRequest::ProposeSend {
                pane_id: 2,
                text: "ls".into(),
                reason: None,
            },
        )
        .unwrap()
        {
            ControlResponse::Ok { data, .. } => assert_eq!(data["proposed"], true),
            other => panic!("expected shared win2 propose, got {other:?}"),
        }

        match send_request(
            &sock,
            &ControlRequest::Notify {
                pane_id: Some(2),
                message: "done".into(),
            },
        )
        .unwrap()
        {
            ControlResponse::Ok { data, .. } => assert_eq!(data["owner"], 2),
            other => panic!("expected shared win2 notify, got {other:?}"),
        }

        // Window 1's ungranted pane 1 still enforces privacy.
        match send_request(
            &sock,
            &ControlRequest::Read {
                pane_id: Some(1),
                lines: 10,
                redact: true,
                cursor: None,
                max_bytes: None,
            },
        )
        .unwrap()
        {
            ControlResponse::Error { error, .. } => assert!(error.contains("is private")),
            other => panic!("expected pane 1 private error, got {other:?}"),
        }

        drop(srv2);
        drop(srv1);
        let _ = h1.join();
        let _ = h2.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn wait_confirmed_pending_id_wakes_immediately_on_approval_or_denial() {
        let dir = std::env::temp_dir().join(format!("edda-wait-confirm-{}", std::process::id()));
        let tieline_dir = dir.join("tieline");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (tx, rx) = async_channel::unbounded::<PendingControlRequest>();
        let responder = std::thread::spawn(move || {
            while let Ok(p) = rx.recv_blocking() {
                let resp = match p.request {
                    ControlRequest::Send { pane_id: 7, .. } => {
                        ControlResponse::requires_confirmation_with_pending(
                            "confirm needed",
                            "pending-ctrl-1",
                        )
                    }
                    _ => ControlResponse::ok(json!({})),
                };
                let _ = p.reply.send(resp);
            }
        });

        let srv = ControlServer::start_in_dir(&dir, &tieline_dir, tx).unwrap();
        let sock = dir.join("edda.sock");

        // 1. Register pending confirmation and verify send_request preserves pending_id + RequiresConfirmation.
        let pid1 = srv.register_pending_confirmation("send to pane 7", Duration::from_secs(30));
        assert_eq!(pid1, "pending-ctrl-1");
        assert_eq!(
            srv.pending_confirmation_status(&pid1).map(|s| s.status),
            Some(PendingConfirmStatus::Pending)
        );
        let r = send_request(
            &sock,
            &ControlRequest::Send {
                pane_id: 7,
                text: "echo hi".to_owned(),
            },
        )
        .unwrap();
        assert_eq!(r.error_code(), Some(ControlErrorCode::RequiresConfirmation));
        assert_eq!(r.pending_id(), Some("pending-ctrl-1"));

        // 2. Spawn resolver thread that approves after a brief delay; Wait must resolve immediately.
        let shared = Arc::clone(&srv.shared);
        let resolver = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            let ok = shared.pending_confirms.lock().unwrap().resolve(
                "pending-ctrl-1",
                PendingConfirmStatus::Approved,
                Some("approved by human".to_owned()),
                Instant::now(),
            );
            assert!(ok);
            shared.notify_state_changed();
        });

        let wait_resp = send_request(
            &sock,
            &ControlRequest::Wait {
                pane_id: None,
                until: "confirmed:pending-ctrl-1".to_owned(),
                timeout_secs: 5,
            },
        )
        .unwrap();
        match wait_resp {
            ControlResponse::Ok { data, .. } => {
                assert_eq!(data["matched"], true);
                assert_eq!(data["status"], "confirmed");
                assert_eq!(data["outcome"], "approved");
                assert_eq!(data["pending_id"], "pending-ctrl-1");
            }
            other => panic!("expected confirmed Ok response, got {other:?}"),
        }
        let _ = resolver.join();

        // 3. Denied pending confirmation surfaces ProtectedDenied, unknown surfaces NotFound.
        let pid2 = srv.register_pending_confirmation("blocked op", Duration::from_secs(30));
        assert!(srv.resolve_pending_confirmation(
            &pid2,
            PendingConfirmStatus::Denied,
            Some("denied by user".to_owned())
        ));
        let denied_wait = send_request(
            &sock,
            &ControlRequest::Wait {
                pane_id: None,
                until: format!("confirmed:{pid2}"),
                timeout_secs: 2,
            },
        )
        .unwrap();
        assert_eq!(
            denied_wait.error_code(),
            Some(ControlErrorCode::ProtectedDenied)
        );

        let missing_wait = send_request(
            &sock,
            &ControlRequest::Wait {
                pane_id: None,
                until: "confirmed:does-not-exist".to_owned(),
                timeout_secs: 2,
            },
        )
        .unwrap();
        assert_eq!(missing_wait.error_code(), Some(ControlErrorCode::NotFound));

        drop(srv);
        let _ = responder.join();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_window_read_without_pane_id_continues_when_window1_returns_not_found() {
        let dir =
            std::env::temp_dir().join(format!("edda-router-read-none-{}", std::process::id()));
        let tieline_dir = dir.join("tieline");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let (tx1, rx1) = async_channel::unbounded::<PendingControlRequest>();
        let (tx2, rx2) = async_channel::unbounded::<PendingControlRequest>();

        let h1 = std::thread::spawn(move || {
            while let Ok(p) = rx1.recv_blocking() {
                let resp = match p.request {
                    ControlRequest::Read { pane_id: None, .. } => {
                        if let Some(&pid) = p.metadata.target_panes.first() {
                            ControlResponse::err(format!("pane {pid} not found"))
                        } else {
                            ControlResponse::err("no active pane")
                        }
                    }
                    _ => ControlResponse::ok(json!({})),
                };
                let _ = p.reply.send(resp);
            }
        });

        let h2 = std::thread::spawn(move || {
            while let Ok(p) = rx2.recv_blocking() {
                let resp = match p.request {
                    ControlRequest::Read { pane_id: None, .. } => {
                        if p.metadata.target_panes == vec![22] {
                            ControlResponse::ok(
                                json!({ "pane_id": 22, "text": "from win2 via meta" }),
                            )
                        } else {
                            ControlResponse::err("pane not found")
                        }
                    }
                    _ => ControlResponse::ok(json!({})),
                };
                let _ = p.reply.send(resp);
            }
        });

        let srv1 = ControlServer::start_in_dir(&dir, &tieline_dir, tx1).unwrap();
        let wid2 = srv1.shared.register_window(tx2);
        let srv2 = ControlServer {
            shared: Arc::clone(&srv1.shared),
            window_id: wid2,
        };

        let tl_req = tieline::Request::new(
            "read",
            json!({
                "pane_ids": [22],
                "lines": 10,
                "redact": true,
            }),
        )
        .with_id(77);
        let mut session =
            connect_session_retry_eintr(srv1.socket_path(), Duration::from_secs(5)).unwrap();
        let tl_resp =
            call_session_retry_eintr(&mut session, &tl_req, Duration::from_secs(5), |_| {})
                .unwrap();
        assert!(tl_resp.ok, "expected window 2 read to succeed: {tl_resp:?}");
        assert_eq!(
            tl_resp
                .data
                .as_ref()
                .and_then(|d| d.get("text"))
                .and_then(Value::as_str),
            Some("from win2 via meta")
        );

        drop(session);
        drop(srv2);
        drop(srv1);
        let _ = h1.join();
        let _ = h2.join();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
