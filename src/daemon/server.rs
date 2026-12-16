//! Persistent PTY daemon server (`edda daemon`) — owns live OS PTYs across Edda restarts.

use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};

use crate::pty::PtyWriter;

use super::protocol::{
    ClientReq, DaemonInfo, DaemonPaneInfo, DaemonResp, Frame, PROTOCOL_VERSION, TAG_DATA, TAG_JSON,
    read_frame, write_data, write_json,
};

/// Raw VT bytes kept per PTY so re-attaching Edda windows recover screen + scrollback + modes.
const REPLAY_CAP_BYTES: usize = 256 * 1024;
/// Auto-exit daemon after this long with zero live panes and zero connected clients.
const IDLE_SHUTDOWN_SECS: u64 = 60;
/// Maximum queued outbound bytes per attached subscriber before applying backpressure.
const OUTBOX_CAP_BYTES: usize = 2 * 1024 * 1024;
/// Coalesce adjacent PTY output chunks up to 256 KiB per wire frame.
const COALESCE_FRAME_BYTES: usize = 256 * 1024;
/// Per-write socket timeout so partial writes wake up regularly to check stall progress.
const OUTBOX_WRITE_TIMEOUT: Duration = Duration::from_millis(250);
/// Evict a subscriber only when zero socket write progress occurs for this long.
const OUTBOX_STALL_TIMEOUT: Duration = Duration::from_millis(500);
/// Short condvar wait slice while the PTY fan-out loop waits on a full subscriber queue.
const OUTBOX_WAIT_SLICE: Duration = Duration::from_millis(25);

enum Outgoing {
    Response(DaemonResp),
    Data(Arc<[u8]>),
}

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

impl Outgoing {
    fn write_to(&self, stream: &mut UnixStream) -> std::io::Result<()> {
        match self {
            Self::Response(response) => write_json(stream, response),
            Self::Data(bytes) => write_data(stream, bytes),
        }
    }

    fn into_frame(self) -> std::io::Result<OutgoingFrame> {
        match self {
            Self::Response(response) => {
                let bytes = serde_json::to_vec(&response)
                    .map_err(|e| std::io::Error::new(ErrorKind::InvalidData, e))?;
                Ok(OutgoingFrame::Json(bytes))
            }
            Self::Data(bytes) => Ok(OutgoingFrame::Data(bytes.to_vec())),
        }
    }
}

enum OutgoingFrame {
    Json(Vec<u8>),
    Data(Vec<u8>),
}

impl OutgoingFrame {
    fn byte_len(&self) -> usize {
        match self {
            Self::Json(bytes) | Self::Data(bytes) => bytes.len(),
        }
    }

    fn encode_into(&self, buf: &mut Vec<u8>) -> std::io::Result<()> {
        let (tag, payload) = match self {
            Self::Json(bytes) => (TAG_JSON, bytes.as_slice()),
            Self::Data(bytes) => (TAG_DATA, bytes.as_slice()),
        };
        let len = u32::try_from(payload.len())
            .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "frame too large"))?;
        buf.clear();
        buf.reserve(5 + payload.len());
        buf.extend_from_slice(&len.to_le_bytes());
        buf.push(tag);
        buf.extend_from_slice(payload);
        Ok(())
    }
}

struct OutboxQueue {
    frames: VecDeque<OutgoingFrame>,
    pending_bytes: usize,
    closed: bool,
    in_flight: bool,
    last_progress: Instant,
}

impl OutboxQueue {
    fn new() -> Self {
        Self {
            frames: VecDeque::new(),
            pending_bytes: 0,
            closed: false,
            in_flight: false,
            last_progress: Instant::now(),
        }
    }

    fn is_stalled(&self, now: Instant) -> bool {
        self.in_flight && now.saturating_duration_since(self.last_progress) >= OUTBOX_STALL_TIMEOUT
    }

    fn can_push(&self, incoming_bytes: usize) -> bool {
        self.pending_bytes.saturating_add(incoming_bytes) <= OUTBOX_CAP_BYTES
            || (self.frames.is_empty() && !self.in_flight)
    }

    fn push(&mut self, frame: OutgoingFrame) {
        if self.frames.is_empty() && !self.in_flight {
            self.last_progress = Instant::now();
        }
        match frame {
            OutgoingFrame::Data(bytes) => {
                if let Some(OutgoingFrame::Data(prev)) = self.frames.back_mut()
                    && prev.len() + bytes.len() <= COALESCE_FRAME_BYTES
                {
                    prev.extend_from_slice(&bytes);
                    self.pending_bytes += bytes.len();
                    return;
                }
                self.pending_bytes += bytes.len();
                self.frames.push_back(OutgoingFrame::Data(bytes));
            }
            OutgoingFrame::Json(bytes) => {
                self.pending_bytes += bytes.len();
                self.frames.push_back(OutgoingFrame::Json(bytes));
            }
        }
    }
}

type OutboxShared = Arc<(Mutex<OutboxQueue>, Condvar)>;

// One FIFO per attached connection, including replay, live data and exit.
// The PTY reader never waits on healthy sockets. Short-lived list/ping clients
// don't need a worker.
struct Outbox {
    socket: UnixStream,
    shared: Option<OutboxShared>,
    worker: Option<thread::JoinHandle<()>>,
}

enum TrySendData {
    Sent,
    Closed,
    Full(OutboxShared),
}

impl Outbox {
    fn new(socket: UnixStream) -> Self {
        Self {
            socket,
            shared: None,
            worker: None,
        }
    }

    fn start(&mut self) -> std::io::Result<()> {
        if self.shared.is_some() {
            return Ok(());
        }
        let mut socket = self.socket.try_clone()?;
        let _ = socket.set_write_timeout(Some(OUTBOX_WRITE_TIMEOUT));
        let shared = Arc::new((Mutex::new(OutboxQueue::new()), Condvar::new()));
        let worker_shared = Arc::clone(&shared);
        let worker = thread::Builder::new()
            .name("edda-daemon-output".into())
            .spawn(move || {
                let mut buf = Vec::with_capacity(64 * 1024);
                loop {
                    let frame = {
                        let (lock, cvar) = &*worker_shared;
                        let mut q = lock
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        while q.frames.is_empty() && !q.closed {
                            q = cvar
                                .wait(q)
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                        }
                        let Some(frame) = q.frames.pop_front() else {
                            break;
                        };
                        q.pending_bytes = q.pending_bytes.saturating_sub(frame.byte_len());
                        q.in_flight = true;
                        q.last_progress = Instant::now();
                        cvar.notify_all();
                        frame
                    };

                    if frame.encode_into(&mut buf).is_err() {
                        let (lock, cvar) = &*worker_shared;
                        if let Ok(mut q) = lock.lock() {
                            q.in_flight = false;
                            q.closed = true;
                            q.frames.clear();
                            q.pending_bytes = 0;
                            cvar.notify_all();
                        }
                        let _ = socket.shutdown(Shutdown::Both);
                        break;
                    }

                    let mut pos = 0usize;
                    let mut last_progress = Instant::now();
                    let mut fatal = false;
                    while pos < buf.len() {
                        match socket.write(&buf[pos..]) {
                            Ok(0) => {
                                fatal = true;
                                break;
                            }
                            Ok(n) => {
                                pos += n;
                                let now = Instant::now();
                                last_progress = now;
                                if let Ok(mut q) = worker_shared.0.lock() {
                                    q.last_progress = now;
                                }
                            }
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    ErrorKind::WouldBlock
                                        | ErrorKind::TimedOut
                                        | ErrorKind::Interrupted
                                ) =>
                            {
                                if last_progress.elapsed() >= OUTBOX_STALL_TIMEOUT {
                                    fatal = true;
                                    break;
                                }
                            }
                            Err(_) => {
                                fatal = true;
                                break;
                            }
                        }
                    }

                    let (lock, cvar) = &*worker_shared;
                    if let Ok(mut q) = lock.lock() {
                        q.in_flight = false;
                        if fatal {
                            q.closed = true;
                            q.frames.clear();
                            q.pending_bytes = 0;
                        }
                        cvar.notify_all();
                    }
                    if fatal {
                        let _ = socket.shutdown(Shutdown::Both);
                        break;
                    }
                }
            })?;
        self.shared = Some(shared);
        self.worker = Some(worker);
        Ok(())
    }

    fn flush_and_close(&mut self) {
        if let Some(shared) = self.shared.take() {
            let (lock, cvar) = &*shared;
            if let Ok(mut q) = lock.lock() {
                q.closed = true;
                cvar.notify_all();
            }
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }

    fn try_send_data(&mut self, bytes: &[u8]) -> TrySendData {
        let Some(shared) = &self.shared else {
            return if write_data(&mut self.socket, bytes).is_ok() {
                TrySendData::Sent
            } else {
                let _ = self.socket.shutdown(Shutdown::Both);
                TrySendData::Closed
            };
        };
        let (lock, cvar) = &**shared;
        let Ok(mut q) = lock.lock() else {
            let _ = self.socket.shutdown(Shutdown::Both);
            return TrySendData::Closed;
        };
        if q.closed {
            return TrySendData::Closed;
        }
        if q.can_push(bytes.len()) {
            q.push(OutgoingFrame::Data(bytes.to_vec()));
            cvar.notify_one();
            return TrySendData::Sent;
        }
        if q.is_stalled(Instant::now()) {
            q.closed = true;
            q.frames.clear();
            q.pending_bytes = 0;
            cvar.notify_all();
            drop(q);
            let _ = self.socket.shutdown(Shutdown::Both);
            return TrySendData::Closed;
        }
        TrySendData::Full(Arc::clone(shared))
    }

    fn send(&mut self, frame: Outgoing) -> std::io::Result<()> {
        let Some(shared) = &self.shared else {
            return frame.write_to(&mut self.socket);
        };
        let frame = frame.into_frame()?;
        let frame_bytes = frame.byte_len();
        let (lock, cvar) = &**shared;
        let mut q = lock
            .lock()
            .map_err(|_| std::io::Error::other("outbox mutex poisoned"))?;
        loop {
            if q.closed {
                return Err(std::io::Error::other("subscriber closed"));
            }
            if q.can_push(frame_bytes) {
                q.push(frame);
                cvar.notify_one();
                return Ok(());
            }
            if q.is_stalled(Instant::now()) {
                q.closed = true;
                q.frames.clear();
                q.pending_bytes = 0;
                cvar.notify_all();
                drop(q);
                let _ = self.socket.shutdown(Shutdown::Both);
                return Err(std::io::Error::other("subscriber stalled"));
            }
            let (guard, _) = cvar
                .wait_timeout(q, OUTBOX_WAIT_SLICE)
                .map_err(|_| std::io::Error::other("outbox mutex poisoned"))?;
            q = guard;
        }
    }
}

impl Drop for Outbox {
    fn drop(&mut self) {
        self.flush_and_close();
    }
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
    shell_pid: Option<u32>,
    direct_command: bool,
    alive: Arc<AtomicBool>,
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    writer: PtyWriter,
    child: Mutex<Box<dyn Child + Send + Sync>>,
    replay: Arc<Mutex<ReplayBuffer>>,
    subscribers: Arc<Mutex<Vec<Subscriber>>>,
    detached_since: Arc<Mutex<Option<Instant>>>,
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
                let _ = s.send(Outgoing::Response(DaemonResp::Exited { id: self.id }));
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

struct ServerState {
    panes: Mutex<HashMap<u64, Arc<DaemonPty>>>,
    next_pane_id: AtomicU64,
    next_sub_id: AtomicU64,
    active_conns: AtomicUsize,
    shutdown: AtomicBool,
    retire_when_idle: AtomicBool,
    wake_write: OwnedFd,
    spawn_gate: RwLock<()>,
    shutdown_done: (Mutex<Option<Result<(), String>>>, Condvar),
    shutdown_replies_pending: (Mutex<usize>, Condvar),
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
    fn new(wake_write: OwnedFd) -> Self {
        Self {
            panes: Mutex::new(HashMap::new()),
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

    fn spawn_pty(
        &self,
        cwd: &Path,
        PtyDimensions {
            cols,
            rows,
            width_px,
            height_px,
        }: PtyDimensions,
        PtyCommand {
            direct_command,
            program,
            args,
            env,
        }: PtyCommand<'_>,
        initial: Subscriber,
    ) -> Result<Arc<DaemonPty>, String> {
        // Keep the permit until registration. Shutdown drains only after all
        // admitted spawns have either registered their PTY or failed.
        let _permit = self.enter_spawn()?;
        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows: rows.max(4),
                cols: cols.max(10),
                pixel_width: width_px,
                pixel_height: height_px,
            })
            .map_err(|e| format!("openpty failed: {e}"))?;

        let mut cmd = CommandBuilder::new(program);
        for a in args {
            cmd.arg(a);
        }
        if cwd.is_dir() {
            cmd.cwd(cwd);
        }
        cmd.env_remove("EDDA_PROFILE");
        cmd.env_remove("EDDA_PROFILE_INIT");
        for (k, v) in env {
            cmd.env(k, v);
        }

        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| format!("clone reader failed: {e}"))?;
        // A blocked PTY must never prevent the socket loop from reading Kill or Detach.
        let sink = pair
            .master
            .take_writer()
            .map_err(|e| format!("take writer failed: {e}"))?;
        let master = Arc::new(Mutex::new(pair.master));
        let writer = PtyWriter::for_master(sink, None, &master)?;

        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| format!("spawn {program} failed: {e}"))?;
        let shell_pid = child.process_id();
        drop(pair.slave);

        let id = self.next_pane_id.fetch_add(1, Ordering::Relaxed);
        let alive = Arc::new(AtomicBool::new(true));
        let replay = Arc::new(Mutex::new(ReplayBuffer::default()));
        let subscribers = Arc::new(Mutex::new(vec![initial]));
        let detached_since = Arc::new(Mutex::new(None));

        let pty = Arc::new(DaemonPty {
            profile: env
                .iter()
                .find(|(k, _)| k == "EDDA_PROFILE")
                .map(|(_, v)| v.clone()),
            id,
            shell_pid,
            direct_command,
            alive: Arc::clone(&alive),
            master,
            writer,
            child: Mutex::new(child),
            replay: Arc::clone(&replay),
            subscribers: Arc::clone(&subscribers),
            detached_since: Arc::clone(&detached_since),
        });

        // Background PTY reader: stores in ring buffer + fans out to live subscribers.
        thread::Builder::new()
            .name(format!("edda-daemon-pty-{id}"))
            .spawn(move || {
                let mut buf = [0u8; 32 * 1024];
                let mut targets: Vec<(u64, Arc<Mutex<Outbox>>)> = Vec::new();
                let mut pending: Vec<(u64, Arc<Mutex<Outbox>>, OutboxShared)> = Vec::new();
                let mut dead: Vec<u64> = Vec::new();
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let slice = &buf[..n];
                            // Select recipients under the same lock as snapshot_and_attach.
                            // Each chunk goes to a new client via replay or live delivery exactly once.
                            targets.clear();
                            if let Ok(mut replay) = replay.lock() {
                                replay.end += n as u64;
                                let ring = &mut replay.bytes;
                                if slice.len() >= REPLAY_CAP_BYTES {
                                    ring.clear();
                                    ring.extend(&slice[slice.len() - REPLAY_CAP_BYTES..]);
                                } else {
                                    let overflow =
                                        (ring.len() + slice.len()).saturating_sub(REPLAY_CAP_BYTES);
                                    if overflow > 0 {
                                        ring.drain(..overflow);
                                    }
                                    ring.extend(slice);
                                }
                                if let Ok(subs) = subscribers.lock() {
                                    targets.extend(
                                        subs.iter().map(|s| (s.sub_id, Arc::clone(&s.stream))),
                                    );
                                }
                            }
                            if targets.is_empty() {
                                continue;
                            }
                            pending.clear();
                            dead.clear();
                            // Pass 1: non-blocking push so healthy subscribers receive immediately.
                            for (sid, stream) in targets.drain(..) {
                                let res = stream.lock().ok().map(|mut s| s.try_send_data(slice));
                                match res {
                                    Some(TrySendData::Sent) => {}
                                    Some(TrySendData::Closed) | None => dead.push(sid),
                                    Some(TrySendData::Full(shared)) => {
                                        pending.push((sid, stream, shared));
                                    }
                                }
                            }
                            // Pass 2: wait in 25 ms slices on full queues while progress continues.
                            while !pending.is_empty() {
                                {
                                    let (_, _, ref first_shared) = pending[0];
                                    let (lock, cvar) = &**first_shared;
                                    if let Ok(q) = lock.lock() {
                                        let now = Instant::now();
                                        if !q.closed
                                            && !q.can_push(slice.len())
                                            && !q.is_stalled(now)
                                        {
                                            let _ = cvar.wait_timeout(q, OUTBOX_WAIT_SLICE);
                                        }
                                    }
                                }
                                let now = Instant::now();
                                let mut idx = 0;
                                while idx < pending.len() {
                                    let (sid, stream, shared) = &pending[idx];
                                    let (lock, cvar) = &**shared;
                                    let mut remove = false;
                                    let mut is_dead = false;
                                    if let Ok(mut q) = lock.lock() {
                                        if q.closed {
                                            is_dead = true;
                                            remove = true;
                                        } else if q.can_push(slice.len()) {
                                            q.push(OutgoingFrame::Data(slice.to_vec()));
                                            cvar.notify_one();
                                            remove = true;
                                        } else if q.is_stalled(now) {
                                            q.closed = true;
                                            q.frames.clear();
                                            q.pending_bytes = 0;
                                            cvar.notify_all();
                                            is_dead = true;
                                            remove = true;
                                        }
                                    } else {
                                        is_dead = true;
                                        remove = true;
                                    }
                                    if is_dead {
                                        if let Ok(s) = stream.lock() {
                                            let _ = s.socket.shutdown(Shutdown::Both);
                                        }
                                        dead.push(*sid);
                                    }
                                    if remove {
                                        pending.swap_remove(idx);
                                    } else {
                                        idx += 1;
                                    }
                                }
                            }
                            if !dead.is_empty()
                                && let Ok(mut subs) = subscribers.lock()
                            {
                                subs.retain(|s| !dead.contains(&s.sub_id));
                                if subs.is_empty()
                                    && let Ok(mut d) = detached_since.lock()
                                {
                                    d.get_or_insert_with(Instant::now);
                                }
                            }
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                alive.store(false, Ordering::Release);
                let drained: Vec<Subscriber> = subscribers
                    .lock()
                    .map(|mut subs| std::mem::take(&mut *subs))
                    .unwrap_or_default();
                for sub in drained {
                    if let Ok(mut s) = sub.stream.lock() {
                        let _ = s.send(Outgoing::Response(DaemonResp::Exited { id }));
                    }
                }
            })
            .map_err(|e| {
                // The caller holds the initial subscriber's stream lock.
                if let Ok(mut child) = pty.child.lock()
                    && child.kill().is_ok()
                {
                    let _ = child.wait();
                }
                format!("spawn daemon pty reader failed: {e}")
            })?;

        self.panes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id, Arc::clone(&pty));
        Ok(pty)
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
        for pty in &to_kill {
            pty.kill();
        }
        drop(to_kill);
        if reaped {
            trim_allocator();
        }
    }

    fn kill_all_panes(&self) {
        let all = {
            let mut panes = self
                .panes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut *panes)
        };
        for pty in all.into_values() {
            pty.kill();
        }
    }
}

fn daemon_lock_path(socket_path: &Path) -> OsString {
    let mut os = socket_path.as_os_str().to_os_string();
    os.push(".lock");
    os
}

fn create_wake_pipe() -> Result<(OwnedFd, OwnedFd), String> {
    let mut fds = [-1 as libc::c_int; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(format!("pipe failed: {}", std::io::Error::last_os_error()));
    }
    let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    for fd in [read_fd.as_raw_fd(), write_fd.as_raw_fd()] {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == -1
        {
            return Err(format!(
                "fcntl F_SETFD failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if fl == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) } == -1 {
            return Err(format!(
                "fcntl F_SETFL failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok((read_fd, write_fd))
}

pub fn run_daemon_server(socket_path: &Path, detached_ttl: Option<Duration>) -> Result<(), String> {
    if let Some(parent) = socket_path.parent() {
        super::ensure_secure_daemon_dir(parent)?;
    }
    let uid = unsafe { libc::geteuid() };
    let lock_path = daemon_lock_path(socket_path);
    if let Ok(meta) = std::fs::symlink_metadata(&lock_path)
        && (meta.file_type().is_symlink() || !meta.is_file() || meta.uid() != uid)
    {
        return Err(format!(
            "unsafe daemon lock path {}",
            Path::new(&lock_path).display()
        ));
    }
    let lock_file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock_path)
        .map_err(|e| format!("open lock {}: {e}", Path::new(&lock_path).display()))?;

    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == ErrorKind::Interrupted {
            continue;
        }
        if err.kind() != ErrorKind::WouldBlock {
            return Err(format!("lock {}: {err}", Path::new(&lock_path).display()));
        }
        // A successful connect alone can hit the backlog of a closing listener.
        if super::client::ping_daemon(socket_path) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "daemon lock held on {} but socket unreachable",
                socket_path.display()
            ));
        }
        thread::sleep(Duration::from_millis(15));
    }

    // If another live daemon is already listening on this socket, exit cleanly.
    if let Ok(meta) = socket_path.symlink_metadata() {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "daemon socket {} is a symlink",
                socket_path.display()
            ));
        }
        if UnixStream::connect(socket_path).is_ok() {
            return Ok(());
        }
        let _ = std::fs::remove_file(socket_path);
    }

    let listener = UnixListener::bind(socket_path)
        .map_err(|e| format!("bind {}: {e}", socket_path.display()))?;
    std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod 0600 {}: {e}", socket_path.display()))?;
    let sock_meta = socket_path
        .symlink_metadata()
        .map_err(|e| format!("stat socket {}: {e}", socket_path.display()))?;
    if sock_meta.file_type().is_symlink()
        || sock_meta.uid() != uid
        || (sock_meta.permissions().mode() & 0o777) != 0o600
    {
        let _ = std::fs::remove_file(socket_path);
        return Err(format!(
            "daemon socket {} has unsafe permissions or ownership",
            socket_path.display()
        ));
    }
    let _ = listener.set_nonblocking(true);

    let (wake_read, wake_write) = create_wake_pipe()?;
    let listener_fd = listener.as_raw_fd();
    let wake_read_fd = wake_read.as_raw_fd();
    let state = Arc::new(ServerState::new(wake_write));
    let mut idle_since: Option<Instant> = None;

    while !state.shutdown.load(Ordering::Acquire) {
        let mut pfds = [
            libc::pollfd {
                fd: listener_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake_read_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let ready = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 1000) };
        if ready > 0 && (pfds[1].revents & libc::POLLIN) != 0 {
            let mut drain = [0u8; 64];
            while unsafe {
                libc::read(
                    wake_read_fd,
                    drain.as_mut_ptr().cast::<libc::c_void>(),
                    drain.len(),
                )
            } > 0
            {}
        }
        if state.shutdown.load(Ordering::Acquire) {
            break;
        }
        if ready > 0 && (pfds[0].revents & libc::POLLIN) != 0 {
            loop {
                if state.shutdown.load(Ordering::Acquire) {
                    break;
                }
                match listener.accept() {
                    Ok((stream, _)) => {
                        idle_since = None;
                        let _ = stream.set_nonblocking(false);
                        // Bounded write timeout prevents a stalled subscriber from freezing the PTY reader thread.
                        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                        let st = Arc::clone(&state);
                        st.active_conns.fetch_add(1, Ordering::AcqRel);
                        if thread::Builder::new()
                            .name("edda-daemon-client".to_owned())
                            .spawn(move || {
                                let conn = ActiveConnGuard(st);
                                handle_client(conn.0.as_ref(), stream);
                            })
                            .is_err()
                        {
                            state.active_conns.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(e)
                        if matches!(
                            e.kind(),
                            ErrorKind::Interrupted
                                | ErrorKind::ConnectionAborted
                                | ErrorKind::ConnectionReset
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(50));
                        break;
                    }
                }
            }
        }
        state.prune_dead_and_expired_panes(detached_ttl);
        if state.active_conns.load(Ordering::Acquire) == 0 && !state.has_live_panes() {
            let start = *idle_since.get_or_insert_with(Instant::now);
            if (state.retire_when_idle.load(Ordering::Acquire)
                || start.elapsed() >= Duration::from_secs(IDLE_SHUTDOWN_SECS))
                && state.retire_if_empty(0)
            {
                break;
            }
        } else {
            idle_since = None;
        }
    }

    state.shutdown.store(true, Ordering::Release);
    drop(listener);
    let result = match std::fs::remove_file(socket_path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("unlink {}: {e}", socket_path.display())),
    };
    drop(lock_file);
    // The socket can be rebound while old children finish. No new spawn
    // can pass enter_spawn after this barrier, even on an existing stream.
    drop(
        state
            .spawn_gate
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    state.kill_all_panes();
    state.signal_shutdown_done(result.clone());
    state.wait_shutdown_replies(Duration::from_millis(200));
    result
}

fn handle_client(state: &ServerState, mut read_stream: UnixStream) {
    let Ok(write_clone) = read_stream.try_clone() else {
        return;
    };
    let write_stream = Arc::new(Mutex::new(Outbox::new(write_clone)));
    let sub_id = state.next_sub_id.fetch_add(1, Ordering::Relaxed);
    let mut attached: Option<Arc<DaemonPty>> = None;

    while let Ok(frame) = read_frame(&mut read_stream) {
        match frame {
            Frame::Data(bytes) => {
                if let Some(pty) = &attached
                    && pty.writer.input(bytes.into()).is_err()
                {
                    // Do not silently drop input or block the client handler on a full queue.
                    let _ = read_stream.shutdown(Shutdown::Both);
                    break;
                }
            }
            Frame::Resize {
                cols,
                rows,
                width_px,
                height_px,
            } => {
                if let Some(pty) = &attached
                    && let Ok(master) = pty.master.lock()
                {
                    let _ = master.resize(PtySize {
                        rows: rows.max(4),
                        cols: cols.max(10),
                        pixel_width: width_px,
                        pixel_height: height_px,
                    });
                }
            }
            Frame::Json(raw) => {
                let Ok(req) = serde_json::from_slice::<ClientReq>(&raw) else {
                    let _ = send_resp(
                        &write_stream,
                        &DaemonResp::Error {
                            message: "invalid request json".to_owned(),
                        },
                    );
                    continue;
                };
                match req {
                    ClientReq::Ping => {
                        if state.shutdown.load(Ordering::Acquire) {
                            break;
                        }
                        let _ = send_resp(
                            &write_stream,
                            &DaemonResp::Pong {
                                version: PROTOCOL_VERSION,
                                pid: std::process::id(),
                                info: Some(DaemonInfo::current()),
                                retiring: state.retire_when_idle.load(Ordering::Acquire),
                            },
                        );
                    }
                    ClientReq::List => {
                        let panes: Vec<DaemonPaneInfo> = state
                            .panes
                            .lock()
                            .map(|map| {
                                map.values()
                                    .map(|p| DaemonPaneInfo {
                                        id: p.id,
                                        shell_pid: p.shell_pid,
                                        alive: p.alive.load(Ordering::Acquire),
                                        attached_clients: Some(p.attached_count()),
                                        detached_secs: p.detached_elapsed().map(|d| d.as_secs()),
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        let _ = send_resp(&write_stream, &DaemonResp::PaneList { panes });
                    }
                    ClientReq::Spawn {
                        cwd,
                        cols,
                        rows,
                        width_px,
                        height_px,
                        direct_command,
                        program,
                        args,
                        env,
                    } => {
                        if let Some(prev) = attached.take() {
                            prev.detach_subscriber(sub_id);
                        }
                        // Register before the reader starts, even for a command that
                        // exits immediately. Hold the socket until Attached is queued.
                        let Ok(mut s) = write_stream.lock() else {
                            break;
                        };
                        if s.start().is_err() {
                            break;
                        }
                        let initial = Subscriber {
                            sub_id,
                            stream: Arc::clone(&write_stream),
                        };
                        let response = match state.spawn_pty(
                            &cwd,
                            PtyDimensions {
                                cols,
                                rows,
                                width_px,
                                height_px,
                            },
                            PtyCommand {
                                direct_command,
                                program: &program,
                                args: &args,
                                env: &env,
                            },
                            initial,
                        ) {
                            Ok(pty) => {
                                let response = DaemonResp::Attached {
                                    id: pty.id,
                                    profile: pty.profile.clone(),
                                    shell_pid: pty.shell_pid,
                                    alive: true,
                                    direct_command,
                                    device_replies: true,
                                    replay_len: 0,
                                    replay_end: Some(0),
                                };
                                attached = Some(pty);
                                response
                            }
                            Err(message) => DaemonResp::Error { message },
                        };
                        if s.send(Outgoing::Response(response)).is_err() {
                            break;
                        }
                    }
                    ClientReq::DeviceReply { text } => {
                        // Only the first viewer answers a query on shared streams.
                        if let Some(pty) = &attached
                            && pty
                                .subscribers
                                .lock()
                                .is_ok_and(|subs| subs.first().is_some_and(|s| s.sub_id == sub_id))
                            && pty.writer.device_reply(text.as_bytes().into()).is_err()
                        {
                            break;
                        }
                    }
                    ClientReq::Attach {
                        shared,
                        id,
                        cols,
                        rows,
                        width_px,
                        height_px,
                    } => {
                        if let Some(prev) = attached.take() {
                            prev.detach_subscriber(sub_id);
                        }
                        // Serialize lookup and subscriber registration with KillDetached.
                        // Release the map before writing the replay to the socket.
                        let panes = state.panes.lock().ok();
                        let found = panes.as_ref().and_then(|m| m.get(&id).cloned());
                        let Some(pty) = found else {
                            drop(panes);
                            let _ = send_resp(
                                &write_stream,
                                &DaemonResp::Error {
                                    message: format!("pane {id} not found"),
                                },
                            );
                            continue;
                        };
                        if !shared && pty.attached_count() > 0 {
                            drop(panes);
                            let _ = send_resp(
                                &write_stream,
                                &DaemonResp::Error {
                                    message: format!("pane {id} is already attached"),
                                },
                            );
                            continue;
                        }
                        let alive = pty.alive.load(Ordering::Acquire);
                        if alive && let Ok(master) = pty.master.lock() {
                            let _ = master.resize(PtySize {
                                rows: rows.max(4),
                                cols: cols.max(10),
                                pixel_width: width_px,
                                pixel_height: height_px,
                            });
                        }
                        // Hold write_stream across replay snapshot + subscriber registration so no live
                        // bytes are dropped or reordered between Attached, replay, and live stream.
                        if let Ok(mut s) = write_stream.lock() {
                            if s.start().is_err() {
                                break;
                            }
                            let (replay, end, alive) =
                                pty.snapshot_and_attach(sub_id, Arc::clone(&write_stream));
                            drop(panes);
                            if alive {
                                attached = Some(Arc::clone(&pty));
                            }
                            let response = DaemonResp::Attached {
                                id: pty.id,
                                profile: pty.profile.clone(),
                                shell_pid: pty.shell_pid,
                                alive,
                                direct_command: pty.direct_command,
                                device_replies: true,
                                replay_len: replay.len(),
                                replay_end: Some(end),
                            };
                            if s.send(Outgoing::Response(response)).is_err()
                                || (!replay.is_empty()
                                    && s.send(Outgoing::Data(replay.into())).is_err())
                            {
                                break;
                            }
                            if !alive {
                                let _ =
                                    s.send(Outgoing::Response(DaemonResp::Exited { id: pty.id }));
                            }
                        }
                    }
                    ClientReq::Detach { .. } => {
                        if let Some(prev) = attached.take() {
                            prev.detach_subscriber(sub_id);
                        }
                        let _ = send_resp(&write_stream, &DaemonResp::Ok);
                        break;
                    }
                    ClientReq::KillDetached { id, shell_pid } => {
                        let target = state.panes.lock().ok().and_then(|mut map| {
                            let pty = map.get(&id)?;
                            if pty.shell_pid != shell_pid
                                || !pty.subscribers.lock().ok()?.is_empty()
                            {
                                return None;
                            }
                            map.remove(&id)
                        });
                        let reply = if let Some(pty) = target {
                            pty.kill();
                            drop(pty);
                            trim_allocator();
                            DaemonResp::Ok
                        } else {
                            DaemonResp::Error {
                                message: "Session changed or reattached".into(),
                            }
                        };
                        let _ = send_resp(&write_stream, &reply);
                        break;
                    }
                    ClientReq::Kill { id } => {
                        if let Some(prev) = attached.take() {
                            prev.detach_subscriber(sub_id);
                        }
                        let target = state.panes.lock().ok().and_then(|mut map| map.remove(&id));
                        if let Some(pty) = target {
                            pty.kill();
                            drop(pty);
                            trim_allocator();
                        }
                        let _ = send_resp(&write_stream, &DaemonResp::Ok);
                        break;
                    }
                    ClientReq::RetireWhenIdle { replacement } => {
                        if !DaemonInfo::current().older_than(&replacement) {
                            let _ = send_resp(
                                &write_stream,
                                &DaemonResp::Error {
                                    message: "replacement is not newer".into(),
                                },
                            );
                            continue;
                        }
                        let _reply_guard = state.begin_shutdown_reply();
                        state.retire_when_idle.store(true, Ordering::Release);
                        if !state.retire_if_empty(1) {
                            let _ = send_resp(&write_stream, &DaemonResp::RetirementPending);
                            continue;
                        }
                        // Acknowledge only after the socket is safe to rebind.
                        let reply = match state.wait_shutdown_done(Duration::from_millis(1500)) {
                            Ok(()) => DaemonResp::Ok,
                            Err(message) => DaemonResp::Error { message },
                        };
                        let _ = send_resp(&write_stream, &reply);
                        break;
                    }
                    ClientReq::Shutdown => {
                        if let Some(prev) = attached.take() {
                            prev.detach_subscriber(sub_id);
                        }
                        let _reply_guard = state.begin_shutdown_reply();
                        if !state.shutdown.swap(true, Ordering::AcqRel) {
                            state.wake();
                        }
                        let response = match state.wait_shutdown_done(Duration::from_millis(1500)) {
                            Ok(()) => DaemonResp::Ok,
                            Err(message) => DaemonResp::Error { message },
                        };
                        if let Ok(mut s) = write_stream.lock() {
                            let _ = s.send(Outgoing::Response(response));
                            s.flush_and_close();
                        }
                        break;
                    }
                }
            }
        }
    }

    if let Some(prev) = attached.take() {
        prev.detach_subscriber(sub_id);
    }
}

fn send_resp(stream: &Arc<Mutex<Outbox>>, resp: &DaemonResp) -> std::io::Result<()> {
    stream
        .lock()
        .map_err(|_| std::io::Error::other("stream mutex poisoned"))
        .and_then(|mut s| s.send(Outgoing::Response(resp.clone())))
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
            state: Arc::new(ServerState::new(wake_write)),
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
        });
        self.state.panes.lock().unwrap().insert(id, pty);
        id
    }

    pub(super) fn serve_one(&self, stream: UnixStream) {
        handle_client(self.state.as_ref(), stream);
    }
}

#[cfg(test)]
mod shutdown_tests {
    use super::*;

    #[test]
    fn closing_rejects_spawns_and_never_acknowledges_unconfirmed_shutdown() {
        let (_read, write) = create_wake_pipe().unwrap();
        let state = ServerState::new(write);
        let permit = state.enter_spawn().unwrap();
        assert!(!state.retire_if_empty(0));
        state.shutdown.store(true, Ordering::Release);
        assert!(state.spawn_gate.try_write().is_err());
        drop(permit);
        assert!(state.enter_spawn().is_err());
        assert!(state.wait_shutdown_done(Duration::ZERO).is_err());
        state.signal_shutdown_done(Err("unlink failed".to_owned()));
        assert_eq!(
            state.wait_shutdown_done(Duration::ZERO).unwrap_err(),
            "unlink failed"
        );
    }

    #[test]
    fn outbox_drop_closes_worker_thread_and_socket_fd() {
        use std::io::Read;

        let (srv, mut peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();

        let mut outbox = Outbox::new(srv);
        outbox.start().unwrap();
        outbox.send(Outgoing::Response(DaemonResp::Ok)).unwrap();

        // Dropping Outbox without explicit flush_and_close must wake and join
        // `edda-daemon-output` and close its cloned UnixStream FD so peer sees EOF.
        drop(outbox);

        let Frame::Json(raw) = read_frame(&mut peer).unwrap() else {
            panic!("expected Ok frame");
        };
        assert!(matches!(
            serde_json::from_slice::<DaemonResp>(&raw),
            Ok(DaemonResp::Ok)
        ));
        let mut buf = [0u8; 8];
        assert_eq!(
            peer.read(&mut buf).unwrap(),
            0,
            "expected EOF after Outbox drop"
        );
    }
}
