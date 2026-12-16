//! Persistent PTY daemon server (`edda daemon`) — owns live OS PTYs across Edda restarts.

use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read};
use std::net::Shutdown;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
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
    ClientReq, DaemonInfo, DaemonPaneInfo, DaemonResp, Frame, PROTOCOL_VERSION, read_frame, write_data,
    write_json,
};

/// Raw VT bytes kept per PTY so re-attaching Edda windows recover screen + scrollback + modes.
const REPLAY_CAP_BYTES: usize = 256 * 1024;
/// Auto-exit daemon after this long with zero live panes and zero connected clients.
const IDLE_SHUTDOWN_SECS: u64 = 60;

enum Outgoing {
    Response(DaemonResp),
    Data(Arc<[u8]>),
}

impl Outgoing {
    fn write_to(&self, stream: &mut UnixStream) -> std::io::Result<()> {
        match self {
            Self::Response(response) => write_json(stream, response),
            Self::Data(bytes) => write_data(stream, bytes),
        }
    }
}

// One FIFO per attached connection, including replay, live data and exit.
// The PTY reader never waits for a socket. Short-lived list/ping clients
// don't need a worker.
struct Outbox {
    socket: UnixStream,
    queue: Option<std::sync::mpsc::SyncSender<Outgoing>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Outbox {
    fn start(&mut self) -> std::io::Result<()> {
        if self.queue.is_some() {
            return Ok(());
        }
        let mut socket = self.socket.try_clone()?;
        // At most 512 live chunks of 32 KiB, shared across subscribers.
        let (tx, rx) = std::sync::mpsc::sync_channel::<Outgoing>(512);
        let worker = thread::Builder::new()
            .name("edda-daemon-output".into())
            .spawn(move || {
                for frame in rx {
                    if frame.write_to(&mut socket).is_err() {
                        let _ = socket.shutdown(Shutdown::Both);
                        break;
                    }
                }
            })?;
        self.queue = Some(tx);
        self.worker = Some(worker);
        Ok(())
    }

    fn flush_and_close(&mut self) {
        self.queue.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }

    fn send(&mut self, frame: Outgoing) -> std::io::Result<()> {
        if let Some(queue) = &self.queue {
            if queue.try_send(frame).is_err() {
                // A missing VT frame would leave the terminal out of sync.
                let _ = self.socket.shutdown(Shutdown::Both);
                return Err(std::io::Error::other("subscriber stalled"));
            }
            Ok(())
        } else {
            frame.write_to(&mut self.socket)
        }
    }
}

struct Subscriber {
    sub_id: u64,
    stream: Arc<Mutex<Outbox>>,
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
    replay: Arc<Mutex<VecDeque<u8>>>,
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
    fn snapshot_and_attach(&self, sub_id: u64, stream: Arc<Mutex<Outbox>>) -> (Vec<u8>, bool) {
        let ring = self.replay.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (a, b) = ring.as_slices();
        let mut buf = Vec::with_capacity(a.len() + b.len());
        buf.extend_from_slice(a);
        buf.extend_from_slice(b);
        let mut subs = self.subscribers.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let alive = self.alive.load(Ordering::Acquire);
        if alive {
            subs.push(Subscriber { sub_id, stream });
            if let Ok(mut d) = self.detached_since.lock() {
                *d = None;
            }
        }
        (buf, alive)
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
        self.subscribers.lock().unwrap_or_else(std::sync::PoisonError::into_inner).len()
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
        *lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(result);
        cvar.notify_all();
    }

    fn wait_shutdown_done(&self, timeout: Duration) -> Result<(), String> {
        let (lock, cvar) = &self.shutdown_done;
        let guard = lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (done, _) = cvar.wait_timeout_while(guard, timeout, |done| done.is_none())
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        done.clone().unwrap_or_else(|| Err("daemon shutdown timed out".to_owned()))
    }

    fn enter_spawn(&self) -> Result<std::sync::RwLockReadGuard<'_, ()>, String> {
        let guard = self.spawn_gate.read().unwrap_or_else(std::sync::PoisonError::into_inner);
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

    #[allow(clippy::too_many_arguments)]
    fn spawn_pty(
        &self, cwd: &Path, cols: u16, rows: u16, width_px: u16, height_px: u16,
        direct_command: bool, program: &str, args: &[String], env: &[(String, String)], initial: Subscriber,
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
        let sink = pair.master.take_writer().map_err(|e| format!("take writer failed: {e}"))?;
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
        let replay = Arc::new(Mutex::new(VecDeque::with_capacity(64 * 1024)));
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
                let mut dead: Vec<u64> = Vec::new();
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let slice = &buf[..n];
                            // Select recipients under the same lock as snapshot_and_attach.
                            // Each chunk goes to a new client via replay or live delivery exactly once.
                            targets.clear();
                            if let Ok(mut ring) = replay.lock() {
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
                                    targets.extend(subs.iter().map(|s| (s.sub_id, Arc::clone(&s.stream))));
                                }
                            }
                            if targets.is_empty() {
                                continue;
                            }
                            let chunk: Arc<[u8]> = slice.into();
                            dead.clear();
                            for (sid, stream) in targets.drain(..) {
                                if !stream.lock().is_ok_and(|mut s| {
                                    s.send(Outgoing::Data(Arc::clone(&chunk))).is_ok()
                                }) {
                                    dead.push(sid);
                                }
                            }
                            if !dead.is_empty() && let Ok(mut subs) = subscribers.lock() {
                                subs.retain(|s| !dead.contains(&s.sub_id));
                                if subs.is_empty() && let Ok(mut d) = detached_since.lock() {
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
                if let Ok(mut child) = pty.child.lock() && child.kill().is_ok() {
                    let _ = child.wait();
                }
                format!("spawn daemon pty reader failed: {e}")
            })?;

        self.panes.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id, Arc::clone(&pty));
        Ok(pty)
    }

    // An inventory snapshot is never permission to stop. Serialize the final
    // empty check with Spawn, including children still being registered.
    fn retire_if_empty(&self, allowed_connections: usize) -> bool {
        let Ok(_gate) = self.spawn_gate.try_write() else { return false };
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
        if let Ok(mut map) = self.panes.lock() {
            map.retain(|_, p| {
                let alive = p.alive.load(Ordering::Acquire);
                let has_clients = p.attached_count() > 0;
                // Child exit and PTY EOF are independent. Reap even if a descendant
                // still holds the slave, and keep draining output until EOF.
                let running = p.child.lock().is_ok_and(|mut child| {
                    matches!(child.try_wait(), Ok(None))
                });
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
        }
        for pty in to_kill {
            pty.kill();
        }
    }

    fn kill_all_panes(&self) {
        let all = {
            let mut panes = self.panes.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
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
        if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == -1 {
            return Err(format!("fcntl F_SETFD failed: {}", std::io::Error::last_os_error()));
        }
        let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if fl == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) } == -1 {
            return Err(format!("fcntl F_SETFL failed: {}", std::io::Error::last_os_error()));
        }
    }
    Ok((read_fd, write_fd))
}

pub fn run_daemon_server(socket_path: &Path, detached_ttl: Option<Duration>) -> Result<(), String> {
    if let Some(parent) = socket_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let lock_path = daemon_lock_path(socket_path);
    let lock_file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&lock_path)
        .map_err(|e| format!("open lock {}: {e}", lock_path.display()))?;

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
            return Err(format!("lock {}: {err}", lock_path.display()));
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
    if socket_path.symlink_metadata().is_ok() {
        if UnixStream::connect(socket_path).is_ok() {
            return Ok(());
        }
        let _ = std::fs::remove_file(socket_path);
    }

    let listener =
        UnixListener::bind(socket_path).map_err(|e| format!("bind {}: {e}", socket_path.display()))?;
    let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600));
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
    drop(state.spawn_gate.write().unwrap_or_else(std::sync::PoisonError::into_inner));
    state.kill_all_panes();
    state.signal_shutdown_done(result.clone());
    state.wait_shutdown_replies(Duration::from_millis(200));
    result
}

fn handle_client(state: &ServerState, mut read_stream: UnixStream) {
    let Ok(write_clone) = read_stream.try_clone() else {
        return;
    };
    let write_stream = Arc::new(Mutex::new(Outbox {
        socket: write_clone,
        queue: None,
        worker: None,
    }));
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
                    let _ = send_resp(&write_stream, &DaemonResp::Error {
                        message: "invalid request json".to_owned(),
                    });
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
                        let Ok(mut s) = write_stream.lock() else { break };
                        if s.start().is_err() { break; }
                        let initial = Subscriber { sub_id, stream: Arc::clone(&write_stream) };
                        let response = match state.spawn_pty(
                            &cwd, cols, rows, width_px, height_px, direct_command, &program, &args, &env, initial,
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
                            && pty.subscribers.lock().is_ok_and(|subs| {
                                subs.first().is_some_and(|s| s.sub_id == sub_id)
                            })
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
                            let _ = send_resp(&write_stream, &DaemonResp::Error {
                                message: format!("pane {id} is already attached"),
                            });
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
                            if s.start().is_err() { break; }
                            let (replay, alive) =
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
                            };
                            if s.send(Outgoing::Response(response)).is_err()
                                || (!replay.is_empty() && s.send(Outgoing::Data(replay.into())).is_err())
                            {
                                break;
                            }
                            if !alive {
                                let _ = s.send(Outgoing::Response(DaemonResp::Exited { id: pty.id }));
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
                        }
                        let _ = send_resp(&write_stream, &DaemonResp::Ok);
                        break;
                    }
                    ClientReq::RetireWhenIdle { replacement } => {
                        if !DaemonInfo::current().older_than(&replacement) {
                            let _ = send_resp(&write_stream, &DaemonResp::Error {
                                message: "replacement is not newer".into(),
                            });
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
            replay: Arc::new(Mutex::new(VecDeque::new())),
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
        assert_eq!(state.wait_shutdown_done(Duration::ZERO).unwrap_err(), "unlink failed");
    }
}
