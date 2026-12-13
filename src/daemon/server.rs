//! Persistent PTY daemon server (`edda daemon`) — owns live OS PTYs across Edda restarts.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};

use super::protocol::{
    ClientReq, DaemonPaneInfo, DaemonResp, Frame, PROTOCOL_VERSION, read_frame, write_data,
    write_json,
};

/// Raw VT bytes kept per PTY so re-attaching Edda windows recover screen + scrollback + modes.
const REPLAY_CAP_BYTES: usize = 256 * 1024;
/// Auto-exit daemon after this long with zero live panes and zero connected clients.
const IDLE_SHUTDOWN_SECS: u64 = 60;

struct Subscriber {
    sub_id: u64,
    stream: Arc<Mutex<UnixStream>>,
}

struct DaemonPty {
    id: u64,
    shell_pid: Option<u32>,
    alive: Arc<AtomicBool>,
    master: Arc<Mutex<Box<dyn MasterPty + Send>>>,
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    child: Arc<Mutex<Box<dyn Child + Send + Sync>>>,
    replay: Arc<Mutex<VecDeque<u8>>>,
    subscribers: Arc<Mutex<Vec<Subscriber>>>,
}

impl DaemonPty {
    fn kill(&self) {
        self.alive.store(false, Ordering::Release);
        if let Ok(mut child) = self.child.lock() {
            let _ = child.kill();
            let _ = child.try_wait();
        }
        let drained: Vec<Subscriber> = self
            .subscribers
            .lock()
            .map(|mut subs| std::mem::take(&mut *subs))
            .unwrap_or_default();
        for sub in drained {
            if let Ok(mut s) = sub.stream.lock() {
                let _ = write_json(&mut *s, &DaemonResp::Exited { id: self.id });
            }
        }
    }

    /// Atomically snapshots the replay buffer and registers `sub_id` while holding `replay.lock()`
    /// so zero live bytes can slip into a gap between the replay snapshot and live fan-out.
    fn snapshot_and_attach(&self, sub_id: u64, stream: Arc<Mutex<UnixStream>>, attach: bool) -> Vec<u8> {
        let out = self.replay.lock().map(|ring| {
            let (a, b) = ring.as_slices();
            let mut buf = Vec::with_capacity(a.len() + b.len());
            buf.extend_from_slice(a);
            buf.extend_from_slice(b);
            if attach {
                self.attach_subscriber(sub_id, stream);
            }
            buf
        });
        out.unwrap_or_default()
    }

    fn attach_subscriber(&self, sub_id: u64, stream: Arc<Mutex<UnixStream>>) {
        if let Ok(mut subs) = self.subscribers.lock() {
            subs.push(Subscriber { sub_id, stream });
        }
    }

    fn detach_subscriber(&self, sub_id: u64) {
        if let Ok(mut subs) = self.subscribers.lock() {
            subs.retain(|s| s.sub_id != sub_id);
        }
    }
}

struct ServerState {
    panes: Mutex<HashMap<u64, Arc<DaemonPty>>>,
    next_pane_id: AtomicU64,
    next_sub_id: AtomicU64,
    active_conns: AtomicUsize,
    shutdown: AtomicBool,
}

impl ServerState {
    fn new() -> Self {
        Self {
            panes: Mutex::new(HashMap::new()),
            next_pane_id: AtomicU64::new(1),
            next_sub_id: AtomicU64::new(1),
            active_conns: AtomicUsize::new(0),
            shutdown: AtomicBool::new(false),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_pty(
        &self, cwd: &Path, cols: u16, rows: u16, width_px: u16, height_px: u16,
        program: &str, args: &[String], env: &[(String, String)],
    ) -> Result<Arc<DaemonPty>, String> {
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
        for (k, v) in env {
            cmd.env(k, v);
        }

        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| format!("spawn {program} failed: {e}"))?;
        let shell_pid = child.process_id();
        drop(pair.slave);

        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| format!("clone reader failed: {e}"))?;
        let writer = Arc::new(Mutex::new(
            pair.master
                .take_writer()
                .map_err(|e| format!("take writer failed: {e}"))?,
        ));

        let id = self.next_pane_id.fetch_add(1, Ordering::Relaxed);
        let alive = Arc::new(AtomicBool::new(true));
        let replay = Arc::new(Mutex::new(VecDeque::with_capacity(64 * 1024)));
        let subscribers: Arc<Mutex<Vec<Subscriber>>> = Arc::new(Mutex::new(Vec::new()));

        let pty = Arc::new(DaemonPty {
            id,
            shell_pid,
            alive: Arc::clone(&alive),
            master: Arc::new(Mutex::new(pair.master)),
            writer,
            child: Arc::new(Mutex::new(child)),
            replay: Arc::clone(&replay),
            subscribers: Arc::clone(&subscribers),
        });

        if let Ok(mut map) = self.panes.lock() {
            map.insert(id, Arc::clone(&pty));
        }

        // Background PTY reader: stores in ring buffer + fans out to live subscribers.
        thread::Builder::new()
            .name(format!("edda-daemon-pty-{id}"))
            .spawn(move || {
                let mut buf = [0u8; 32 * 1024];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let slice = &buf[..n];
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
                            }
                            let targets: Vec<_> = subscribers
                                .lock()
                                .map(|subs| subs.iter().map(|s| (s.sub_id, Arc::clone(&s.stream))).collect())
                                .unwrap_or_default();
                            let mut dead = Vec::new();
                            for (sid, stream) in targets {
                                if !stream.lock().is_ok_and(|mut s| write_data(&mut *s, slice).is_ok()) {
                                    dead.push(sid);
                                }
                            }
                            if !dead.is_empty() && let Ok(mut subs) = subscribers.lock() {
                                subs.retain(|s| !dead.contains(&s.sub_id));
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
                        let _ = write_json(&mut *s, &DaemonResp::Exited { id });
                    }
                }
            })
            .map_err(|e| format!("spawn daemon pty reader failed: {e}"))?;

        Ok(pty)
    }

    fn has_live_panes(&self) -> bool {
        self.panes
            .lock()
            .is_ok_and(|map| map.values().any(|p| p.alive.load(Ordering::Acquire)))
    }

    fn prune_dead_panes(&self) {
        if let Ok(mut map) = self.panes.lock() {
            map.retain(|_, p| {
                p.alive.load(Ordering::Acquire)
                    || p.subscribers.lock().is_ok_and(|s| !s.is_empty())
            });
        }
    }
}

pub fn run_daemon_server(socket_path: &Path) -> Result<(), String> {
    if let Some(parent) = socket_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    // If another live daemon is already listening on this socket, exit cleanly.
    if socket_path.exists() {
        if UnixStream::connect(socket_path).is_ok() {
            return Ok(());
        }
        let _ = std::fs::remove_file(socket_path);
    }

    let listener =
        UnixListener::bind(socket_path).map_err(|e| format!("bind {}: {e}", socket_path.display()))?;
    let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600));
    let _ = listener.set_nonblocking(true);

    let listener_fd = listener.as_raw_fd();
    let state = Arc::new(ServerState::new());
    let mut idle_since: Option<Instant> = None;

    while !state.shutdown.load(Ordering::Acquire) {
        let mut pfd = libc::pollfd {
            fd: listener_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut pfd, 1, 1000) };
        if ready > 0 && (pfd.revents & libc::POLLIN) != 0 {
            while let Ok((stream, _)) = listener.accept() {
                idle_since = None;
                let _ = stream.set_nonblocking(false);
                let st = Arc::clone(&state);
                st.active_conns.fetch_add(1, Ordering::AcqRel);
                let _ = thread::Builder::new()
                    .name("edda-daemon-client".to_owned())
                    .spawn(move || {
                        handle_client(st.as_ref(), stream);
                        st.active_conns.fetch_sub(1, Ordering::AcqRel);
                    });
            }
            continue;
        }
        state.prune_dead_panes();
        if state.active_conns.load(Ordering::Acquire) == 0 && !state.has_live_panes() {
            let start = *idle_since.get_or_insert_with(Instant::now);
            if start.elapsed() >= Duration::from_secs(IDLE_SHUTDOWN_SECS) {
                break;
            }
        } else {
            idle_since = None;
        }
    }

    let _ = std::fs::remove_file(socket_path);
    Ok(())
}

fn handle_client(state: &ServerState, mut read_stream: UnixStream) {
    let Ok(write_clone) = read_stream.try_clone() else {
        return;
    };
    let write_stream = Arc::new(Mutex::new(write_clone));
    let sub_id = state.next_sub_id.fetch_add(1, Ordering::Relaxed);
    let mut attached: Option<Arc<DaemonPty>> = None;

    while let Ok(frame) = read_frame(&mut read_stream) {
        match frame {
            Frame::Data(bytes) => {
                if let Some(pty) = &attached
                    && let Ok(mut w) = pty.writer.lock()
                {
                    let _ = w.write_all(&bytes);
                    let _ = w.flush();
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
                        let _ = send_resp(
                            &write_stream,
                            &DaemonResp::Pong {
                                version: PROTOCOL_VERSION,
                                pid: std::process::id(),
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
                        program,
                        args,
                        env,
                    } => {
                        if let Some(prev) = attached.take() {
                            prev.detach_subscriber(sub_id);
                        }
                        match state.spawn_pty(
                            &cwd, cols, rows, width_px, height_px, &program, &args, &env,
                        ) {
                            Ok(pty) => {
                                // Hold write_stream while registering subscriber + sending Attached so
                                // live PTY output can never race ahead of the Attached handshake frame.
                                if let Ok(mut s) = write_stream.lock() {
                                    pty.attach_subscriber(sub_id, Arc::clone(&write_stream));
                                    let _ = write_json(
                                        &mut *s,
                                        &DaemonResp::Attached {
                                            id: pty.id,
                                            shell_pid: pty.shell_pid,
                                            alive: true,
                                            replay_len: 0,
                                        },
                                    );
                                }
                                attached = Some(pty);
                            }
                            Err(message) => {
                                let _ = send_resp(&write_stream, &DaemonResp::Error { message });
                            }
                        }
                    }
                    ClientReq::Attach {
                        id,
                        cols,
                        rows,
                        width_px,
                        height_px,
                    } => {
                        if let Some(prev) = attached.take() {
                            prev.detach_subscriber(sub_id);
                        }
                        let found = state.panes.lock().ok().and_then(|m| m.get(&id).cloned());
                        let Some(pty) = found else {
                            let _ = send_resp(
                                &write_stream,
                                &DaemonResp::Error {
                                    message: format!("pane {id} not found"),
                                },
                            );
                            continue;
                        };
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
                            let replay =
                                pty.snapshot_and_attach(sub_id, Arc::clone(&write_stream), alive);
                            let _ = write_json(
                                &mut *s,
                                &DaemonResp::Attached {
                                    id: pty.id,
                                    shell_pid: pty.shell_pid,
                                    alive,
                                    replay_len: replay.len(),
                                },
                            );
                            if !replay.is_empty() {
                                let _ = write_data(&mut *s, &replay);
                            }
                            if !alive {
                                let _ = write_json(&mut *s, &DaemonResp::Exited { id: pty.id });
                            }
                        }
                        if alive {
                            attached = Some(pty);
                        }
                    }
                    ClientReq::Detach { .. } => {
                        if let Some(prev) = attached.take() {
                            prev.detach_subscriber(sub_id);
                        }
                        let _ = send_resp(&write_stream, &DaemonResp::Ok);
                        break;
                    }
                    ClientReq::Kill { id } => {
                        if let Some(prev) = attached.take() {
                            prev.detach_subscriber(sub_id);
                        }
                        if let Ok(mut map) = state.panes.lock()
                            && let Some(pty) = map.remove(&id)
                        {
                            pty.kill();
                        }
                        let _ = send_resp(&write_stream, &DaemonResp::Ok);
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

fn send_resp(stream: &Arc<Mutex<UnixStream>>, resp: &DaemonResp) -> std::io::Result<()> {
    stream
        .lock()
        .map_err(|_| std::io::Error::other("stream mutex poisoned"))
        .and_then(|mut s| write_json(&mut *s, resp))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn daemon_spawn_detach_reattach_replays_output_and_kills_cleanly() {
        let sock = std::env::temp_dir().join(format!(
            "edda-daemon-test-{}-{}.sock",
            std::process::id(),
            Instant::now().elapsed().as_nanos()
        ));
        let _ = std::fs::remove_file(&sock);
        let sock_srv = sock.clone();
        let _srv = thread::spawn(move || {
            let _ = run_daemon_server(&sock_srv);
        });

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut s1 = loop {
            if let Ok(s) = UnixStream::connect(&sock) {
                break s;
            }
            assert!(Instant::now() < deadline, "daemon did not bind socket in time");
            thread::sleep(Duration::from_millis(15));
        };
        let _ = s1.set_read_timeout(Some(Duration::from_secs(3)));

        write_json(
            &mut s1,
            &ClientReq::Spawn {
                cwd: std::env::temp_dir(),
                cols: 80,
                rows: 24,
                width_px: 640,
                height_px: 384,
                program: "/bin/sh".to_owned(),
                args: vec![
                    "-c".to_owned(),
                    "printf 'EDDA_DAEMON_ALIVE\\n'; sleep 5".to_owned(),
                ],
                env: vec![("TERM".to_owned(), "xterm-256color".to_owned())],
            },
        )
        .unwrap();

        let Frame::Json(raw) = read_frame(&mut s1).unwrap() else {
            panic!("expected Attached json");
        };
        let DaemonResp::Attached { id, alive, .. } = serde_json::from_slice(&raw).unwrap() else {
            panic!("expected Attached");
        };
        assert!(alive);

        // Wait until the marker arrives in live output
        let mut seen = Vec::new();
        while !String::from_utf8_lossy(&seen).contains("EDDA_DAEMON_ALIVE") {
            if let Frame::Data(chunk) = read_frame(&mut s1).unwrap() {
                seen.extend_from_slice(&chunk);
            }
        }

        // Detach without killing the shell
        write_json(&mut s1, &ClientReq::Detach { id }).unwrap();
        drop(s1);

        // Re-attach from a brand new socket and verify replay contains the marker
        let mut s2 = UnixStream::connect(&sock).unwrap();
        let _ = s2.set_read_timeout(Some(Duration::from_secs(3)));
        let attach_req = ClientReq::Attach { id, cols: 80, rows: 24, width_px: 640, height_px: 384 };
        write_json(&mut s2, &attach_req).unwrap();

        let Frame::Json(raw2) = read_frame(&mut s2).unwrap() else {
            panic!("expected Attached json on reattach");
        };
        let DaemonResp::Attached { alive: alive2, replay_len, .. } = serde_json::from_slice(&raw2).unwrap() else {
            panic!("expected Attached on reattach");
        };
        assert!(alive2 && replay_len > 0);
        let Frame::Data(replay) = read_frame(&mut s2).unwrap() else {
            panic!("expected replay data frame");
        };
        assert!(String::from_utf8_lossy(&replay).contains("EDDA_DAEMON_ALIVE"));

        // Explicit Kill removes and terminates the PTY
        write_json(&mut s2, &ClientReq::Kill { id }).unwrap();
        drop(s2);

        let mut s3 = UnixStream::connect(&sock).unwrap();
        let _ = s3.set_read_timeout(Some(Duration::from_secs(2)));
        write_json(&mut s3, &attach_req).unwrap();
        let Frame::Json(raw3) = read_frame(&mut s3).unwrap() else {
            panic!("expected Error json after kill");
        };
        assert!(matches!(serde_json::from_slice(&raw3).unwrap(), DaemonResp::Error { .. }));
        let _ = std::fs::remove_file(&sock);
    }
}
