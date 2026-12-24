//! Own the daemon socket, lock, accept loop and shutdown sequence.
use super::*;

fn daemon_lock_path(socket_path: &Path) -> OsString {
    let mut os = socket_path.as_os_str().to_os_string();
    os.push(".lock");
    os
}

pub(super) fn create_wake_pipe() -> Result<(OwnedFd, OwnedFd), String> {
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

pub fn run_daemon_server(
    socket_path: &Path,
    detached_ttl: Option<Duration>,
    audit_dir: Option<PathBuf>,
) -> Result<(), String> {
    if let Some(parent) = socket_path.parent() {
        crate::ensure_secure_daemon_dir(parent)?;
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
        if crate::client::ping_daemon(socket_path) {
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
    let security = DaemonSecurityRuntime::open(
        audit_dir,
        #[cfg(test)]
        None,
    );
    let state = Arc::new(ServerState::new(wake_write, security));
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
    state.security.shutdown();
    state.signal_shutdown_done(result.clone());
    state.wait_shutdown_replies(Duration::from_millis(200));
    result
}
