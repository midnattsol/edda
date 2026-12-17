pub(super) use super::procfs::{is_process_alive, read_fingerprint, read_pgid, snapshot_tree};
use super::*;
use std::os::unix::process::CommandExt;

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
                                    "PID reused or vanished during pidfd registration".to_owned(),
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
