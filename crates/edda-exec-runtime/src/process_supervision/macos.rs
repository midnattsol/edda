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
            if unsafe { libc::kevent(kq, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null()) } == 0 {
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
                            libc::kevent(kq, &del_ev, 1, std::ptr::null_mut(), 0, std::ptr::null());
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
