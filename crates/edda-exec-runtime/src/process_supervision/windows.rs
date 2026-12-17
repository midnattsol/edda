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
        let wait_rc =
            unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, INFINITE) };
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
            let code_opt = if unsafe { GetExitCodeProcess(item.proc_handle.0, &mut exit_code) } != 0
            {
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
