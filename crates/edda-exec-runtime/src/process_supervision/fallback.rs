use super::*;

pub(super) struct BackendHandle;

impl BackendHandle {
    pub(super) fn kind(&self) -> SupervisionBackendKind {
        SupervisionBackendKind::PortableFallback
    }

    pub(super) fn wake(&self) {}

    pub(super) fn register(
        &self,
        _session_id: ExecutionSessionId,
        _fingerprint: ProcessFingerprint,
        _pgid: Option<u32>,
    ) -> Result<SupervisionBackendKind, SupervisionError> {
        Ok(SupervisionBackendKind::PortableFallback)
    }

    pub(super) fn terminate_tree(
        &self,
        _session_id: &ExecutionSessionId,
        _root: ProcessFingerprint,
        _pgid: Option<u32>,
        _descendants: &[ProcessFingerprint],
        _grace_period: Duration,
        _shared: &Arc<SupervisorShared>,
    ) -> Result<usize, SupervisionError> {
        Ok(0)
    }
}

pub(super) fn prepare_child_command(_cmd: &mut std::process::Command) {}

pub(super) fn start_watcher(
    shared: Arc<SupervisorShared>,
) -> Result<(BackendHandle, JoinHandle<()>), SupervisionError> {
    let handle = thread::Builder::new()
        .name("edda-proc-supervisor".to_owned())
        .spawn(move || {
            let guard = shared
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let _ = shared
                .state_cv
                .wait_while(guard, |_| !shared.shutdown.load(Ordering::Acquire));
        })
        .map_err(|e| SupervisionError::BackendInit(format!("spawn fallback watcher: {e}")))?;
    Ok((BackendHandle, handle))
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
    (start != 0).then(|| ProcessFingerprint::new(pid, start))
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
