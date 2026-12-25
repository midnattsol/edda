//! Terminate a set of supervised PTYs within shared grace periods. Waiting once
//! per pane makes shutdown time proportional to the number of open terminals.

use super::*;

pub(super) struct Target {
    reg: ProcessRegistration,
    descendants: Vec<ProcessFingerprint>,
}

impl ProcessSupervisor {
    pub(super) fn termination_target(
        &self,
        id: &ExecutionSessionId,
    ) -> Result<Option<Target>, SupervisionError> {
        let reg = {
            let entries = self
                .shared
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let e = entries
                .get(id)
                .ok_or_else(|| SupervisionError::SessionNotFound(id.clone()))?;
            if e.exited {
                return Ok(None);
            }
            e.reg.clone()
        };
        let root = reg.fingerprint;
        if !root
            .verify_against(platform::read_fingerprint(root.pid))
            .is_verified()
        {
            self.shared.mark_exited(id, None);
            return Ok(None);
        }
        let descendants = self.discover_descendants(None, root.pid);
        Ok(Some(Target { reg, descendants }))
    }

    /// Signal the full set before waiting for any one process to exit.
    /// Missing and already-exited sessions do not prevent the rest from closing.
    pub fn terminate_trees<'a>(
        &self,
        sessions: impl IntoIterator<Item = &'a ExecutionSessionId>,
        grace: Duration,
    ) -> usize {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let mut seen = BTreeSet::new();
            let trees = sessions
                .into_iter()
                .filter(|id| seen.insert(*id))
                .filter_map(|id| self.termination_target(id).ok().flatten())
                .collect::<Vec<_>>();
            if trees.is_empty() {
                return 0;
            }
            self.finish_termination(trees, grace).unwrap_or_default()
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        sessions
            .into_iter()
            .filter_map(|id| self.terminate_tree(id, grace).ok())
            .sum()
    }

    pub(super) fn finish_termination(
        &self,
        trees: Vec<Target>,
        grace: Duration,
    ) -> Result<usize, SupervisionError> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let counts = self.stop_unix_trees(&trees, grace);
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let counts = trees
            .iter()
            .map(|tree| {
                let reg = &tree.reg;
                self.backend.terminate_tree(
                    &reg.session_id,
                    reg.fingerprint,
                    reg.pgid,
                    &tree.descendants,
                    grace,
                    &self.shared,
                )
            })
            .collect::<Result<Vec<_>, _>>()?;

        for (tree, &terminated_count) in trees.into_iter().zip(&counts) {
            self.shared
                .push_event(SupervisionEvent::ProcessTreeTerminated {
                    session_id: tree.reg.session_id,
                    root_pid: tree.reg.fingerprint.pid,
                    terminated_count,
                });
        }
        Ok(counts.into_iter().sum())
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl ProcessSupervisor {
    fn stop_unix_trees(&self, trees: &[Target], grace: Duration) -> Vec<usize> {
        let counts = trees
            .iter()
            .map(|tree| tree.signal(libc::SIGTERM))
            .collect();
        let survivors = self.wait_for_roots(trees.iter(), grace);
        for tree in &survivors {
            tree.signal(libc::SIGKILL);
        }
        if !survivors.is_empty() {
            let _ = self.wait_for_roots(survivors.into_iter(), Duration::from_millis(500));
        }

        let mut descendants = Vec::new();
        for tree in trees {
            let reg = &tree.reg;
            if let Some(pid) = safe_pid_t(reg.fingerprint.pid) {
                let mut status = 0;
                // SAFETY: positive child PID, valid status storage. The watcher may
                // already have reaped this child, in which case waitpid returns -1.
                if unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } > 0 {
                    self.shared
                        .mark_exited(&reg.session_id, decode_wait_status(status));
                    self.backend.unwatch(&reg.session_id);
                }
            }
            descendants.extend_from_slice(&tree.descendants);
        }
        platform::wait_or_kill_descendants(&descendants, Duration::from_millis(250));
        counts
    }

    fn wait_for_roots<'a>(
        &self,
        trees: impl Iterator<Item = &'a Target>,
        timeout: Duration,
    ) -> Vec<&'a Target> {
        let mut live: Vec<_> = trees.collect();
        let entries = self
            .shared
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _result = self
            .shared
            .state_cv
            .wait_timeout_while(entries, timeout, |entries| {
                live.retain(|tree| {
                    entries
                        .get(&tree.reg.session_id)
                        .is_some_and(|e| !e.exited && e.reg.fingerprint == tree.reg.fingerprint)
                });
                !live.is_empty()
            })
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        live
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl Target {
    fn signal(&self, signal: libc::c_int) -> usize {
        let mut count = 0;
        for child in self.descendants.iter().rev() {
            if let Some(pid) = safe_pid_t(child.pid)
                && child.verify_against(platform::read_fingerprint(child.pid)).is_verified()
                // SAFETY: positive live PID with the original start time.
                && unsafe { libc::kill(pid, signal) } == 0
            {
                count += 1;
            }
        }
        let root = self.reg.fingerprint;
        let Some(pid) = safe_pid_t(root.pid) else {
            return count;
        };
        if !root
            .verify_against(platform::read_fingerprint(root.pid))
            .is_verified()
        {
            return count;
        }
        if pid > 1 && self.reg.pgid == Some(root.pid)
            // SAFETY: getpgrp takes no arguments. Never signal our own group.
            && unsafe { libc::getpgrp() } != pid
            // SAFETY: the verified child is the leader of its isolated group.
            && unsafe { libc::kill(-pid, signal) } == 0
        {
            count += 1;
        }
        if root.verify_against(platform::read_fingerprint(root.pid)).is_verified()
            // SAFETY: positive child PID, reverified after signaling the group.
            && unsafe { libc::kill(pid, signal) } == 0
        {
            count += 1;
        }
        count
    }
}
