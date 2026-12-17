use super::*;

impl ProcessSupervisor {
    /// Registers a newly spawned process for event-driven tree supervision.
    pub fn register_process(
        &self,
        session_id: ExecutionSessionId,
        pid: u32,
        program: impl Into<String>,
        transport: ProcessTransport,
        sandbox_enforced: bool,
    ) -> Result<ProcessRegistration, SupervisionError> {
        let fp = platform::read_fingerprint(pid).ok_or(SupervisionError::ProcessNotFound(pid))?;
        if fp.start_time == 0 {
            return Err(SupervisionError::MissingStartTime(pid));
        }
        let pgid = platform::read_pgid(pid);
        let program = program.into();
        let coverage = transport.honest_coverage(sandbox_enforced);
        let backend_kind = self.backend.kind();
        let mut reg = ProcessRegistration {
            session_id: session_id.clone(),
            fingerprint: fp,
            pgid,
            program,
            transport,
            coverage,
            backend: backend_kind,
        };

        // Insert TrackedEntry BEFORE notifying the watcher backend so a fast-exiting child
        // can never race ahead of insertion and drop `mark_exited` / `mark_supervision_lost`.
        {
            let mut entries = self
                .shared
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(existing) = entries.get(&session_id)
                && !existing.exited
            {
                return Err(SupervisionError::DuplicateSession(session_id));
            }
            entries.insert(
                session_id.clone(),
                TrackedEntry {
                    reg: reg.clone(),
                    exited: false,
                    exit_code: None,
                    lost_notified: false,
                },
            );
        }

        let actual_backend = match self.backend.register(session_id.clone(), fp, pgid) {
            Ok(kind) => kind,
            Err(err) => {
                let mut entries = self
                    .shared
                    .entries
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                entries.remove(&session_id);
                return Err(err);
            }
        };
        if actual_backend != reg.backend {
            reg.backend = actual_backend;
            let mut entries = self
                .shared
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(entry) = entries.get_mut(&session_id) {
                entry.reg.backend = actual_backend;
            }
        }

        self.shared.update_coverage(
            &session_id,
            coverage,
            "Process registered in ProcessSupervisor",
        );
        self.shared.push_event(SupervisionEvent::ProcessRegistered {
            session_id: session_id.clone(),
            fingerprint: fp,
            transport,
            coverage,
        });

        let mut rec = AuditRecord::new(
            self.shared.host_app_id.clone(),
            AuditEventKind::ProcessRegistered,
        );
        rec.session_id = Some(session_id);
        rec.coverage = Some(coverage);
        rec.target_summary = Some(reg.program.clone());
        rec.outcome_code = Some("process_registered".to_owned());
        rec.metadata.insert("pid".to_owned(), fp.pid.to_string());
        rec.metadata
            .insert("start_time".to_owned(), fp.start_time.to_string());
        self.shared.record_audit(rec);

        Ok(reg)
    }

    /// Re-attaches to an existing process (e.g., daemon/PTY reconnect), strictly verifying its
    /// [`ProcessFingerprint`] to reject PID reuse or disappeared processes.
    pub fn attach_existing(
        &self,
        session_id: ExecutionSessionId,
        expected: ProcessFingerprint,
        program: impl Into<String>,
        transport: ProcessTransport,
        sandbox_enforced: bool,
    ) -> Result<ProcessRegistration, SupervisionError> {
        let observed = platform::read_fingerprint(expected.pid);
        let verification = expected.verify_against(observed);
        if !verification.is_verified() {
            let reason = match verification {
                ProcessIdentityVerification::PidReused {
                    pid,
                    expected_start_time,
                    observed_start_time,
                } => format!(
                    "PID {pid} reused on reconnect (expected start_time={expected_start_time}, observed={observed_start_time})"
                ),
                ProcessIdentityVerification::ProcessNotFound => {
                    format!("Process {} no longer exists on reconnect", expected.pid)
                }
                ProcessIdentityVerification::MissingStartTime => {
                    format!("Process {} missing start_time on reconnect", expected.pid)
                }
                ProcessIdentityVerification::PidMismatch { expected, observed } => {
                    format!("PID mismatch on reconnect: expected {expected}, observed {observed}")
                }
                ProcessIdentityVerification::Verified => {
                    "Process identity verification failed".to_owned()
                }
            };
            self.shared
                .update_coverage(&session_id, ExecutionCoverage::Degraded, &reason);
            self.shared.push_event(SupervisionEvent::SupervisionLost {
                session_id: session_id.clone(),
                fingerprint: expected,
                reason: reason.clone(),
                previous_coverage: transport.honest_coverage(sandbox_enforced),
                new_coverage: ExecutionCoverage::Degraded,
            });
            let mut rec = AuditRecord::new(
                self.shared.host_app_id.clone(),
                AuditEventKind::SupervisionLost,
            );
            rec.session_id = Some(session_id);
            rec.coverage = Some(ExecutionCoverage::Degraded);
            rec.reason = Some(reason.clone());
            rec.outcome_code = Some("pid_reuse_or_lost_on_attach".to_owned());
            self.shared.record_audit(rec);
            return Err(SupervisionError::IdentityVerificationFailed(reason));
        }

        self.register_process(
            session_id,
            expected.pid,
            program,
            transport,
            sandbox_enforced,
        )
    }

    /// Verifies that a supervised session's process is still the exact recorded
    /// `ProcessFingerprint` and has not escaped its process group / Job boundary.
    pub fn verify_supervised(
        &self,
        session_id: &ExecutionSessionId,
    ) -> Result<ProcessIdentityVerification, SupervisionError> {
        let reg = {
            let guard = self
                .shared
                .entries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .get(session_id)
                .map(|e| e.reg.clone())
                .ok_or_else(|| SupervisionError::SessionNotFound(session_id.clone()))?
        };

        let observed = platform::read_fingerprint(reg.fingerprint.pid);
        let verification = reg.fingerprint.verify_against(observed);
        if !verification.is_verified() {
            let reason = format!(
                "Process supervision verification failed for pid {}: {:?}",
                reg.fingerprint.pid, verification
            );
            self.shared
                .mark_supervision_lost(session_id, reason, ExecutionCoverage::Degraded);
            return Ok(verification);
        }

        if let Some(expected_pgid) = reg.pgid
            && let Some(current_pgid) = platform::read_pgid(reg.fingerprint.pid)
            && current_pgid != expected_pgid
        {
            let reason = format!(
                "Process {} escaped process group {} -> {}",
                reg.fingerprint.pid, expected_pgid, current_pgid
            );
            self.shared
                .mark_supervision_lost(session_id, reason, ExecutionCoverage::Degraded);
        }

        Ok(verification)
    }

    /// Discovers live descendant processes (with `ProcessFingerprint`s) rooted at `root_pid`,
    /// emitting `ChildDiscovered` events when `session_id` is supplied.
    pub fn discover_descendants(
        &self,
        session_id: Option<&ExecutionSessionId>,
        root_pid: u32,
    ) -> Vec<ProcessFingerprint> {
        let Some(tree) = self.snapshot_tree(root_pid) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut queue = VecDeque::new();
        for child in &tree.children {
            queue.push_back((tree.fingerprint.pid, child));
        }
        while let Some((parent_pid, node)) = queue.pop_front() {
            out.push(node.fingerprint);
            if let Some(sid) = session_id {
                self.shared.push_event(SupervisionEvent::ChildDiscovered {
                    session_id: sid.clone(),
                    parent_pid,
                    child: node.fingerprint,
                    program: node.program.clone(),
                });
            }
            for grandchild in &node.children {
                queue.push_back((node.fingerprint.pid, grandchild));
            }
        }
        out
    }
}
