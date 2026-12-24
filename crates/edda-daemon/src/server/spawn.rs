//! Spawn the child and forward terminal output to subscribers.
use super::*;

impl ServerState {
    pub(super) fn spawn_pty(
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
        PtySandboxOptions {
            session_id,
            sandbox_policy,
            launch_target,
            client_coverage,
        }: PtySandboxOptions,
        initial: Subscriber,
    ) -> Result<Arc<DaemonPty>, String> {
        // Keep the permit until registration. Shutdown drains only after all
        // admitted spawns have either registered their PTY or failed.
        let _permit = self.enter_spawn()?;
        let id = self.next_pane_id.fetch_add(1, Ordering::Relaxed);
        let eff_session_id =
            session_id.unwrap_or_else(|| ExecutionSessionId::new(format!("daemon-pane-{id}")));
        let eff_target = launch_target.unwrap_or(LaunchTarget::DaemonPty);
        let eff_policy = sandbox_policy.unwrap_or_else(|| SandboxPolicy {
            level: SandboxLevel::Off,
            ..SandboxPolicy::default()
        });

        let launch_plan = self
            .security
            .sandbox
            .prepare_launch_plan(eff_session_id.clone(), eff_target, eff_policy)
            .map_err(|e| format!("sandbox launch refused: {e}"))?;

        let mut spawn_envs: Vec<(String, String)> = env
            .iter()
            .filter(|(k, _)| {
                !launch_plan
                    .scrub_env_keys
                    .iter()
                    .any(|scrub| k.eq_ignore_ascii_case(scrub))
            })
            .cloned()
            .collect();
        for (k, v) in &launch_plan.extra_env {
            spawn_envs.push((k.clone(), v.clone()));
        }
        let mut scrub_keys = vec!["EDDA_PROFILE".to_owned(), "EDDA_PROFILE_INIT".to_owned()];
        scrub_keys.extend(launch_plan.scrub_env_keys.iter().cloned());

        let (master_pty, mut child, applied_report) = crate::pty::spawn_sandboxed_pty_pair(
            program,
            args,
            cwd.is_dir().then_some(cwd),
            &spawn_envs,
            &scrub_keys,
            PtySize {
                rows: rows.max(4),
                cols: cols.max(10),
                pixel_width: width_px,
                pixel_height: height_px,
            },
            &launch_plan,
        )?;

        let mut reader = match master_pty.try_clone_reader() {
            Ok(r) => r,
            Err(e) => {
                if child.kill().is_ok() {
                    let _ = child.wait();
                }
                return Err(format!("clone reader failed: {e}"));
            }
        };
        // A blocked PTY must never prevent the socket loop from reading Kill or Detach.
        let sink = match master_pty.take_writer() {
            Ok(w) => w,
            Err(e) => {
                if child.kill().is_ok() {
                    let _ = child.wait();
                }
                return Err(format!("take writer failed: {e}"));
            }
        };
        let master = Arc::new(Mutex::new(master_pty));
        let writer = match PtyWriter::for_master(sink, None, &master) {
            Ok(w) => w,
            Err(e) => {
                if child.kill().is_ok() {
                    let _ = child.wait();
                }
                return Err(e);
            }
        };

        let shell_pid = child.process_id();
        self.security.sandbox.record_applied_report(&applied_report);

        let process_registration =
            if let (Some(sup), Some(pid)) = (&self.security.process_supervisor, shell_pid) {
                sup.register_process(
                    eff_session_id.clone(),
                    pid,
                    program,
                    ProcessTransport::DaemonPty,
                    applied_report.is_os_enforced(),
                )
                .ok()
            } else {
                None
            };

        let effective_coverage = if applied_report.requested_level >= SandboxLevel::Restricted {
            let live = self.security.coverage_registry.snapshot(&eff_session_id);
            if live.domains.is_empty() {
                applied_report.coverage.clone()
            } else {
                live
            }
        } else {
            let cov = client_coverage.unwrap_or_else(|| {
                let live = self.security.coverage_registry.snapshot(&eff_session_id);
                if live.domains.is_empty() {
                    default_daemon_pty_coverage()
                } else {
                    live
                }
            });
            self.security
                .coverage_registry
                .set_session_snapshot(eff_session_id.clone(), cov.clone());
            cov
        };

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
            session_id: Some(eff_session_id),
            shell_pid,
            direct_command,
            alive: Arc::clone(&alive),
            master,
            writer,
            child: Mutex::new(child),
            replay: Arc::clone(&replay),
            subscribers: Arc::clone(&subscribers),
            detached_since: Arc::clone(&detached_since),
            protection: Mutex::new((ProtectionOverride::Inherit, ProtectionOrigin::None, false)),
            coverage: Mutex::new(effective_coverage),
            sandbox_applied: Some(applied_report),
            process_registration,
        });

        // Background PTY reader: stores in ring buffer + fans out to live subscribers.
        thread::Builder::new()
            .name(format!("edda-daemon-pty-{id}"))
            .spawn(move || {
                let mut buf = [0u8; 32 * 1024];
                let mut targets: Vec<(u64, Arc<Mutex<Outbox>>)> = Vec::new();
                let mut delivery = Delivery::default();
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
                            let dead = delivery.send(&mut targets, slice);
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
                        let _ = s.send(Outgoing::Response(Box::new(DaemonResp::Exited { id })));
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
}
