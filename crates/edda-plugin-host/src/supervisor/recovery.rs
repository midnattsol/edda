use super::*;

pub(super) fn record_crash_and_check_loop(plugin: &mut ManagedPlugin, now: Instant) -> bool {
    while let Some(front) = plugin.recent_crashes.front() {
        if now.saturating_duration_since(*front) > CRASH_LOOP_WINDOW {
            plugin.recent_crashes.pop_front();
        } else {
            break;
        }
    }
    plugin.recent_crashes.push_back(now);
    plugin.recent_crashes.len() >= CRASH_LOOP_MAX_CRASHES
}

pub(super) fn run_supervisor_loop(
    shared: Arc<HostShared>,
    tx: mpsc::Sender<SupervisorEvent>,
    rx: mpsc::Receiver<SupervisorEvent>,
) {
    let mut pending_restarts: Vec<PendingRestart> = Vec::new();

    loop {
        let next_deadline = pending_restarts.iter().map(|p| p.at).min();
        let event = match next_deadline {
            Some(deadline) => {
                let now = Instant::now();
                if deadline <= now {
                    process_due_restarts(&shared, &mut pending_restarts, now);
                    continue;
                }
                match rx.recv_timeout(deadline.saturating_duration_since(now)) {
                    Ok(ev) => ev,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        process_due_restarts(&shared, &mut pending_restarts, Instant::now());
                        continue;
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            None => match rx.recv() {
                Ok(ev) => ev,
                Err(_) => break,
            },
        };

        match event {
            SupervisorEvent::Shutdown => break,
            SupervisorEvent::ScheduleRestart { plugin_id, delay } => {
                pending_restarts.retain(|p| p.plugin_id != plugin_id);
                pending_restarts.push(PendingRestart {
                    plugin_id,
                    at: Instant::now() + delay,
                });
            }
            SupervisorEvent::TransportClosed {
                plugin_id,
                generation,
            } => {
                if shared.shutting_down.load(Ordering::Acquire) {
                    continue;
                }
                shared.bus.unsubscribe(&plugin_id);

                let (reap_target, restart_delay) = {
                    let mut guard = shared
                        .inner
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let Some(plugin) = guard.plugins.get_mut(&plugin_id) else {
                        continue;
                    };
                    let matches_gen = plugin
                        .running
                        .as_ref()
                        .is_some_and(|r| r.generation == generation);
                    if !matches_gen {
                        continue;
                    }
                    let Some(run) = plugin.running.take() else {
                        continue;
                    };
                    plugin.total_outbound_dropped = plugin
                        .total_outbound_dropped
                        .saturating_add(run.conn.outbound_dropped_count());
                    plugin.total_frame_too_large = plugin
                        .total_frame_too_large
                        .saturating_add(run.conn.frame_too_large_count());

                    if run.expected_shutdown || !plugin.enabled {
                        recompute_on_event_counts(
                            &guard.plugins,
                            &shared.on_event_available_counts,
                        );
                        (Some(run), None)
                    } else {
                        let crash_loop = record_crash_and_check_loop(plugin, Instant::now());
                        if crash_loop {
                            plugin.state = PluginState::Error {
                                message: format!(
                                    "crash loop: plugin exited unexpectedly {} times within {}s",
                                    CRASH_LOOP_MAX_CRASHES,
                                    CRASH_LOOP_WINDOW.as_secs()
                                ),
                                crash_loop: true,
                            };
                            recompute_on_event_counts(
                                &guard.plugins,
                                &shared.on_event_available_counts,
                            );
                            (Some(run), None)
                        } else {
                            let idx = plugin
                                .recent_crashes
                                .len()
                                .saturating_sub(1)
                                .min(CRASH_BACKOFFS.len() - 1);
                            plugin.state = PluginState::Available;
                            let should_auto_restart = plugin
                                .validated
                                .as_ref()
                                .is_some_and(|v| v.manifest.activation.on_startup);
                            let delay = should_auto_restart.then_some(CRASH_BACKOFFS[idx]);
                            recompute_on_event_counts(
                                &guard.plugins,
                                &shared.on_event_available_counts,
                            );
                            (Some(run), delay)
                        }
                    }
                };

                if let Some(run) = reap_target {
                    reap_running_process(run);
                }
                if let Some(delay) = restart_delay {
                    let _ = tx.send(SupervisorEvent::ScheduleRestart { plugin_id, delay });
                }
            }
        }
    }
}

pub(super) fn process_due_restarts(
    shared: &Arc<HostShared>,
    pending_restarts: &mut Vec<PendingRestart>,
    now: Instant,
) {
    let mut due = Vec::new();
    let mut remaining = Vec::new();
    for item in pending_restarts.drain(..) {
        if item.at <= now {
            due.push(item.plugin_id);
        } else {
            remaining.push(item);
        }
    }
    *pending_restarts = remaining;

    for plugin_id in due {
        if shared.shutting_down.load(Ordering::Acquire) {
            break;
        }
        let should_run = {
            let guard = shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.plugins.get(&plugin_id).is_some_and(|p| {
                p.enabled && matches!(p.state, PluginState::Available) && p.running.is_none()
            })
        };
        if should_run {
            let _ = shared.activate_plugin(&plugin_id);
        }
    }
}

pub(super) fn reap_running_process(mut run: RunningProcess) {
    let _ = run.conn.shutdown_graceful();
    run.conn.close_and_clear_waiters();

    #[cfg(unix)]
    {
        let pid = run.child.id() as libc::pid_t;
        if let Ok(Some(_)) = run.child.try_wait() {
            if pid > 0 {
                unsafe {
                    libc::killpg(pid, libc::SIGKILL);
                }
            }
            return;
        }

        let deadline_soft = Instant::now() + Duration::from_millis(250);
        while Instant::now() < deadline_soft {
            if let Ok(Some(_)) = run.child.try_wait() {
                if pid > 0 {
                    unsafe {
                        libc::killpg(pid, libc::SIGKILL);
                    }
                }
                return;
            }
            thread::sleep(Duration::from_millis(15));
        }

        if pid > 0 {
            unsafe {
                libc::killpg(pid, libc::SIGTERM);
            }
        }
        let deadline_term = Instant::now() + Duration::from_millis(400);
        while Instant::now() < deadline_term {
            if let Ok(Some(_)) = run.child.try_wait() {
                if pid > 0 {
                    unsafe {
                        libc::killpg(pid, libc::SIGKILL);
                    }
                }
                return;
            }
            thread::sleep(Duration::from_millis(15));
        }
        if pid > 0 {
            unsafe {
                libc::killpg(pid, libc::SIGKILL);
            }
        }
        let _ = run.child.kill();
        let _ = run.child.wait();
    }

    #[cfg(not(unix))]
    {
        if let Ok(Some(_)) = run.child.try_wait() {
            #[cfg(windows)]
            drop(run.job.take());
            return;
        }
        let deadline_soft = Instant::now() + Duration::from_millis(250);
        while Instant::now() < deadline_soft {
            if let Ok(Some(_)) = run.child.try_wait() {
                #[cfg(windows)]
                drop(run.job.take());
                return;
            }
            thread::sleep(Duration::from_millis(15));
        }
        let _ = run.child.kill();
        let _ = run.child.wait();
        #[cfg(windows)]
        drop(run.job.take());
    }
}
