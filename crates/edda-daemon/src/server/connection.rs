//! Request and data frames for an individual client connection.
use super::*;

pub(super) fn handle_client(state: &ServerState, mut read_stream: UnixStream) {
    let Ok(write_clone) = read_stream.try_clone() else {
        return;
    };
    let write_stream = Arc::new(Mutex::new(Outbox::new(write_clone)));
    let sub_id = state.next_sub_id.fetch_add(1, Ordering::Relaxed);
    let mut attached: Option<Arc<DaemonPty>> = None;

    while let Ok(frame) = read_frame(&mut read_stream) {
        match frame {
            Frame::Data(bytes) => {
                if let Some(pty) = &attached
                    && pty.writer.input(bytes.into()).is_err()
                {
                    // Do not silently drop input or block the client handler on a full queue.
                    let _ = read_stream.shutdown(Shutdown::Both);
                    break;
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
                    let _ = send_resp(
                        &write_stream,
                        &DaemonResp::Error {
                            message: "invalid request json".to_owned(),
                        },
                    );
                    continue;
                };
                match req {
                    ClientReq::Ping => {
                        if state.shutdown.load(Ordering::Acquire) {
                            break;
                        }
                        let _ = send_resp(
                            &write_stream,
                            &DaemonResp::Pong {
                                version: PROTOCOL_VERSION,
                                pid: std::process::id(),
                                info: Some(DaemonInfo::current()),
                                retiring: state.retire_when_idle.load(Ordering::Acquire),
                            },
                        );
                    }
                    ClientReq::List => {
                        let panes: Vec<DaemonPaneInfo> = state
                            .panes
                            .lock()
                            .map(|map| {
                                map.values()
                                    .map(|p| {
                                        let (
                                            protection_override,
                                            protection_origin,
                                            effective_protected,
                                        ) = p.protection.lock().map(|g| *g).unwrap_or((
                                            ProtectionOverride::Inherit,
                                            ProtectionOrigin::None,
                                            false,
                                        ));
                                        let coverage = p.coverage.lock().ok().map(|g| g.clone());
                                        DaemonPaneInfo {
                                            id: p.id,
                                            shell_pid: p.shell_pid,
                                            alive: p.alive.load(Ordering::Acquire),
                                            attached_clients: Some(p.attached_count()),
                                            detached_secs: p
                                                .detached_elapsed()
                                                .map(|d| d.as_secs()),
                                            protection_override,
                                            protection_origin,
                                            effective_protected,
                                            coverage,
                                            session_id: p.session_id.clone(),
                                            sandbox_applied: p.sandbox_applied.clone(),
                                            process_registration: p.process_registration.clone(),
                                        }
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
                        direct_command,
                        program,
                        args,
                        env,
                        protection_override,
                        protection_origin,
                        effective_protected,
                        coverage,
                        session_id,
                        sandbox_policy,
                        launch_target,
                    } => {
                        if let Some(prev) = attached.take() {
                            prev.detach_subscriber(sub_id);
                        }
                        // Register before the reader starts, even for a command that
                        // exits immediately. Hold the socket until Attached is queued.
                        let Ok(mut s) = write_stream.lock() else {
                            break;
                        };
                        let initial = Subscriber {
                            sub_id,
                            stream: Arc::clone(&write_stream),
                        };
                        let response = match state.spawn_pty(
                            &cwd,
                            PtyDimensions {
                                cols,
                                rows,
                                width_px,
                                height_px,
                            },
                            PtyCommand {
                                direct_command,
                                program: &program,
                                args: &args,
                                env: &env,
                            },
                            PtySandboxOptions {
                                session_id,
                                sandbox_policy: sandbox_policy.map(|b| *b),
                                launch_target,
                                client_coverage: coverage,
                            },
                            initial,
                        ) {
                            Ok(pty) => {
                                if let Ok(mut prot) = pty.protection.lock() {
                                    *prot = (
                                        protection_override,
                                        protection_origin,
                                        effective_protected,
                                    );
                                }
                                let effective_cov = pty
                                    .coverage
                                    .lock()
                                    .ok()
                                    .map(|g| g.clone())
                                    .unwrap_or_else(default_daemon_pty_coverage);
                                let response = DaemonResp::Attached {
                                    id: pty.id,
                                    profile: pty.profile.clone(),
                                    shell_pid: pty.shell_pid,
                                    alive: true,
                                    direct_command,
                                    device_replies: true,
                                    replay_len: 0,
                                    replay_end: Some(0),
                                    protection_override,
                                    protection_origin,
                                    effective_protected,
                                    coverage: Some(effective_cov),
                                    session_id: pty.session_id.clone(),
                                    sandbox_applied: pty.sandbox_applied.clone().map(Box::new),
                                    process_registration: pty
                                        .process_registration
                                        .clone()
                                        .map(Box::new),
                                };
                                attached = Some(pty);
                                response
                            }
                            Err(message) => DaemonResp::Error { message },
                        };
                        if s.send(Outgoing::Response(Box::new(response))).is_err() {
                            break;
                        }
                    }
                    ClientReq::DeviceReply { text } => {
                        // Only the first viewer answers a query on shared streams.
                        if let Some(pty) = &attached
                            && pty
                                .subscribers
                                .lock()
                                .is_ok_and(|subs| subs.first().is_some_and(|s| s.sub_id == sub_id))
                            && pty.writer.device_reply(text.as_bytes().into()).is_err()
                        {
                            break;
                        }
                    }
                    ClientReq::Attach {
                        shared,
                        id,
                        cols,
                        rows,
                        width_px,
                        height_px,
                    } => {
                        if let Some(prev) = attached.take() {
                            prev.detach_subscriber(sub_id);
                        }
                        // Serialize lookup and subscriber registration with KillDetached.
                        // Release the map before writing the replay to the socket.
                        let panes = state.panes.lock().ok();
                        let found = panes.as_ref().and_then(|m| m.get(&id).cloned());
                        let Some(pty) = found else {
                            drop(panes);
                            let _ = send_resp(
                                &write_stream,
                                &DaemonResp::Error {
                                    message: format!("pane {id} not found"),
                                },
                            );
                            continue;
                        };
                        if !shared && pty.attached_count() > 0 {
                            drop(panes);
                            let _ = send_resp(
                                &write_stream,
                                &DaemonResp::Error {
                                    message: format!("pane {id} is already attached"),
                                },
                            );
                            continue;
                        }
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
                            let (replay, end, alive) =
                                pty.snapshot_and_attach(sub_id, Arc::clone(&write_stream));
                            drop(panes);
                            if alive {
                                attached = Some(Arc::clone(&pty));
                            }
                            let (protection_override, protection_origin, effective_protected) =
                                pty.protection.lock().map(|g| *g).unwrap_or((
                                    ProtectionOverride::Inherit,
                                    ProtectionOrigin::None,
                                    false,
                                ));
                            let coverage = pty.coverage.lock().ok().map(|g| g.clone());
                            let response = DaemonResp::Attached {
                                id: pty.id,
                                profile: pty.profile.clone(),
                                shell_pid: pty.shell_pid,
                                alive,
                                direct_command: pty.direct_command,
                                device_replies: true,
                                replay_len: replay.len(),
                                replay_end: Some(end),
                                protection_override,
                                protection_origin,
                                effective_protected,
                                coverage,
                                session_id: pty.session_id.clone(),
                                sandbox_applied: pty.sandbox_applied.clone().map(Box::new),
                                process_registration: pty
                                    .process_registration
                                    .clone()
                                    .map(Box::new),
                            };
                            if s.send(Outgoing::Response(Box::new(response))).is_err()
                                || (!replay.is_empty()
                                    && s.send(Outgoing::Data(replay.into())).is_err())
                            {
                                break;
                            }
                            if !alive {
                                let _ = s.send(Outgoing::Response(Box::new(DaemonResp::Exited {
                                    id: pty.id,
                                })));
                            }
                        }
                    }
                    ClientReq::Detach { id } => {
                        state.release_confirm_prompts_for_pane(id);
                        if let Some(prev) = attached.take() {
                            prev.detach_subscriber(sub_id);
                        }
                        let _ = send_resp(&write_stream, &DaemonResp::Ok);
                        break;
                    }
                    ClientReq::KillDetached { id, shell_pid } => {
                        state.release_confirm_prompts_for_pane(id);
                        let target = state.panes.lock().ok().and_then(|mut map| {
                            let pty = map.get(&id)?;
                            if pty.shell_pid != shell_pid
                                || !pty.subscribers.lock().ok()?.is_empty()
                            {
                                return None;
                            }
                            map.remove(&id)
                        });
                        let reply = if let Some(pty) = target {
                            state.security.terminate_pane(&pty);
                            drop(pty);
                            trim_allocator();
                            DaemonResp::Ok
                        } else {
                            DaemonResp::Error {
                                message: "Session changed or reattached".into(),
                            }
                        };
                        let _ = send_resp(&write_stream, &reply);
                        break;
                    }
                    ClientReq::KillPanes { targets } => {
                        // Only remove the listed original sessions. Do not hold the map
                        // lock while process groups are signalled or children reaped.
                        let panes = {
                            let mut map = state
                                .panes
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            targets
                                .into_iter()
                                .filter_map(|(id, pid)| {
                                    if map.get(&id)?.shell_pid != pid {
                                        return None;
                                    }
                                    map.remove(&id)
                                })
                                .collect::<Vec<_>>()
                        };
                        for pane in &panes {
                            state.release_confirm_prompts_for_pane(pane.id);
                        }
                        state.security.terminate_panes(&panes);
                        drop(panes);
                        trim_allocator();
                        let _ = send_resp(&write_stream, &DaemonResp::Ok);
                        break;
                    }
                    ClientReq::Kill { id } => {
                        state.release_confirm_prompts_for_pane(id);
                        if let Some(prev) = attached.take() {
                            prev.detach_subscriber(sub_id);
                        }
                        let target = state.panes.lock().ok().and_then(|mut map| map.remove(&id));
                        if let Some(pty) = target {
                            state.security.terminate_pane(&pty);
                            drop(pty);
                            trim_allocator();
                        }
                        let _ = send_resp(&write_stream, &DaemonResp::Ok);
                        break;
                    }
                    ClientReq::RetireWhenIdle { replacement } => {
                        if !DaemonInfo::current().older_than(&replacement) {
                            let _ = send_resp(
                                &write_stream,
                                &DaemonResp::Error {
                                    message: "replacement is not newer".into(),
                                },
                            );
                            continue;
                        }
                        let _reply_guard = state.begin_shutdown_reply();
                        state.retire_when_idle.store(true, Ordering::Release);
                        if !state.retire_if_empty(1) {
                            let _ = send_resp(&write_stream, &DaemonResp::RetirementPending);
                            continue;
                        }
                        // Acknowledge only after the socket is safe to rebind.
                        let reply = match state.wait_shutdown_done(Duration::from_millis(1500)) {
                            Ok(()) => DaemonResp::Ok,
                            Err(message) => DaemonResp::Error { message },
                        };
                        let _ = send_resp(&write_stream, &reply);
                        break;
                    }
                    ClientReq::SetProtection {
                        id,
                        protection_override,
                        protection_origin,
                        effective_protected,
                    } => {
                        let response = if let Ok(panes) = state.panes.lock()
                            && let Some(pty) = panes.get(&id)
                        {
                            if let Ok(mut prot) = pty.protection.lock() {
                                *prot =
                                    (protection_override, protection_origin, effective_protected);
                            }
                            DaemonResp::Ok
                        } else {
                            DaemonResp::Error {
                                message: format!("pane {id} not found"),
                            }
                        };
                        let _ = send_resp(&write_stream, &response);
                    }
                    ClientReq::SetCoverage { id, coverage } => {
                        let response = if let Ok(panes) = state.panes.lock()
                            && let Some(pty) = panes.get(&id)
                        {
                            if let Ok(mut cov) = pty.coverage.lock() {
                                *cov = coverage.clone();
                            }
                            if let Some(ref sid) = pty.session_id {
                                state
                                    .security
                                    .coverage_registry
                                    .set_session_snapshot(sid.clone(), coverage);
                            }
                            DaemonResp::Ok
                        } else {
                            DaemonResp::Error {
                                message: format!("pane {id} not found"),
                            }
                        };
                        let _ = send_resp(&write_stream, &response);
                    }
                    ClientReq::ClaimConfirmPrompt {
                        prompt_key,
                        window_id,
                        pane_id,
                    } => {
                        let response = if let Ok(mut map) = state.pending_confirm_prompts.lock() {
                            let ttl = Duration::from_secs(125);
                            map.retain(|_, c| c.claimed_at.elapsed() < ttl);
                            if let Some(existing) = map.get(&prompt_key) {
                                DaemonResp::ConfirmClaim {
                                    accepted: existing.window_id == window_id,
                                    owner_window_id: existing.window_id,
                                }
                            } else {
                                map.insert(
                                    prompt_key,
                                    PendingConfirmClaim {
                                        window_id,
                                        pane_id,
                                        claimed_at: Instant::now(),
                                    },
                                );
                                DaemonResp::ConfirmClaim {
                                    accepted: true,
                                    owner_window_id: window_id,
                                }
                            }
                        } else {
                            DaemonResp::Error {
                                message: "confirm deduplication lock poisoned".to_owned(),
                            }
                        };
                        let _ = send_resp(&write_stream, &response);
                    }
                    ClientReq::ReleaseConfirmPrompt { prompt_key } => {
                        if let Ok(mut map) = state.pending_confirm_prompts.lock() {
                            map.remove(&prompt_key);
                        }
                        let _ = send_resp(&write_stream, &DaemonResp::Ok);
                    }
                    ClientReq::Shutdown => {
                        if let Some(prev) = attached.take() {
                            prev.detach_subscriber(sub_id);
                        }
                        let _reply_guard = state.begin_shutdown_reply();
                        if !state.shutdown.swap(true, Ordering::AcqRel) {
                            state.wake();
                        }
                        let response = match state.wait_shutdown_done(Duration::from_millis(1500)) {
                            Ok(()) => DaemonResp::Ok,
                            Err(message) => DaemonResp::Error { message },
                        };
                        if let Ok(mut s) = write_stream.lock() {
                            let _ = s.send(Outgoing::Response(Box::new(response)));
                            s.flush_and_close();
                        }
                        break;
                    }
                }
            }
        }
    }

    if let Some(prev) = attached.take() {
        prev.detach_subscriber(sub_id);
        if prev.attached_count() == 0 {
            state.release_confirm_prompts_for_pane(prev.id);
        }
    }
}

fn send_resp(stream: &Arc<Mutex<Outbox>>, resp: &DaemonResp) -> std::io::Result<()> {
    stream
        .lock()
        .map_err(|_| std::io::Error::other("stream mutex poisoned"))
        .and_then(|mut s| s.send(Outgoing::Response(Box::new(resp.clone()))))
}
