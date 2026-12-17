//! Persistent daemon-backed `PtySession` constructors (`spawn_persistent` and `attach_daemon`).

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::Instant;

use rio_vt::ansi::CursorShape;
use rio_vt::crosswords::Crosswords;
use rio_vt::event::WindowId;
use rio_vt::performer::handler::Processor;

use crate::daemon::client::{
    DaemonAttachment, DaemonPtyWriter, attach_on_daemon, connect_for_spawn, submit_spawn,
};
use crate::daemon::protocol::{ClientReq, DaemonResp};
use crate::tmux::TmuxControlParser;

use super::extract::{make_crosswords_size, normalize_size};
use super::osc133::{Osc133State, OscCommitCtx, OscStreamScanner};
use super::radar::{EddaEventListener, SyncTiming};
use super::session::{DaemonHandle, PtySandboxMetadata, PtySession};
use super::shell_integration::{
    ShellCapabilityMatrix, prepare_shell_launch, shell_capability_matrix_for_program,
};

pub(super) struct AttachmentSize {
    pub(super) cols: u16,
    pub(super) rows: u16,
    pub(super) cell_w: u16,
    pub(super) cell_h: u16,
    pub(super) width_px: u16,
    pub(super) height_px: u16,
}
impl PtySession {
    /// Spawns a new sandbox-governed PTY hosted on `edda daemon` (or falls back cleanly to
    /// `spawn_with_sandbox` when the daemon is unavailable). Fails closed before spawn when
    /// `launch_plan.policy.level == SandboxLevel::Strict` and prerequisites are missing.
    pub fn spawn_persistent_with_sandbox(
        cwd: &Path,
        crate::pty::TerminalSize {
            cols,
            rows,
            cell_w,
            cell_h,
        }: crate::pty::TerminalSize,
        scrollback_lines: usize,
        crate::pty::ShellOptions {
            shell_override,
            command,
            extra_env,
            shell_integration,
            wsl_cwd,
        }: crate::pty::ShellOptions<'_>,
        launch_plan: &edda::sandbox::SandboxLaunchPlan,
        wake_tx: async_channel::Sender<()>,
        detached_ttl_days: u64,
    ) -> Result<Self, String> {
        if launch_plan.policy.level == edda::sandbox::SandboxLevel::Strict
            && !launch_plan.can_launch()
        {
            let reasons = if launch_plan.plan.missing_requirements.is_empty() {
                "strict requirements unavailable".to_owned()
            } else {
                launch_plan.plan.missing_requirements.join(", ")
            };
            return Err(format!(
                "strict sandbox launch refused for {:?}: {reasons}",
                launch_plan.target
            ));
        }

        let Some(stream) = connect_for_spawn(detached_ttl_days) else {
            return Self::spawn_with_sandbox(
                cwd,
                crate::pty::TerminalSize {
                    cols,
                    rows,
                    cell_w,
                    cell_h,
                },
                scrollback_lines,
                crate::pty::ShellOptions {
                    shell_override,
                    command,
                    extra_env,
                    shell_integration,
                    wsl_cwd,
                },
                launch_plan,
                wake_tx,
            );
        };
        let (cols, rows, cell_w, cell_h, width_px, height_px) =
            normalize_size(cols, rows, cell_w, cell_h);

        let (program, cmd_args, si_env) = if let Some((prog, args)) = command {
            (prog.to_owned(), args.to_vec(), Vec::new())
        } else {
            let shell = shell_override
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(crate::platform::default_shell);
            let (shell_prog, shell_args) = crate::wsl::parse_shell_spec(&shell);
            if shell_args.is_empty() {
                let plan = prepare_shell_launch(
                    &shell_prog,
                    shell_integration,
                    crate::platform::cache_dir().as_deref(),
                );
                (plan.program, plan.args, plan.extra_env)
            } else {
                (shell_prog, shell_args, Vec::new())
            }
        };

        let title = Path::new(&program)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("shell")
            .to_owned();

        let mut env: Vec<(String, String)> = vec![
            ("TERM".to_owned(), "xterm-256color".to_owned()),
            ("COLORTERM".to_owned(), "truecolor".to_owned()),
            ("TERM_PROGRAM".to_owned(), "edda".to_owned()),
        ];
        env.extend(si_env.iter().cloned());
        for &(k, v) in extra_env {
            env.push((k.to_owned(), v.to_owned()));
        }

        let mut effective_policy = launch_plan.policy.clone();
        if crate::wsl::is_wsl_executable(&program) && !effective_policy.target_is_wsl_guest {
            effective_policy.target_is_wsl_guest = true;
            let re_eval =
                edda::sandbox::ExecutionSandbox::new("edda").evaluate_policy(&effective_policy);
            if effective_policy.level == edda::sandbox::SandboxLevel::Strict && !re_eval.can_launch
            {
                let reasons = if re_eval.missing_requirements.is_empty() {
                    "wsl_guest_isolation_unsupported".to_owned()
                } else {
                    re_eval.missing_requirements.join(", ")
                };
                return Err(format!(
                    "strict sandbox launch refused for WSL guest {:?}: {reasons}",
                    launch_plan.target
                ));
            }
        }
        if !si_env.is_empty()
            && effective_policy.include_system_read_paths
            && effective_policy.level >= edda::sandbox::SandboxLevel::Restricted
            && let Some(cache_dir) = crate::platform::cache_dir()
        {
            let si_dir = cache_dir.join("edda").join("shell-integration");
            if si_dir.exists() && !effective_policy.readable_paths.contains(&si_dir) {
                effective_policy.readable_paths.push(si_dir);
            }
        }

        let is_ssh_cmd = Path::new(&program)
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("ssh") || n.eq_ignore_ascii_case("ssh.exe"));
        let shell_capability = shell_capability_matrix_for_program(
            &program,
            shell_integration,
            is_ssh_cmd,
            false,
            wsl_cwd,
        );
        let direct_command =
            command.is_some() && !extra_env.iter().any(|(k, _)| *k == "EDDA_PROFILE_INIT");
        let spawn_coverage = shell_capability.execution_coverage_snapshot(true);
        let mut attachment = submit_spawn(
            stream,
            &ClientReq::Spawn {
                cwd: cwd.to_owned(),
                cols,
                rows,
                width_px,
                height_px,
                direct_command,
                program,
                args: cmd_args,
                env,
                protection_override: Default::default(),
                protection_origin: Default::default(),
                effective_protected: false,
                coverage: Some(spawn_coverage),
                session_id: Some(launch_plan.session_id.clone()),
                sandbox_policy: Some(Box::new(effective_policy)),
                launch_target: Some(launch_plan.target.clone()),
            },
        )?;
        // A running daemon from an older release may omit the new flag.
        attachment.direct_command = direct_command;
        let session = Self::from_daemon_attachment(
            title,
            attachment,
            AttachmentSize {
                cols,
                rows,
                cell_w,
                cell_h,
                width_px,
                height_px,
            },
            scrollback_lines,
            wake_tx,
        )?;
        session.set_shell_capability_matrix(shell_capability);
        Ok(session)
    }

    /// Re-attaches to an existing live PTY on `edda daemon` and replays its recent VT ring buffer.
    pub fn attach_daemon(
        daemon_pane_id: u64,
        crate::pty::TerminalSize {
            cols,
            rows,
            cell_w,
            cell_h,
        }: crate::pty::TerminalSize,
        scrollback_lines: usize,
        wake_tx: async_channel::Sender<()>,
    ) -> Result<Self, String> {
        let (cols, rows, cell_w, cell_h, width_px, height_px) =
            normalize_size(cols, rows, cell_w, cell_h);
        let attachment = attach_on_daemon(daemon_pane_id, cols, rows, width_px, height_px)?;
        if !attachment.alive {
            return Err(format!("daemon pane {daemon_pane_id} already exited"));
        }
        Self::from_daemon_attachment(
            "shell".to_owned(),
            attachment,
            AttachmentSize {
                cols,
                rows,
                cell_w,
                cell_h,
                width_px,
                height_px,
            },
            scrollback_lines,
            wake_tx,
        )
    }

    fn from_daemon_attachment(
        title: String,
        attachment: DaemonAttachment,
        AttachmentSize {
            cols,
            rows,
            cell_w,
            cell_h,
            width_px,
            height_px,
        }: AttachmentSize,
        scrollback_lines: usize,
        wake_tx: async_channel::Sender<()>,
    ) -> Result<Self, String> {
        Self::from_daemon_attachment_with(
            title,
            attachment,
            AttachmentSize {
                cols,
                rows,
                cell_w,
                cell_h,
                width_px,
                height_px,
            },
            scrollback_lines,
            wake_tx,
            attach_on_daemon,
        )
    }

    fn from_daemon_attachment_with<F>(
        title: String,
        attachment: DaemonAttachment,
        AttachmentSize {
            cols,
            rows,
            cell_w,
            cell_h,
            width_px,
            height_px,
        }: AttachmentSize,
        scrollback_lines: usize,
        wake_tx: async_channel::Sender<()>,
        reattach_fn: F,
    ) -> Result<Self, String>
    where
        F: Fn(u64, u16, u16, u16, u16) -> Result<DaemonAttachment, String> + Send + 'static,
    {
        let writer = super::writer::PtyWriter::for_remote(
            Box::new(DaemonPtyWriter::new(Arc::clone(&attachment.writer))),
            wake_tx.clone(),
            attachment.device_replies.then(|| attachment.writer.clone()),
        )?;
        let dirty = Arc::new(AtomicBool::new(true));
        let bell = Arc::new(AtomicBool::new(false));
        let osc52_clipboard = Arc::new(Mutex::new(None));
        let exited = Arc::new(AtomicBool::new(!attachment.alive));
        let timing = Arc::new(Mutex::new(SyncTiming::default()));
        let mut initial_osc133 = Osc133State::with_capability(ShellCapabilityMatrix::default());
        initial_osc133.daemon_protection = Some((
            attachment.protection_override,
            attachment.protection_origin,
            attachment.effective_protected,
        ));
        initial_osc133.daemon_coverage = attachment.coverage.clone();
        let osc133 = Arc::new(Mutex::new(initial_osc133));
        let progress = Arc::new(Mutex::new(None));
        let osc7 = Arc::new(Mutex::new(None));
        let local_host = crate::platform::local_hostname();
        let tmux_events = Arc::new(Mutex::new(Vec::new()));
        let has_tmux_events = Arc::new(AtomicBool::new(false));
        let textures = Arc::new(Mutex::new(HashMap::new()));
        let retired_textures = Arc::new(Mutex::new(Vec::new()));
        let has_retired_textures = Arc::new(AtomicBool::new(false));
        let detach_on_drop = Arc::new(AtomicBool::new(false));
        let killed_on_drop = Arc::new(AtomicBool::new(false));
        let history_epoch = Arc::new(AtomicU64::new(0));
        let replaying = Arc::new(AtomicBool::new(!attachment.replay.is_empty()));
        let sandbox_meta = Arc::new(Mutex::new(PtySandboxMetadata {
            session_id: attachment.session_id.clone(),
            sandbox_report: attachment.sandbox_applied.clone(),
            process_registration: attachment.process_registration.clone(),
            coverage_registry: None,
        }));

        let listener = EddaEventListener {
            writer: writer.clone(),
            textures: Arc::clone(&textures),
            retired_textures: Arc::clone(&retired_textures),
            has_retired_textures: Arc::clone(&has_retired_textures),
            dirty: Arc::clone(&dirty),
            bell: Arc::clone(&bell),
            replaying: Arc::clone(&replaying),
            osc52_clipboard: Arc::clone(&osc52_clipboard),
            wake_tx: wake_tx.clone(),
            pending_pty_writes: Arc::new(Mutex::new(Vec::new())),
            pending_graphics: Arc::new(Mutex::new(Vec::new())),
        };
        let listener_bg = listener.clone();
        let listener_session = listener.clone();

        let cw_size = make_crosswords_size(cols, rows, width_px, height_px, cell_w, cell_h);
        let mut cw = Crosswords::new(
            cw_size,
            CursorShape::Block,
            listener,
            WindowId::from(0),
            0,
            scrollback_lines,
        );

        let mut parser = Processor::default();
        let mut osc_scanner = OscStreamScanner::default();
        if !attachment.replay.is_empty() {
            let now = Instant::now();
            if let (Ok(mut st), Ok(mut prog), Ok(mut o7)) =
                (osc133.lock(), progress.lock(), osc7.lock())
            {
                let bus = edda::plugin_host::global_plugin_host().event_bus();
                let want_telemetry = bus
                    .has_subscribers(edda::plugin_host::PluginEventKind::TerminalCommandLifecycle)
                    || bus.has_subscribers(edda::plugin_host::PluginEventKind::TerminalCwdChanged);
                if want_telemetry {
                    let mut telem = std::mem::take(&mut st.telemetry_events);
                    osc_scanner.feed_ctx(
                        &attachment.replay,
                        OscCommitCtx {
                            osc133: &mut st,
                            progress: &mut prog,
                            osc7: &mut o7,
                            local_host: local_host.as_deref(),
                            now,
                            telemetry_out: Some(&mut telem),
                            bus: Some(bus),
                        },
                    );
                    st.telemetry_events = telem;
                } else {
                    osc_scanner.feed(
                        &attachment.replay,
                        &mut st,
                        &mut prog,
                        &mut o7,
                        local_host.as_deref(),
                        now,
                    );
                }
            }
            parser.advance(&mut cw, &attachment.replay);
            cw.send_graphics_updates();
            listener_session.flush_deferred();
            replaying.store(false, Ordering::Release);
        }
        let cached_mode = Arc::new(AtomicU32::new(cw.mode().bits()));
        let term = Arc::new(Mutex::new(cw));

        let term_bg = Arc::clone(&term);
        let cached_mode_bg = Arc::clone(&cached_mode);
        let history_epoch_bg = Arc::clone(&history_epoch);
        let dirty_bg = Arc::clone(&dirty);
        let exited_bg = Arc::clone(&exited);
        let timing_bg = Arc::clone(&timing);
        let osc133_bg = Arc::clone(&osc133);
        let progress_bg = Arc::clone(&progress);
        let osc7_bg = Arc::clone(&osc7);
        let local_host_bg = local_host.clone();
        let tmux_bg = Arc::clone(&tmux_events);
        let has_tmux_bg = Arc::clone(&has_tmux_events);
        let wake_bg = wake_tx.clone();
        let replaying_bg = Arc::clone(&replaying);
        let daemon_pane_id = attachment.daemon_pane_id;
        let shared_writer = Arc::clone(&attachment.writer);
        let writer_bg = writer.clone();
        let sandbox_meta_bg = Arc::clone(&sandbox_meta);
        let session_alive = Arc::downgrade(&detach_on_drop);
        let mut reader = attachment.reader;
        let mut consumed = attachment.replay_end;
        let mut pending_replay = None;
        let mut exit_after_replay = false;

        if attachment.alive {
            let read_stream = move || {
                let mut tmux_parser = TmuxControlParser::default();
                let mut passthrough = Vec::with_capacity(4096);
                let mut parsed_tmux = Vec::new();
                let mut frame_buf = Vec::with_capacity(32 * 1024);
                let mut clean_exit = false;
                let mut pane_gone = false;
                loop {
                    let frame = if let Some(bytes) = pending_replay.take() {
                        frame_buf = bytes;
                        replaying_bg.store(true, Ordering::Release);
                        Ok(crate::daemon::protocol::FrameTag::Data)
                    } else {
                        replaying_bg.store(false, Ordering::Release);
                        if exit_after_replay {
                            clean_exit = true;
                            break;
                        }
                        crate::daemon::protocol::read_frame_into(&mut reader, &mut frame_buf)
                    };
                    match frame {
                        Ok(crate::daemon::protocol::FrameTag::Data) => {
                            if let Some(offset) = &mut consumed {
                                *offset += frame_buf.len() as u64;
                            }
                            let bytes_slice: &[u8] = if tmux_parser.is_passthrough_fast(&frame_buf)
                            {
                                &frame_buf
                            } else {
                                passthrough.clear();
                                parsed_tmux.clear();
                                tmux_parser.feed(&frame_buf, &mut passthrough, &mut parsed_tmux);
                                if !parsed_tmux.is_empty() {
                                    if let Ok(mut q) = tmux_bg.lock() {
                                        q.append(&mut parsed_tmux);
                                    }
                                    has_tmux_bg.store(true, Ordering::Release);
                                    let _ = wake_bg.try_send(());
                                }
                                &passthrough
                            };
                            if !bytes_slice.is_empty() {
                                let now = Instant::now();
                                let osc_fed = if osc_scanner.needs_feed(bytes_slice)
                                    && let (Ok(mut st), Ok(mut prog), Ok(mut o7)) =
                                        (osc133_bg.lock(), progress_bg.lock(), osc7_bg.lock())
                                {
                                    let bus = edda::plugin_host::global_plugin_host().event_bus();
                                    let want_telemetry = bus.has_subscribers(
                                        edda::plugin_host::PluginEventKind::TerminalCommandLifecycle,
                                    ) || bus.has_subscribers(
                                        edda::plugin_host::PluginEventKind::TerminalCwdChanged,
                                    );
                                    if want_telemetry {
                                        let mut telem = std::mem::take(&mut st.telemetry_events);
                                        osc_scanner.feed_ctx(
                                            bytes_slice,
                                            OscCommitCtx {
                                                osc133: &mut st,
                                                progress: &mut prog,
                                                osc7: &mut o7,
                                                local_host: local_host_bg.as_deref(),
                                                now,
                                                telemetry_out: Some(&mut telem),
                                                bus: Some(bus),
                                            },
                                        );
                                        st.telemetry_events = telem;
                                    } else {
                                        osc_scanner.feed(
                                            bytes_slice,
                                            &mut st,
                                            &mut prog,
                                            &mut o7,
                                            local_host_bg.as_deref(),
                                            now,
                                        );
                                    }
                                    true
                                } else {
                                    false
                                };
                                let new_burst = {
                                    let mut guard = term_bg
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    let prev_history = guard.history_size();
                                    parser.advance(&mut *guard, bytes_slice);
                                    if prev_history > 0 && guard.history_size() == 0 {
                                        history_epoch_bg.fetch_add(1, Ordering::AcqRel);
                                        super::input::compact_cleared_scrollback(
                                            &mut guard,
                                            prev_history,
                                        );
                                    }
                                    cached_mode_bg.store(guard.mode().bits(), Ordering::Release);
                                    guard.send_graphics_updates();
                                    timing_bg
                                        .lock()
                                        .is_ok_and(|mut t| t.record_frame_chunk(bytes_slice))
                                };
                                listener_bg.flush_deferred();
                                if !dirty_bg.swap(true, Ordering::AcqRel) || new_burst || osc_fed {
                                    let _ = wake_bg.try_send(());
                                }
                            }
                        }
                        Ok(crate::daemon::protocol::FrameTag::Json) => {
                            if matches!(
                                serde_json::from_slice::<DaemonResp>(&frame_buf),
                                Ok(DaemonResp::Exited { .. } | DaemonResp::Ok)
                            ) {
                                clean_exit = true;
                                break;
                            }
                        }
                        Ok(crate::daemon::protocol::FrameTag::Resize) => {}
                        Err(err) => {
                            if session_alive.strong_count() == 0 {
                                break;
                            }
                            if let Ok(s) = shared_writer.try_lock() {
                                let _ = s.shutdown(std::net::Shutdown::Both);
                            }
                            let (cur_cols, cur_rows) = {
                                let guard = term_bg
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                (
                                    guard.columns().clamp(10, 500) as u16,
                                    guard.screen_lines().clamp(4, 200) as u16,
                                )
                            };
                            let width_px = cur_cols.saturating_mul(cell_w);
                            let height_px = cur_rows.saturating_mul(cell_h);

                            let mut reattached = None;
                            let mut last_err = err.to_string();
                            for attempt in 0..2 {
                                if attempt > 0 {
                                    thread::sleep(std::time::Duration::from_millis(50));
                                }
                                if session_alive.strong_count() == 0 {
                                    break;
                                }
                                match reattach_fn(
                                    daemon_pane_id,
                                    cur_cols,
                                    cur_rows,
                                    width_px,
                                    height_px,
                                ) {
                                    Ok(new_att) => {
                                        reattached = Some(new_att);
                                        break;
                                    }
                                    Err(e) => {
                                        let gone = e.contains("not found") || e.contains("exited");
                                        last_err = e;
                                        if gone {
                                            pane_gone = true;
                                            break;
                                        }
                                    }
                                }
                            }

                            if let Some(new_att) = reattached {
                                if let Ok(mut st) = osc133_bg.lock() {
                                    st.daemon_protection = Some((
                                        new_att.protection_override,
                                        new_att.protection_origin,
                                        new_att.effective_protected,
                                    ));
                                    st.daemon_coverage = new_att.coverage.clone();
                                }
                                if let Ok(mut meta) = sandbox_meta_bg.lock() {
                                    let canonical_sid = if meta.coverage_registry.is_some() {
                                        meta.session_id.clone().or(new_att.session_id.clone())
                                    } else {
                                        new_att
                                            .session_id
                                            .clone()
                                            .or_else(|| meta.session_id.clone())
                                    };
                                    meta.session_id = canonical_sid.clone();
                                    if let Some(mut report) = new_att.sandbox_applied {
                                        if let Some(ref sid) = canonical_sid {
                                            report.session_id = sid.clone();
                                        }
                                        meta.sandbox_report = Some(report);
                                    }
                                    if let Some(mut reg) = new_att.process_registration {
                                        if let Some(ref sid) = canonical_sid {
                                            reg.session_id = sid.clone();
                                        }
                                        meta.process_registration = Some(reg);
                                    }
                                }
                                if let (Ok(mut dst), Ok(mut src)) =
                                    (shared_writer.lock(), new_att.writer.lock())
                                {
                                    std::mem::swap(&mut *dst, &mut *src);
                                }
                                writer_bg.clear_failure();

                                // A reconnect continues the existing VT stream. Keep local history,
                                // alternate screen and partial parser state across the transport break.
                                let mut bytes = new_att.replay;
                                let skip = match (consumed, new_att.replay_end) {
                                    (Some(pos), Some(end)) => {
                                        let start = end.saturating_sub(bytes.len() as u64);
                                        if pos < start {
                                            eprintln!(
                                                "edda: pane {daemon_pane_id} missed {} bytes beyond daemon history",
                                                start - pos
                                            );
                                            parser = Processor::default();
                                            osc_scanner = OscStreamScanner::default();
                                            tmux_parser = TmuxControlParser::default();
                                        }
                                        pos.saturating_sub(start).min(bytes.len() as u64) as usize
                                    }
                                    // Legacy daemons lack offsets. Prefer keeping the local history.
                                    _ => bytes.len(),
                                };
                                bytes.drain(..skip);
                                consumed = new_att
                                    .replay_end
                                    .map(|end| end.saturating_sub(bytes.len() as u64));
                                pending_replay = (!bytes.is_empty()).then_some(bytes);
                                exit_after_replay = !new_att.alive;
                                reader = new_att.reader;
                                continue;
                            }

                            if !pane_gone && session_alive.strong_count() > 0 {
                                eprintln!(
                                    "edda: daemon transport disconnected for pane {daemon_pane_id}: {last_err}"
                                );
                            }
                            break;
                        }
                    }
                }
                writer_bg.close_remote();
                if clean_exit || pane_gone {
                    exited_bg.store(true, Ordering::Release);
                }
                dirty_bg.store(true, Ordering::Release);
                let _ = wake_bg.try_send(());
            };
            thread::Builder::new()
                .name(format!("edda-daemon-reader-{daemon_pane_id}"))
                .spawn(read_stream)
                .map_err(|e| format!("spawn daemon reader thread failed: {e}"))?;
        }

        Ok(Self {
            title,
            term,
            listener: listener_session,
            cached_mode,
            history_epoch,
            textures,
            retired_textures,
            has_retired_textures,
            dirty,
            bell,
            osc52_clipboard,
            exited,
            timing,
            osc133,
            progress,
            osc7,
            local_host,
            tmux_events,
            has_tmux_events,
            tmux_cmd_queue: crate::tmux::TmuxCmdQueue::new(),
            tmux_gateway_sink: OnceLock::new(),
            virtual_parser: None,
            wake_tx,
            writer,
            master: None,
            child: None,
            daemon_handle: Some(DaemonHandle {
                id: attachment.daemon_pane_id,
                stream: attachment.writer,
                detach: detach_on_drop,
                killed: killed_on_drop,
                #[cfg(test)]
                kill_sync_hook: None,
            }),
            last_size: (cols, rows, cell_w, cell_h),
            shell_pid: attachment.shell_pid,
            profile: attachment.profile,
            direct_command: attachment.direct_command,
            wsl_distro: None,
            sandbox_meta,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use crate::daemon::protocol::{Frame, read_frame, write_data, write_json};

    fn make_attachment(id: u64, replay: Vec<u8>) -> (DaemonAttachment, UnixStream) {
        let (client, server) = UnixStream::pair().unwrap();
        let writer_clone = client.try_clone().unwrap();
        (
            DaemonAttachment {
                profile: None,
                daemon_pane_id: id,
                direct_command: false,
                shell_pid: None,
                alive: true,
                device_replies: false,
                replay_end: Some(replay.len() as u64),
                replay,
                reader: client,
                writer: Arc::new(Mutex::new(writer_clone)),
                protection_override: Default::default(),
                protection_origin: Default::default(),
                effective_protected: false,
                coverage: None,
                session_id: None,
                sandbox_applied: None,
                process_registration: None,
            },
            server,
        )
    }

    #[test]
    fn unexpected_eof_reattaches_without_duplicating_scrollback_and_recovers_writer() {
        let (att1, mut srv1) = make_attachment(42, Vec::new());
        let (mut att2, mut srv2) = make_attachment(42, b"line1\r\nmissed\r\n".to_vec());
        let prefix = b"retained\r\n";
        att2.replay_end = Some((prefix.len() + att2.replay.len()) as u64);
        let att2_slot = Arc::new(Mutex::new(Some(att2)));
        let att2_slot_bg = Arc::clone(&att2_slot);

        let (wake_tx, _wake_rx) = async_channel::unbounded();
        let session = PtySession::from_daemon_attachment_with(
            "test".into(),
            att1,
            AttachmentSize {
                cols: 80,
                rows: 24,
                cell_w: 8,
                cell_h: 16,
                width_px: 640,
                height_px: 384,
            },
            1000,
            wake_tx,
            move |_, _, _, _, _| {
                att2_slot_bg
                    .lock()
                    .unwrap()
                    .take()
                    .ok_or_else(|| "no more attachments".to_owned())
            },
        )
        .unwrap();

        write_data(&mut srv1, prefix).unwrap();
        write_data(&mut srv1, b"line1\r\n").unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !session.recent_plain_text(50).contains("line1") {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }

        // Unexpected EOF without DaemonResp::Exited.
        drop(srv1);

        // New stream sends line2 and accepts input from recovered writer.
        write_data(&mut srv2, b"line2\r\n").unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !session.recent_plain_text(50).contains("line2") {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
        assert!(!session.is_exited());

        let text = session.recent_plain_text(50);
        assert_eq!(
            text.matches("line1").count(),
            1,
            "replay must not duplicate scrollback: {text:?}"
        );

        assert!(
            text.contains("retained") && text.contains("missed"),
            "{text}"
        );
        session.write_input(b"recovered");
        assert_eq!(
            read_frame(&mut srv2).unwrap(),
            Frame::Data(b"recovered".to_vec())
        );

        write_json(&mut srv2, &DaemonResp::Exited { id: 42 }).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while !session.is_exited() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn unexpected_eof_with_unreachable_daemon_does_not_mark_exited() {
        let (att, srv) = make_attachment(43, Vec::new());
        let (wake_tx, wake_rx) = async_channel::unbounded();
        let session = PtySession::from_daemon_attachment_with(
            "test".into(),
            att,
            AttachmentSize {
                cols: 80,
                rows: 24,
                cell_w: 8,
                cell_h: 16,
                width_px: 640,
                height_px: 384,
            },
            1000,
            wake_tx,
            |_, _, _, _, _| Err("Connection refused".to_owned()),
        )
        .unwrap();

        drop(srv);
        // Wait for reader to finish its 2 reattach attempts (50 ms apart) and wake UI.
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if wake_rx.try_recv().is_ok() {
                // Give reader thread a moment after final wake.
                thread::sleep(Duration::from_millis(20));
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            !session.is_exited(),
            "transport failure must not falsely mark PTY as exited"
        );
    }

    #[test]
    fn unexpected_eof_when_daemon_reports_pane_gone_marks_exited() {
        let (att, srv) = make_attachment(44, Vec::new());
        let (wake_tx, _wake_rx) = async_channel::unbounded();
        let session = PtySession::from_daemon_attachment_with(
            "test".into(),
            att,
            AttachmentSize {
                cols: 80,
                rows: 24,
                cell_w: 8,
                cell_h: 16,
                width_px: 640,
                height_px: 384,
            },
            1000,
            wake_tx,
            |id, _, _, _, _| Err(format!("pane {id} not found or exited")),
        )
        .unwrap();

        drop(srv);
        let deadline = Instant::now() + Duration::from_secs(2);
        while !session.is_exited() {
            assert!(Instant::now() < deadline);
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn attach_coverage_registry_unifies_daemon_reattach_session_id() {
        use edda::execution::{
            CoverageDomain, CoverageRegistry, ExecutionCoverage, ExecutionSessionId,
            SessionCoverageSnapshot,
        };
        use edda::process_supervision::{
            ProcessRegistration, ProcessSupervisor, ProcessTransport, SupervisionBackendKind,
        };
        use edda::sandbox::{LaunchTarget, SandboxAppliedReport, SandboxLevel};

        let old_sid = ExecutionSessionId::new("pane-old-5");
        let new_sid = ExecutionSessionId::new("pane-new-1");

        let mut cov = SessionCoverageSnapshot::with_uniform(ExecutionCoverage::Enforced);
        cov.update(
            CoverageDomain::Network,
            ExecutionCoverage::Cooperative,
            "brokered",
        );

        let (mut att, _srv) = make_attachment(55, Vec::new());
        att.session_id = Some(old_sid.clone());
        att.sandbox_applied = Some(SandboxAppliedReport {
            session_id: old_sid.clone(),
            target: LaunchTarget::DaemonPty,
            requested_level: SandboxLevel::Strict,
            applied_level: SandboxLevel::Strict,
            applied_primitives: vec!["landlock_fs".to_owned()],
            degraded_reasons: Vec::new(),
            coverage: cov.clone(),
            broker_addr: None,
        });
        att.process_registration = Some(ProcessRegistration {
            session_id: old_sid.clone(),
            fingerprint: ProcessSupervisor::read_fingerprint(std::process::id()).unwrap(),
            pgid: Some(4242),
            program: "/bin/sh".to_owned(),
            transport: ProcessTransport::DaemonPty,
            coverage: ExecutionCoverage::Enforced,
            backend: SupervisionBackendKind::LinuxPidfd,
        });

        let (wake_tx, _wake_rx) = async_channel::unbounded();
        let session = PtySession::from_daemon_attachment_with(
            "test".into(),
            att,
            AttachmentSize {
                cols: 80,
                rows: 24,
                cell_w: 8,
                cell_h: 16,
                width_px: 640,
                height_px: 384,
            },
            1000,
            wake_tx,
            |_, _, _, _, _| Err("gone".to_owned()),
        )
        .unwrap();

        let reg = Arc::new(CoverageRegistry::new());
        reg.set_session_snapshot(old_sid.clone(), cov.clone());
        session.attach_coverage_registry(Arc::clone(&reg), new_sid.clone());

        assert_eq!(session.execution_session_id().as_ref(), Some(&new_sid));
        assert_eq!(
            session.sandbox_applied_report().unwrap().session_id,
            new_sid
        );
        assert_eq!(
            session.daemon_process_registration().unwrap().session_id,
            new_sid
        );
        assert!(reg.snapshot(&old_sid).domains.is_empty());
        assert_eq!(
            reg.snapshot(&new_sid).get(CoverageDomain::FileSystem),
            ExecutionCoverage::Enforced
        );
        reg.update_domain(
            &new_sid,
            CoverageDomain::ProcessTree,
            ExecutionCoverage::Degraded,
            "pgid escape",
        );
        assert_eq!(
            session
                .execution_coverage_snapshot()
                .get(CoverageDomain::ProcessTree),
            ExecutionCoverage::Degraded
        );
    }
}
