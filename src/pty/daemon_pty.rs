//! Persistent daemon-backed `PtySession` constructors (`spawn_persistent` and `attach_daemon`).

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use rio_vt::ansi::CursorShape;
use rio_vt::crosswords::Crosswords;
use rio_vt::event::WindowId;
use rio_vt::performer::handler::Processor;

use crate::daemon::client::{DaemonAttachment, DaemonPtyWriter, attach_on_daemon, connect_for_spawn, submit_spawn};
use crate::daemon::protocol::{ClientReq, DaemonResp};
use crate::tmux::TmuxControlParser;

use super::extract::{make_crosswords_size, normalize_size};
use super::osc133::{Osc133State, OscStreamScanner};
use super::radar::{EddaEventListener, SyncTiming};
use super::session::PtySession;
use super::shell_integration::prepare_shell_launch;

impl PtySession {
    /// Spawns a new PTY hosted on `edda daemon` so the shell/agent survives closing Edda.
    /// Falls back transparently to a local PTY if the daemon is unavailable.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_persistent(
        cwd: &Path,
        cols: u16,
        rows: u16,
        cell_w: u16,
        cell_h: u16,
        scrollback_lines: usize,
        shell_override: Option<&str>,
        command: Option<(&str, &[String])>,
        extra_env: &[(&str, &str)],
        wake_tx: async_channel::Sender<()>,
        shell_integration: bool,
        wsl_cwd: Option<&str>,
        detached_ttl_days: u64,
    ) -> Result<Self, String> {
        let Some(stream) = connect_for_spawn(detached_ttl_days) else {
            return Self::spawn_with_shell_integration(
                cwd,
                cols,
                rows,
                cell_w,
                cell_h,
                scrollback_lines,
                shell_override,
                command,
                extra_env,
                wake_tx,
                shell_integration,
                wsl_cwd,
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
        env.extend(si_env);
        for &(k, v) in extra_env {
            env.push((k.to_owned(), v.to_owned()));
        }

        let direct_command =
            command.is_some() && !extra_env.iter().any(|(k, _)| *k == "EDDA_PROFILE_INIT");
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
            },
        )?;
        // A running daemon from an older release may omit the new flag.
        attachment.direct_command = direct_command;
        Self::from_daemon_attachment(
            title, attachment, cols, rows, cell_w, cell_h, width_px, height_px,
            scrollback_lines, wake_tx,
        )
    }

    /// Re-attaches to an existing live PTY on `edda daemon` and replays its recent VT ring buffer.
    #[allow(clippy::too_many_arguments)]
    pub fn attach_daemon(
        daemon_pane_id: u64,
        cols: u16,
        rows: u16,
        cell_w: u16,
        cell_h: u16,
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
            cols,
            rows,
            cell_w,
            cell_h,
            width_px,
            height_px,
            scrollback_lines,
            wake_tx,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn from_daemon_attachment(
        title: String,
        attachment: DaemonAttachment,
        cols: u16,
        rows: u16,
        cell_w: u16,
        cell_h: u16,
        width_px: u16,
        height_px: u16,
        scrollback_lines: usize,
        wake_tx: async_channel::Sender<()>,
    ) -> Result<Self, String> {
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
        let osc133 = Arc::new(Mutex::new(Osc133State::default()));
        let progress = Arc::new(Mutex::new(None));
        let osc7 = Arc::new(Mutex::new(None));
        let local_host = crate::platform::local_hostname();
        let tmux_events = Arc::new(Mutex::new(Vec::new()));
        let has_tmux_events = Arc::new(AtomicBool::new(false));
        let textures = Arc::new(Mutex::new(HashMap::new()));
        let retired_textures = Arc::new(Mutex::new(Vec::new()));
        let has_retired_textures = Arc::new(AtomicBool::new(false));
        let detach_on_drop = Arc::new(AtomicBool::new(false));
        let replaying = Arc::new(AtomicBool::new(!attachment.replay.is_empty()));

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
                osc_scanner.feed(
                    &attachment.replay,
                    &mut st,
                    &mut prog,
                    &mut o7,
                    local_host.as_deref(),
                    now,
                );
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
        let mut reader = attachment.reader;

        if attachment.alive {
            thread::Builder::new()
                .name(format!("edda-daemon-reader-{}", attachment.daemon_pane_id))
                .spawn(move || {
                    let mut tmux_parser = TmuxControlParser::default();
                    let mut passthrough = Vec::with_capacity(4096);
                    let mut parsed_tmux = Vec::new();
                    let mut frame_buf = Vec::with_capacity(32 * 1024);
                    loop {
                        match crate::daemon::protocol::read_frame_into(&mut reader, &mut frame_buf) {
                            Ok(crate::daemon::protocol::FrameTag::Data) => {
                                let bytes_slice: &[u8] = if tmux_parser.is_passthrough_fast(&frame_buf) {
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
                                        osc_scanner.feed(
                                            bytes_slice,
                                            &mut st,
                                            &mut prog,
                                            &mut o7,
                                            local_host_bg.as_deref(),
                                            now,
                                        );
                                        true
                                    } else {
                                        false
                                    };
                                    let new_burst = {
                                        let mut guard = term_bg
                                            .lock()
                                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                                        parser.advance(&mut *guard, bytes_slice);
                                        cached_mode_bg.store(guard.mode().bits(), Ordering::Release);
                                        guard.send_graphics_updates();
                                        timing_bg.lock().is_ok_and(|mut t| t.record_frame_chunk(bytes_slice))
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
                                    Ok(DaemonResp::Exited { .. })
                                ) {
                                    break;
                                }
                            }
                            Ok(crate::daemon::protocol::FrameTag::Resize) => {}
                            Err(_) => break,
                        }
                    }
                    exited_bg.store(true, Ordering::Release);
                    dirty_bg.store(true, Ordering::Release);
                    let _ = wake_bg.try_send(());
                })
                .map_err(|e| format!("spawn daemon reader thread failed: {e}"))?;
        }

        Ok(Self {
            title,
            term,
            listener: listener_session,
            cached_mode,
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
            virtual_parser: None,
            wake_tx,
            writer,
            master: None,
            child: None,
            daemon_handle: Some((attachment.daemon_pane_id, attachment.writer, detach_on_drop)),
            last_size: (cols, rows, cell_w, cell_h),
            shell_pid: attachment.shell_pid,
            profile: attachment.profile,
            direct_command: attachment.direct_command,
            wsl_distro: None,
        })
    }
}
