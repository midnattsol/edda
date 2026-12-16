//! Spawning real PTY-backed sessions and virtual tmux-backed sessions.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use rio_vt::ansi::CursorShape;
use rio_vt::crosswords::Crosswords;
use rio_vt::event::WindowId;
use rio_vt::performer::handler::Processor;

use crate::tmux::TmuxControlParser;

use super::extract::{make_crosswords_size, normalize_size};
use super::osc133::{Osc133State, OscStreamScanner};
use super::radar::{EddaEventListener, SyncTiming};
use super::session::PtySession;
use super::shell_integration::prepare_shell_launch;

pub(super) fn resolve_shell_spec(shell_override: Option<&str>) -> String {
    shell_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(crate::platform::default_shell)
}

pub(super) fn configure_spawn_env(
    cmd: &mut CommandBuilder,
    cwd: &Path,
    si_env: &[(String, String)],
    extra_env: &[(&str, &str)],
) {
    configure_spawn_env_with_vk_guard(
        cmd,
        cwd,
        si_env,
        extra_env,
        crate::gpu::edda_set_vk_driver_files(),
    );
}

pub(super) fn configure_spawn_env_with_vk_guard(
    cmd: &mut CommandBuilder,
    cwd: &Path,
    si_env: &[(String, String)],
    extra_env: &[(&str, &str)],
    remove_vk_driver_files: bool,
) {
    cmd.cwd(cwd);
    cmd.env_remove("EDDA_PROFILE");
    cmd.env_remove("EDDA_PROFILE_INIT");
    cmd.env("TERM", "xterm-256color");
    cmd.env("COLORTERM", "truecolor");
    cmd.env("TERM_PROGRAM", "edda");
    if remove_vk_driver_files {
        cmd.env_remove("VK_DRIVER_FILES");
    }
    for (k, v) in si_env {
        cmd.env(k, v);
    }
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
}

impl PtySession {
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_with_shell_integration(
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
    ) -> Result<Self, String> {
        let (cols, rows, cell_w, cell_h, width_px, height_px) =
            normalize_size(cols, rows, cell_w, cell_h);

        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows,
                cols,
                pixel_width: width_px,
                pixel_height: height_px,
            })
            .map_err(|e| format!("openpty failed: {e}"))?;

        let (program, mut cmd_args, si_env): (String, Vec<String>, Vec<(String, String)>) =
            match command {
                Some((prog, args)) => (prog.to_owned(), args.to_vec(), Vec::new()),
                None => {
                    let shell = resolve_shell_spec(shell_override);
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
                }
            };

        crate::wsl::append_wsl_cd_arg(&program, &mut cmd_args, wsl_cwd);
        let wsl_distro = if crate::wsl::is_wsl_executable(&program) {
            crate::wsl::extract_wsl_distro(&program, &cmd_args)
                .or_else(|| crate::wsl::wsl_distros().first().cloned())
        } else {
            None
        };

        let title = wsl_distro.clone().unwrap_or_else(|| {
            Path::new(&program)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("shell")
                .to_owned()
        });

        let mut cmd = CommandBuilder::new(&program);
        for arg in &cmd_args {
            cmd.arg(arg);
        }
        configure_spawn_env(&mut cmd, cwd, &si_env, extra_env);

        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| format!("spawn {program} failed: {e}"))?;
        let shell_pid = child.process_id();
        drop(pair.slave);

        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| format!("clone pty reader failed: {e}"))?;
        let sink = pair.master.take_writer().map_err(|e| format!("take pty writer failed: {e}"))?;
        let master = Arc::new(Mutex::new(pair.master));
        let writer = super::writer::PtyWriter::for_master(sink, Some(wake_tx.clone()), &master)?;

        let dirty = Arc::new(AtomicBool::new(true));
        let bell = Arc::new(AtomicBool::new(false));
        let osc52_clipboard = Arc::new(Mutex::new(None));
        let exited = Arc::new(AtomicBool::new(false));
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
        let child = Arc::new(Mutex::new(child));
        let reader_child = Arc::clone(&child);

        let listener = EddaEventListener {
            writer: writer.clone(),
            textures: Arc::clone(&textures),
            retired_textures: Arc::clone(&retired_textures),
            has_retired_textures: Arc::clone(&has_retired_textures),
            dirty: Arc::clone(&dirty),
            bell: Arc::clone(&bell),
            replaying: Arc::new(AtomicBool::new(false)),
            osc52_clipboard: Arc::clone(&osc52_clipboard),
            wake_tx: wake_tx.clone(),
            pending_pty_writes: Arc::new(Mutex::new(Vec::new())),
            pending_graphics: Arc::new(Mutex::new(Vec::new())),
        };
        let listener_bg = listener.clone();
        let listener_session = listener.clone();

        let cw_size = make_crosswords_size(cols, rows, width_px, height_px, cell_w, cell_h);
        let cw = Crosswords::new(
            cw_size,
            CursorShape::Block,
            listener,
            WindowId::from(0),
            0,
            scrollback_lines,
        );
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

        thread::Builder::new()
            .name("edda-pty-reader".to_owned())
            .spawn(move || {
                let mut parser = Processor::default();
                let mut osc_scanner = OscStreamScanner::default();
                let mut tmux_parser = TmuxControlParser::default();
                let mut passthrough = Vec::with_capacity(4096);
                let mut parsed_tmux = Vec::new();
                let mut buf = [0u8; 32 * 1024];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let bytes_slice: &[u8] = if tmux_parser.is_passthrough_fast(&buf[..n]) {
                                &buf[..n]
                            } else {
                                passthrough.clear();
                                parsed_tmux.clear();
                                tmux_parser.feed(&buf[..n], &mut passthrough, &mut parsed_tmux);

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
                        Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                exited_bg.store(true, Ordering::Release);
                dirty_bg.store(true, Ordering::Release);
                let _ = wake_bg.try_send(());
                // EOF can precede exit. Release the lock between probes so closing
                // a pane can still terminate a child that closed its terminal.
                while reader_child.lock().is_ok_and(|mut c| matches!(c.try_wait(), Ok(None))) {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            })
            .map_err(|e| format!("spawn reader thread failed: {e}"))?;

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
            master: Some(master),
            child: Some(child),
            #[cfg(unix)]
            daemon_handle: None,
            last_size: (cols, rows, cell_w, cell_h),
            shell_pid,
            profile: None,
            direct_command: command.is_some()
                && !extra_env.iter().any(|(k, _)| {
                    *k == "EDDA_PROFILE_INIT"
                        || (*k == "EDDA_PROFILE" && crate::wsl::is_wsl_executable(&program))
                }),
            wsl_distro,
        })
    }

    /// Creates a virtual `PtySession` backed by an external byte stream (e.g. `tmux -CC` pane)
    /// instead of a local OS PTY, giving remote panes 100% native Edda rendering, scrollback,
    /// Search, Live Filter, Diff, Secret Shield, and Mission Control support.
    #[allow(clippy::too_many_arguments)]
    pub fn spawn_virtual(
        title: String,
        cols: u16,
        rows: u16,
        cell_w: u16,
        cell_h: u16,
        scrollback_lines: usize,
        writer: Box<dyn Write + Send>,
        wake_tx: async_channel::Sender<()>,
    ) -> Result<Self, String> {
        let (cols, rows, cell_w, cell_h, width_px, height_px) =
            normalize_size(cols, rows, cell_w, cell_h);

        let writer = super::writer::PtyWriter::start(writer, wake_tx.clone())?;
        let dirty = Arc::new(AtomicBool::new(true));
        let bell = Arc::new(AtomicBool::new(false));
        let osc52_clipboard = Arc::new(Mutex::new(None));
        let exited = Arc::new(AtomicBool::new(false));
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

        let listener = EddaEventListener {
            writer: writer.clone(),
            textures: Arc::clone(&textures),
            retired_textures: Arc::clone(&retired_textures),
            has_retired_textures: Arc::clone(&has_retired_textures),
            dirty: Arc::clone(&dirty),
            bell: Arc::clone(&bell),
            replaying: Arc::new(AtomicBool::new(false)),
            osc52_clipboard: Arc::clone(&osc52_clipboard),
            wake_tx: wake_tx.clone(),
            pending_pty_writes: Arc::new(Mutex::new(Vec::new())),
            pending_graphics: Arc::new(Mutex::new(Vec::new())),
        };
        let listener_session = listener.clone();

        let cw_size = make_crosswords_size(cols, rows, width_px, height_px, cell_w, cell_h);
        let cw = Crosswords::new(
            cw_size,
            CursorShape::Block,
            listener,
            WindowId::from(0),
            0,
            scrollback_lines,
        );
        let cached_mode = Arc::new(AtomicU32::new(cw.mode().bits()));
        let term = Arc::new(Mutex::new(cw));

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
            virtual_parser: Some(Mutex::new((Processor::default(), OscStreamScanner::default()))),
            wake_tx,
            writer,
            master: None,
            child: None,
            #[cfg(unix)]
            daemon_handle: None,
            last_size: (cols, rows, cell_w, cell_h),
            shell_pid: None,
            profile: None,
            direct_command: false,
            wsl_distro: None,
        })
    }
}
