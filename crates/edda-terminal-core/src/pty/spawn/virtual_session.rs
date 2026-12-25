use super::*;

impl PtySession {
    /// Creates a virtual `PtySession` backed by an external byte stream (e.g. `tmux -CC` pane)
    /// instead of a local OS PTY, giving remote panes 100% native Edda rendering, scrollback,
    /// Search, Live Filter, Diff, Secret Shield, and Mission Control support.
    pub fn spawn_virtual(
        title: String,
        crate::pty::TerminalSize {
            cols,
            rows,
            cell_w,
            cell_h,
        }: crate::pty::TerminalSize,
        scrollback_lines: usize,
        writer: Box<dyn Write + Send>,
        events: impl Into<crate::pty::PtyEvents>,
    ) -> Result<Self, String> {
        let crate::pty::PtyEvents { wake_tx, palette } = events.into();
        let (cols, rows, cell_w, cell_h, width_px, height_px) =
            normalize_size(cols, rows, cell_w, cell_h);

        let writer = edda_daemon::writer::PtyWriter::start(writer, wake_tx.clone())?;
        let dirty = Arc::new(AtomicBool::new(true));
        let bell = Arc::new(AtomicBool::new(false));
        let osc52_clipboard = Arc::new(Mutex::new(None));
        let exited = Arc::new(AtomicBool::new(false));
        let timing = Arc::new(Mutex::new(SyncTiming::default()));
        let osc133 = Arc::new(Mutex::new(Osc133State::with_capability(
            resolve_shell_capability_matrix(ShellTransport::Tmux, false, None),
        )));
        let progress = Arc::new(Mutex::new(None));
        let osc7 = Arc::new(Mutex::new(None));
        let local_host = edda_platform::local_hostname();
        let tmux_events = Arc::new(Mutex::new(Vec::new()));
        let has_tmux_events = Arc::new(AtomicBool::new(false));
        let textures = Arc::new(Mutex::new(HashMap::new()));
        let retired_textures = Arc::new(Mutex::new(Vec::new()));
        let has_retired_textures = Arc::new(AtomicBool::new(false));

        let listener = EddaEventListener {
            device: crate::pty::device::Device::new(palette, cols, rows, width_px, height_px),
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
        let history_epoch = Arc::new(AtomicU64::new(0));
        let term = Arc::new(Mutex::new(cw));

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
            virtual_parser: Some(Mutex::new((
                Processor::default(),
                OscStreamScanner::default(),
            ))),
            wake_tx,
            writer,
            master: None,
            child: None,
            #[cfg(unix)]
            daemon_handle: None,
            last_size: (cols, rows, cell_w, cell_h),
            shell_pid: None,
            turn_monitor: None,
            profile: None,
            direct_command: false,
            wsl_distro: None,
            sandbox_meta: Default::default(),
        })
    }
}
