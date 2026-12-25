//! Feeding virtual output, input state and resize handling.
use super::*;

impl PtySession {
    /// Feeds raw VT output bytes into a virtual `PtySession` (e.g. from `%output` in `tmux -CC`).
    pub fn feed_output(&self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let now = Instant::now();
        let mut osc_fed = false;
        let new_burst = if let Some(vp) = &self.virtual_parser
            && let Ok(mut vp_guard) = vp.lock()
        {
            let (ref mut parser, ref mut osc_scanner) = *vp_guard;
            if osc_scanner.needs_feed(bytes)
                && let (Ok(mut st), Ok(mut prog), Ok(mut o7)) =
                    (self.osc133.lock(), self.progress.lock(), self.osc7.lock())
            {
                let host = self.local_host.as_deref();
                let bus = edda_plugin_host::global_plugin_host().event_bus();
                let want_telemetry = bus
                    .has_subscribers(edda_plugin_host::PluginEventKind::TerminalCommandLifecycle)
                    || bus.has_subscribers(edda_plugin_host::PluginEventKind::TerminalCwdChanged);
                if want_telemetry {
                    let mut out = std::mem::take(&mut st.telemetry_events);
                    osc_scanner.feed_ctx(
                        bytes,
                        OscCommitCtx {
                            osc133: &mut st,
                            progress: &mut prog,
                            osc7: &mut o7,
                            local_host: host,
                            now,
                            telemetry_out: Some(&mut out),
                            bus: Some(bus),
                        },
                    );
                    st.telemetry_events = out;
                } else {
                    osc_scanner.feed(bytes, &mut st, &mut prog, &mut o7, host, now);
                }
                osc_fed = true;
            }
            let new_burst = crate::pty::reader::advance_terminal(
                &self.term,
                parser,
                bytes,
                &self.history_epoch,
                &self.cached_mode,
                &self.timing,
            );
            self.listener.flush_deferred();
            new_burst
        } else {
            return;
        };
        if !self.dirty.swap(true, Ordering::AcqRel) || new_burst || osc_fed {
            let _ = self.wake_tx.try_send(());
        }
    }

    pub(in crate::pty) fn lock_term(&self) -> MutexGuard<'_, Crosswords<EddaEventListener>> {
        self.term
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(in crate::pty) fn arm_redraw_grace(&self) {
        let now = Instant::now();
        if let Ok(mut t) = self.timing.lock() {
            t.frame.arm_redraw(now);
        }
        self.dirty.store(true, Ordering::Release);
        let _ = self.wake_tx.try_send(());
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty.load(Ordering::Acquire)
    }

    pub fn take_bell(&self) -> bool {
        self.bell.swap(false, Ordering::AcqRel)
    }

    /// Takes any pending clipboard payload written via OSC 52 (e.g. from remote SSH/tmux/nvim).
    pub fn take_osc52_clipboard(&self) -> Option<String> {
        self.osc52_clipboard.lock().ok()?.take()
    }

    /// Returns the duration in seconds of the most recent sustained output burst.
    pub fn last_work_duration_secs(&self) -> u64 {
        self.timing
            .lock()
            .map_or(0, |t| t.last_work_duration_secs())
    }

    /// Returns up to `max_lines` of recent scrollback + visible terminal text (trimmed).
    pub fn recent_plain_text(&self, max_lines: usize) -> String {
        let guard = self.lock_term();
        recent_plain_text_locked(&guard, max_lines)
    }

    pub fn screen_text_with_cursor(&self, lines: usize) -> (String, u64) {
        crate::pty::query::scoped_text_with_cursor(&self.lock_term(), lines, false)
    }

    pub fn recent_text_with_cursor(&self, lines: usize) -> (String, u64) {
        crate::pty::query::recent_text_with_cursor(&self.lock_term(), lines)
    }

    /// Captures the last command + its output (up to 200 lines) cleanly for LLM pasting and Diff.
    pub fn capture_last_command_block(&self) -> String {
        let (history, screen) = {
            let guard = self.lock_term();
            let cols = guard.columns();
            let rows = guard.screen_lines();
            let hist = guard.history_size().min(200);
            let mut history = Vec::with_capacity(hist);
            let mut screen = Vec::with_capacity(rows);
            let mut buf = String::with_capacity(cols);

            for line_i32 in -(hist as i32)..0 {
                extract_plain_line(&guard, Line(line_i32), cols, &mut buf);
                history.push(buf.clone());
            }
            for line_i32 in 0..(rows as i32) {
                extract_plain_line(&guard, Line(line_i32), cols, &mut buf);
                screen.push(buf.clone());
            }
            (history, screen)
        };

        extract_last_command_block_from_lines(history, screen)
    }

    /// Updates the scrollback history cap on this live pane immediately.
    pub fn set_scrollback_lines(&self, lines: usize) {
        self.lock_term().grid.update_history(lines);
    }

    pub fn resize(&mut self, cols: u16, rows: u16, cell_w: u16, cell_h: u16) -> bool {
        let (cols, rows, cell_w, cell_h, width_px, height_px) =
            normalize_size(cols, rows, cell_w, cell_h);
        if self.last_size == (cols, rows, cell_w, cell_h) {
            return false;
        }
        let old_cols = self.last_size.0;
        self.last_size = (cols, rows, cell_w, cell_h);

        let command_running = self.osc133.lock().is_ok_and(|s| s.command_running);
        let shrinking_at_prompt = cols < old_cols
            && !self.is_virtual()
            && !self.is_exited()
            && !self.direct_command
            && !command_running
            && !self.has_running_child();
        {
            let mut guard = self.lock_term();
            // Prevent multi-line shell prompts with right-prompts (e.g. Starship / Powerlevel10k)
            // from reflowing into an extra wrapped row right before zsh redraws on SIGWINCH,
            // which otherwise leaves a duplicated prompt header line (e.g. `/tmp` twice).
            if shrinking_at_prompt && !guard.mode().contains(Mode::ALT_SCREEN) {
                let cursor_row = guard.grid.cursor.pos.row.0;
                let new_cols = usize::from(cols);
                let blank = Square::default();
                let start_row = (cursor_row - 1).max(0);
                for r in start_row..=cursor_row {
                    let row = &mut guard.grid[Line(r)];
                    if row.semantic_prompt != SemanticPrompt::Prompt {
                        continue;
                    }
                    let len = row.len();
                    if new_cols > 0 && new_cols < len && row[Column(new_cols)].is_spacer() {
                        row[Column(new_cols - 1)] = blank;
                    }
                    for c in new_cols..len {
                        row[Column(c)] = blank;
                    }
                }
            }
            // rio-vt ends synchronized output on resize. Keep the last complete
            // frame until the application finishes, without extending its deadline.
            self.listener.device.resize(cols, rows, width_px, height_px);
            let sync_start = guard.sync_update_started;
            guard.resize(make_crosswords_size(
                cols, rows, width_px, height_px, cell_w, cell_h,
            ));
            if let Some(start) = sync_start {
                guard.set_private_mode(PrivateMode::Named(NamedPrivateMode::SyncUpdate));
                guard.sync_update_started = Some(start);
            }
        }
        if let Some(master_lock) = &self.master
            && let Ok(master) = master_lock.lock()
        {
            let _ = master.resize(PtySize {
                rows,
                cols,
                pixel_width: width_px,
                pixel_height: height_px,
            });
        }
        #[cfg(unix)]
        if let Some(handle) = &self.daemon_handle {
            let stream = handle.stream.clone();
            let _ = self.writer.control(move || {
                edda_daemon::client::send_daemon_resize(&stream, cols, rows, width_px, height_px);
            });
        }
        self.arm_redraw_grace();
        true
    }

    pub fn is_exited(&self) -> bool {
        self.exited.load(Ordering::Acquire)
    }

    /// Returns `true` if the shell currently has an active child process (e.g. ssh, nvim, cargo).
    pub fn has_running_child(&self) -> bool {
        if self.is_exited() {
            return false;
        }
        self.shell_pid.is_some_and(edda_platform::has_child_process)
    }

    /// Cached variant of `has_running_job_with` for hot UI paths like resize.
    #[cfg(test)]
    pub fn has_running_job_cached(&self) -> bool {
        !self.is_exited() && (self.direct_command || self.has_running_child_cached())
    }

    pub fn has_running_job_with(&self, check: impl FnMut(u32) -> bool) -> bool {
        !self.is_exited() && (self.direct_command || self.shell_pid.is_some_and(check))
    }

    /// Returns the OS PID of this pane's root shell while it is still running.
    pub fn shell_pid(&self) -> Option<u32> {
        (!self.is_exited()).then_some(self.shell_pid).flatten()
    }
}
