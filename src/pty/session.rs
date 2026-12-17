//! `PtySession` lifecycle: spawning real/virtual PTYs, reader thread, I/O, resize, and activity.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use gpui::RenderImage;
use portable_pty::{Child, MasterPty, PtySize};
use rio_vt::ansi::mode::{NamedPrivateMode, PrivateMode};
use rio_vt::crosswords::grid::row::SemanticPrompt;
use rio_vt::crosswords::pos::{Column, Line};
use rio_vt::crosswords::square::Square;
use rio_vt::crosswords::{Crosswords, Mode};
use rio_vt::performer::handler::{Handler, Processor};

use crate::tmux::TmuxEvent;

use super::extract::{make_crosswords_size, normalize_size};
use super::osc133::{Osc133State, OscCommitCtx, OscStreamScanner, PtyTelemetryEvent};
use super::query::{
    extract_last_command_block_from_lines, extract_plain_line, recent_plain_text_locked,
};
use super::radar::{EddaEventListener, SyncTiming, TextureMap};
use super::shell_integration::ShellCapabilityMatrix;
use super::{
    BURST_SETTLE_MS, MAX_COALESCE_MS, Osc7Location, ProgressStatus, REDRAW_GRACE_MS, TermLine,
    TermSnapshot,
};

#[cfg(unix)]
pub(super) struct DaemonHandle {
    pub(super) id: u64,
    pub(super) stream: Arc<Mutex<std::os::unix::net::UnixStream>>,
    pub(super) detach: Arc<AtomicBool>,
    pub(super) killed: Arc<AtomicBool>,
    #[cfg(test)]
    pub(super) kill_sync_hook: Option<Arc<dyn Fn(u64, Duration) + Send + Sync>>,
}

#[cfg(unix)]
fn run_kill_sync(
    id: u64,
    timeout: Duration,
    #[cfg(test)] hook: Option<&Arc<dyn Fn(u64, Duration) + Send + Sync>>,
) {
    #[cfg(test)]
    if let Some(f) = hook {
        f(id, timeout);
        return;
    }
    crate::daemon::client::kill_pane_sync(id, timeout);
}

#[derive(Default)]
pub(super) struct PtySandboxMetadata {
    pub(super) session_id: Option<edda::execution::ExecutionSessionId>,
    pub(super) sandbox_report: Option<edda::sandbox::SandboxAppliedReport>,
    pub(super) process_registration: Option<edda::process_supervision::ProcessRegistration>,
    pub(super) coverage_registry: Option<Arc<edda::execution::CoverageRegistry>>,
}

pub struct PtySession {
    pub(crate) profile: Option<String>,
    pub(super) title: String,
    pub(super) term: Arc<Mutex<Crosswords<EddaEventListener>>>,
    pub(super) listener: EddaEventListener,
    pub(super) cached_mode: Arc<AtomicU32>,
    pub(super) history_epoch: Arc<AtomicU64>,
    pub(super) textures: TextureMap,
    pub(super) retired_textures: Arc<Mutex<Vec<Arc<RenderImage>>>>,
    pub(super) has_retired_textures: Arc<AtomicBool>,
    pub(super) dirty: Arc<AtomicBool>,
    pub(super) bell: Arc<AtomicBool>,
    pub(super) osc52_clipboard: Arc<Mutex<Option<String>>>,
    pub(super) exited: Arc<AtomicBool>,
    pub(super) timing: Arc<Mutex<SyncTiming>>,
    pub(super) osc133: Arc<Mutex<Osc133State>>,
    pub(super) progress: Arc<Mutex<Option<ProgressStatus>>>,
    pub(super) osc7: Arc<Mutex<Option<Osc7Location>>>,
    pub(super) local_host: Option<String>,
    pub(super) tmux_events: Arc<Mutex<Vec<TmuxEvent>>>,
    pub(super) has_tmux_events: Arc<AtomicBool>,
    pub(super) tmux_cmd_queue: crate::tmux::TmuxCmdQueue,
    pub(super) tmux_gateway_sink: OnceLock<Arc<Mutex<crate::tmux::TmuxGatewaySink>>>,
    pub(super) virtual_parser: Option<Mutex<(Processor, OscStreamScanner)>>,
    pub(super) wake_tx: async_channel::Sender<()>,
    pub(super) writer: super::writer::PtyWriter,
    pub(super) master: Option<Arc<Mutex<Box<dyn MasterPty + Send>>>>,
    pub(super) child: Option<Arc<Mutex<Box<dyn Child + Send + Sync>>>>,
    #[cfg(unix)]
    pub(super) daemon_handle: Option<DaemonHandle>,
    pub(super) last_size: (u16, u16, u16, u16),
    pub(super) shell_pid: Option<u32>,
    pub(super) direct_command: bool,
    pub(super) wsl_distro: Option<String>,
    pub(super) sandbox_meta: Arc<Mutex<PtySandboxMetadata>>,
}

/// Cloneable handle to a pane's terminal state for off-main-thread scrollback search / live filter.
#[derive(Clone)]
pub struct PtyTermHandle {
    request: std::sync::Weak<()>,
    term: Arc<Mutex<Crosswords<EddaEventListener>>>,
    history_epoch: Arc<AtomicU64>,
}

impl PtyTermHandle {
    pub fn update_filter(
        &self,
        cache: &mut super::FilterCache,
        query: &str,
        regex: Option<&regex::Regex>,
        max_lines: usize,
    ) -> (Vec<TermLine>, usize) {
        cache.update_with_epoch(
            &self.term,
            &self.history_epoch,
            query,
            regex,
            max_lines,
            || self.request.strong_count() == 0,
        )
    }

    #[cfg(test)]
    pub fn filter_lines(
        &self,
        query: &str,
        regex: Option<&regex::Regex>,
        max_lines: usize,
    ) -> (Vec<TermLine>, usize) {
        super::query::filter_lines(&self.term, query, regex, max_lines, || {
            self.request.strong_count() == 0
        })
    }

    pub fn search_all(
        &self,
        query: &str,
        case_sensitive: bool,
        regex: Option<&regex::Regex>,
    ) -> Vec<super::SearchMatch> {
        super::query::search_all(&self.term, query, case_sensitive, regex, || {
            self.request.strong_count() == 0
        })
    }
}

#[derive(Clone)]
pub(crate) struct PtyIoHandle {
    term: Arc<Mutex<Crosswords<EddaEventListener>>>,
    cached_mode: Arc<AtomicU32>,
    exited: Arc<AtomicBool>,
    writer: super::writer::PtyWriter,
}

impl PtyIoHandle {
    pub(crate) fn recent_plain_text(&self, max_lines: usize) -> String {
        let guard = self
            .term
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        recent_plain_text_locked(&guard, max_lines)
    }

    pub(crate) fn try_write_paste(&self, text: &str) -> std::io::Result<()> {
        if self.exited.load(Ordering::Acquire) {
            return Err(std::io::Error::other("PTY has exited"));
        }
        if text.is_empty() {
            return Ok(());
        }
        let mode = Mode::from_bits_truncate(self.cached_mode.load(Ordering::Acquire));
        if mode.contains(Mode::BRACKETED_PASTE) {
            let mut buf = Vec::with_capacity(text.len() + 12);
            buf.extend_from_slice(b"\x1b[200~");
            super::input::sanitize_bracketed_paste_into(text, &mut buf);
            buf.extend_from_slice(b"\x1b[201~");
            self.writer.input(Arc::from(buf))
        } else {
            self.writer.input(Arc::from(text.as_bytes()))
        }
    }
}

impl PtySession {
    pub(crate) fn io_handle(&self) -> PtyIoHandle {
        PtyIoHandle {
            term: Arc::clone(&self.term),
            cached_mode: Arc::clone(&self.cached_mode),
            exited: Arc::clone(&self.exited),
            writer: self.writer.clone(),
        }
    }

    pub fn term_handle(&self, request: &Arc<()>) -> PtyTermHandle {
        PtyTermHandle {
            request: Arc::downgrade(request),
            term: Arc::clone(&self.term),
            history_epoch: Arc::clone(&self.history_epoch),
        }
    }
}

impl Drop for PtySession {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(handle) = &self.daemon_handle {
            if handle.killed.load(Ordering::Acquire) {
                return;
            }
            let id = handle.id;
            let stream = handle.stream.clone();
            let detach = handle.detach.load(Ordering::Acquire);
            #[cfg(test)]
            let hook = handle.kill_sync_hook.clone();
            if !detach && stream.try_lock().is_err() {
                run_kill_sync(
                    id,
                    Duration::from_millis(200),
                    #[cfg(test)]
                    hook.as_ref(),
                );
                return;
            }
            let stream_bg = stream.clone();
            #[cfg(test)]
            let hook_bg = hook.clone();
            let enqueued = self.writer.control(move || {
                if detach {
                    crate::daemon::client::send_daemon_detach(&stream_bg, id);
                } else {
                    crate::daemon::client::send_daemon_kill(&stream_bg, id);
                    let broken = stream_bg.lock().ok().is_none_or(|s| s.peer_addr().is_err());
                    if broken {
                        run_kill_sync(
                            id,
                            Duration::from_millis(200),
                            #[cfg(test)]
                            hook_bg.as_ref(),
                        );
                    }
                }
            });
            if !enqueued && !detach {
                run_kill_sync(
                    id,
                    Duration::from_millis(200),
                    #[cfg(test)]
                    hook.as_ref(),
                );
            }
            return;
        }
        let master = self.master.take();
        if let Some(child) = self.child.take() {
            // portable-pty may wait for SIGHUP before escalating to kill.
            // Keep that grace period and the final wait off the UI thread.
            let worker_child = Arc::clone(&child);
            if std::thread::Builder::new()
                .name("edda-pty-reaper".to_owned())
                .spawn(move || {
                    drop(master);
                    terminate_and_reap(&worker_child);
                })
                .is_err()
            {
                // Thread exhaustion must not leave the child running or unreaped.
                terminate_and_reap(&child);
            }
        }
    }
}

pub(super) fn terminate_and_reap(child: &Mutex<Box<dyn Child + Send + Sync>>) {
    let mut child = child
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if matches!(child.try_wait(), Ok(None)) {
        let _ = child.kill();
        let _ = child.wait();
    }
}

impl PtySession {
    pub fn is_virtual(&self) -> bool {
        self.virtual_parser.is_some()
    }

    /// Returns the persistent daemon PTY id if this session is hosted on `edda daemon`.
    pub fn daemon_pane_id(&self) -> Option<u64> {
        #[cfg(unix)]
        {
            self.daemon_handle.as_ref().map(|h| h.id)
        }
        #[cfg(not(unix))]
        {
            None
        }
    }

    /// Marks this session to detach (keeping its shell/agent alive in `edda daemon`) when dropped.
    pub fn mark_detach_on_drop(&self) {
        #[cfg(unix)]
        if let Some(h) = &self.daemon_handle {
            h.detach.store(true, Ordering::Release);
        }
    }

    /// Marks this session as already killed synchronously (so `Drop` skips sending `Kill`/`Detach`).
    #[cfg(unix)]
    pub fn mark_killed_on_drop(&self) {
        if let Some(h) = &self.daemon_handle {
            h.killed.store(true, Ordering::Release);
        }
    }

    #[cfg(unix)]
    pub(crate) fn claim_reattached_session(&self) {
        if let Some(h) = &self.daemon_handle {
            h.detach.store(false, Ordering::Release);
            h.killed.store(false, Ordering::Release);
        }
    }

    /// Returns the WSL distro name if this pane was launched via `wsl.exe` / `wsl:<distro>`.
    pub fn wsl_distro(&self) -> Option<&str> {
        self.wsl_distro.as_deref()
    }

    /// Returns the live Linux CWD reported via OSC 7 when running inside a WSL pane.
    pub fn wsl_linux_cwd(&self) -> Option<String> {
        self.wsl_distro.as_ref()?;
        self.osc7_location()
            .map(|loc| loc.path)
            .filter(|p| p.starts_with('/'))
    }

    pub(crate) fn tmux_cmd_queue(&self) -> crate::tmux::TmuxCmdQueue {
        self.tmux_cmd_queue.clone()
    }

    pub(crate) fn tmux_gateway_sink(&self) -> Arc<Mutex<crate::tmux::TmuxGatewaySink>> {
        Arc::clone(self.tmux_gateway_sink.get_or_init(|| {
            Arc::new(Mutex::new(crate::tmux::TmuxGatewaySink::new(
                Box::new(self.writer.clone()),
                self.tmux_cmd_queue.clone(),
            )))
        }))
    }

    /// Drains replaced/evicted `RenderImage` handles that are no longer referenced by any live
    /// snapshot, so the UI thread can free them from GPUI's GPU atlas without dropping an active frame.
    pub fn drain_retired_textures(&self) -> Vec<Arc<RenderImage>> {
        if !self.has_retired_textures.load(Ordering::Acquire) {
            return Vec::new();
        }
        let Ok(mut slot) = self.retired_textures.lock() else {
            return Vec::new();
        };
        let mut ready = Vec::new();
        let mut still_in_use = Vec::new();
        for img in slot.drain(..) {
            if Arc::strong_count(&img) == 1 {
                ready.push(img);
            } else {
                still_in_use.push(img);
            }
        }
        *slot = still_in_use;
        if slot.is_empty() {
            self.has_retired_textures.store(false, Ordering::Release);
        }
        ready
    }

    /// Drains all live and retired `RenderImage` handles when a pane is closed so GPUI can free
    /// their GPU sprite-atlas entries via `window.drop_image(...)` and avoid VRAM leaks.
    pub fn drain_all_textures(&self) -> Vec<Arc<RenderImage>> {
        let mut all = Vec::new();
        if let Ok(mut live) = self.textures.lock() {
            all.extend(
                live.drain()
                    .filter_map(|(_, (img, exposed))| exposed.then_some(img)),
            );
        }
        if let Ok(mut retired) = self.retired_textures.lock() {
            all.extend(retired.drain(..));
        }
        self.has_retired_textures.store(false, Ordering::Release);
        all
    }

    pub fn has_pending_tmux_events(&self) -> bool {
        self.has_tmux_events.load(Ordering::Acquire)
    }

    pub fn drain_tmux_events(&self) -> Vec<TmuxEvent> {
        if !self.has_tmux_events.swap(false, Ordering::AcqRel) {
            return Vec::new();
        }
        self.tmux_events
            .lock()
            .map(|mut q| {
                if q.is_empty() {
                    Vec::new()
                } else {
                    std::mem::take(&mut *q)
                }
            })
            .unwrap_or_default()
    }

    pub fn shell_capability_matrix(&self) -> ShellCapabilityMatrix {
        self.osc133
            .lock()
            .map(|s| s.shell_capability)
            .unwrap_or_default()
    }

    #[cfg(unix)]
    pub(crate) fn daemon_protection(
        &self,
    ) -> Option<(
        edda::protection::ProtectionOverride,
        edda::protection::ProtectionOrigin,
        bool,
    )> {
        self.osc133.lock().ok().and_then(|s| s.daemon_protection)
    }

    #[cfg(unix)]
    pub(crate) fn daemon_coverage(&self) -> Option<edda::execution::SessionCoverageSnapshot> {
        self.osc133
            .lock()
            .ok()
            .and_then(|s| s.daemon_coverage.clone())
    }

    pub fn sandbox_applied_report(&self) -> Option<edda::sandbox::SandboxAppliedReport> {
        self.sandbox_meta
            .lock()
            .ok()
            .and_then(|meta| meta.sandbox_report.clone())
    }

    pub fn daemon_process_registration(
        &self,
    ) -> Option<edda::process_supervision::ProcessRegistration> {
        self.sandbox_meta
            .lock()
            .ok()
            .and_then(|meta| meta.process_registration.clone())
    }

    pub fn execution_session_id(&self) -> Option<edda::execution::ExecutionSessionId> {
        self.sandbox_meta
            .lock()
            .ok()
            .and_then(|meta| meta.session_id.clone())
    }

    pub fn attach_coverage_registry(
        &self,
        registry: Arc<edda::execution::CoverageRegistry>,
        session_id: edda::execution::ExecutionSessionId,
    ) {
        if let Ok(mut meta) = self.sandbox_meta.lock() {
            if let Some(old_sid) = meta.session_id.as_ref()
                && old_sid != &session_id
            {
                registry.remove_session(old_sid);
            }
            meta.session_id = Some(session_id.clone());
            if let Some(report) = meta.sandbox_report.as_mut() {
                report.session_id = session_id.clone();
            }
            if let Some(reg) = meta.process_registration.as_mut() {
                reg.session_id = session_id.clone();
            }
            if let Some(report) = meta.sandbox_report.as_ref()
                && registry.snapshot(&session_id).domains.is_empty()
                && !report.coverage.domains.is_empty()
            {
                registry.set_session_snapshot(session_id, report.coverage.clone());
            }
            meta.coverage_registry = Some(registry);
        }
    }

    /// Returns the honest per-domain `SessionCoverageSnapshot` for this PTY pane.
    pub fn execution_coverage_snapshot(&self) -> edda::execution::SessionCoverageSnapshot {
        if let Ok(meta) = self.sandbox_meta.lock() {
            if let (Some(reg), Some(sid)) = (&meta.coverage_registry, &meta.session_id) {
                let live = reg.snapshot(sid);
                if !live.domains.is_empty() {
                    return live;
                }
            }
            if let Some(report) = &meta.sandbox_report
                && !report.coverage.domains.is_empty()
            {
                return report.coverage.clone();
            }
        }
        #[cfg(unix)]
        if let Some(cov) = self.daemon_coverage() {
            return cov;
        }
        let mut matrix = self.shell_capability_matrix();
        if self.is_virtual() {
            matrix.transport = super::shell_integration::ShellTransport::Tmux;
        }
        #[cfg(unix)]
        let daemon_backed = self.daemon_handle.is_some();
        #[cfg(not(unix))]
        let daemon_backed = false;
        matrix.execution_coverage_snapshot(daemon_backed)
    }

    pub fn set_shell_capability_matrix(&self, matrix: ShellCapabilityMatrix) {
        if let Ok(mut s) = self.osc133.lock() {
            s.shell_capability = matrix;
        }
    }

    pub(crate) fn drain_telemetry_events(&self) -> Vec<PtyTelemetryEvent> {
        let bus = edda::plugin_host::global_plugin_host().event_bus();
        if !bus.has_subscribers(edda::plugin_host::PluginEventKind::TerminalCommandLifecycle)
            && !bus.has_subscribers(edda::plugin_host::PluginEventKind::TerminalCwdChanged)
        {
            return Vec::new();
        }
        self.osc133
            .lock()
            .map(|mut s| {
                if s.telemetry_events.is_empty() {
                    Vec::new()
                } else {
                    std::mem::take(&mut s.telemetry_events)
                }
            })
            .unwrap_or_default()
    }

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
                let bus = edda::plugin_host::global_plugin_host().event_bus();
                let want_telemetry = bus
                    .has_subscribers(edda::plugin_host::PluginEventKind::TerminalCommandLifecycle)
                    || bus.has_subscribers(edda::plugin_host::PluginEventKind::TerminalCwdChanged);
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
            let new_burst = {
                let mut guard = self.lock_term();
                let prev_history = guard.history_size();
                parser.advance(&mut *guard, bytes);
                if prev_history > 0 && guard.history_size() == 0 {
                    self.history_epoch.fetch_add(1, Ordering::AcqRel);
                    super::input::compact_cleared_scrollback(&mut guard, prev_history);
                }
                self.cached_mode
                    .store(guard.mode().bits(), Ordering::Release);
                guard.send_graphics_updates();
                self.timing
                    .lock()
                    .is_ok_and(|mut t| t.record_frame_chunk(bytes))
            };
            self.listener.flush_deferred();
            new_burst
        } else {
            return;
        };
        if !self.dirty.swap(true, Ordering::AcqRel) || new_burst || osc_fed {
            let _ = self.wake_tx.try_send(());
        }
    }

    pub(super) fn lock_term(&self) -> MutexGuard<'_, Crosswords<EddaEventListener>> {
        self.term
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(super) fn arm_redraw_grace(&self) {
        let now = Instant::now();
        if let Ok(mut t) = self.timing.lock() {
            t.first_dirty_at.get_or_insert(now);
            t.last_write_at = None;
            t.hold_until = Some(now + Duration::from_millis(REDRAW_GRACE_MS));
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

    pub fn recent_text_with_cursor(&self, lines: usize) -> (String, u64) {
        super::query::recent_text_with_cursor(&self.lock_term(), lines)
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
                crate::daemon::client::send_daemon_resize(&stream, cols, rows, width_px, height_px);
            });
        }
        self.arm_redraw_grace();
        true
    }

    /// Centralized frame gate: honors DEC Mode 2026 (`synchronized_output`) and burst/redraw coalescing.
    /// Uses a single non-blocking `try_lock()` on `self.term` so UI frames never block on active
    /// VT parsing and never bypass DEC 2026 under lock contention.
    pub fn take_ready_snapshot(&self) -> Option<TermSnapshot> {
        if !self.dirty.load(Ordering::Acquire) {
            return None;
        }

        let exited = self.exited.load(Ordering::Acquire);
        // Readers update timing under the terminal lock. Inspect and consume the
        // same batch atomically so a later write cannot lose its settle window.
        let mut guard = if exited {
            self.lock_term()
        } else {
            self.term.try_lock().ok()?
        };
        let now = Instant::now();
        if !exited && guard.synchronized_output() {
            if !guard.sync_update_expired(now) {
                return None;
            }
            guard.end_sync_update();
            self.cached_mode
                .store(guard.mode().bits(), Ordering::Release);
        }
        let mut t = self
            .timing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !exited {
            if let Some(until) = t.hold_until {
                let settled = t.last_write_at.is_some_and(|w| {
                    now.saturating_duration_since(w) >= Duration::from_millis(BURST_SETTLE_MS)
                });
                let capped = t.first_dirty_at.is_some_and(|first| {
                    now.saturating_duration_since(first)
                        >= Duration::from_millis(REDRAW_GRACE_MS * 2)
                });
                if now < until && !settled && !capped {
                    return None;
                }
            } else {
                let recently_published = t.last_publish_at.is_some_and(|p| {
                    now.saturating_duration_since(p) < Duration::from_millis(MAX_COALESCE_MS)
                });
                if (t.redraw_pending || t.bytes_since_publish >= 512 || recently_published)
                    && let (Some(first), Some(last)) = (t.first_dirty_at, t.last_write_at)
                {
                    let quiet = now.saturating_duration_since(last)
                        >= Duration::from_millis(BURST_SETTLE_MS);
                    let capped = now.saturating_duration_since(first)
                        >= Duration::from_millis(MAX_COALESCE_MS);
                    if !quiet && !capped {
                        return None;
                    }
                }
            }
        }

        let snap = self.snapshot_locked(&guard);
        // A TUI can repaint its status line first, leaving the rest of the
        // viewport temporarily erased. Keep the previous frame until content
        // returns or the original burst deadline expires, even under heavy I/O.
        let occupied = snap
            .lines
            .iter()
            .filter(|line| !line.spans.is_empty())
            .count();
        if !exited
            && t.redraw_pending
            && t.last_publish_at.is_some()
            && t.first_dirty_at.is_some_and(|first| {
                now.saturating_duration_since(first) < Duration::from_millis(super::ERASE_GRACE_MS)
            })
            && snap.display_offset == 0
            && snap.images.is_empty()
            && (occupied == 0 || (t.published_rows >= 4 && occupied * 4 <= t.published_rows))
        {
            return None;
        }

        t.published_rows = occupied;
        t.hold_until = None;
        t.first_dirty_at = None;
        t.last_write_at = None;
        t.bytes_since_publish = 0;
        t.redraw_pending = false;
        t.last_publish_at = Some(now);
        drop(t);
        self.dirty.store(false, Ordering::Release);
        drop(guard);
        Some(self.finish_snapshot(snap))
    }

    pub fn is_exited(&self) -> bool {
        self.exited.load(Ordering::Acquire)
    }

    /// Returns `true` if the shell currently has an active child process (e.g. ssh, nvim, cargo).
    pub fn has_running_child(&self) -> bool {
        if self.is_exited() {
            return false;
        }
        self.shell_pid
            .is_some_and(crate::platform::has_child_process)
    }

    /// Cached variant of `has_running_job_with` for hot UI paths like resize.
    #[cfg(test)]
    pub fn has_running_job_cached(&self) -> bool {
        !self.is_exited() && (self.direct_command || self.has_running_child_cached())
    }

    pub(crate) fn has_running_job_with(&self, check: impl FnMut(u32) -> bool) -> bool {
        !self.is_exited() && (self.direct_command || self.shell_pid.is_some_and(check))
    }

    /// Returns the OS PID of this pane's root shell while it is still running.
    pub fn shell_pid(&self) -> Option<u32> {
        (!self.is_exited()).then_some(self.shell_pid).flatten()
    }
}
