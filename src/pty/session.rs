//! `PtySession` lifecycle: spawning real/virtual PTYs, reader thread, I/O, resize, and activity.

use std::collections::HashMap;
use std::io::{Cursor, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use gpui::RenderImage;
use portable_pty::{Child, MasterPty, PtySize};
use rio_vt::crosswords::grid::Scroll;
use rio_vt::crosswords::pos::{Column, Line};
use rio_vt::crosswords::square::Square;
use rio_vt::crosswords::{Crosswords, Mode};
use rio_vt::performer::handler::Processor;

use crate::tmux::TmuxEvent;

use super::extract::{make_crosswords_size, normalize_size};
use super::osc133::{Osc133State, OscStreamScanner};
use super::query::{
    extract_last_command_block_from_lines, extract_plain_line, filter_lines_locked,
    recent_plain_text_locked,
};
use super::radar::{EddaEventListener, SyncTiming, detect_needs_input};
use super::{
    BURST_SETTLE_MS, CHILD_CHECK_CACHE_MS, MAX_COALESCE_MS, MIN_WORKING_BURST_MS, Osc7Location,
    PaneActivity, PaneLiveStatus, ProgressStatus, REDRAW_GRACE_MS, TermLine, TermSnapshot,
    WORKING_WINDOW_MS,
};

pub struct PtySession {
    pub(super) title: String,
    pub(super) term: Arc<Mutex<Crosswords<EddaEventListener>>>,
    pub(super) textures: Arc<Mutex<HashMap<u64, Arc<RenderImage>>>>,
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
    pub(super) virtual_parser: Option<Mutex<(Processor, OscStreamScanner)>>,
    pub(super) wake_tx: async_channel::Sender<()>,
    pub(super) writer: Arc<Mutex<Box<dyn Write + Send>>>,
    pub(super) master: Option<Mutex<Box<dyn MasterPty + Send>>>,
    pub(super) child: Option<Arc<Mutex<Box<dyn Child + Send + Sync>>>>,
    pub(super) last_size: (u16, u16, u16, u16),
    pub(super) shell_pid: Option<u32>,
}

impl Drop for PtySession {
    fn drop(&mut self) {
        if let Some(child_arc) = &self.child
            && let Ok(mut child) = child_arc.lock()
        {
            let _ = child.kill();
            let _ = child.try_wait();
        }
    }
}

impl PtySession {
    #[allow(clippy::too_many_arguments)]
    pub fn is_virtual(&self) -> bool {
        self.virtual_parser.is_some()
    }

    pub fn writer_handle(&self) -> Arc<Mutex<Box<dyn Write + Send>>> {
        Arc::clone(&self.writer)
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
            .map(|mut q| if q.is_empty() { Vec::new() } else { std::mem::take(&mut *q) })
            .unwrap_or_default()
    }

    /// Feeds raw VT output bytes into a virtual `PtySession` (e.g. from `%output` in `tmux -CC`).
    pub fn feed_output(&self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let now = Instant::now();
        if let Some(vp) = &self.virtual_parser
            && let Ok(mut vp_guard) = vp.lock()
        {
            let (ref mut parser, ref mut osc_scanner) = *vp_guard;
            if let (Ok(mut st), Ok(mut prog), Ok(mut o7)) =
                (self.osc133.lock(), self.progress.lock(), self.osc7.lock())
            {
                let host = self.local_host.as_deref();
                osc_scanner.feed(bytes, &mut st, &mut prog, &mut o7, host, now);
            }
            {
                let mut guard = self.lock_term();
                parser.advance(&mut *guard, bytes);
                guard.send_graphics_updates();
            }
        }
        if let Ok(mut t) = self.timing.lock() {
            t.record_output(now, bytes.len());
        }
        self.dirty.store(true, Ordering::Release);
        let _ = self.wake_tx.try_send(());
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

    /// Live-filters scrollback + visible rows case-insensitively (literal or compiled regex)
    /// without mutating the PTY, preserving ANSI styles on matching lines.
    pub fn filter_lines(
        &self,
        query: &str,
        regex: Option<&regex::Regex>,
        max_lines: usize,
    ) -> (Vec<TermLine>, usize) {
        let guard = self.lock_term();
        filter_lines_locked(&guard, query, regex, max_lines)
    }

    /// Returns `true` if the shell has a running child process, cached for `CHILD_CHECK_CACHE_MS`.
    pub(super) fn has_running_child_cached(&self) -> bool {
        if self.is_exited() {
            return false;
        }
        let now = Instant::now();
        if let Ok(t) = self.timing.lock()
            && let Some((at, val)) = t.cached_has_child
            && now.saturating_duration_since(at) < Duration::from_millis(CHILD_CHECK_CACHE_MS)
        {
            return val;
        }
        let val = self.has_running_child();
        if let Ok(mut t) = self.timing.lock() {
            t.cached_has_child = Some((now, val));
        }
        val
    }

    /// Evaluates the live Agent Radar activity state for this PTY session.
    pub fn activity_state(&self) -> PaneActivity {
        if self.exited.load(Ordering::Acquire) {
            return PaneActivity::Idle;
        }
        let now = Instant::now();
        let (elapsed, burst_dur, substantial) = {
            let Ok(t) = self.timing.lock() else {
                return PaneActivity::Idle;
            };
            let Some(last) = t.last_activity_at else {
                return PaneActivity::Idle;
            };
            let burst_dur = t
                .work_started_at
                .map(|start| last.saturating_duration_since(start))
                .unwrap_or_default();
            (
                now.saturating_duration_since(last),
                burst_dur,
                t.substantial_work,
            )
        };
        if elapsed < Duration::from_millis(WORKING_WINDOW_MS) {
            if burst_dur >= Duration::from_millis(MIN_WORKING_BURST_MS)
                || self.has_running_child_cached()
            {
                PaneActivity::Working
            } else {
                PaneActivity::Idle
            }
        } else if substantial {
            PaneActivity::NeedsAttention
        } else {
            PaneActivity::Idle
        }
    }

    /// Returns the rich live status for Mission Control (working, waiting for input, failed, done, idle).
    pub fn live_status(&self, snap: Option<&TermSnapshot>, needs_attention: bool) -> PaneLiveStatus {
        let now = Instant::now();
        let (osc_running, osc_started, last_exit) = self
            .osc133
            .lock()
            .map(|s| (s.command_running, s.command_started_at, s.last_exit_code))
            .unwrap_or((false, None, None));

        let activity = self.activity_state();
        if activity == PaneActivity::Working {
            let elapsed_secs = osc_started
                .or_else(|| self.timing.lock().ok().and_then(|t| t.work_started_at))
                .map_or(0, |start| now.saturating_duration_since(start).as_secs());
            return PaneLiveStatus::Working { elapsed_secs };
        }

        // Check for interactive approval / password prompt when idle with an active child, OSC 133 C, or TUI.
        if let Some(snap) = snap
            && (osc_running
                || self.has_running_child_cached()
                || self.alt_screen_active()
                || self.is_virtual())
            && let Some(hint) = detect_needs_input(&snap.lines)
        {
            return PaneLiveStatus::NeedsInput { hint };
        }

        if osc_running {
            let elapsed_secs = osc_started
                .map_or(0, |start| now.saturating_duration_since(start).as_secs());
            return PaneLiveStatus::Working { elapsed_secs };
        }

        if let Some(code) = last_exit
            && code != 0
        {
            return PaneLiveStatus::Failed { exit_code: code };
        }

        if needs_attention || activity == PaneActivity::NeedsAttention {
            return PaneLiveStatus::Done;
        }

        PaneLiveStatus::Idle
    }

    /// Resets the "needs attention" latch once the user focuses this pane/tab.
    pub fn acknowledge_attention(&self) {
        if let Ok(mut t) = self.timing.lock() {
            t.acknowledge();
        }
        self.bell.store(false, Ordering::Release);
    }

    /// Returns up to `max_lines` of recent scrollback + visible terminal text (trimmed).
    pub fn recent_plain_text(&self, max_lines: usize) -> String {
        let guard = self.lock_term();
        recent_plain_text_locked(&guard, max_lines)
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

    pub fn mouse_reporting_active(&self) -> bool {
        self.term
            .try_lock()
            .is_ok_and(|g| g.mode().intersects(Mode::MOUSE_MODE))
    }

    pub fn mouse_drag_active(&self) -> bool {
        self.term
            .try_lock()
            .is_ok_and(|g| g.mode().intersects(Mode::MOUSE_DRAG | Mode::MOUSE_MOTION))
    }

    pub fn alt_screen_active(&self) -> bool {
        self.term
            .try_lock()
            .is_ok_and(|g| g.mode().contains(Mode::ALT_SCREEN))
    }

    /// Returns the active Kitty Keyboard Protocol progressive-enhancement flags for this pane.
    pub fn kitty_keyboard_flags(&self) -> crate::keys::KittyKeyboardFlags {
        let Ok(guard) = self.term.try_lock() else {
            return crate::keys::KittyKeyboardFlags::NONE;
        };
        let mode = guard.mode();
        let mut bits = 0u8;
        if mode.contains(Mode::DISAMBIGUATE_ESC_CODES) {
            bits |= crate::keys::KittyKeyboardFlags::DISAMBIGUATE_ESC_CODES;
        }
        if mode.contains(Mode::REPORT_EVENT_TYPES) {
            bits |= crate::keys::KittyKeyboardFlags::REPORT_EVENT_TYPES;
        }
        if mode.contains(Mode::REPORT_ALTERNATE_KEYS) {
            bits |= crate::keys::KittyKeyboardFlags::REPORT_ALTERNATE_KEYS;
        }
        if mode.contains(Mode::REPORT_ALL_KEYS_AS_ESC) {
            bits |= crate::keys::KittyKeyboardFlags::REPORT_ALL_KEYS_AS_ESC;
        }
        if mode.contains(Mode::REPORT_ASSOCIATED_TEXT) {
            bits |= crate::keys::KittyKeyboardFlags::REPORT_ASSOCIATED_TEXT;
        }
        crate::keys::KittyKeyboardFlags(bits)
    }

    /// Writes pasted text to the PTY, wrapping in Bracketed Paste (`\x1b[200~...\x1b[201~`)
    /// whenever the running shell/TUI has enabled DEC Mode 2004.
    pub fn write_paste(&self, text: &str) {
        if text.is_empty() || self.exited.load(Ordering::Acquire) {
            return;
        }
        let bracketed = self.lock_term().mode().contains(Mode::BRACKETED_PASTE);
        if bracketed {
            let safe: std::borrow::Cow<'_, str> = if text.contains("\x1b[201~") {
                std::borrow::Cow::Owned(text.replace("\x1b[201~", ""))
            } else {
                std::borrow::Cow::Borrowed(text)
            };
            let mut buf = Vec::with_capacity(safe.len() + 12);
            buf.extend_from_slice(b"\x1b[200~");
            buf.extend_from_slice(safe.as_bytes());
            buf.extend_from_slice(b"\x1b[201~");
            self.write_input(&buf);
        } else {
            self.write_input(text.as_bytes());
        }
    }

    /// Encodes and forwards a mouse press/release/motion/wheel event to the PTY (SGR 1006 or X10).
    #[allow(clippy::too_many_arguments)]
    pub fn send_mouse_event(
        &self,
        button: u8,
        col: usize,
        row: usize,
        pressed: bool,
        motion: bool,
        shift: bool,
        alt: bool,
        ctrl: bool,
    ) {
        if self.exited.load(Ordering::Acquire) {
            return;
        }
        let mode = match self.term.try_lock() {
            Ok(g) => g.mode(),
            Err(_) => return,
        };
        if !mode.intersects(Mode::MOUSE_MODE) {
            return;
        }
        let mut cb = button;
        if motion {
            cb |= 32;
        }
        if shift {
            cb |= 4;
        }
        if alt {
            cb |= 8;
        }
        if ctrl {
            cb |= 16;
        }
        let cx = col + 1;
        let cy = row + 1;
        if mode.contains(Mode::SGR_MOUSE) {
            let suffix = if pressed { 'M' } else { 'm' };
            let mut buf = [0u8; 32];
            let mut cursor = Cursor::new(&mut buf[..]);
            if write!(cursor, "\x1b[<{cb};{cx};{cy}{suffix}").is_ok() {
                let len = cursor.position() as usize;
                self.write_input(&buf[..len]);
            }
        } else if cx <= 223 && cy <= 223 {
            let b = if pressed { cb } else { 3 };
            let bytes = [0x1b, b'[', b'M', b.saturating_add(32), (cx as u8) + 32, (cy as u8) + 32];
            self.write_input(&bytes);
        }
    }

    /// Jumps to the previous (`forward = false`) or next (`forward = true`) OSC 133 shell prompt.
    pub fn scroll_to_prompt(&self, forward: bool) -> TermSnapshot {
        let snap = {
            let mut guard = self.lock_term();
            guard.scroll_to_prompt(forward);
            self.dirty.store(false, Ordering::Release);
            self.snapshot_locked(&guard)
        };
        self.finish_snapshot(snap)
    }

    pub fn write_input(&self, bytes: &[u8]) {
        if bytes.is_empty() || self.exited.load(Ordering::Acquire) {
            return;
        }
        // Write to the PTY first so Ctrl+C / keystrokes are never delayed by reader-thread term lock contention.
        if let Ok(mut w) = self.writer.lock() {
            let _ = w.write_all(bytes);
            let _ = w.flush();
        }
        if let Ok(mut guard) = self.term.try_lock()
            && guard.display_offset() > 0
        {
            guard.scroll_display(Scroll::Bottom);
            self.dirty.store(true, Ordering::Release);
            let _ = self.wake_tx.try_send(());
        }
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

        let shrinking_at_prompt = cols < old_cols && !self.has_running_child();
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
                    let len = row.len();
                    for c in new_cols..len {
                        row[Column(c)] = blank;
                    }
                }
            }
            guard.resize(make_crosswords_size(
                cols, rows, width_px, height_px, cell_w, cell_h,
            ));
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
        self.arm_redraw_grace();
        true
    }

    pub fn scroll_lines(&self, delta: i32) -> TermSnapshot {
        let snap = {
            let mut guard = self.lock_term();
            guard.scroll_display(Scroll::Delta(delta));
            self.dirty.store(false, Ordering::Release);
            self.snapshot_locked(&guard)
        };
        self.finish_snapshot(snap)
    }

    pub fn scroll_page(&self, up: bool) -> TermSnapshot {
        let snap = {
            let mut guard = self.lock_term();
            guard.scroll_display(if up { Scroll::PageUp } else { Scroll::PageDown });
            self.dirty.store(false, Ordering::Release);
            self.snapshot_locked(&guard)
        };
        self.finish_snapshot(snap)
    }

    pub fn clear_screen(&self) {
        {
            let mut guard = self.lock_term();
            guard.clear_saved_history();
            guard.graphics.clear_all_kitty_state();
        }
        self.arm_redraw_grace();
        self.write_input(b"\x0c");
    }

    /// Centralized frame gate: honors DEC Mode 2026 (`synchronized_output`) and burst/redraw coalescing.
    pub fn take_ready_snapshot(&self) -> Option<TermSnapshot> {
        if !self.dirty.load(Ordering::Acquire) {
            return None;
        }

        let exited = self.exited.load(Ordering::Acquire);
        if !exited {
            if let Ok(guard) = self.term.try_lock()
                && guard.synchronized_output()
                && !guard.sync_update_expired(Instant::now())
            {
                return None;
            }

            if let Ok(mut t) = self.timing.lock() {
                let now = Instant::now();
                if let Some(until) = t.hold_until {
                    let settled = t.last_write_at.is_some_and(|w| {
                        now.saturating_duration_since(w) >= Duration::from_millis(BURST_SETTLE_MS)
                    });
                    if now < until && !settled {
                        return None;
                    }
                    t.hold_until = None;
                } else if t.bytes_since_publish >= 512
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
                t.first_dirty_at = None;
                t.last_write_at = None;
                t.bytes_since_publish = 0;
            }
        }

        self.dirty.store(false, Ordering::Release);
        Some(self.snapshot())
    }

    pub fn is_exited(&self) -> bool {
        self.exited.load(Ordering::Acquire)
    }

    /// Returns `true` if the shell currently has an active child process (e.g. ssh, nvim, cargo).
    pub fn has_running_child(&self) -> bool {
        if self.is_exited() {
            return false;
        }
        self.shell_pid.is_some_and(crate::platform::has_child_process)
    }
}
