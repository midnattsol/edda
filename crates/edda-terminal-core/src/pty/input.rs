//! User input forwarding (keyboard, bracketed paste, SGR/X10 mouse), terminal mode queries,
//! scrollback navigation, and screen clearing on `PtySession`.

use std::io::{Cursor, Write};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use rio_vt::crosswords::grid::Scroll;
use rio_vt::crosswords::{Crosswords, Mode};

use super::TermSnapshot;
use super::listener::EddaEventListener;
use super::session::PtySession;

const BRACKETED_PASTE_START: &[u8] = b"\x1b[200~";
const BRACKETED_PASTE_END: &[u8] = b"\x1b[201~";

pub(super) fn sanitize_bracketed_paste_into(text: &str, out: &mut Vec<u8>) {
    let bytes = text.as_bytes();
    if !text.contains("\x1b[201~") && !text.contains("\x1b[200~") {
        out.extend_from_slice(bytes);
        return;
    }
    let start_len = out.len();
    for &b in bytes {
        out.push(b);
        if b == b'~' {
            let payload = &out[start_len..];
            if payload.ends_with(BRACKETED_PASTE_END) || payload.ends_with(BRACKETED_PASTE_START) {
                out.truncate(out.len() - BRACKETED_PASTE_END.len());
            }
        }
    }
}

pub(super) fn encode_x10_mouse_event(
    cb: u8,
    pressed: bool,
    cx: usize,
    cy: usize,
) -> Option<[u8; 6]> {
    if cx <= 223 && cy <= 223 {
        let b = if pressed { cb } else { (cb & !3) | 3 };
        Some([
            0x1b,
            b'[',
            b'M',
            b.saturating_add(32),
            (cx as u8) + 32,
            (cy as u8) + 32,
        ])
    } else {
        None
    }
}

impl PtySession {
    #[inline]
    fn mode_snapshot(&self) -> Mode {
        Mode::from_bits_truncate(self.cached_mode.load(Ordering::Acquire))
    }

    pub fn mouse_reporting_active(&self) -> bool {
        self.mode_snapshot().intersects(Mode::MOUSE_MODE)
    }

    pub fn mouse_motion_active(&self) -> bool {
        self.mode_snapshot().contains(Mode::MOUSE_MOTION)
    }

    pub fn mouse_drag_active(&self) -> bool {
        self.mode_snapshot()
            .intersects(Mode::MOUSE_DRAG | Mode::MOUSE_MOTION)
    }

    pub fn alt_screen_active(&self) -> bool {
        self.mode_snapshot().contains(Mode::ALT_SCREEN)
    }

    pub fn app_cursor_mode(&self) -> bool {
        self.mode_snapshot().contains(Mode::APP_CURSOR)
    }

    /// Returns the active Kitty Keyboard Protocol progressive-enhancement flags for this pane
    /// (lock-free atomic snapshot so `KeyDown`/`KeyUp` never drop flags under heavy PTY output).
    pub fn kitty_keyboard_flags(&self) -> crate::pty::KittyKeyboardFlags {
        let mode = self.mode_snapshot();
        let mut bits = 0u8;
        if mode.contains(Mode::DISAMBIGUATE_ESC_CODES) {
            bits |= crate::pty::KittyKeyboardFlags::DISAMBIGUATE_ESC_CODES;
        }
        if mode.contains(Mode::REPORT_EVENT_TYPES) {
            bits |= crate::pty::KittyKeyboardFlags::REPORT_EVENT_TYPES;
        }
        if mode.contains(Mode::REPORT_ALTERNATE_KEYS) {
            bits |= crate::pty::KittyKeyboardFlags::REPORT_ALTERNATE_KEYS;
        }
        if mode.contains(Mode::REPORT_ALL_KEYS_AS_ESC) {
            bits |= crate::pty::KittyKeyboardFlags::REPORT_ALL_KEYS_AS_ESC;
        }
        if mode.contains(Mode::REPORT_ASSOCIATED_TEXT) {
            bits |= crate::pty::KittyKeyboardFlags::REPORT_ASSOCIATED_TEXT;
        }
        crate::pty::KittyKeyboardFlags(bits)
    }

    /// Writes pasted text to the PTY, wrapping in Bracketed Paste (`\x1b[200~...\x1b[201~`)
    /// whenever the running shell/TUI has enabled DEC Mode 2004.
    pub fn write_paste(&self, text: &str) {
        Self::paste_to(std::iter::once(self), text);
    }

    /// Share the encoded paste between targets with the same terminal mode.
    pub fn paste_to<'a>(targets: impl IntoIterator<Item = &'a Self>, text: &str) {
        if text.is_empty() {
            return;
        }
        let mut plain = None;
        let mut bracketed = None;
        for session in targets {
            if session.is_exited() {
                continue;
            }
            let bytes = if session.mode_snapshot().contains(Mode::BRACKETED_PASTE) {
                bracketed.get_or_insert_with(|| {
                    let mut buf = Vec::with_capacity(text.len() + 12);
                    buf.extend_from_slice(BRACKETED_PASTE_START);
                    sanitize_bracketed_paste_into(text, &mut buf);
                    buf.extend_from_slice(BRACKETED_PASTE_END);
                    Arc::from(buf)
                })
            } else {
                plain.get_or_insert_with(|| Arc::from(text.as_bytes()))
            };
            let _ = session.enqueue_input(Arc::clone(bytes));
        }
    }

    /// Encodes and forwards a mouse press/release/motion/wheel event to the PTY (SGR 1006 or X10).
    pub fn send_mouse_event(
        &self,
        button: u8,
        col: usize,
        row: usize,
        pressed: bool,
        motion: bool,
        crate::pty::MouseModifiers { shift, alt, ctrl }: crate::pty::MouseModifiers,
    ) {
        if self.exited.load(Ordering::Acquire) {
            return;
        }
        let mode = self.mode_snapshot();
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
        let (cols, rows, ..) = self.last_size;
        let cx = col.min(usize::from(cols) - 1) + 1;
        let cy = row.min(usize::from(rows) - 1) + 1;
        if mode.contains(Mode::SGR_MOUSE) {
            let suffix = if pressed { 'M' } else { 'm' };
            let mut buf = [0u8; 32];
            let mut cursor = Cursor::new(&mut buf[..]);
            if write!(cursor, "\x1b[<{cb};{cx};{cy}{suffix}").is_ok() {
                let len = cursor.position() as usize;
                let _ = self.writer.input(buf[..len].into());
            }
        } else if let Some(bytes) = encode_x10_mouse_event(cb, pressed, cx, cy) {
            let _ = self.writer.input(bytes.as_slice().into());
        }
    }

    /// Jumps to the previous (`forward = false`) or next (`forward = true`) OSC 133 shell prompt.
    pub fn scroll_to_prompt(&self, forward: bool) -> Option<TermSnapshot> {
        self.lock_term().scroll_to_prompt(forward);
        self.snapshot_after_scroll()
    }

    /// Mark only real keyboard/IME input. No payload is retained. When several
    /// keystrokes share a frame, measure from the oldest one in that batch.
    pub fn write_keyboard_input(&self, bytes: &[u8], at: std::time::Instant) {
        if bytes.is_empty() {
            return;
        }
        if let Ok(mut t) = self.timing.lock()
            && t.frame.keyboard_at.is_none()
            && t.pending_key
                .is_none_or(|old| at.saturating_duration_since(old).as_millis() >= 250)
        {
            t.pending_key = Some(at);
            super::trace_frame(|| "key_batch".into());
        }
        if self.try_write_input(bytes).is_err()
            && let Ok(mut t) = self.timing.lock()
            && t.pending_key == Some(at)
        {
            t.pending_key = None;
        }
    }

    pub fn write_input(&self, bytes: &[u8]) {
        let _ = self.try_write_input(bytes);
    }

    pub fn try_write_input(&self, bytes: &[u8]) -> std::io::Result<()> {
        if self.exited.load(Ordering::Acquire) {
            return Err(std::io::Error::other("PTY has exited"));
        }
        if bytes.is_empty() {
            return Ok(());
        }
        self.enqueue_input(bytes.into())
    }

    fn enqueue_input(&self, bytes: Arc<[u8]>) -> std::io::Result<()> {
        let submitted = matches!(bytes.last(), Some(b'\r' | b'\n' | 0x03));
        self.writer.input(bytes)?;
        // The last keystroke may have cached the previous prompt's directory and
        // foreground state. A quick `cd` or a silent command may only redraw once.
        if submitted && let Ok(mut timing) = self.timing.lock() {
            timing.cached_cwd = None;
            timing.cached_has_child = None;
        }
        if let Ok(mut guard) = self.term.try_lock()
            && guard.display_offset() > 0
        {
            guard.scroll_display(Scroll::Bottom);
            self.dirty.store(true, Ordering::Release);
            let _ = self.wake_tx.try_send(());
        }
        Ok(())
    }

    pub fn take_input_failure(&self) -> bool {
        self.writer.take_failure()
    }

    /// Keep the previous frame visible during a synchronized redraw, even when scrolling.
    pub(super) fn snapshot_after_scroll(&self) -> Option<TermSnapshot> {
        self.dirty.store(true, Ordering::Release);
        let snap = self.take_ready_snapshot();
        if snap.is_none() {
            let _ = self.wake_tx.try_send(());
        }
        snap
    }

    pub fn scroll_lines(&self, delta: i32) -> Option<TermSnapshot> {
        self.lock_term().scroll_display(Scroll::Delta(delta));
        self.snapshot_after_scroll()
    }

    pub fn scroll_page(&self, up: bool) -> Option<TermSnapshot> {
        self.lock_term()
            .scroll_display(if up { Scroll::PageUp } else { Scroll::PageDown });
        self.snapshot_after_scroll()
    }

    pub fn clear_screen(&self) {
        {
            let mut guard = self.lock_term();
            let prev_history = guard.history_size();
            guard.clear_saved_history();
            self.history_epoch.fetch_add(1, Ordering::AcqRel);
            compact_cleared_scrollback(&mut guard, prev_history);
            guard.graphics.clear_all_kitty_state();
            guard.graphics.atlas_placements.clear();
            guard.send_graphics_updates();
        }
        self.listener.flush_deferred();
        if let Ok(mut live) = self.textures.lock() {
            let retired: Vec<_> = live
                .drain()
                .filter_map(|(_, (img, exposed))| exposed.then_some(img))
                .collect();
            if !retired.is_empty() {
                if let Ok(mut slot) = self.retired_textures.lock() {
                    slot.extend(retired);
                }
                self.has_retired_textures.store(true, Ordering::Release);
            }
        }
        self.arm_redraw_grace();
        self.write_input(b"\x0c");
    }
}

pub(super) fn compact_cleared_scrollback(
    guard: &mut Crosswords<EddaEventListener>,
    prev_history: usize,
) {
    if prev_history > 512 && guard.history_size() == 0 {
        let mut rows = guard.grid.raw.take_all();
        rows.shrink_to_fit();
        guard.grid.raw.replace_inner(rows);
        #[cfg(target_os = "linux")]
        if prev_history >= 2048 {
            unsafe {
                libc::malloc_trim(0);
            }
        }
    }
}
