//! User input forwarding (keyboard, bracketed paste, SGR/X10 mouse), terminal mode queries,
//! scrollback navigation, and screen clearing on `PtySession`.

use std::io::{Cursor, Write};
use std::sync::atomic::Ordering;

use rio_vt::crosswords::Mode;
use rio_vt::crosswords::grid::Scroll;

use super::TermSnapshot;
use super::session::PtySession;

impl PtySession {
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

    pub fn app_cursor_mode(&self) -> bool {
        self.term
            .try_lock()
            .is_ok_and(|g| g.mode().contains(Mode::APP_CURSOR))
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
}
