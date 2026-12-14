//! Kitty Graphics Protocol 60 FPS streamer and Kitty Keyboard Protocol (`KeyDown` + `KeyUp`) input.

use std::io::{self, Write};
use std::time::Instant;

/// Arcade joypad state updated in real time from Kitty Keyboard press (`:1`) / release (`:3`) events.
#[derive(Debug, Default, Clone)]
pub struct JoypadState {
    pub up: bool,
    pub down: bool,
    pub left: bool,
    pub right: bool,
    pub btn_b: bool,     // Z / J (Fire / Jump / Rotate CCW)
    pub space: bool,     // Space (Fire / Hard Drop)
    pub btn_a: bool,     // X / K
    pub btn_y: bool,     // A / U
    pub btn_x: bool,     // S / I
    pub start: bool,     // Enter
    pub select: bool,    // Tab / 5 / Coin
    pub quit: bool,      // Esc / Q / Ctrl+C
    // Fallback auto-release timestamps if a terminal doesn't send Kitty KeyUp (:3)
    pub saw_release: bool,
    last_up: Option<Instant>,
    last_down: Option<Instant>,
    last_left: Option<Instant>,
    last_right: Option<Instant>,
    last_b: Option<Instant>,
    last_space: Option<Instant>,
    last_a: Option<Instant>,
    last_y: Option<Instant>,
    last_x: Option<Instant>,
    last_start: Option<Instant>,
    last_select: Option<Instant>,
}

impl JoypadState {
    fn set_btn(flag: &mut bool, ts: &mut Option<Instant>, pressed: bool, now: Instant) {
        *flag = pressed;
        *ts = if pressed { Some(now) } else { None };
    }

    pub fn expire_legacy_holds(&mut self, now: Instant) {
        if self.saw_release {
            return;
        }
        let ttl = std::time::Duration::from_millis(160);
        for (f, t) in [
            (&mut self.up, &mut self.last_up),
            (&mut self.down, &mut self.last_down),
            (&mut self.left, &mut self.last_left),
            (&mut self.right, &mut self.last_right),
            (&mut self.btn_b, &mut self.last_b),
            (&mut self.space, &mut self.last_space),
            (&mut self.btn_a, &mut self.last_a),
            (&mut self.btn_y, &mut self.last_y),
            (&mut self.btn_x, &mut self.last_x),
            (&mut self.start, &mut self.last_start),
            (&mut self.select, &mut self.last_select),
        ] {
            if *f && t.is_some_and(|at| now.saturating_duration_since(at) > ttl) {
                *f = false;
                *t = None;
            }
        }
    }

    fn apply_key(&mut self, code: KeyId, pressed: bool, now: Instant) {
        if !pressed {
            self.saw_release = true;
        }
        match code {
            KeyId::Up => Self::set_btn(&mut self.up, &mut self.last_up, pressed, now),
            KeyId::Down => Self::set_btn(&mut self.down, &mut self.last_down, pressed, now),
            KeyId::Left => Self::set_btn(&mut self.left, &mut self.last_left, pressed, now),
            KeyId::Right => Self::set_btn(&mut self.right, &mut self.last_right, pressed, now),
            KeyId::B => Self::set_btn(&mut self.btn_b, &mut self.last_b, pressed, now),
            KeyId::Space => Self::set_btn(&mut self.space, &mut self.last_space, pressed, now),
            KeyId::A => Self::set_btn(&mut self.btn_a, &mut self.last_a, pressed, now),
            KeyId::Y => Self::set_btn(&mut self.btn_y, &mut self.last_y, pressed, now),
            KeyId::X => Self::set_btn(&mut self.btn_x, &mut self.last_x, pressed, now),
            KeyId::Start => Self::set_btn(&mut self.start, &mut self.last_start, pressed, now),
            KeyId::Select => Self::set_btn(&mut self.select, &mut self.last_select, pressed, now),
            KeyId::Quit if pressed => self.quit = true,
            KeyId::Quit => {}
        }
    }
}

#[derive(Clone, Copy)]
enum KeyId {
    Up,
    Down,
    Left,
    Right,
    B,
    Space,
    A,
    Y,
    X,
    Start,
    Select,
    Quit,
}

fn map_codepoint(cp: u32) -> Option<KeyId> {
    let cp = if (65..=90).contains(&cp) { cp + 32 } else { cp };
    match cp {
        27 | 113 => Some(KeyId::Quit), // Esc, 'q'
        13 => Some(KeyId::Start),      // Enter
        9 | 53 => Some(KeyId::Select), // Tab, '5' (MAME coin)
        119 => Some(KeyId::Up),        // 'w'
        115 => Some(KeyId::Down),      // 's'
        97 => Some(KeyId::Left),       // 'a'
        100 => Some(KeyId::Right),     // 'd'
        122 | 106 => Some(KeyId::B),   // 'z', 'j'
        32 => Some(KeyId::Space),      // Space
        120 | 107 => Some(KeyId::A),   // 'x', 'k'
        99 | 117 => Some(KeyId::Y),    // 'c', 'u'
        118 | 105 => Some(KeyId::X),   // 'v', 'i'
        _ => None,
    }
}

/// Stateful stdin escape-sequence parser that preserves incomplete CSI/SS3 sequences across `read()` calls.
#[derive(Default)]
pub struct InputParser {
    pending: Vec<u8>,
    esc_since: Option<Instant>,
}

impl InputParser {
    pub fn feed(&mut self, bytes: &[u8], pad: &mut JoypadState) {
        let now = Instant::now();
        self.pending.extend_from_slice(bytes);
        if !bytes.is_empty() {
            self.esc_since = None;
        }
        let mut i = 0;
        while i < self.pending.len() {
            let b = self.pending[i];
            if b == 0x03 {
                pad.quit = true;
                self.pending.clear();
                return;
            }
            if b == 0x1b {
                if i + 1 >= self.pending.len() {
                    // Lone ESC at end of read: wait briefly to see if `[` / `O` follows.
                    self.esc_since.get_or_insert(now);
                    break;
                }
                let next = self.pending[i + 1];
                if next == b'[' {
                    let start = i + 2;
                    let mut end = start;
                    while end < self.pending.len() && !(0x40..=0x7E).contains(&self.pending[end]) {
                        end += 1;
                    }
                    if end < self.pending.len() {
                        let params = std::str::from_utf8(&self.pending[start..end]).unwrap_or("");
                        let final_b = self.pending[end];
                        parse_csi(params, final_b, pad, now);
                        i = end + 1;
                        continue;
                    }
                    // Incomplete CSI sequence: wait for the remaining bytes on next read.
                    if self.pending.len() - i > 64 {
                        i += 2;
                        continue;
                    }
                    break;
                }
                if next == b'O' {
                    if i + 2 >= self.pending.len() {
                        break;
                    }
                    match self.pending[i + 2] {
                        b'A' => pad.apply_key(KeyId::Up, true, now),
                        b'B' => pad.apply_key(KeyId::Down, true, now),
                        b'C' => pad.apply_key(KeyId::Right, true, now),
                        b'D' => pad.apply_key(KeyId::Left, true, now),
                        _ => {}
                    }
                    i += 3;
                    continue;
                }
                // Bare ESC followed by a non-sequence byte -> treat as Escape quit.
                pad.quit = true;
                self.pending.clear();
                return;
            }
            if let Some(kid) = map_codepoint(u32::from(b.to_ascii_lowercase())) {
                pad.apply_key(kid, true, now);
            }
            i += 1;
        }
        if i > 0 {
            self.pending.drain(..i);
        }
    }

    /// Flushes a standalone legacy ESC byte if no CSI/SS3 continuation arrived within 25ms.
    pub fn flush_stale_esc(&mut self, pad: &mut JoypadState, now: Instant) {
        if self.pending == [0x1b]
            && self
                .esc_since
                .is_some_and(|at| now.saturating_duration_since(at) >= std::time::Duration::from_millis(25))
        {
            self.pending.clear();
            self.esc_since = None;
            pad.quit = true;
        }
    }
}

fn parse_csi(params: &str, final_b: u8, pad: &mut JoypadState, now: Instant) {
    // Event type sits after ':' in the second semicolon field (1=press, 2=repeat, 3=release)
    let mut parts = params.split(';');
    let first = parts.next().unwrap_or("");
    let second = parts.next().unwrap_or("");
    let mut mod_event = second.split(':');
    let mod_val = mod_event.next().unwrap_or("1").parse::<u32>().unwrap_or(1);
    let event_type = mod_event.next().unwrap_or("1");
    let pressed = event_type != "3";
    let ctrl_held = (mod_val.saturating_sub(1) & 4) != 0;

    match final_b {
        b'A' => pad.apply_key(KeyId::Up, pressed, now),
        b'B' => pad.apply_key(KeyId::Down, pressed, now),
        b'C' => pad.apply_key(KeyId::Right, pressed, now),
        b'D' => pad.apply_key(KeyId::Left, pressed, now),
        b'u' => {
            if let Ok(cp) = first.split(':').next().unwrap_or("").parse::<u32>() {
                if ctrl_held && (cp == 99 || cp == 67) {
                    pad.quit = true;
                    return;
                }
                if let Some(kid) = map_codepoint(cp) {
                    pad.apply_key(kid, pressed, now);
                }
            }
        }
        _ => {}
    }
}

/// Fast zero-dependency base64 encoder + Kitty Graphics Protocol chunked frame transmitter.
pub struct KittyRenderer {
    b64_buf: Vec<u8>,
    out_buf: Vec<u8>,
}

/// Terminal placement rectangle (1-based `left_col`/`top_row`, cell span `cols`×`rows`).
#[derive(Clone, Copy)]
pub struct PlacementRect {
    pub left_col: u16,
    pub top_row: u16,
    pub cols: u16,
    pub rows: u16,
}

impl KittyRenderer {
    pub fn new() -> Self {
        Self {
            b64_buf: Vec::with_capacity(512 * 1024),
            out_buf: Vec::with_capacity(512 * 1024),
        }
    }

    /// Streams an RGB24 frame (`width * height * 3` bytes) into Edda at `rect`,
    /// replacing image `i=1, p=1` in place.
    pub fn present_rgb24(
        &mut self,
        rgb: &[u8],
        width: u32,
        height: u32,
        rect: PlacementRect,
    ) -> io::Result<()> {
        encode_base64_into(rgb, &mut self.b64_buf);
        self.out_buf.clear();
        // Move cursor to placement origin (Kitty `a=T,i=1,p=1` swaps the image atomically on `m=0`).
        let _ = write!(self.out_buf, "\x1b[{};{}H", rect.top_row, rect.left_col);

        const CHUNK: usize = 4096;
        let total = self.b64_buf.len();
        let mut offset = 0;
        let mut first = true;
        while offset < total {
            let end = (offset + CHUNK).min(total);
            let more = u8::from(end < total);
            if first {
                let _ = write!(
                    self.out_buf,
                    "\x1b_Ga=T,f=24,s={width},v={height},c={},r={},C=1,i=1,p=1,q=2,m={more};",
                    rect.cols, rect.rows
                );
                first = false;
            } else {
                let _ = write!(self.out_buf, "\x1b_Gm={more},q=2;");
            }
            self.out_buf.extend_from_slice(&self.b64_buf[offset..end]);
            self.out_buf.extend_from_slice(b"\x1b\\");
            offset = end;
        }

        let mut stdout = io::stdout().lock();
        stdout.write_all(&self.out_buf)?;
        stdout.flush()
    }
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn encode_base64_into(src: &[u8], dst: &mut Vec<u8>) {
    dst.clear();
    dst.reserve(src.len().div_ceil(3) * 4);
    let (chunks, rem) = src.as_chunks::<3>();
    for c in chunks {
        let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
        dst.push(B64[((n >> 18) & 63) as usize]);
        dst.push(B64[((n >> 12) & 63) as usize]);
        dst.push(B64[((n >> 6) & 63) as usize]);
        dst.push(B64[(n & 63) as usize]);
    }
    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            dst.push(B64[((n >> 18) & 63) as usize]);
            dst.push(B64[((n >> 12) & 63) as usize]);
            dst.push(b'=');
            dst.push(b'=');
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            dst.push(B64[((n >> 18) & 63) as usize]);
            dst.push(B64[((n >> 12) & 63) as usize]);
            dst.push(B64[((n >> 6) & 63) as usize]);
            dst.push(b'=');
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_rfc4648() {
        let mut out = Vec::new();
        encode_base64_into(b"edda", &mut out);
        assert_eq!(out, b"ZWRkYQ==");
        encode_base64_into(b"abc", &mut out);
        assert_eq!(out, b"YWJj");
        encode_base64_into(b"ab", &mut out);
        assert_eq!(out, b"YWI=");
    }

    #[test]
    fn kitty_press_and_release_updates_joypad() {
        let mut parser = InputParser::default();
        let mut pad = JoypadState::default();
        parser.feed(b"\x1b[A\x1b[122u", &mut pad);
        assert!(pad.up);
        assert!(pad.btn_b);
        assert!(!pad.saw_release);

        parser.feed(b"\x1b[1;1:3A\x1b[122;1:3u", &mut pad);
        assert!(!pad.up);
        assert!(!pad.btn_b);
        assert!(pad.saw_release);
    }

    #[test]
    fn split_csi_arrow_release_never_misparses_as_wasd() {
        let mut parser = InputParser::default();
        let mut pad = JoypadState::default();
        parser.feed(b"\x1b[A", &mut pad);
        assert!(pad.up);

        // Split `\x1b[1;1:3A` across two read() calls
        parser.feed(b"\x1b[1;1:", &mut pad);
        assert!(pad.up);
        assert!(!pad.left);
        parser.feed(b"3A", &mut pad);
        assert!(!pad.up, "split arrow KeyUp must release Up");
        assert!(!pad.left, "trailing 'A' must never be parsed as WASD Left");
    }

    #[test]
    fn kitty_ctrl_c_sets_quit() {
        let mut parser = InputParser::default();
        let mut pad = JoypadState::default();
        parser.feed(b"\x1b[99;5u", &mut pad);
        assert!(pad.quit);
    }
}
