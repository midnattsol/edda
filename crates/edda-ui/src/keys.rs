//! Translates GPUI keyboard events into VT/ANSI or Kitty Keyboard Protocol (CSI u) byte sequences.

use gpui::{KeyDownEvent, KeyUpEvent};
use std::time::{Duration, Instant};

pub use edda_terminal_core::pty::KittyKeyboardFlags;

/// One instance per text destination. Keep the physical keystroke intact for
/// shortcut dispatch and Kitty, and only arm confirmation for emitted text.
#[derive(Debug, Clone)]
pub(crate) struct KeyComposition {
    macos: bool,
    tilde_at: Option<Instant>,
}

impl Default for KeyComposition {
    fn default() -> Self {
        Self::for_platform(cfg!(target_os = "macos"))
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TextKey<'a> {
    Insert(&'a str),
    Consumed,
    Other,
}

impl KeyComposition {
    pub(crate) fn for_platform(macos: bool) -> Self {
        Self {
            macos,
            tilde_at: None,
        }
    }

    pub(crate) fn cancel(&mut self) {
        self.tilde_at = None;
    }

    /// Call before routing, including for keys consumed by shortcuts.
    pub(crate) fn begin_key(&mut self, event: &KeyDownEvent) {
        let ks = &event.keystroke;
        if event.is_held || ks.key != "space" || ks.modifiers != gpui::Modifiers::default() {
            self.cancel();
        }
    }

    /// Confirm only a literal tilde, never a protocol-encoded key (Kitty).
    pub(crate) fn accept_output(&mut self, event: &KeyDownEvent, bytes: &[u8]) -> bool {
        self.begin_key(event);
        if self
            .tilde_at
            .take()
            .is_some_and(|at| at.elapsed() < Duration::from_millis(500))
        {
            return false;
        }
        if self.macos && bytes == b"~" && mac_tilde_chord(&event.keystroke) {
            self.tilde_at = Some(Instant::now());
        }
        true
    }

    pub(crate) fn text_key<'a>(&mut self, event: &'a KeyDownEvent) -> TextKey<'a> {
        let ks = &event.keystroke;
        let text = command_text(ks, self.macos).or_else(|| {
            printable_text(event).filter(|ch| {
                !ch.is_empty()
                    && !ch.chars().any(char::is_control)
                    && !ks.modifiers.platform
                    && (!ks.modifiers.control || ks.modifiers.alt || event.prefer_character_input)
            })
        });
        let Some(text) = text else {
            self.cancel();
            return TextKey::Other;
        };
        if self.accept_output(event, text.as_bytes()) {
            TextKey::Insert(text)
        } else {
            TextKey::Consumed
        }
    }
}

/// Converts a GPUI [`KeyDownEvent`] into legacy VT/ANSI bytes for the PTY stdin.
#[cfg(test)]
pub fn key_event_to_bytes(event: &KeyDownEvent) -> Option<Vec<u8>> {
    key_event_to_bytes_with_kitty(event, KittyKeyboardFlags::NONE)
}

// GPUI resolves macOS dead keys using a synthetic Space. Some layouts
// include that space (or Option+Space) in the same event as the tilde.
fn normalize_printable_text(key_char: Option<&str>) -> Option<&str> {
    match key_char {
        Some("~ " | "~\u{a0}") => Some("~"),
        text => text,
    }
}

fn printable_text(event: &KeyDownEvent) -> Option<&str> {
    normalize_printable_text(event.keystroke.key_char.as_deref())
}

fn is_altgr_composed(ks: &gpui::Keystroke, prefer_character_input: bool) -> bool {
    prefer_character_input
        || (ks.modifiers.alt
            && !ks.modifiers.platform
            && normalize_printable_text(ks.key_char.as_deref()).is_some_and(|t| {
                !t.is_empty()
                    && t.chars().all(|c| !c.is_control())
                    && !t.eq_ignore_ascii_case(&ks.key)
            }))
}

// Command suppresses key_char in GPUI on macOS.
fn command_tilde(ks: &gpui::Keystroke) -> bool {
    let m = ks.modifiers;
    m.platform && !m.control && !m.alt && !m.shift && !m.function && ks.key == "ñ"
}

fn command_text(ks: &gpui::Keystroke, macos: bool) -> Option<&'static str> {
    (macos && command_tilde(ks)).then_some("~")
}

// On Spanish Mac keyboards users may finish the dead key with Space.
// GPUI has already resolved it to '~' by the time we receive the key.
fn mac_tilde_chord(ks: &gpui::Keystroke) -> bool {
    let m = ks.modifiers;
    command_tilde(ks)
        || (m.alt
            && !m.control
            && !m.platform
            && !m.function
            && !m.shift
            && matches!(ks.key.as_str(), "ñ" | "4")
            && normalize_printable_text(ks.key_char.as_deref()) == Some("~"))
}

/// Converts a GPUI [`KeyDownEvent`] into VT/ANSI or Kitty Keyboard Protocol (`CSI u`) bytes.
pub fn key_event_to_bytes_with_kitty(
    event: &KeyDownEvent,
    flags: KittyKeyboardFlags,
) -> Option<Vec<u8>> {
    key_event_to_bytes_for_mode(event, flags, false)
}

/// Converts a GPUI [`KeyDownEvent`] into VT/ANSI or Kitty (`CSI u`) bytes, honoring `DECCKM`
/// (`Mode::APP_CURSOR`) so unmodified cursor keys emit SS3 (`\x1bOA`–`\x1bOD`) when enabled.
pub fn key_event_to_bytes_for_mode(
    event: &KeyDownEvent,
    flags: KittyKeyboardFlags,
    app_cursor: bool,
) -> Option<Vec<u8>> {
    if let Some(text) = command_text(&event.keystroke, cfg!(target_os = "macos")) {
        return Some(text.as_bytes().to_vec());
    }
    if !flags.is_empty()
        && let Some(seq) = encode_kitty_key(event, flags, app_cursor)
    {
        return Some(seq);
    }
    encode_legacy_key(event, app_cursor)
}

/// Converts a GPUI [`KeyUpEvent`] into a Kitty Keyboard Protocol release (`:3`) escape sequence
/// when `REPORT_EVENT_TYPES` is active on the terminal and the matching `KeyDown` was Kitty-encoded.
pub fn key_up_event_to_bytes(event: &KeyUpEvent, flags: KittyKeyboardFlags) -> Option<Vec<u8>> {
    if !flags.contains(KittyKeyboardFlags::REPORT_EVENT_TYPES)
        || command_text(&event.keystroke, cfg!(target_os = "macos")).is_some()
    {
        return None;
    }
    let ks = &event.keystroke;
    let m = kitty_modifier_param(
        ks.modifiers.shift,
        ks.modifiers.alt,
        ks.modifiers.control,
        ks.modifiers.platform,
    );
    let disambiguate = flags.contains(KittyKeyboardFlags::DISAMBIGUATE_ESC_CODES);
    let report_all = flags.contains(KittyKeyboardFlags::REPORT_ALL_KEYS_AS_ESC);
    let report_alt = flags.contains(KittyKeyboardFlags::REPORT_ALTERNATE_KEYS);

    let special_code: Option<(u32, bool)> = match ks.key.as_str() {
        "escape" => Some((27, disambiguate || report_all)),
        "enter" => Some((13, report_all || (disambiguate && m > 1))),
        "tab" => Some((9, report_all || (disambiguate && m > 1))),
        "backspace" => Some((127, report_all || (disambiguate && m > 1))),
        _ => None,
    };
    if let Some((cp, use_csi_u)) = special_code {
        return use_csi_u.then(|| format_csi_u(cp, None, m, Some(3), None));
    }

    match ks.key.as_str() {
        "up" => return Some(format!("\x1b[1;{m}:3A").into_bytes()),
        "down" => return Some(format!("\x1b[1;{m}:3B").into_bytes()),
        "right" => return Some(format!("\x1b[1;{m}:3C").into_bytes()),
        "left" => return Some(format!("\x1b[1;{m}:3D").into_bytes()),
        "home" => return Some(format!("\x1b[1;{m}:3H").into_bytes()),
        "end" => return Some(format!("\x1b[1;{m}:3F").into_bytes()),
        "insert" => return Some(format!("\x1b[2;{m}:3~").into_bytes()),
        "delete" => return Some(format!("\x1b[3;{m}:3~").into_bytes()),
        "pageup" => return Some(format!("\x1b[5;{m}:3~").into_bytes()),
        "pagedown" => return Some(format!("\x1b[6;{m}:3~").into_bytes()),
        "f1" => return Some(format!("\x1b[1;{m}:3P").into_bytes()),
        "f2" => return Some(format!("\x1b[1;{m}:3Q").into_bytes()),
        "f3" => return Some(format!("\x1b[1;{m}:3R").into_bytes()),
        "f4" => return Some(format!("\x1b[1;{m}:3S").into_bytes()),
        "f5" => return Some(format!("\x1b[15;{m}:3~").into_bytes()),
        "f6" => return Some(format!("\x1b[17;{m}:3~").into_bytes()),
        "f7" => return Some(format!("\x1b[18;{m}:3~").into_bytes()),
        "f8" => return Some(format!("\x1b[19;{m}:3~").into_bytes()),
        "f9" => return Some(format!("\x1b[20;{m}:3~").into_bytes()),
        "f10" => return Some(format!("\x1b[21;{m}:3~").into_bytes()),
        "f11" => return Some(format!("\x1b[23;{m}:3~").into_bytes()),
        "f12" => return Some(format!("\x1b[24;{m}:3~").into_bytes()),
        _ => {}
    }

    if let Some((cp, alternate)) = kitty_printable_codes(ks, report_alt) {
        let has_non_shift_mod = ks.modifiers.control || ks.modifiers.alt || ks.modifiers.platform;
        let is_altgr = !report_all && is_altgr_composed(ks, false);
        if !is_altgr && (report_all || (disambiguate && has_non_shift_mod)) {
            return Some(format_csi_u(cp, alternate, m, Some(3), None));
        }
    }
    None
}

fn kitty_modifier_param(shift: bool, alt: bool, ctrl: bool, platform: bool) -> u8 {
    1 + u8::from(shift) + (u8::from(alt) << 1) + (u8::from(ctrl) << 2) + (u8::from(platform) << 3)
}

#[derive(Clone, Copy)]
struct KittyAlternateCodes {
    shifted: Option<u32>,
    base_layout: Option<u32>,
}

fn single_char(text: &str) -> Option<char> {
    let mut chars = text.chars();
    let first = chars.next()?;
    chars.next().is_none().then_some(first)
}

fn kitty_printable_codes(
    ks: &gpui::Keystroke,
    report_alt: bool,
) -> Option<(u32, Option<KittyAlternateCodes>)> {
    if ks.key == "space" {
        return Some((32, None));
    }
    let key_ch = single_char(&ks.key)?;
    let key_lower = key_ch.to_lowercase().next().unwrap_or(key_ch);
    let text_ch = normalize_printable_text(ks.key_char.as_deref())
        .and_then(single_char)
        .filter(|c| !c.is_control());

    let (codepoint, base_layout) = if key_ch.is_ascii()
        && !ks.modifiers.alt
        && let Some(tc) = text_ch
        && !tc.is_ascii()
    {
        let tc_lower = tc.to_lowercase().next().unwrap_or(tc);
        (
            tc_lower as u32,
            Some(key_lower as u32).filter(|&b| b != tc_lower as u32),
        )
    } else {
        (key_lower as u32, None)
    };

    let alternate = if report_alt {
        let shifted = if ks.modifiers.shift {
            text_ch
                .map(|c| c as u32)
                .filter(|&s| s != codepoint)
                .or_else(|| {
                    let upper = key_ch.to_uppercase().next().unwrap_or(key_ch) as u32;
                    (upper != codepoint).then_some(upper)
                })
        } else {
            None
        };
        Some(KittyAlternateCodes {
            shifted,
            base_layout,
        })
    } else {
        None
    };

    Some((codepoint, alternate))
}

fn format_csi_u(
    codepoint: u32,
    alternate: Option<KittyAlternateCodes>,
    modifier: u8,
    event_type: Option<u8>,
    associated_text: Option<&str>,
) -> Vec<u8> {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(24);
    let _ = write!(out, "\x1b[{codepoint}");
    if let Some(alt_codes) = alternate {
        match (alt_codes.shifted, alt_codes.base_layout) {
            (Some(s), Some(b)) => {
                let _ = write!(out, ":{s}:{b}");
            }
            (Some(s), None) => {
                let _ = write!(out, ":{s}");
            }
            (None, Some(b)) => {
                let _ = write!(out, "::{b}");
            }
            (None, None) => {}
        }
    }
    let has_text = associated_text.is_some_and(|t| !t.is_empty());

    if modifier > 1 || event_type.is_some() || has_text {
        let _ = write!(out, ";{modifier}");
        if let Some(ev) = event_type {
            let _ = write!(out, ":{ev}");
        }
    }
    if let Some(text) = associated_text
        && !text.is_empty()
    {
        out.push(';');
        for (i, ch) in text.chars().enumerate() {
            if i > 0 {
                out.push(':');
            }
            let _ = write!(out, "{}", ch as u32);
        }
    }
    out.push('u');
    out.into_bytes()
}

fn encode_kitty_key(
    event: &KeyDownEvent,
    flags: KittyKeyboardFlags,
    app_cursor: bool,
) -> Option<Vec<u8>> {
    let ks = &event.keystroke;
    let shift = ks.modifiers.shift;
    let alt = ks.modifiers.alt;
    let ctrl = ks.modifiers.control;
    let platform = ks.modifiers.platform;
    let modifier = kitty_modifier_param(shift, alt, ctrl, platform);
    let disambiguate = flags.contains(KittyKeyboardFlags::DISAMBIGUATE_ESC_CODES);
    let report_all = flags.contains(KittyKeyboardFlags::REPORT_ALL_KEYS_AS_ESC);
    let report_events = flags.contains(KittyKeyboardFlags::REPORT_EVENT_TYPES);
    let report_alt = flags.contains(KittyKeyboardFlags::REPORT_ALTERNATE_KEYS);
    let report_text = flags.contains(KittyKeyboardFlags::REPORT_ASSOCIATED_TEXT);
    let down_event = (report_events && event.is_held).then_some(2);

    // Special functional keys with CSI u codepoints
    let special_code: Option<(u32, bool)> = match ks.key.as_str() {
        // Esc is always disambiguated when disambiguate or report_all is active
        "escape" => Some((27, disambiguate || report_all)),
        // Enter/Tab/Backspace use CSI u when modified or when report_all is active
        "enter" => Some((13, report_all || (disambiguate && modifier > 1))),
        "tab" => Some((9, report_all || (disambiguate && modifier > 1))),
        "backspace" => Some((127, report_all || (disambiguate && modifier > 1))),
        _ => None,
    };
    if let Some((cp, use_csi_u)) = special_code
        && use_csi_u
    {
        return Some(format_csi_u(cp, None, modifier, down_event, None));
    }

    // Cursor & navigation keys with optional repeat event type
    let cursor_final: Option<u8> = match ks.key.as_str() {
        "up" => Some(b'A'),
        "down" => Some(b'B'),
        "right" => Some(b'C'),
        "left" => Some(b'D'),
        "home" => Some(b'H'),
        "end" => Some(b'F'),
        _ => None,
    };
    if let Some(final_byte) = cursor_final {
        let need_event = report_events && event.is_held;
        if modifier > 1 || need_event {
            let mut out = format!("\x1b[1;{modifier}");
            if need_event {
                out.push_str(":2");
            }
            out.push(final_byte as char);
            return Some(out.into_bytes());
        }
        let prefix = if app_cursor && matches!(final_byte, b'A' | b'B' | b'C' | b'D') {
            b'O'
        } else {
            b'['
        };
        return Some(vec![0x1b, prefix, final_byte]);
    }

    let tilde_code: Option<u8> = match ks.key.as_str() {
        "insert" => Some(2),
        "delete" => Some(3),
        "pageup" => Some(5),
        "pagedown" => Some(6),
        "f5" => Some(15),
        "f6" => Some(17),
        "f7" => Some(18),
        "f8" => Some(19),
        "f9" => Some(20),
        "f10" => Some(21),
        "f11" => Some(23),
        "f12" => Some(24),
        _ => None,
    };
    if let Some(code) = tilde_code {
        let need_event = report_events && event.is_held;
        if modifier > 1 || need_event {
            let mut out = format!("\x1b[{code};{modifier}");
            if need_event {
                out.push_str(":2");
            }
            out.push('~');
            return Some(out.into_bytes());
        }
        return Some(format!("\x1b[{code}~").into_bytes());
    }

    let ss3_final: Option<u8> = match ks.key.as_str() {
        "f1" => Some(b'P'),
        "f2" => Some(b'Q'),
        "f3" => Some(b'R'),
        "f4" => Some(b'S'),
        _ => None,
    };
    if let Some(final_byte) = ss3_final {
        let need_event = report_events && event.is_held;
        if modifier > 1 || need_event {
            let mut out = format!("\x1b[1;{modifier}");
            if need_event {
                out.push_str(":2");
            }
            out.push(final_byte as char);
            return Some(out.into_bytes());
        }
        return Some(vec![0x1b, b'O', final_byte]);
    }

    // Printable / space keys: disambiguate when Ctrl/Alt/Super is held or report_all is set
    if let Some((cp, alternate)) = kitty_printable_codes(ks, report_alt) {
        let has_non_shift_mod = ctrl || alt || platform;
        // Preserve composed Option/AltGr characters (e.g. Option+2 -> '@' on macOS Spanish,
        // or Ctrl+Alt -> '@' on Windows/Linux) unless report_all is explicitly requested.
        let is_altgr_char = !report_all && is_altgr_composed(ks, false);

        if !is_altgr_char && (report_all || (disambiguate && has_non_shift_mod)) {
            let assoc = if report_text {
                printable_text(event).filter(|t| !t.is_empty() && !t.chars().any(char::is_control))
            } else {
                None
            };
            return Some(format_csi_u(cp, alternate, modifier, down_event, assoc));
        }
    }

    None
}

mod legacy;
use legacy::encode_legacy_key;
#[cfg(test)]
mod tests;
