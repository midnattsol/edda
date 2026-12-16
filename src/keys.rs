//! Translates GPUI keyboard events into VT/ANSI or Kitty Keyboard Protocol (CSI u) byte sequences.

use gpui::{KeyDownEvent, KeyUpEvent};

/// Active Kitty Keyboard Protocol progressive-enhancement flags (synced from `rio-vt` `Mode`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KittyKeyboardFlags(pub u8);

impl KittyKeyboardFlags {
    pub const NONE: Self = Self(0);
    pub const DISAMBIGUATE_ESC_CODES: u8 = 1 << 0;
    pub const REPORT_EVENT_TYPES: u8 = 1 << 1;
    pub const REPORT_ALTERNATE_KEYS: u8 = 1 << 2;
    pub const REPORT_ALL_KEYS_AS_ESC: u8 = 1 << 3;
    pub const REPORT_ASSOCIATED_TEXT: u8 = 1 << 4;

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn contains(self, flag: u8) -> bool {
        (self.0 & flag) != 0
    }
}

/// Converts a GPUI [`KeyDownEvent`] into legacy VT/ANSI bytes for the PTY stdin.
#[allow(dead_code)]
pub fn key_event_to_bytes(event: &KeyDownEvent) -> Option<Vec<u8>> {
    key_event_to_bytes_with_kitty(event, KittyKeyboardFlags::NONE)
}

// GPUI resolves macOS dead keys using a synthetic Space. Some layouts
// include that space (or Option+Space) in the same event as the tilde.
fn printable_text(event: &KeyDownEvent) -> Option<&str> {
    match event.keystroke.key_char.as_deref() {
        Some("~ " | "~\u{a0}") => Some("~"),
        text => text,
    }
}

// Command suppresses key_char in GPUI on macOS.
fn command_tilde(ks: &gpui::Keystroke) -> bool {
    let m = ks.modifiers;
    m.platform && !m.control && !m.alt && !m.shift && !m.function && ks.key == "ñ"
}

// On Spanish Mac keyboards users may finish the dead key with Space.
// GPUI has already resolved it to '~' by the time we receive the key.
pub(crate) fn mac_tilde_chord(ks: &gpui::Keystroke) -> bool {
    let m = ks.modifiers;
    command_tilde(ks)
        || (m.alt && !m.control && !m.platform && !m.function && !m.shift
            && ks.key == "ñ" && ks.key_char.as_deref() == Some("~"))
}

/// Converts a GPUI [`KeyDownEvent`] into VT/ANSI or Kitty Keyboard Protocol (`CSI u`) bytes.
#[allow(dead_code)]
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
    if cfg!(target_os = "macos") && command_tilde(&event.keystroke) {
        return Some(vec![b'~']);
    }
    if !flags.is_empty()
        && let Some(seq) = encode_kitty_key(event, flags, app_cursor)
    {
        return Some(seq);
    }
    encode_legacy_key(event, app_cursor)
}

/// Converts a GPUI [`KeyUpEvent`] into a Kitty Keyboard Protocol release (`:3`) escape sequence
/// when `REPORT_EVENT_TYPES` is active on the terminal.
pub fn key_up_event_to_bytes(event: &KeyUpEvent, flags: KittyKeyboardFlags) -> Option<Vec<u8>> {
    if !flags.contains(KittyKeyboardFlags::REPORT_EVENT_TYPES)
        || (cfg!(target_os = "macos") && command_tilde(&event.keystroke))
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
    match ks.key.as_str() {
        "escape" => return Some(format!("\x1b[27;{m}:3u").into_bytes()),
        "enter" => return Some(format!("\x1b[13;{m}:3u").into_bytes()),
        "tab" => return Some(format!("\x1b[9;{m}:3u").into_bytes()),
        "backspace" => return Some(format!("\x1b[127;{m}:3u").into_bytes()),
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
        "space" => return Some(format!("\x1b[32;{m}:3u").into_bytes()),
        _ => {}
    }
    if ks.key.chars().count() == 1
        && let Some(ch) = ks.key.chars().next()
    {
        let cp = ch.to_ascii_lowercase() as u32;
        return Some(format!("\x1b[{cp};{m}:3u").into_bytes());
    }
    None
}

fn kitty_modifier_param(shift: bool, alt: bool, ctrl: bool, platform: bool) -> u8 {
    1 + u8::from(shift) + (u8::from(alt) << 1) + (u8::from(ctrl) << 2) + (u8::from(platform) << 3)
}

fn format_csi_u(
    codepoint: u32,
    modifier: u8,
    is_repeat: bool,
    report_events: bool,
    associated_text: Option<&str>,
) -> Vec<u8> {
    let mut out = format!("\x1b[{codepoint}");
    let need_event = report_events && is_repeat;
    let has_text = associated_text.is_some_and(|t| !t.is_empty());

    if modifier > 1 || need_event || has_text {
        out.push(';');
        out.push_str(&modifier.to_string());
        if need_event {
            out.push_str(":2");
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
            out.push_str(&(ch as u32).to_string());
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
    let report_text = flags.contains(KittyKeyboardFlags::REPORT_ASSOCIATED_TEXT);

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
        return Some(format_csi_u(cp, modifier, event.is_held, report_events, None));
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
    let base_cp: Option<u32> = if ks.key == "space" {
        Some(32)
    } else if ks.key.chars().count() == 1 {
        ks.key.chars().next().map(|c| c.to_ascii_lowercase() as u32)
    } else {
        None
    };

    if let Some(cp) = base_cp {
        let has_non_shift_mod = ctrl || alt || platform;
        // Preserve composed Option/AltGr characters (e.g. Option+2 -> '@' on macOS Spanish,
        // or Ctrl+Alt -> '@' on Windows/Linux) unless report_all is explicitly requested.
        let is_altgr_char = alt
            && !platform
            && !report_all
            && printable_text(event).is_some_and(|t| {
                !t.is_empty()
                    && t.chars().all(|c| !c.is_control())
                    && !t.eq_ignore_ascii_case(&ks.key)
            });

        if !is_altgr_char && (report_all || (disambiguate && has_non_shift_mod)) {
            let assoc = if report_text {
                printable_text(event)
                    .filter(|t| !t.is_empty() && !t.chars().any(char::is_control))
            } else {
                None
            };
            return Some(format_csi_u(cp, modifier, event.is_held, report_events, assoc));
        }
    }

    None
}

fn encode_legacy_key(event: &KeyDownEvent, app_cursor: bool) -> Option<Vec<u8>> {
    let ks = &event.keystroke;
    let ctrl = ks.modifiers.control;
    let alt = ks.modifiers.alt;
    let shift = ks.modifiers.shift;
    let platform = ks.modifiers.platform;

    if ctrl && !alt && !platform {
        if ks.key == "space" {
            return Some(vec![0x00]);
        }
        if ks.key.len() == 1 {
            let ch = ks.key.as_bytes()[0].to_ascii_lowercase();
            if ch.is_ascii_lowercase() {
                return Some(vec![ch - b'a' + 1]);
            }
            match ch {
                b'@' | b' ' => return Some(vec![0x00]),
                b'[' => return Some(vec![0x1b]),
                b'\\' => return Some(vec![0x1c]),
                b']' => return Some(vec![0x1d]),
                b'^' | b'6' => return Some(vec![0x1e]),
                b'_' | b'-' => return Some(vec![0x1f]),
                _ => {}
            }
        }
    }

    match ks.key.as_str() {
        "enter" => return Some(if alt { vec![0x1b, b'\r'] } else { vec![b'\r'] }),
        "backspace" => {
            return Some(if alt {
                vec![0x1b, 0x7f]
            } else if ctrl {
                vec![0x08]
            } else {
                vec![0x7f]
            });
        }
        "tab" => return Some(if shift { b"\x1b[Z".to_vec() } else { vec![b'\t'] }),
        "escape" => return Some(vec![0x1b]),
        "up" => return Some(csi_cursor(b'A', shift, alt, ctrl, app_cursor)),
        "down" => return Some(csi_cursor(b'B', shift, alt, ctrl, app_cursor)),
        "right" => return Some(csi_cursor(b'C', shift, alt, ctrl, app_cursor)),
        "left" => return Some(csi_cursor(b'D', shift, alt, ctrl, app_cursor)),
        "home" => return Some(csi_cursor(b'H', shift, alt, ctrl, false)),
        "end" => return Some(csi_cursor(b'F', shift, alt, ctrl, false)),
        "insert" => return Some(csi_tilde("2", shift, alt, ctrl)),
        "delete" => return Some(csi_tilde("3", shift, alt, ctrl)),
        "pageup" => return Some(csi_tilde("5", shift, alt, ctrl)),
        "pagedown" => return Some(csi_tilde("6", shift, alt, ctrl)),
        "f1" => return Some(csi_ss3(b'P', shift, alt, ctrl)),
        "f2" => return Some(csi_ss3(b'Q', shift, alt, ctrl)),
        "f3" => return Some(csi_ss3(b'R', shift, alt, ctrl)),
        "f4" => return Some(csi_ss3(b'S', shift, alt, ctrl)),
        "f5" => return Some(csi_tilde("15", shift, alt, ctrl)),
        "f6" => return Some(csi_tilde("17", shift, alt, ctrl)),
        "f7" => return Some(csi_tilde("18", shift, alt, ctrl)),
        "f8" => return Some(csi_tilde("19", shift, alt, ctrl)),
        "f9" => return Some(csi_tilde("20", shift, alt, ctrl)),
        "f10" => return Some(csi_tilde("21", shift, alt, ctrl)),
        "f11" => return Some(csi_tilde("23", shift, alt, ctrl)),
        "f12" => return Some(csi_tilde("24", shift, alt, ctrl)),
        _ => {}
    }

    if let Some(text) = printable_text(event)
        && !text.is_empty()
        && !text.chars().any(char::is_control)
        && !platform
    {
        // Only send ESC-prefixed Meta key (e.g. Alt+b, Alt+f) when the OS did NOT compose a
        // different character (preserves macOS Option+2 -> '@', Option+1 -> '|', AltGr symbols).
        let is_meta_key = !ctrl
            && alt
            && !event.prefer_character_input
            && text.len() == 1
            && text.is_ascii()
            && text.eq_ignore_ascii_case(&ks.key);
        if is_meta_key {
            let mut out = Vec::with_capacity(2);
            out.push(0x1b);
            out.extend_from_slice(text.as_bytes());
            return Some(out);
        }
        if !ctrl || alt || event.prefer_character_input {
            return Some(text.as_bytes().to_vec());
        }
    }

    None
}

fn csi_cursor(final_byte: u8, shift: bool, alt: bool, ctrl: bool, app_cursor: bool) -> Vec<u8> {
    let modifier = 1 + u8::from(shift) + (u8::from(alt) << 1) + (u8::from(ctrl) << 2);
    if modifier == 1 {
        vec![0x1b, if app_cursor { b'O' } else { b'[' }, final_byte]
    } else {
        vec![0x1b, b'[', b'1', b';', b'0' + modifier, final_byte]
    }
}

fn csi_ss3(final_byte: u8, shift: bool, alt: bool, ctrl: bool) -> Vec<u8> {
    let modifier = 1 + u8::from(shift) + (u8::from(alt) << 1) + (u8::from(ctrl) << 2);
    if modifier == 1 {
        vec![0x1b, b'O', final_byte]
    } else {
        vec![0x1b, b'[', b'1', b';', b'0' + modifier, final_byte]
    }
}

fn csi_tilde(code: &str, shift: bool, alt: bool, ctrl: bool) -> Vec<u8> {
    let modifier = 1 + u8::from(shift) + (u8::from(alt) << 1) + (u8::from(ctrl) << 2);
    if modifier == 1 {
        format!("\x1b[{code}~").into_bytes()
    } else {
        format!("\x1b[{code};{modifier}~").into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use gpui::{Keystroke, Modifiers};

    use super::*;

    fn mk(key: &str, key_char: Option<&str>, modifiers: Modifiers) -> KeyDownEvent {
        KeyDownEvent {
            keystroke: Keystroke {
                modifiers,
                key: key.to_owned(),
                key_char: key_char.map(str::to_owned),
            },
            is_held: false,
            prefer_character_input: false,
        }
    }

    #[test]
    fn composed_tilde_drops_only_the_synthetic_space() {
        let alt = Modifiers { alt: true, ..Default::default() };
        for text in ["~", "~ ", "~\u{a0}"] {
            let event = mk("ñ", Some(text), alt);
            assert_eq!(key_event_to_bytes(&event), Some(vec![b'~']));
            let flags = KittyKeyboardFlags(KittyKeyboardFlags::DISAMBIGUATE_ESC_CODES);
            assert_eq!(key_event_to_bytes_with_kitty(&event, flags), Some(vec![b'~']));
        }
        let plain = Modifiers::default();
        assert_eq!(key_event_to_bytes(&mk("space", Some(" "), plain)), Some(vec![b' ']));
        assert_eq!(key_event_to_bytes(&mk("ñ", Some("ñ"), plain)), Some("ñ".as_bytes().to_vec()));
    }

    #[test]
    fn command_tilde_matches_only_the_unshifted_shortcut() {
        let cmd = Modifiers { platform: true, ..Default::default() };
        let event = mk("ñ", None, cmd);
        assert!(command_tilde(&event.keystroke));
        assert_eq!(key_event_to_bytes(&event), cfg!(target_os = "macos").then_some(vec![b'~']));
        assert!(!command_tilde(&mk("ñ", None, Modifiers { shift: true, ..cmd }).keystroke));
        assert!(!command_tilde(&mk("n", None, cmd).keystroke));
    }

    #[test]
    fn ctrl_and_altgr_sequences() {
        let ctrl = Modifiers {
            control: true,
            ..Default::default()
        };
        assert_eq!(key_event_to_bytes(&mk("c", Some("c"), ctrl)), Some(vec![3]));
        assert_eq!(
            key_event_to_bytes(&mk("space", Some(" "), ctrl)),
            Some(vec![0x00])
        );
        assert_eq!(
            key_event_to_bytes(&mk("backspace", None, ctrl)),
            Some(vec![0x08])
        );
        assert_eq!(
            key_event_to_bytes(&mk("delete", None, ctrl)),
            Some(b"\x1b[3;5~".to_vec())
        );

        let alt = Modifiers {
            alt: true,
            ..Default::default()
        };
        assert_eq!(
            key_event_to_bytes(&mk("enter", None, alt)),
            Some(vec![0x1b, b'\r'])
        );

        let altgr = Modifiers {
            control: true,
            alt: true,
            ..Default::default()
        };
        assert_eq!(
            key_event_to_bytes(&mk("2", Some("@"), altgr)),
            Some(b"@".to_vec())
        );

        let shift_up = Modifiers {
            shift: true,
            ..Default::default()
        };
        assert_eq!(
            key_event_to_bytes(&mk("up", None, shift_up)),
            Some(b"\x1b[1;2A".to_vec())
        );
        assert_eq!(
            key_event_to_bytes(&mk("up", None, Modifiers::default())),
            Some(b"\x1b[A".to_vec())
        );

        // macOS / Spanish Option composed ASCII ('@', '|') must NOT be ESC-prefixed,
        // while readline Meta keys (Alt+b) still send ESC+b.
        assert_eq!(key_event_to_bytes(&mk("2", Some("@"), alt)), Some(b"@".to_vec()));
        assert_eq!(key_event_to_bytes(&mk("1", Some("|"), alt)), Some(b"|".to_vec()));
        assert_eq!(key_event_to_bytes(&mk("b", Some("b"), alt)), Some(b"\x1bb".to_vec()));

        // DECCKM (Mode::APP_CURSOR) emits SS3 for unmodified cursor keys, CSI for modified
        assert_eq!(
            key_event_to_bytes_for_mode(&mk("up", None, Modifiers::default()), KittyKeyboardFlags::NONE, true),
            Some(b"\x1bOA".to_vec())
        );
        assert_eq!(
            key_event_to_bytes_for_mode(&mk("up", None, shift_up), KittyKeyboardFlags::NONE, true),
            Some(b"\x1b[1;2A".to_vec())
        );

        // Modified F1..F12 in legacy mode preserve Shift/Ctrl modifiers
        assert_eq!(key_event_to_bytes(&mk("f1", None, shift_up)), Some(b"\x1b[1;2P".to_vec()));
        assert_eq!(key_event_to_bytes(&mk("f5", None, ctrl)), Some(b"\x1b[15;5~".to_vec()));
        assert_eq!(key_event_to_bytes(&mk("f12", None, shift_up)), Some(b"\x1b[24;2~".to_vec()));
    }

    #[test]
    fn kitty_keyboard_disambiguates_ctrl_i_enter_esc_and_repeat() {
        let disambig = KittyKeyboardFlags(KittyKeyboardFlags::DISAMBIGUATE_ESC_CODES);
        let ctrl = Modifiers {
            control: true,
            ..Default::default()
        };
        let shift = Modifiers {
            shift: true,
            ..Default::default()
        };
        let ctrl_shift = Modifiers {
            control: true,
            shift: true,
            ..Default::default()
        };

        // Esc is disambiguated as CSI 27 u
        assert_eq!(
            key_event_to_bytes_with_kitty(&mk("escape", None, Modifiers::default()), disambig),
            Some(b"\x1b[27u".to_vec())
        );
        // Ctrl+I != Tab
        assert_eq!(
            key_event_to_bytes_with_kitty(&mk("i", Some("i"), ctrl), disambig),
            Some(b"\x1b[105;5u".to_vec())
        );
        assert_eq!(
            key_event_to_bytes_with_kitty(&mk("tab", None, Modifiers::default()), disambig),
            Some(b"\t".to_vec())
        );
        // Shift+Enter != Enter
        assert_eq!(
            key_event_to_bytes_with_kitty(&mk("enter", None, shift), disambig),
            Some(b"\x1b[13;2u".to_vec())
        );
        // Ctrl+Shift+A
        assert_eq!(
            key_event_to_bytes_with_kitty(&mk("a", Some("A"), ctrl_shift), disambig),
            Some(b"\x1b[97;6u".to_vec())
        );

        // Repeat event type + associated text
        let rich = KittyKeyboardFlags(
            KittyKeyboardFlags::REPORT_ALL_KEYS_AS_ESC
                | KittyKeyboardFlags::REPORT_EVENT_TYPES
                | KittyKeyboardFlags::REPORT_ASSOCIATED_TEXT,
        );
        let mut held = mk("a", Some("a"), Modifiers::default());
        held.is_held = true;
        assert_eq!(
            key_event_to_bytes_with_kitty(&held, rich),
            Some(b"\x1b[97;1:2;97u".to_vec())
        );

        // KeyUp release (:3) when REPORT_EVENT_TYPES is enabled
        let mk_up = |key: &str| KeyUpEvent {
            keystroke: Keystroke {
                modifiers: Modifiers::default(),
                key: key.to_owned(),
                key_char: None,
            },
        };
        let events_flag = KittyKeyboardFlags(KittyKeyboardFlags::REPORT_EVENT_TYPES);
        assert_eq!(key_up_event_to_bytes(&mk_up("right"), disambig), None);
        assert_eq!(key_up_event_to_bytes(&mk_up("right"), events_flag), Some(b"\x1b[1;1:3C".to_vec()));
        assert_eq!(key_up_event_to_bytes(&mk_up("z"), events_flag), Some(b"\x1b[122;1:3u".to_vec()));
        assert_eq!(key_up_event_to_bytes(&mk_up("space"), events_flag), Some(b"\x1b[32;1:3u".to_vec()));
    }
}
