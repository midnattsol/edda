//! Translates GPUI keyboard events into VT/ANSI byte sequences for the PTY.

use gpui::KeyDownEvent;

/// Converts a GPUI [`KeyDownEvent`] into VT/ANSI bytes for the PTY stdin.
pub fn key_event_to_bytes(event: &KeyDownEvent) -> Option<Vec<u8>> {
    let ks = &event.keystroke;
    let ctrl = ks.modifiers.control;
    let alt = ks.modifiers.alt;
    let shift = ks.modifiers.shift;
    let platform = ks.modifiers.platform;

    if ctrl && !alt && !platform && ks.key.len() == 1 {
        let ch = ks.key.as_bytes()[0].to_ascii_lowercase();
        if ch.is_ascii_lowercase() {
            return Some(vec![ch - b'a' + 1]);
        }
        match ch {
            b'[' => return Some(vec![0x1b]),
            b'\\' => return Some(vec![0x1c]),
            b']' => return Some(vec![0x1d]),
            b'^' | b'6' => return Some(vec![0x1e]),
            b'_' | b'-' => return Some(vec![0x1f]),
            b' ' => return Some(vec![0x00]),
            _ => {}
        }
    }

    match ks.key.as_str() {
        "enter" => return Some(vec![b'\r']),
        "backspace" => return Some(if alt { vec![0x1b, 0x7f] } else { vec![0x7f] }),
        "tab" => return Some(if shift { b"\x1b[Z".to_vec() } else { vec![b'\t'] }),
        "escape" => return Some(vec![0x1b]),
        "up" => return Some(csi_cursor(b'A', shift, alt, ctrl)),
        "down" => return Some(csi_cursor(b'B', shift, alt, ctrl)),
        "right" => return Some(csi_cursor(b'C', shift, alt, ctrl)),
        "left" => return Some(csi_cursor(b'D', shift, alt, ctrl)),
        "home" => return Some(csi_cursor(b'H', shift, alt, ctrl)),
        "end" => return Some(csi_cursor(b'F', shift, alt, ctrl)),
        "insert" => return Some(b"\x1b[2~".to_vec()),
        "delete" => return Some(b"\x1b[3~".to_vec()),
        "pageup" => return Some(b"\x1b[5~".to_vec()),
        "pagedown" => return Some(b"\x1b[6~".to_vec()),
        "f1" => return Some(b"\x1bOP".to_vec()),
        "f2" => return Some(b"\x1bOQ".to_vec()),
        "f3" => return Some(b"\x1bOR".to_vec()),
        "f4" => return Some(b"\x1bOS".to_vec()),
        "f5" => return Some(b"\x1b[15~".to_vec()),
        "f6" => return Some(b"\x1b[17~".to_vec()),
        "f7" => return Some(b"\x1b[18~".to_vec()),
        "f8" => return Some(b"\x1b[19~".to_vec()),
        "f9" => return Some(b"\x1b[20~".to_vec()),
        "f10" => return Some(b"\x1b[21~".to_vec()),
        "f11" => return Some(b"\x1b[23~".to_vec()),
        "f12" => return Some(b"\x1b[24~".to_vec()),
        _ => {}
    }

    if let Some(text) = &ks.key_char
        && !text.is_empty()
        && !text.chars().any(char::is_control)
        && !platform
    {
        if !ctrl && alt && text.len() == 1 && text.is_ascii() {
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

fn csi_cursor(final_byte: u8, shift: bool, alt: bool, ctrl: bool) -> Vec<u8> {
    let modifier = 1 + u8::from(shift) + (u8::from(alt) << 1) + (u8::from(ctrl) << 2);
    if modifier == 1 {
        vec![0x1b, b'[', final_byte]
    } else {
        vec![0x1b, b'[', b'1', b';', b'0' + modifier, final_byte]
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
    fn ctrl_and_altgr_sequences() {
        let ctrl = Modifiers {
            control: true,
            ..Default::default()
        };
        assert_eq!(key_event_to_bytes(&mk("c", Some("c"), ctrl)), Some(vec![3]));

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
    }
}
