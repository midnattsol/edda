use super::*;

pub(super) fn encode_legacy_key(event: &KeyDownEvent, app_cursor: bool) -> Option<Vec<u8>> {
    let ks = &event.keystroke;
    let ctrl = ks.modifiers.control;
    let alt = ks.modifiers.alt;
    let shift = ks.modifiers.shift;
    let platform = ks.modifiers.platform;
    let altgr_composed = is_altgr_composed(ks, event.prefer_character_input);

    if ctrl && !platform && (!alt || !altgr_composed) {
        let ctrl_byte = if ks.key == "space" {
            Some(0x00)
        } else if ks.key.len() == 1 {
            let ch = ks.key.as_bytes()[0].to_ascii_lowercase();
            if ch.is_ascii_lowercase() {
                Some(ch - b'a' + 1)
            } else {
                match ch {
                    b'@' | b' ' => Some(0x00),
                    b'[' => Some(0x1b),
                    b'\\' => Some(0x1c),
                    b']' => Some(0x1d),
                    b'^' | b'6' => Some(0x1e),
                    b'_' | b'-' => Some(0x1f),
                    _ => None,
                }
            }
        } else {
            None
        };
        if let Some(byte) = ctrl_byte {
            return Some(if alt { vec![0x1b, byte] } else { vec![byte] });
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
        "tab" => {
            return Some(if shift {
                b"\x1b[Z".to_vec()
            } else {
                vec![b'\t']
            });
        }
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
        if !ctrl || altgr_composed {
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
