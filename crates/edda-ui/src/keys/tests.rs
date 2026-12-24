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
fn text_composition_preserves_shortcuts_and_altgr() {
    let mut input = KeyComposition::for_platform(false);
    let alt = Modifiers {
        alt: true,
        ..Default::default()
    };
    let altgr = Modifiers {
        control: true,
        ..alt
    };
    let ctrl = Modifiers {
        control: true,
        ..Default::default()
    };
    let cmd = Modifiers {
        platform: true,
        ..Default::default()
    };
    for (key, ch, mods) in [
        ("2", "@", altgr),
        ("1", "|", altgr),
        ("2", "@", alt),
        ("4", "¢", alt),
        ("ñ", "ñ", Modifiers::default()),
    ] {
        assert_eq!(
            input.text_key(&mk(key, Some(ch), mods)),
            TextKey::Insert(ch)
        );
    }
    for event in [
        mk("c", Some("c"), ctrl),
        mk("v", Some("v"), cmd),
        mk("ñ", None, cmd),
    ] {
        assert_eq!(input.text_key(&event), TextKey::Other);
    }
}

#[test]
fn mac_confirmation_only_follows_a_literal_tilde_once() {
    let plain = Modifiers::default();
    let option = Modifiers { alt: true, ..plain };
    let cmd = Modifiers {
        platform: true,
        ..plain
    };
    let space = mk("space", Some(" "), plain);
    let mut input = KeyComposition::for_platform(true);
    for event in [
        mk("ñ", None, cmd),
        mk("ñ", Some("~"), option),
        mk("4", Some("~\u{a0}"), option),
        mk("ñ", Some("~ "), option),
    ] {
        assert_eq!(input.text_key(&event), TextKey::Insert("~"));
        assert_eq!(input.text_key(&space), TextKey::Consumed);
        assert_eq!(input.text_key(&space), TextKey::Insert(" "));
        input.text_key(&event);
        input.tilde_at = Some(Instant::now() - Duration::from_secs(1));
        assert_eq!(input.text_key(&space), TextKey::Insert(" "));
        input.text_key(&event);
        input.text_key(&mk("left", None, plain));
        assert_eq!(input.text_key(&space), TextKey::Insert(" "));
    }
    assert!(input.accept_output(&mk("ñ", Some("~"), option), b"\x1b[241;3u"));
    assert!(input.accept_output(&space, b" "));
}

#[test]
fn composed_tilde_drops_only_the_synthetic_space() {
    let alt = Modifiers {
        alt: true,
        ..Default::default()
    };
    for text in ["~", "~ ", "~\u{a0}"] {
        let event = mk("ñ", Some(text), alt);
        assert_eq!(key_event_to_bytes(&event), Some(vec![b'~']));
        let flags = KittyKeyboardFlags(KittyKeyboardFlags::DISAMBIGUATE_ESC_CODES);
        assert_eq!(
            key_event_to_bytes_with_kitty(&event, flags),
            Some(vec![b'~'])
        );
    }
    let plain = Modifiers::default();
    assert_eq!(
        key_event_to_bytes(&mk("space", Some(" "), plain)),
        Some(vec![b' '])
    );
    assert_eq!(
        key_event_to_bytes(&mk("ñ", Some("ñ"), plain)),
        Some("ñ".as_bytes().to_vec())
    );
}

#[test]
fn command_tilde_matches_only_the_unshifted_shortcut() {
    let cmd = Modifiers {
        platform: true,
        ..Default::default()
    };
    let event = mk("ñ", None, cmd);
    assert!(command_tilde(&event.keystroke));
    assert_eq!(
        key_event_to_bytes(&event),
        cfg!(target_os = "macos").then_some(vec![b'~'])
    );
    assert!(!command_tilde(
        &mk("ñ", None, Modifiers { shift: true, ..cmd }).keystroke
    ));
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
    assert_eq!(
        key_event_to_bytes(&mk("2", Some("@"), alt)),
        Some(b"@".to_vec())
    );
    assert_eq!(
        key_event_to_bytes(&mk("1", Some("|"), alt)),
        Some(b"|".to_vec())
    );
    assert_eq!(
        key_event_to_bytes(&mk("b", Some("b"), alt)),
        Some(b"\x1bb".to_vec())
    );

    // DECCKM (Mode::APP_CURSOR) emits SS3 for unmodified cursor keys, CSI for modified
    assert_eq!(
        key_event_to_bytes_for_mode(
            &mk("up", None, Modifiers::default()),
            KittyKeyboardFlags::NONE,
            true
        ),
        Some(b"\x1bOA".to_vec())
    );
    assert_eq!(
        key_event_to_bytes_for_mode(&mk("up", None, shift_up), KittyKeyboardFlags::NONE, true),
        Some(b"\x1b[1;2A".to_vec())
    );

    // Modified F1..F12 in legacy mode preserve Shift/Ctrl modifiers
    assert_eq!(
        key_event_to_bytes(&mk("f1", None, shift_up)),
        Some(b"\x1b[1;2P".to_vec())
    );
    assert_eq!(
        key_event_to_bytes(&mk("f5", None, ctrl)),
        Some(b"\x1b[15;5~".to_vec())
    );
    assert_eq!(
        key_event_to_bytes(&mk("f12", None, shift_up)),
        Some(b"\x1b[24;2~".to_vec())
    );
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
    let events_disambig = KittyKeyboardFlags(
        KittyKeyboardFlags::DISAMBIGUATE_ESC_CODES | KittyKeyboardFlags::REPORT_EVENT_TYPES,
    );
    let events_all = KittyKeyboardFlags(
        KittyKeyboardFlags::REPORT_ALL_KEYS_AS_ESC | KittyKeyboardFlags::REPORT_EVENT_TYPES,
    );
    assert_eq!(key_up_event_to_bytes(&mk_up("right"), disambig), None);
    assert_eq!(
        key_up_event_to_bytes(&mk_up("right"), events_flag),
        Some(b"\x1b[1;1:3C".to_vec())
    );
    // Unmodified printable/space/enter/tab/backspace do NOT emit :3u unless REPORT_ALL_KEYS_AS_ESC is active.
    assert_eq!(key_up_event_to_bytes(&mk_up("z"), events_flag), None);
    assert_eq!(key_up_event_to_bytes(&mk_up("z"), events_disambig), None);
    assert_eq!(
        key_up_event_to_bytes(&mk_up("space"), events_disambig),
        None
    );
    assert_eq!(
        key_up_event_to_bytes(&mk_up("enter"), events_disambig),
        None
    );
    assert_eq!(key_up_event_to_bytes(&mk_up("tab"), events_disambig), None);
    assert_eq!(
        key_up_event_to_bytes(&mk_up("backspace"), events_disambig),
        None
    );
    assert_eq!(key_up_event_to_bytes(&mk_up("escape"), events_flag), None);
    assert_eq!(
        key_up_event_to_bytes(&mk_up("escape"), events_disambig),
        Some(b"\x1b[27;1:3u".to_vec())
    );
    assert_eq!(
        key_up_event_to_bytes(&mk_up("z"), events_all),
        Some(b"\x1b[122;1:3u".to_vec())
    );
    assert_eq!(
        key_up_event_to_bytes(&mk_up("space"), events_all),
        Some(b"\x1b[32;1:3u".to_vec())
    );
    assert_eq!(
        key_up_event_to_bytes(&mk_up("enter"), events_all),
        Some(b"\x1b[13;1:3u".to_vec())
    );
    assert_eq!(
        key_up_event_to_bytes(
            &KeyUpEvent {
                keystroke: Keystroke {
                    modifiers: ctrl,
                    key: "z".to_owned(),
                    key_char: Some("z".to_owned()),
                },
            },
            events_disambig,
        ),
        Some(b"\x1b[122;5:3u".to_vec())
    );
}

#[test]
fn kitty_alternate_keys_and_legacy_ctrl_alt_letter() {
    let shift = Modifiers {
        shift: true,
        ..Default::default()
    };
    let ctrl_shift = Modifiers {
        control: true,
        shift: true,
        ..Default::default()
    };
    let ctrl_alt = Modifiers {
        control: true,
        alt: true,
        ..Default::default()
    };

    // REPORT_ALTERNATE_KEYS emits :shifted_key and :base_layout_key.
    let alt_all = KittyKeyboardFlags(
        KittyKeyboardFlags::REPORT_ALL_KEYS_AS_ESC
            | KittyKeyboardFlags::REPORT_ALTERNATE_KEYS
            | KittyKeyboardFlags::REPORT_EVENT_TYPES,
    );
    assert_eq!(
        key_event_to_bytes_with_kitty(&mk("a", Some("A"), shift), alt_all),
        Some(b"\x1b[97:65;2u".to_vec())
    );
    assert_eq!(
        key_event_to_bytes_with_kitty(&mk("2", Some("@"), shift), alt_all),
        Some(b"\x1b[50:64;2u".to_vec())
    );
    assert_eq!(
        key_event_to_bytes_with_kitty(&mk("q", Some("й"), Modifiers::default()), alt_all),
        Some(b"\x1b[1081::113u".to_vec())
    );
    assert_eq!(
        key_event_to_bytes_with_kitty(&mk("q", Some("Й"), shift), alt_all),
        Some(b"\x1b[1081:1049:113;2u".to_vec())
    );
    assert_eq!(
        key_up_event_to_bytes(
            &KeyUpEvent {
                keystroke: Keystroke {
                    modifiers: ctrl_shift,
                    key: "a".to_owned(),
                    key_char: Some("A".to_owned()),
                },
            },
            alt_all,
        ),
        Some(b"\x1b[97:65;6:3u".to_vec())
    );

    // Legacy Ctrl+Alt+<letter> sends ESC + control byte when not AltGr-composed,
    // while AltGr-composed symbols (like Ctrl+Alt+2 -> '@') still pass through.
    assert_eq!(
        key_event_to_bytes(&mk("a", Some("a"), ctrl_alt)),
        Some(vec![0x1b, 0x01])
    );
    assert_eq!(
        key_event_to_bytes(&mk("c", None, ctrl_alt)),
        Some(vec![0x1b, 0x03])
    );
    assert_eq!(
        key_event_to_bytes(&mk("2", Some("@"), ctrl_alt)),
        Some(b"@".to_vec())
    );
}
