use super::*;

#[test]
fn mac_tilde_confirmation_is_scoped_to_the_next_key_and_terminal() {
    use gpui::{Keystroke, Modifiers};
    let plain = Modifiers::default();
    let event = |key: &str, text: Option<&str>, modifiers| KeyDownEvent {
        keystroke: Keystroke {
            key: key.into(),
            key_char: text.map(str::to_owned),
            modifiers,
        },
        is_held: false,
        prefer_character_input: false,
    };
    let cmd = event(
        "ñ",
        None,
        Modifiers {
            platform: true,
            ..plain
        },
    );
    let option = event("ñ", Some("~"), Modifiers { alt: true, ..plain });
    let space = event("space", Some(" "), plain);
    let slash = event("/", Some("/"), plain);
    let target = (PaneId(1), BroadcastMode::Off, false);
    let mut keys = TerminalKeys {
        composition: crate::keys::KeyComposition::for_platform(true),
        ..Default::default()
    };
    let send = |keys: &mut TerminalKeys, e: &KeyDownEvent, bytes: &[u8], dest| {
        keys.begin_key(e);
        keys.press_event(e, dest, bytes)
    };
    for chord in [&cmd, &option] {
        assert!(send(&mut keys, chord, b"~", target));
        assert!(keys.remove("ñ"));
        assert!(!send(&mut keys, &space, b" ", target));
        assert!(!keys.remove("space"));
        assert!(send(&mut keys, &slash, b"/", target));
        assert!(send(&mut keys, &space, b" ", target));
        assert!(send(&mut keys, chord, b"~", target));
        assert!(send(&mut keys, &slash, b"/", target));
        assert!(send(&mut keys, &space, b" ", target));
    }
    assert!(send(&mut keys, &event("~", Some("~"), plain), b"~", target));
    assert!(send(&mut keys, &space, b" ", target));
    assert!(send(&mut keys, &cmd, b"~", target));
    assert!(send(
        &mut keys,
        &space,
        b" ",
        (PaneId(2), BroadcastMode::Off, false)
    ));
    keys.composition = crate::keys::KeyComposition::for_platform(false);
    assert!(send(&mut keys, &option, b"~", target));
    assert!(send(&mut keys, &space, b" ", target));
}

#[test]
fn held_keys_cannot_cross_terminal_or_broadcast_boundaries() {
    let mut keys = TerminalKeys::default();
    let initial = (PaneId(1), BroadcastMode::Off, false);
    for other in [
        (PaneId(2), BroadcastMode::Off, false),
        (PaneId(1), BroadcastMode::All, false),
        (PaneId(1), BroadcastMode::Off, true),
    ] {
        assert!(keys.press("a", false, initial));
        assert!(keys.press("a", true, initial));
        assert!(!keys.press("a", true, other));
        assert!(!keys.remove("a"));
    }
}

#[test]
fn release_requires_a_matching_press_since_activation() {
    let mut keys = TerminalKeys::default();
    let target = (PaneId(1), BroadcastMode::Off, false);
    assert!(keys.press("enter", false, target));
    assert!(keys.press("b", false, target));
    assert!(keys.remove("enter"));
    assert!(!keys.remove("enter"));
    keys.clear();
    assert!(!keys.remove("b"));
    assert!(!keys.press("b", true, target));
}

#[test]
fn ime_utf8_commit_clears_marked_text_and_handles_delete_text() {
    let mut marked = Some("nihao".to_string());
    // Direct CommitString without range replaces preedit and commits UTF-8 text.
    let committed = apply_ime_replace_text(&mut marked, None, "你好世界");
    assert_eq!(committed.as_deref(), Some("你好世界"));
    assert_eq!(marked, None);

    // Wayland ImeInput::DeleteText sends replace_text_in_range(Some(marked_range), "").
    let mut marked = Some("nihao".to_string());
    let range = ime_marked_range_utf16(marked.as_deref()).unwrap();
    assert_eq!(range, 0..5);
    let committed = apply_ime_replace_text(&mut marked, Some(range), "");
    assert_eq!(committed, None);
    assert_eq!(marked, None);
}

#[test]
fn ime_marked_text_lifecycle_and_utf16_ranges() {
    let mut marked = None;
    // Surrogate-pair emoji (2 UTF-16 code units, 4 UTF-8 bytes) + CJK char (1 UTF-16 unit, 3 bytes).
    apply_ime_marked_text(&mut marked, None, "😀中");
    assert_eq!(marked.as_deref(), Some("😀中"));
    assert_eq!(ime_marked_range_utf16(marked.as_deref()), Some(0..3));

    let mut adjusted = None;
    assert_eq!(
        ime_text_for_range(marked.as_deref(), 0..2, &mut adjusted).as_deref(),
        Some("😀")
    );
    assert_eq!(adjusted, Some(0..2));
    assert_eq!(
        ime_text_for_range(marked.as_deref(), 2..3, &mut adjusted).as_deref(),
        Some("中")
    );
    assert_eq!(adjusted, Some(2..3));

    // Partial update via range replaces only the addressed UTF-16 slice.
    apply_ime_marked_text(&mut marked, Some(2..3), "文");
    assert_eq!(marked.as_deref(), Some("😀文"));

    // Empty replacement clears preedit cleanly.
    apply_ime_marked_text(&mut marked, None, "");
    assert_eq!(marked, None);
    assert_eq!(ime_marked_range_utf16(marked.as_deref()), None);
}

#[test]
fn ime_cursor_cell_bounds_uses_cursor_and_cell_metrics() {
    let rect = Bounds::new(
        Point::new(px(100.0), px(50.0)),
        Size::new(px(800.0), px(480.0)),
    );
    let painted = PanePaintedLayout {
        origin_x: 112.0,
        origin_y: 58.0,
        cell_w: Some(9.5),
        line_h: 19.0,
        row_count: 24,
    };
    let bounds = ime_cursor_cell_bounds(Some(rect), Some(&painted), 4, 2, 8.0, 16.0);
    assert_eq!(bounds.origin.x, px(112.0 + 4.0 * 9.5));
    assert_eq!(bounds.origin.y, px(58.0 + 2.0 * 19.0));
    assert_eq!(bounds.size.width, px(9.5));
    assert_eq!(bounds.size.height, px(19.0));

    // Without painted layout, falls back cleanly to pane_rect + fallback metrics.
    let fallback = ime_cursor_cell_bounds(Some(rect), None, 4, 2, 8.0, 16.0);
    assert_eq!(fallback.origin.x, px(100.0 + 4.0 * 8.0));
    assert_eq!(fallback.origin.y, px(50.0 + 2.0 * 16.0));
    assert_eq!(fallback.size.width, px(8.0));
    assert_eq!(fallback.size.height, px(16.0));
}

#[test]
fn r6_protection_confirm_keys_enforce_cooldown_held_and_deny_lockout() {
    // Default Cancel focus: Enter does nothing even after 500ms.
    assert_eq!(
        evaluate_protection_confirm_key_with_auth(
            "enter",
            false,
            false,
            Duration::from_millis(500),
            true,
        ),
        ProtectionConfirmKeyAction::Ignore
    );
    // 300ms arming cooldown blocks early Enter even when Confirm is focused.
    assert_eq!(
        evaluate_protection_confirm_key_with_auth(
            "enter",
            false,
            true,
            Duration::from_millis(299),
            true,
        ),
        ProtectionConfirmKeyAction::Ignore
    );
    // Held Enter is always rejected.
    assert_eq!(
        evaluate_protection_confirm_key_with_auth(
            "enter",
            true,
            true,
            Duration::from_millis(500),
            true,
        ),
        ProtectionConfirmKeyAction::Ignore
    );
    // Once >=300ms and Confirm focused and can_authorize=true, Confirm succeeds.
    assert_eq!(
        evaluate_protection_confirm_key_with_auth(
            "enter",
            false,
            true,
            Duration::from_millis(300),
            true,
        ),
        ProtectionConfirmKeyAction::Confirm
    );
    // ExecutionDecision::Deny (can_authorize=false): impossible to focus or confirm.
    assert_eq!(
        evaluate_protection_confirm_key_with_auth(
            "right",
            false,
            false,
            Duration::from_millis(500),
            false,
        ),
        ProtectionConfirmKeyAction::FocusCancel
    );
    assert_eq!(
        evaluate_protection_confirm_key_with_auth(
            "tab",
            false,
            false,
            Duration::from_millis(500),
            false,
        ),
        ProtectionConfirmKeyAction::FocusCancel
    );
    assert_eq!(
        evaluate_protection_confirm_key_with_auth(
            "enter",
            false,
            true,
            Duration::from_millis(500),
            false,
        ),
        ProtectionConfirmKeyAction::Ignore
    );
    // Escape always cancels.
    assert_eq!(
        evaluate_protection_confirm_key_with_auth(
            "escape",
            false,
            true,
            Duration::from_millis(10),
            false,
        ),
        ProtectionConfirmKeyAction::Cancel
    );
}

#[test]
fn pending_close_keys_default_cancel_and_enforce_300ms_cooldown() {
    // Default Cancel focus rejects bare Enter even after 500ms.
    assert_eq!(
        evaluate_close_confirm_key("enter", false, false, Duration::from_millis(500)),
        ProtectionConfirmKeyAction::Ignore
    );
    // Tab / Right focus Confirm, Left focuses Cancel.
    assert_eq!(
        evaluate_close_confirm_key("tab", false, false, Duration::from_millis(50)),
        ProtectionConfirmKeyAction::FocusConfirm
    );
    assert_eq!(
        evaluate_close_confirm_key("right", false, false, Duration::from_millis(50)),
        ProtectionConfirmKeyAction::FocusConfirm
    );
    assert_eq!(
        evaluate_close_confirm_key("left", false, true, Duration::from_millis(50)),
        ProtectionConfirmKeyAction::FocusCancel
    );
    // <300ms arming cooldown blocks Enter even when Confirm is focused.
    assert_eq!(
        evaluate_close_confirm_key("enter", false, true, Duration::from_millis(299)),
        ProtectionConfirmKeyAction::Ignore
    );
    // Held Enter is rejected.
    assert_eq!(
        evaluate_close_confirm_key("enter", true, true, Duration::from_millis(500)),
        ProtectionConfirmKeyAction::Ignore
    );
    // >=300ms + Confirm focused + non-held Enter confirms.
    assert_eq!(
        evaluate_close_confirm_key("enter", false, true, Duration::from_millis(300)),
        ProtectionConfirmKeyAction::Confirm
    );
    // Escape always cancels.
    assert_eq!(
        evaluate_close_confirm_key("escape", false, true, Duration::from_millis(0)),
        ProtectionConfirmKeyAction::Cancel
    );
}
