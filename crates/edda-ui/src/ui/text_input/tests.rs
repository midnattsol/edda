use super::*;

#[test]
fn pointer_selection_uses_glyph_positions_and_unicode_characters() {
    let mut input = TextInput::new("iñ界", true);
    let hit = |x| {
        nearest_char(
            "iñ界",
            px(x),
            px(27.),
            [(0, px(0.)), (1, px(3.)), (3, px(13.))].into_iter(),
        )
    };
    assert_eq!(hit(0.), 0);
    assert_eq!(hit(23.), 3);
    input.move_cursor(hit(15.), false);
    assert_eq!(input.cursor, 2);
    assert_eq!(input.selected_str(), None);
    input.move_cursor(hit(4.), true);
    assert_eq!(input.selected_str(), Some("ñ"));
    input.insert_str("x");
    assert_eq!(input.text, "ix界");
}

#[test]
fn masked_field_keeps_pointer_state_and_character_offsets() {
    let mut input = TextInput::new("ñ界!", false);
    input.move_cursor(1, true);
    let masked = input.masked();
    assert_eq!(masked.text, "•••");
    assert_eq!(masked.selected_str(), Some("••"));
    assert!(Arc::ptr_eq(&input.scroll_key, &masked.scroll_key));
    assert_eq!(input.selected_str(), Some("界!"));
}

#[test]
fn mac_profile_tilde_replaces_selection_without_leaving_confirmation_space() {
    use gpui::{Keystroke, Modifiers};
    let event = |key: &str, ch: Option<&str>, modifiers| KeyDownEvent {
        keystroke: Keystroke {
            key: key.into(),
            key_char: ch.map(str::to_owned),
            modifiers,
        },
        is_held: false,
        prefer_character_input: false,
    };
    let plain = Modifiers::default();
    let option = Modifiers { alt: true, ..plain };
    let cmd = Modifiers {
        platform: true,
        ..plain
    };
    let space = event("space", Some(" "), plain);
    let mut field = TextInput::new("replace", true);
    field.composition = KeyComposition::for_platform(true);
    let mut other = TextInput {
        composition: KeyComposition::for_platform(true),
        ..Default::default()
    };
    let send = |input: &mut TextInput, event: &KeyDownEvent| {
        let key = input.composition.text_key(event);
        input.apply_text_key(key)
    };
    assert_eq!(
        send(&mut field, &event("ñ", None, cmd)),
        TextInputOutcome::TextChanged
    );
    assert_eq!(send(&mut other, &space), TextInputOutcome::TextChanged);
    assert_eq!(other.text, " ");
    assert_eq!(send(&mut field, &space), TextInputOutcome::Updated);
    assert_eq!(field.text, "~");
    send(&mut field, &event("4", Some("¢"), option));
    assert_eq!(field.text, "~¢");
}

#[test]
fn cursor_home_end_word_and_selection_edits_utf8() {
    let mut input = TextInput::new("café rojo", false);
    assert_eq!(input.cursor, 9);

    input.move_cursor(0, false);
    input.move_cursor(4, true);
    assert_eq!(input.selected_str(), Some("café"));

    input.insert_str("té");
    assert_eq!(input.text, "té rojo");
    assert_eq!(input.cursor, 2);

    let end = input.char_len();
    input.move_cursor(end, true);
    assert_eq!(input.selected_str(), Some(" rojo"));
    assert!(input.delete_selection());
    assert_eq!(input.text, "té");
}

#[test]
fn select_all_replaces_on_first_insert() {
    let mut input = TextInput::new("midnattsol", true);
    assert_eq!(input.selected_str(), Some("midnattsol"));
    input.insert_str("dev");
    assert_eq!(input.text, "dev");
    assert_eq!(input.cursor, 3);
    assert!(input.selection_chars().is_none());
}

#[test]
fn delete_prev_word_and_clear_utf8() {
    let mut input = TextInput::new("cargo test --offline", false);
    assert!(input.delete_prev_word());
    assert_eq!(input.text, "cargo test --");
    assert!(input.delete_prev_word());
    assert_eq!(input.text, "cargo ");
    assert!(input.clear());
    assert_eq!(input.text, "");
    assert!(!input.clear());
}

#[test]
fn sanitize_single_line_collapses_crlf_and_strips_control() {
    assert_eq!(
        sanitize_single_line("line1\r\nline2\t\x1b[31mred\n"),
        "line1 line2 [31mred "
    );
}
