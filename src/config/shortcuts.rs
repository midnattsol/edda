//! Keybinding matcher for GPUI `KeyDownEvent` against config shortcut strings.

use gpui::KeyDownEvent;

/// Checks whether a GPUI [`KeyDownEvent`] matches a shortcut string like `"ctrl+shift+o"` or `"alt+left"`.
pub fn matches_shortcut(event: &KeyDownEvent, spec: &str) -> bool {
    // Windows marks AltGr input explicitly. AppKit supplies the Option character
    // separately from the unmodified key, without setting prefer_character_input.
    let key = &event.keystroke;
    if key.modifiers.alt
        && !key.modifiers.platform
        && (event.prefer_character_input
            || (key.key.chars().count() == 1
                && key.key_char.as_deref().is_some_and(|text| {
                    !text.is_empty()
                        && !text.chars().any(char::is_control)
                        && !text.eq_ignore_ascii_case(&key.key)
                })))
    {
        return false;
    }
    let spec = spec.trim();
    if spec.is_empty() {
        return false;
    }

    let mut want_ctrl = false;
    let mut want_shift = false;
    let mut want_alt = false;
    let mut want_super = false;
    let mut want_key: Option<&str> = None;

    for raw_part in spec.split('+') {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }
        if part.eq_ignore_ascii_case("ctrl") || part.eq_ignore_ascii_case("control") {
            want_ctrl = true;
        } else if part.eq_ignore_ascii_case("shift") {
            want_shift = true;
        } else if part.eq_ignore_ascii_case("alt")
            || part.eq_ignore_ascii_case("opt")
            || part.eq_ignore_ascii_case("option")
        {
            want_alt = true;
        } else if part.eq_ignore_ascii_case("super")
            || part.eq_ignore_ascii_case("cmd")
            || part.eq_ignore_ascii_case("meta")
            || part.eq_ignore_ascii_case("win")
        {
            want_super = true;
        } else {
            want_key = Some(part);
        }
    }

    if want_key.is_none() && spec.ends_with('+') {
        want_key = Some("+");
    }

    let Some(expected_key) = want_key else {
        return false;
    };

    let ks = &event.keystroke;
    if ks.modifiers.control != want_ctrl
        || ks.modifiers.shift != want_shift
        || ks.modifiers.alt != want_alt
        || ks.modifiers.platform != want_super
    {
        return false;
    }

    if ks.key.eq_ignore_ascii_case(expected_key) {
        return true;
    }
    // Handle shifted punctuation aliases like "," vs "<" and "+" vs "plus".
    (expected_key == "," && (ks.key.eq_ignore_ascii_case("comma") || ks.key == "<"))
        || (expected_key == "+" && ks.key.eq_ignore_ascii_case("plus"))
        || (expected_key.eq_ignore_ascii_case("plus") && ks.key == "+")
}

#[cfg(test)]
mod tests {
    use gpui::{Keystroke, Modifiers};

    use super::*;
    use crate::config::EddaConfig;

    fn mk(key: &str, modifiers: Modifiers) -> KeyDownEvent {
        KeyDownEvent {
            keystroke: Keystroke {
                modifiers,
                key: key.to_owned(),
                key_char: None,
            },
            is_held: false,
            prefer_character_input: false,
        }
    }

    #[test]
    fn composed_text_takes_priority_over_alt_shortcuts() {
        for (control, spec) in [(true, "ctrl+alt+2"), (false, "option+2")] {
            let mut event = mk(
                "2",
                Modifiers {
                    control,
                    alt: true,
                    ..Default::default()
                },
            );
            assert!(matches_shortcut(&event, spec));
            event.prefer_character_input = true;
            assert!(!matches_shortcut(&event, spec));
            event.prefer_character_input = false;
            event.keystroke.key_char = Some("@".into());
            assert!(!matches_shortcut(&event, spec));
        }
    }

    #[test]
    fn matches_configured_and_aliased_shortcuts() {
        let cfg = EddaConfig::default();

        let alt_left = mk(
            "left",
            Modifiers {
                alt: true,
                ..Default::default()
            },
        );
        assert!(matches_shortcut(&alt_left, &cfg.keybindings.focus_left));
        assert!(!matches_shortcut(&alt_left, &cfg.keybindings.focus_right));

        let new_window_ev = mk(
            "n",
            if cfg!(target_os = "macos") {
                Modifiers {
                    platform: true,
                    ..Default::default()
                }
            } else {
                Modifiers {
                    control: true,
                    shift: true,
                    ..Default::default()
                }
            },
        );
        assert!(matches_shortcut(
            &new_window_ev,
            &cfg.keybindings.new_window
        ));

        let ctrl_shift_n = mk(
            "n",
            Modifiers {
                control: true,
                shift: true,
                ..Default::default()
            },
        );
        assert!(matches_shortcut(&ctrl_shift_n, " CTRL + SHIFT + N "));
        assert!(!matches_shortcut(&ctrl_shift_n, ""));

        let shifted_comma = mk(
            "<",
            Modifiers {
                control: true,
                shift: true,
                ..Default::default()
            },
        );
        assert!(matches_shortcut(&shifted_comma, "ctrl+shift+,"));

        let ctrl_plus = mk(
            "+",
            Modifiers {
                control: true,
                ..Default::default()
            },
        );
        assert!(matches_shortcut(&ctrl_plus, "ctrl++"));
        assert!(matches_shortcut(&ctrl_plus, "ctrl+plus"));
    }
}
