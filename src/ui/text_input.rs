//! Reusable UTF-8-safe inline text input model with cursor navigation, word jumps,
//! selection (`Shift+Arrows`, `Shift+Home/End`, `Ctrl+A`), and clipboard editing.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ops::Range;
use std::sync::{Arc, Weak};

use gpui::{
    ClipboardItem, Context, Div, ElementId, HighlightStyle, InteractiveElement, KeyDownEvent,
    ParentElement, ScrollHandle, SharedString, Stateful, StatefulInteractiveElement, Styled,
    StyledText, div, px,
};

use crate::keys::{KeyComposition, TextKey};
use crate::theme::Theme;
use crate::ui::ds;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextInputOutcome {
    Ignored,
    /// Cursor, selection, or clipboard was updated without changing `text`.
    Updated,
    /// `text` was modified.
    TextChanged,
}

impl TextInputOutcome {
    pub fn is_handled(self) -> bool {
        self != Self::Ignored
    }
}

#[derive(Debug, Clone)]
pub struct TextInput {
    pub text: String,
    /// Cursor position in Unicode scalar values (`0..=char_len`).
    pub cursor: usize,
    /// Selection anchor in Unicode scalar values when a selection is active.
    pub anchor: Option<usize>,
    /// Stable identity token (`Send + Sync`) indexing a main-thread `ScrollHandle`.
    scroll_key: Arc<()>,
    composition: KeyComposition,
}

impl Default for TextInput {
    fn default() -> Self {
        Self {
            text: String::new(),
            cursor: 0,
            anchor: None,
            scroll_key: Arc::new(()),
            composition: KeyComposition::default(),
        }
    }
}

impl PartialEq for TextInput {
    fn eq(&self, other: &Self) -> bool {
        self.text == other.text && self.cursor == other.cursor && self.anchor == other.anchor
    }
}

impl Eq for TextInput {}

fn scroll_handle_for(token: &Arc<()>) -> ScrollHandle {
    thread_local! {
        static HANDLES: RefCell<HashMap<usize, (Weak<()>, ScrollHandle)>> = RefCell::new(HashMap::new());
    }
    let key = Arc::as_ptr(token) as usize;
    HANDLES.with(|map| {
        let mut map = map.borrow_mut();
        if let Some((weak, handle)) = map.get(&key)
            && weak.strong_count() > 0
        {
            return handle.clone();
        }
        map.retain(|_, (weak, _)| weak.strong_count() > 0);
        let handle = ScrollHandle::default();
        map.insert(key, (Arc::downgrade(token), handle.clone()));
        handle
    })
}

impl TextInput {
    /// Creates an input initialized with `initial` text and the cursor at the end.
    pub fn new(initial: impl Into<String>, select_all: bool) -> Self {
        let text = initial.into();
        let len = text.chars().count();
        Self {
            text,
            cursor: len,
            anchor: if select_all && len > 0 { Some(0) } else { None },
            scroll_key: Arc::new(()),
            composition: KeyComposition::default(),
        }
    }

    pub fn char_len(&self) -> usize {
        self.text.chars().count()
    }

    /// Returns the active selection range in character indices, if non-empty.
    pub fn selection_chars(&self) -> Option<Range<usize>> {
        let anchor = self.anchor?;
        if anchor == self.cursor {
            None
        } else if anchor < self.cursor {
            Some(anchor..self.cursor)
        } else {
            Some(self.cursor..anchor)
        }
    }

    pub fn selected_str(&self) -> Option<&str> {
        let range = self.selection_chars()?;
        let start = self.char_to_byte(range.start);
        let end = self.char_to_byte(range.end);
        Some(&self.text[start..end])
    }

    fn char_to_byte(&self, char_idx: usize) -> usize {
        self.text
            .char_indices()
            .nth(char_idx)
            .map_or(self.text.len(), |(b, _)| b)
    }

    fn delete_selection(&mut self) -> bool {
        let Some(range) = self.selection_chars() else {
            self.anchor = None;
            return false;
        };
        let start = self.char_to_byte(range.start);
        let end = self.char_to_byte(range.end);
        self.text.replace_range(start..end, "");
        self.cursor = range.start;
        self.anchor = None;
        true
    }

    pub fn insert_str(&mut self, s: &str) {
        self.delete_selection();
        let byte_idx = self.char_to_byte(self.cursor);
        self.text.insert_str(byte_idx, s);
        self.cursor += s.chars().count();
    }

    fn move_cursor(&mut self, target: usize, extend_selection: bool) {
        let clamped = target.min(self.char_len());
        if extend_selection {
            if self.anchor.is_none() {
                self.anchor = Some(self.cursor);
            }
            self.cursor = clamped;
            if self.anchor == Some(self.cursor) {
                self.anchor = None;
            }
        } else {
            self.cursor = clamped;
            self.anchor = None;
        }
    }

    fn prev_word_boundary(&self, from: usize) -> usize {
        if from == 0 {
            return 0;
        }
        let chars: Vec<char> = self.text.chars().collect();
        let mut i = from.min(chars.len());
        while i > 0 && is_sep(chars[i - 1]) {
            i -= 1;
        }
        while i > 0 && !is_sep(chars[i - 1]) {
            i -= 1;
        }
        i
    }

    fn next_word_boundary(&self, from: usize) -> usize {
        let chars: Vec<char> = self.text.chars().collect();
        let len = chars.len();
        let mut i = from.min(len);
        while i < len && is_sep(chars[i]) {
            i += 1;
        }
        while i < len && !is_sep(chars[i]) {
            i += 1;
        }
        i
    }

    pub fn clear(&mut self) -> bool {
        if self.text.is_empty() && self.cursor == 0 && self.anchor.is_none() {
            return false;
        }
        let changed = !self.text.is_empty();
        self.text.clear();
        self.cursor = 0;
        self.anchor = None;
        changed
    }

    pub fn delete_prev_word(&mut self) -> bool {
        if self.delete_selection() {
            return true;
        }
        if self.cursor == 0 {
            return false;
        }
        let target = self.prev_word_boundary(self.cursor);
        let start = self.char_to_byte(target);
        let end = self.char_to_byte(self.cursor);
        self.text.replace_range(start..end, "");
        self.cursor = target;
        true
    }

    fn apply_text_key(&mut self, key: TextKey<'_>) -> TextInputOutcome {
        match key {
            TextKey::Insert(text) => {
                self.insert_str(text);
                TextInputOutcome::TextChanged
            }
            TextKey::Consumed => TextInputOutcome::Updated,
            TextKey::Other => TextInputOutcome::Ignored,
        }
    }

    /// Handles navigation, selection, deletion, clipboard, and character input.
    pub fn handle_key<T>(&mut self, event: &KeyDownEvent, cx: &mut Context<T>) -> TextInputOutcome {
        let text_key = self.composition.text_key(event);
        let ks = &event.keystroke;
        let ctrl = ks.modifiers.control;
        let shift = ks.modifiers.shift;
        let alt = ks.modifiers.alt;
        let platform = ks.modifiers.platform;

        let primary = crate::app::is_primary_cmd_modifier(&ks.modifiers);
        if primary {
            match ks.key.as_str() {
                "a" if !shift => {
                    let len = self.char_len();
                    self.anchor = if len > 0 { Some(0) } else { None };
                    self.cursor = len;
                    return TextInputOutcome::Updated;
                }
                "c" => {
                    if let Some(sel) = self.selected_str() {
                        cx.write_to_clipboard(ClipboardItem::new_string(sel.to_owned()));
                    }
                    return TextInputOutcome::Updated;
                }
                "x" if !shift => {
                    if let Some(sel) = self.selected_str() {
                        cx.write_to_clipboard(ClipboardItem::new_string(sel.to_owned()));
                        self.delete_selection();
                        return TextInputOutcome::TextChanged;
                    }
                    return TextInputOutcome::Updated;
                }
                "v" => {
                    if let Some(item) = cx.read_from_clipboard()
                        && let Some(clip) = item.text()
                    {
                        let single_line = sanitize_single_line(&clip);
                        if !single_line.is_empty() {
                            self.insert_str(&single_line);
                            return TextInputOutcome::TextChanged;
                        }
                    }
                    return TextInputOutcome::Updated;
                }
                _ => {}
            }
        }

        if ctrl && !alt && !platform {
            match ks.key.as_str() {
                "u" if !shift => {
                    return if self.clear() {
                        TextInputOutcome::TextChanged
                    } else {
                        TextInputOutcome::Updated
                    };
                }
                "w" if !shift => {
                    return if self.delete_prev_word() {
                        TextInputOutcome::TextChanged
                    } else {
                        TextInputOutcome::Updated
                    };
                }
                _ => {}
            }
        }

        let word_mod = if cfg!(target_os = "macos") {
            alt && !ctrl && !platform
        } else {
            ctrl && !alt && !platform
        };
        let line_mod = cfg!(target_os = "macos") && platform && !ctrl && !alt;
        let plain_nav = !ctrl && !alt && !platform;

        if plain_nav || word_mod || line_mod {
            match ks.key.as_str() {
                "left" => {
                    if !shift
                        && plain_nav
                        && let Some(range) = self.selection_chars()
                    {
                        self.move_cursor(range.start, false);
                    } else {
                        let next = if line_mod {
                            0
                        } else if word_mod {
                            self.prev_word_boundary(self.cursor)
                        } else {
                            self.cursor.saturating_sub(1)
                        };
                        self.move_cursor(next, shift);
                    }
                    return TextInputOutcome::Updated;
                }
                "right" => {
                    if !shift
                        && plain_nav
                        && let Some(range) = self.selection_chars()
                    {
                        self.move_cursor(range.end, false);
                    } else {
                        let next = if line_mod {
                            self.char_len()
                        } else if word_mod {
                            self.next_word_boundary(self.cursor)
                        } else {
                            (self.cursor + 1).min(self.char_len())
                        };
                        self.move_cursor(next, shift);
                    }
                    return TextInputOutcome::Updated;
                }
                "home" if plain_nav => {
                    self.move_cursor(0, shift);
                    return TextInputOutcome::Updated;
                }
                "end" if plain_nav => {
                    let len = self.char_len();
                    self.move_cursor(len, shift);
                    return TextInputOutcome::Updated;
                }
                "backspace" => {
                    let changed = if line_mod {
                        if self.delete_selection() {
                            true
                        } else if self.cursor > 0 {
                            let end = self.char_to_byte(self.cursor);
                            self.text.replace_range(0..end, "");
                            self.cursor = 0;
                            true
                        } else {
                            false
                        }
                    } else if word_mod {
                        self.delete_prev_word()
                    } else if self.delete_selection() {
                        true
                    } else if self.cursor > 0 {
                        let target = self.cursor - 1;
                        let start = self.char_to_byte(target);
                        let end = self.char_to_byte(self.cursor);
                        self.text.replace_range(start..end, "");
                        self.cursor = target;
                        true
                    } else {
                        false
                    };
                    return if changed {
                        TextInputOutcome::TextChanged
                    } else {
                        TextInputOutcome::Updated
                    };
                }
                "delete" => {
                    let len = self.char_len();
                    let changed = if self.delete_selection() {
                        true
                    } else if self.cursor < len {
                        let target = if line_mod {
                            len
                        } else if word_mod {
                            self.next_word_boundary(self.cursor)
                        } else {
                            self.cursor + 1
                        };
                        let start = self.char_to_byte(self.cursor);
                        let end = self.char_to_byte(target);
                        self.text.replace_range(start..end, "");
                        true
                    } else {
                        false
                    };
                    return if changed {
                        TextInputOutcome::TextChanged
                    } else {
                        TextInputOutcome::Updated
                    };
                }
                _ => {}
            }
        }

        self.apply_text_key(text_key)
    }

    /// Renders the input centered with a zero-width 1.5px caret and selection highlight
    /// (used for inline tab and tab-group renaming).
    pub fn render(&self, t: Theme) -> Div {
        self.render_styled(None, true, t)
    }

    /// Renders the input with optional placeholder text and alignment (`centered: false` for
    /// left-aligned search / palette / history inputs).
    pub fn render_styled(&self, placeholder: Option<&str>, centered: bool, t: Theme) -> Div {
        self.render_styled_with_caret(placeholder, centered, true, t)
    }

    /// Renders a left-aligned single-line input inside an `overflow_x_scroll` container
    /// that automatically scrolls to keep the caret visible as text grows.
    pub fn render_scrollable(
        &self,
        id: impl Into<ElementId>,
        placeholder: Option<&str>,
        show_caret: bool,
        t: Theme,
    ) -> Stateful<Div> {
        let scroll = scroll_handle_for(&self.scroll_key);
        if show_caret {
            // `render_styled_with_caret` places the caret immediately after `before`.
            scroll.scroll_to_item(usize::from(self.cursor > 0 && !self.text.is_empty()));
        }
        self.render_styled_with_caret(placeholder, false, show_caret, t)
            .id(id)
            .w_full()
            .min_w_0()
            .overflow_x_scroll()
            .track_scroll(&scroll)
    }

    pub fn render_styled_with_caret(
        &self,
        placeholder: Option<&str>,
        centered: bool,
        show_caret: bool,
        t: Theme,
    ) -> Div {
        let cursor_byte = self.char_to_byte(self.cursor);
        let before = &self.text[..cursor_byte];
        let after = &self.text[cursor_byte..];

        let sel_style = HighlightStyle {
            background_color: Some(t.selection_bg_hsla()),
            ..Default::default()
        };

        let (before_sel, after_sel) = if let Some(sel) = self.selection_chars() {
            let s = self.char_to_byte(sel.start);
            let e = self.char_to_byte(sel.end);
            let b_range = if s < cursor_byte {
                Some(s..e.min(cursor_byte))
            } else {
                None
            };
            let a_range = if e > cursor_byte {
                Some(s.saturating_sub(cursor_byte)..(e - cursor_byte))
            } else {
                None
            };
            (b_range, a_range)
        } else {
            (None, None)
        };

        let make_part = |slice: &str, sel: Option<Range<usize>>| {
            let text = SharedString::from(slice.to_owned());
            if let Some(range) = sel {
                StyledText::new(text).with_highlights(vec![(range, sel_style)])
            } else {
                StyledText::new(text)
            }
        };

        let caret = div()
            .relative()
            .w(px(0.0))
            .h(px(14.0))
            .flex_shrink_0()
            .child(
                div()
                    .absolute()
                    .top_0()
                    .bottom_0()
                    .left(px(-0.75))
                    .w(px(1.5))
                    .rounded(ds::radius::stroke())
                    .bg(t.accent_hsla()),
            );

        let mut row = div().flex().items_center().whitespace_nowrap();
        row = if centered {
            row.justify_center()
        } else {
            row.justify_start()
        };

        if self.text.is_empty()
            && let Some(ph) = placeholder
        {
            if show_caret {
                row = row.child(caret);
            }
            return row.child(
                div()
                    .text_color(t.muted_hsla())
                    .child(SharedString::from(ph.to_owned())),
            );
        }

        if !before.is_empty() {
            row = row.child(make_part(before, before_sel));
        }
        if show_caret {
            row = row.child(caret);
        }
        if !after.is_empty() {
            row = row.child(make_part(after, after_sel));
        }
        row
    }
}

/// Flattens multi-line clipboard text into a single line safe for inline inputs.
pub fn sanitize_single_line(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push(' ');
            }
            '\n' | '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

#[inline]
fn is_sep(c: char) -> bool {
    c.is_whitespace() || matches!(c, '/' | '-' | '_' | '.' | ':')
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
