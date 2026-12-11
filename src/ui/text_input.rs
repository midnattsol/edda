//! Reusable UTF-8-safe inline text input model with cursor navigation, word jumps,
//! selection (`Shift+Arrows`, `Shift+Home/End`, `Ctrl+A`), and clipboard editing.

use std::ops::Range;

use gpui::{
    ClipboardItem, Context, Div, HighlightStyle, KeyDownEvent, ParentElement, SharedString, Styled,
    StyledText, div, px,
};

use crate::theme::Theme;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextInput {
    pub text: String,
    /// Cursor position in Unicode scalar values (`0..=char_len`).
    pub cursor: usize,
    /// Selection anchor in Unicode scalar values when a selection is active.
    pub anchor: Option<usize>,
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

    /// Handles navigation, selection, deletion, clipboard, and character input.
    /// Returns `true` if the event was handled.
    pub fn handle_key<T>(&mut self, event: &KeyDownEvent, cx: &mut Context<T>) -> bool {
        let ks = &event.keystroke;
        let ctrl = ks.modifiers.control;
        let shift = ks.modifiers.shift;
        let alt = ks.modifiers.alt;
        let platform = ks.modifiers.platform;

        if ctrl && !alt && !platform {
            match ks.key.as_str() {
                "a" => {
                    let len = self.char_len();
                    self.anchor = if len > 0 { Some(0) } else { None };
                    self.cursor = len;
                    return true;
                }
                "c" => {
                    if let Some(sel) = self.selected_str() {
                        cx.write_to_clipboard(ClipboardItem::new_string(sel.to_owned()));
                    }
                    return true;
                }
                "x" => {
                    if let Some(sel) = self.selected_str() {
                        cx.write_to_clipboard(ClipboardItem::new_string(sel.to_owned()));
                        self.delete_selection();
                    }
                    return true;
                }
                "v" => {
                    if let Some(item) = cx.read_from_clipboard()
                        && let Some(clip) = item.text()
                    {
                        let single_line = clip.replace(['\r', '\n'], " ");
                        self.insert_str(&single_line);
                    }
                    return true;
                }
                "u" => {
                    self.text.clear();
                    self.cursor = 0;
                    self.anchor = None;
                    return true;
                }
                _ => {}
            }
        }

        match ks.key.as_str() {
            "left" => {
                if !shift && !ctrl && let Some(range) = self.selection_chars() {
                    self.move_cursor(range.start, false);
                } else {
                    let next = if ctrl {
                        self.prev_word_boundary(self.cursor)
                    } else {
                        self.cursor.saturating_sub(1)
                    };
                    self.move_cursor(next, shift);
                }
                return true;
            }
            "right" => {
                if !shift && !ctrl && let Some(range) = self.selection_chars() {
                    self.move_cursor(range.end, false);
                } else {
                    let next = if ctrl {
                        self.next_word_boundary(self.cursor)
                    } else {
                        (self.cursor + 1).min(self.char_len())
                    };
                    self.move_cursor(next, shift);
                }
                return true;
            }
            "home" => {
                self.move_cursor(0, shift);
                return true;
            }
            "end" => {
                let len = self.char_len();
                self.move_cursor(len, shift);
                return true;
            }
            "backspace" => {
                if !self.delete_selection() && self.cursor > 0 {
                    let target = if ctrl {
                        self.prev_word_boundary(self.cursor)
                    } else {
                        self.cursor - 1
                    };
                    let start = self.char_to_byte(target);
                    let end = self.char_to_byte(self.cursor);
                    self.text.replace_range(start..end, "");
                    self.cursor = target;
                }
                return true;
            }
            "delete" => {
                let len = self.char_len();
                if !self.delete_selection() && self.cursor < len {
                    let target = if ctrl {
                        self.next_word_boundary(self.cursor)
                    } else {
                        self.cursor + 1
                    };
                    let start = self.char_to_byte(self.cursor);
                    let end = self.char_to_byte(target);
                    self.text.replace_range(start..end, "");
                }
                return true;
            }
            _ => {}
        }

        if let Some(ch) = &ks.key_char
            && !ch.is_empty()
            && !ch.chars().any(char::is_control)
            && !ctrl
            && !platform
        {
            self.insert_str(ch);
            return true;
        }
        false
    }

    /// Renders the input as a zero-shift flex row with a crisp 1.5px caret (`0px` layout width)
    /// and theme-matched selection highlight, so moving the cursor never shifts characters.
    pub fn render(&self, t: Theme) -> Div {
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

        let caret = div().relative().w(px(0.0)).h(px(14.0)).flex_shrink_0().child(
            div()
                .absolute()
                .top_0()
                .bottom_0()
                .left(px(-0.75))
                .w(px(1.5))
                .rounded(px(1.0))
                .bg(t.accent_hsla()),
        );

        let mut row = div()
            .flex()
            .items_center()
            .justify_center()
            .whitespace_nowrap();
        if !before.is_empty() {
            row = row.child(make_part(before, before_sel));
        }
        row = row.child(caret);
        if !after.is_empty() {
            row = row.child(make_part(after, after_sel));
        }
        row
    }
}

#[inline]
fn is_sep(c: char) -> bool {
    c.is_whitespace() || matches!(c, '/' | '-' | '_' | '.' | ':')
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
