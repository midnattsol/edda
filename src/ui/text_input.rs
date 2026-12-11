//! Reusable UTF-8-safe inline text input model with cursor navigation, word jumps,
//! selection (`Shift+Arrows`, `Shift+Home/End`, `Ctrl+A`), and clipboard editing.

use std::ops::Range;

use gpui::{ClipboardItem, Context, HighlightStyle, KeyDownEvent, SharedString, StyledText};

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

    /// Builds a GPUI `StyledText` displaying the text with a live caret `│` at `self.cursor`
    /// and theme-matched selection highlight when a range is selected.
    pub fn to_styled_text(&self, t: Theme) -> StyledText {
        let cursor_byte = self.char_to_byte(self.cursor);
        let mut display = String::with_capacity(self.text.len() + 3);
        display.push_str(&self.text[..cursor_byte]);
        let caret_start = display.len();
        display.push('│');
        let caret_end = display.len();
        display.push_str(&self.text[cursor_byte..]);

        let caret_len = caret_end - caret_start;
        let mut highlights: Vec<(Range<usize>, HighlightStyle)> = Vec::new();

        let sel_style = HighlightStyle {
            background_color: Some(t.selection_bg_hsla()),
            ..Default::default()
        };
        let caret_style = HighlightStyle {
            color: Some(t.accent_hsla()),
            ..Default::default()
        };

        if let Some(sel) = self.selection_chars() {
            let s_byte = self.char_to_byte(sel.start);
            let e_byte = self.char_to_byte(sel.end);
            if e_byte <= cursor_byte {
                highlights.push((s_byte..e_byte, sel_style));
                highlights.push((caret_start..caret_end, caret_style));
            } else if s_byte >= cursor_byte {
                highlights.push((caret_start..caret_end, caret_style));
                highlights.push(((s_byte + caret_len)..(e_byte + caret_len), sel_style));
            } else {
                highlights.push((s_byte..caret_start, sel_style));
                highlights.push((caret_start..caret_end, caret_style));
                highlights.push((caret_end..(e_byte + caret_len), sel_style));
            }
        } else {
            highlights.push((caret_start..caret_end, caret_style));
        }

        StyledText::new(SharedString::from(display)).with_highlights(highlights)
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
