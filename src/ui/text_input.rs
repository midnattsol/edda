//! Reusable UTF-8-safe inline text input model with cursor navigation, word jumps,
//! selection (`Shift+Arrows`, `Shift+Home/End`, `Ctrl+A`), and clipboard editing.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ops::Range;
use std::rc::Rc;
use std::sync::{Arc, Weak};

use gpui::{
    ClipboardItem, Context, Div, ElementId, HighlightStyle, InteractiveElement, KeyDownEvent,
    MouseButton, ParentElement, Pixels, ScrollHandle, SharedString, Stateful,
    StatefulInteractiveElement, Styled, StyledText, TextLayout, div, px,
};

use crate::app::EddaApp;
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
    /// Stable identity token (`Send + Sync`) indexing main-thread input state.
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

#[derive(Default)]
struct InputState {
    scroll: ScrollHandle,
    dragging: Cell<bool>,
}

fn state_for(token: &Arc<()>) -> Rc<InputState> {
    type InputStates = HashMap<usize, (Weak<()>, Rc<InputState>)>;
    thread_local! {
        static HANDLES: RefCell<InputStates> = RefCell::new(HashMap::new());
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
        let handle = Rc::new(InputState::default());
        map.insert(key, (Arc::downgrade(token), handle.clone()));
        handle
    })
}

/// The caret splits the line into two shaped runs. Their screen coordinates
/// already account for padding and horizontal scrolling.
#[derive(Default)]
struct InputLayout(Vec<(SharedString, TextLayout)>);

impl InputLayout {
    fn cursor_at(&self, x: Pixels) -> usize {
        let mut start = 0;
        for (text, layout) in &self.0 {
            let local = x - layout.bounds().left();
            if local <= px(0.) {
                return start;
            }
            if let Some(line) = layout.line_layout_for_index(0) {
                let line = &line.unwrapped_layout;
                if local < line.width {
                    let glyphs = line
                        .runs
                        .iter()
                        .flat_map(|run| &run.glyphs)
                        .map(|glyph| (glyph.index, glyph.position.x));
                    return start + nearest_char(text, local, line.width, glyphs);
                }
            }
            start += text.chars().count();
        }
        start
    }
}

/// GPUI glyph indices are UTF-8 byte offsets. Include the trailing edge so
/// either half of the last glyph is clickable, even just before the caret.
fn nearest_char(
    text: &str,
    x: Pixels,
    width: Pixels,
    glyphs: impl Iterator<Item = (usize, Pixels)>,
) -> usize {
    let mut closest = text.len();
    let mut distance = (width - x).abs();
    for (byte, left) in glyphs {
        let delta = (x - left).abs();
        if delta < distance {
            closest = byte;
            distance = delta;
        }
    }
    text[..closest].chars().count()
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
        self.render_line(None, true, true, t, None)
    }

    pub fn masked(&self) -> Self {
        Self {
            text: "•".repeat(self.char_len()),
            cursor: self.cursor,
            anchor: self.anchor,
            scroll_key: self.scroll_key.clone(),
            ..Self::default()
        }
    }

    /// Bind the whole field (including padding) to the same selection model as
    /// the keyboard. The resolver focuses the field and returns its live model.
    pub fn render_field(
        &self,
        field: Stateful<Div>,
        placeholder: Option<&str>,
        focused: bool,
        t: Theme,
        cx: &mut Context<EddaApp>,
        resolve: impl Fn(&mut EddaApp) -> Option<&mut TextInput> + 'static,
    ) -> Stateful<Div> {
        let state = state_for(&self.scroll_key);
        if !focused {
            state.dragging.set(false);
            state.scroll.set_offset(Default::default());
        }
        let mut layout = InputLayout::default();
        let content = self.scrollable_line(
            ("field-content", Arc::as_ptr(&self.scroll_key) as usize),
            placeholder,
            focused,
            t,
            Some(&mut layout),
        );
        let layout = Rc::new(layout);
        let resolve = Rc::new(resolve);
        let down = {
            let state = state.clone();
            let layout = layout.clone();
            let resolve = resolve.clone();
            cx.listener(move |app, event: &gpui::MouseDownEvent, window, cx| {
                cx.stop_propagation();
                window.focus(&app.focus, cx);
                let Some(input) = resolve(app) else { return };
                input.move_cursor(layout.cursor_at(event.position.x), event.modifiers.shift);
                state.dragging.set(true);
                cx.notify();
            })
        };
        let drag = {
            let state = state.clone();
            let layout = layout.clone();
            let resolve = resolve.clone();
            cx.listener(move |app, event: &gpui::MouseMoveEvent, _, cx| {
                if event.pressed_button != Some(MouseButton::Left) {
                    state.dragging.set(false);
                }
                if state.dragging.get()
                    && let Some(input) = resolve(app)
                {
                    let target = layout.cursor_at(event.position.x);
                    if target != input.cursor {
                        input.move_cursor(target, true);
                        cx.notify();
                    }
                }
            })
        };
        let release = || {
            let state = state.clone();
            let layout = layout.clone();
            let resolve = resolve.clone();
            cx.listener(move |app, event: &gpui::MouseUpEvent, _, cx| {
                if state.dragging.replace(false)
                    && let Some(input) = resolve(app)
                {
                    input.move_cursor(layout.cursor_at(event.position.x), true);
                    cx.notify();
                }
            })
        };
        field
            .child(content)
            .on_mouse_down(MouseButton::Left, down)
            .on_mouse_move(drag)
            .on_mouse_up(MouseButton::Left, release())
            .on_mouse_up_out(MouseButton::Left, release())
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
        self.scrollable_line(id, placeholder, show_caret, t, None)
    }

    fn scrollable_line(
        &self,
        id: impl Into<ElementId>,
        placeholder: Option<&str>,
        show_caret: bool,
        t: Theme,
        layout: Option<&mut InputLayout>,
    ) -> Stateful<Div> {
        let state = state_for(&self.scroll_key);
        let scroll = &state.scroll;
        if show_caret {
            // `render_line` places the caret immediately after `before`.
            scroll.scroll_to_item(usize::from(self.cursor > 0 && !self.text.is_empty()));
        }
        self.render_line(placeholder, false, show_caret, t, layout)
            .id(id)
            .w_full()
            .min_w_0()
            .overflow_x_scroll()
            .track_scroll(scroll)
    }

    fn render_line(
        &self,
        placeholder: Option<&str>,
        centered: bool,
        show_caret: bool,
        t: Theme,
        layout: Option<&mut InputLayout>,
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

        let mut layout = layout;
        let mut make_part = |slice: &str, sel: Option<Range<usize>>| {
            let text = SharedString::from(slice.to_owned());
            let part = StyledText::new(text.clone());
            if let Some(layout) = &mut layout {
                layout.0.push((text, part.layout().clone()));
            }
            if let Some(range) = sel {
                part.with_highlights(vec![(range, sel_style)])
            } else {
                part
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
}
