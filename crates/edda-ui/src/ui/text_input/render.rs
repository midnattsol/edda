use super::*;

impl TextInput {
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
