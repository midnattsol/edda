use super::*;

pub(crate) struct TerminalInputHandler {
    inner: ElementInputHandler<EddaApp>,
    view: Entity<EddaApp>,
}

impl TerminalInputHandler {
    pub(crate) fn new(bounds: Bounds<Pixels>, view: Entity<EddaApp>) -> Self {
        Self {
            inner: ElementInputHandler::new(bounds, view.clone()),
            view,
        }
    }
}

impl InputHandler for TerminalInputHandler {
    fn selected_text_range(
        &mut self,
        ignore_disabled_input: bool,
        window: &mut Window,
        cx: &mut App,
    ) -> Option<UTF16Selection> {
        self.inner
            .selected_text_range(ignore_disabled_input, window, cx)
    }

    fn marked_text_range(&mut self, window: &mut Window, cx: &mut App) -> Option<Range<usize>> {
        self.inner.marked_text_range(window, cx)
    }

    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        adjusted_range: &mut Option<Range<usize>>,
        window: &mut Window,
        cx: &mut App,
    ) -> Option<String> {
        self.inner
            .text_for_range(range_utf16, adjusted_range, window, cx)
    }

    fn replace_text_in_range(
        &mut self,
        replacement_range: Option<Range<usize>>,
        text: &str,
        window: &mut Window,
        cx: &mut App,
    ) {
        self.inner
            .replace_text_in_range(replacement_range, text, window, cx);
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut App,
    ) {
        self.inner.replace_and_mark_text_in_range(
            range_utf16,
            new_text,
            new_selected_range,
            window,
            cx,
        );
    }

    fn unmark_text(&mut self, window: &mut Window, cx: &mut App) {
        self.inner.unmark_text(window, cx);
    }

    fn paste(&mut self, item: ClipboardItem, window: &mut Window, cx: &mut App) {
        self.inner.paste(item, window, cx);
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        window: &mut Window,
        cx: &mut App,
    ) -> Option<Bounds<Pixels>> {
        self.inner.bounds_for_range(range_utf16, window, cx)
    }

    fn selection_bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        window: &mut Window,
        cx: &mut App,
    ) -> Vec<Bounds<Pixels>> {
        self.inner
            .selection_bounds_for_range(range_utf16, window, cx)
    }

    fn character_index_for_point(
        &mut self,
        point: Point<Pixels>,
        window: &mut Window,
        cx: &mut App,
    ) -> Option<usize> {
        self.inner.character_index_for_point(point, window, cx)
    }

    fn set_selected_text_range(
        &mut self,
        range_utf16: Range<usize>,
        window: &mut Window,
        cx: &mut App,
    ) {
        self.inner.set_selected_text_range(range_utf16, window, cx);
    }

    fn element_bounds(&mut self, window: &mut Window, cx: &mut App) -> Option<Bounds<Pixels>> {
        self.inner.element_bounds(window, cx)
    }

    fn text_length_utf16(&mut self, window: &mut Window, cx: &mut App) -> Option<usize> {
        self.inner.text_length_utf16(window, cx)
    }

    fn apple_press_and_hold_enabled(&mut self) -> bool {
        self.inner.apple_press_and_hold_enabled()
    }

    fn accepts_text_input(&mut self, window: &mut Window, cx: &mut App) -> bool {
        self.inner.accepts_text_input(window, cx)
    }

    fn text_input_editable_range(
        &mut self,
        window: &mut Window,
        cx: &mut App,
    ) -> Option<Range<usize>> {
        self.inner.text_input_editable_range(window, cx)
    }

    fn prefers_ime_for_printable_keys(&mut self, _window: &mut Window, cx: &mut App) -> bool {
        self.view.read(cx).prefers_ime_for_printable_keys()
    }

    fn text_input_configuration(
        &mut self,
        window: &mut Window,
        cx: &mut App,
    ) -> TextInputConfiguration {
        self.inner.text_input_configuration(window, cx)
    }
}

pub(crate) fn snap_wide_col_start(snap: Option<&TermSnapshot>, row: usize, col: usize) -> usize {
    let Some(line) = snap.and_then(|s| s.lines.get(row)) else {
        return col;
    };
    let mut cur = 0usize;
    for span in line.spans.iter() {
        for cluster in span.text.graphemes(true) {
            let w = cluster.width();
            if w == 0 {
                continue;
            }
            if col >= cur && col < cur + w {
                return cur;
            }
            cur += w;
        }
    }
    col
}

pub(super) fn surface(
    app: &EddaApp,
    pane_id: PaneId,
    hovering_link: bool,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> gpui::Stateful<gpui::Div> {
    let line_h = app.line_height_px();
    div()
        .id(("edda-pane", pane_id.0))
        .relative()
        .flex_1()
        .w_full()
        .h_full()
        .min_w_0()
        .min_h_0()
        .overflow_hidden()
        .cursor(if hovering_link {
            CursorStyle::PointingHand
        } else {
            CursorStyle::IBeam
        })
        .bg(t.bg_hsla().opacity(app.window_opacity()))
        .px(px(app.config.window.padding_x))
        .py(px(app.config.window.padding_y))
        .flex()
        .flex_col()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, event: &MouseDownEvent, window, cx| {
                this.context_menu = None;
                this.focus_pane(pane_id, window, cx);
                if this
                    .live_filter
                    .as_ref()
                    .is_some_and(|f| f.pane_id == pane_id && !f.input.text.trim().is_empty())
                {
                    cx.notify();
                    return;
                }
                if let Some((row, col)) = this.point_to_cell_click(pane_id, event.position) {
                    // Cmd+Click (macOS) / Ctrl+Click (Linux & Windows) opens URL / file:line in $EDITOR
                    if crate::app::is_primary_cmd_modifier(&event.modifiers)
                        && let Some(link) =
                            this.panes.get(&pane_id).and_then(|p| p.link_at(row, col))
                    {
                        this.open_detected_link(pane_id, link, window, cx);
                        return;
                    }

                    // Forward mouse clicks to TUI apps (nvim, btop, yazi) unless Shift is held to select text
                    if try_forward_tui_mouse_down(this, pane_id, 0, row, col, event) {
                        this.selection = None;
                        return;
                    }

                    if event.click_count == 2 {
                        if let Some(snap) = this.snapshots.get(&pane_id)
                            && let Some(line) = snap.lines.get(row)
                            && let Some((sc, ec)) = word_bounds_at(&line.plain_text(), col)
                        {
                            this.selection = Some(TextSelection {
                                pane_id,
                                anchor: (row, sc),
                                head: (row, ec),
                                dragging: false,
                                rectangular: false,
                            });
                            this.commit_primary_selection(cx);
                        }
                    } else if event.click_count >= 3 {
                        this.selection = Some(TextSelection {
                            pane_id,
                            anchor: (row, 0),
                            head: (row, usize::MAX),
                            dragging: false,
                            rectangular: false,
                        });
                        this.commit_primary_selection(cx);
                    } else if let Some((drag_row, drag_col)) =
                        this.point_to_cell(pane_id, event.position)
                    {
                        let snapped_col = snap_wide_col_start(
                            this.snapshots.get(&pane_id).map(|s| s.as_ref()),
                            drag_row,
                            drag_col,
                        );
                        this.selection = Some(TextSelection {
                            pane_id,
                            anchor: (drag_row, snapped_col),
                            head: (drag_row, snapped_col),
                            dragging: true,
                            rectangular: event.modifiers.alt,
                        });
                    }
                }
                cx.notify();
            }),
        )
        .on_mouse_down(
            MouseButton::Right,
            cx.listener(move |this, event: &MouseDownEvent, window, cx| {
                let menu = this.prefer_pane_menu(pane_id);
                this.focus_pane(pane_id, window, cx);
                if !menu
                    && let Some((row, col)) = this.point_to_cell_click(pane_id, event.position)
                    && try_forward_tui_mouse_down(this, pane_id, 2, row, col, event)
                {
                    return;
                }
                this.open_context_menu(ContextMenuTarget::Pane(pane_id), event.position, cx);
            }),
        )
        .on_mouse_down(
            MouseButton::Middle,
            cx.listener(move |this, event: &MouseDownEvent, window, cx| {
                this.context_menu = None;
                this.focus_pane(pane_id, window, cx);
                if let Some((row, col)) = this.point_to_cell_click(pane_id, event.position)
                    && try_forward_tui_mouse_down(this, pane_id, 1, row, col, event)
                {
                    return;
                }
                this.paste_primary(pane_id, cx);
            }),
        )
        .on_mouse_move(cx.listener(move |this, event: &MouseMoveEvent, _, _| {
            let mods = &event.modifiers;
            if event.pressed_button.is_some()
                || mods.shift
                || this.has_active_overlay()
                || this.tui_mouse_down.is_some()
            {
                this.last_tui_hover = None;
                return;
            }
            if let Some(session) = this.panes.get(&pane_id)
                && session.mouse_motion_active()
                && let Some((row, col)) = this.point_to_cell_click(pane_id, event.position)
            {
                let key = (
                    pane_id,
                    row,
                    col,
                    u8::from(mods.alt) | (u8::from(mods.control) << 1),
                );
                if this.last_tui_hover != Some(key) {
                    // Xterm motion without a pressed button uses button code 3.
                    session.send_mouse_event(
                        3,
                        col,
                        row,
                        true,
                        true,
                        crate::pty::MouseModifiers {
                            shift: false,
                            alt: mods.alt,
                            ctrl: mods.control,
                        },
                    );
                    this.last_tui_hover = Some(key);
                }
            } else {
                this.last_tui_hover = None;
            }
        }))
        .on_scroll(cx.listener(move |this, event: &ScrollEvent, window, cx| {
            let accum = this.pane_scroll_accum.entry(pane_id).or_default();
            let delta_lines = accumulate_scroll_lines(accum, event.delta, line_h);
            if delta_lines == 0 {
                return;
            }
            if crate::app::is_primary_cmd_modifier(&event.modifiers) {
                let step = if delta_lines > 0 { 1.0 } else { -1.0 };
                this.adjust_font_size(step, window, cx);
                return;
            }
            if this
                .live_filter
                .as_ref()
                .is_some_and(|f| f.pane_id == pane_id && !f.input.text.trim().is_empty())
            {
                let viewport_rows = this
                    .snapshots
                    .get(&pane_id)
                    .map_or(40, |s| s.lines.len().max(1));
                if let Some(filter) = this.live_filter.as_mut()
                    && filter.scroll(delta_lines as isize, viewport_rows)
                {
                    cx.notify();
                }
                return;
            }
            if let Some(session) = this.panes.get(&pane_id) {
                if !event.modifiers.shift && session.mouse_reporting_active() {
                    if let Some((row, col)) = this.point_to_cell_click(pane_id, event.position) {
                        let btn = if delta_lines > 0 { 64 } else { 65 };
                        let steps = delta_lines.unsigned_abs().clamp(1, 5);
                        for _ in 0..steps {
                            session.send_mouse_event(
                                btn,
                                col,
                                row,
                                true,
                                false,
                                crate::pty::MouseModifiers {
                                    shift: event.modifiers.shift,
                                    alt: event.modifiers.alt,
                                    ctrl: event.modifiers.control,
                                },
                            );
                        }
                    }
                    return;
                }
                if session.alt_screen_active() {
                    let seq: &[u8] = match (session.app_cursor_mode(), delta_lines > 0) {
                        (true, true) => b"\x1bOA",
                        (true, false) => b"\x1bOB",
                        (false, true) => b"\x1b[A",
                        (false, false) => b"\x1b[B",
                    };
                    let steps = delta_lines.unsigned_abs().clamp(1, 5);
                    for _ in 0..steps {
                        session.write_input(seq);
                    }
                    return;
                }
            }
            this.scroll_pane_lines(pane_id, delta_lines, cx);
        }))
}

fn try_forward_tui_mouse_down(
    app: &mut EddaApp,
    pane_id: PaneId,
    button: u8,
    row: usize,
    col: usize,
    event: &MouseDownEvent,
) -> bool {
    if event.modifiers.shift {
        return false;
    }
    let Some(session) = app.panes.get(&pane_id) else {
        return false;
    };
    if !session.mouse_reporting_active() {
        return false;
    }
    app.last_tui_hover = None;
    app.last_tui_drag = None;
    app.tui_mouse_down = Some((pane_id, button));
    session.send_mouse_event(
        button,
        col,
        row,
        true,
        false,
        crate::pty::MouseModifiers {
            shift: event.modifiers.shift,
            alt: event.modifiers.alt,
            ctrl: event.modifiers.control,
        },
    );
    true
}

/// Converts discrete or pixel-precision scroll deltas into integer line steps,
/// maintaining a per-pane fractional pixel remainder in `accum`.
pub(crate) fn accumulate_scroll_lines(accum: &mut f32, delta: ScrollDelta, line_h: f32) -> i32 {
    match delta {
        ScrollDelta::Lines(pt) => {
            *accum = 0.0;
            if !pt.y.is_finite() || pt.y == 0.0 {
                return 0;
            }
            let rounded = (pt.y * 3.0).round() as i32;
            if rounded == 0 {
                if pt.y > 0.0 { 1 } else { -1 }
            } else {
                rounded
            }
        }
        ScrollDelta::Pixels(pt) => {
            let px_y = f32::from(pt.y);
            if !px_y.is_finite() || px_y == 0.0 {
                return 0;
            }
            if !accum.is_finite() || (*accum != 0.0 && accum.signum() != px_y.signum()) {
                *accum = 0.0;
            }
            *accum += px_y;
            let step = if line_h.is_finite() {
                line_h.max(1.0)
            } else {
                1.0
            };
            let steps = (*accum / step).trunc() as i32;
            *accum -= steps as f32 * step;
            steps
        }
    }
}
