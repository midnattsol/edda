//! Terminal split-pane tree and styled cell-grid renderer.

use std::ops::Range;

use gpui::{
    AnyElement, Context, CursorStyle, Div, FontStyle, FontWeight, HighlightStyle,
    InteractiveElement, IntoElement, MouseButton, MouseDownEvent, ObjectFit, ParentElement,
    ScrollDelta, ScrollEvent, SharedString, Styled, StyledImage, StyledText, UnderlineStyle, div,
    img, px,
};
use unicode_width::UnicodeWidthChar;

use crate::app::EddaApp;
use crate::pane::{PaneId, PaneNode, SplitAxis};
use crate::pty::TermLine;
use crate::selection::{TextSelection, word_bounds_at};
use crate::theme::Theme;
use crate::ui::context_menu::ContextMenuState;

pub fn render_pane_node(
    app: &EddaApp,
    node: &PaneNode,
    focused_pane: PaneId,
    multiple_panes: bool,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> AnyElement {
    match node {
        PaneNode::Leaf(pane_id) => {
            render_terminal_pane(app, *pane_id, *pane_id == focused_pane, multiple_panes, t, cx)
                .into_any_element()
        }
        PaneNode::Split {
            axis,
            first,
            second,
        } => {
            let is_horiz = *axis == SplitAxis::Horizontal;
            let container = if is_horiz {
                div()
                    .flex_1()
                    .w_full()
                    .h_full()
                    .min_w_0()
                    .min_h_0()
                    .flex()
                    .flex_row()
            } else {
                div()
                    .flex_1()
                    .w_full()
                    .h_full()
                    .min_w_0()
                    .min_h_0()
                    .flex()
                    .flex_col()
            };
            let divider = if is_horiz {
                div().w(px(1.0)).h_full().bg(t.border_hsla())
            } else {
                div().h(px(1.0)).w_full().bg(t.border_hsla())
            };
            container
                .child(render_pane_node(app, first, focused_pane, multiple_panes, t, cx))
                .child(divider)
                .child(render_pane_node(app, second, focused_pane, multiple_panes, t, cx))
                .into_any_element()
        }
    }
}

fn render_terminal_pane(
    app: &EddaApp,
    pane_id: PaneId,
    is_focused: bool,
    multiple_panes: bool,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let line_h = app.line_height_px();
    let font_family: SharedString = app.config.font.family.clone().into();
    let snap = app.snapshots.get(&pane_id);
    let active_sel = app.selection.filter(|s| s.pane_id == pane_id);

    let mut lines_col = div()
        .flex_1()
        .w_full()
        .min_w_0()
        .min_h_0()
        .overflow_hidden()
        .flex()
        .flex_col()
        .font_family(font_family)
        .text_size(px(app.font_size))
        .line_height(px(line_h));

    if let Some(snap) = snap {
        for (row_idx, line) in snap.lines.iter().enumerate() {
            let cursor_col = if snap.cursor_visible && is_focused && row_idx == snap.cursor_row {
                Some(snap.cursor_col)
            } else {
                None
            };
            let sel_range = active_sel.and_then(|s| s.row_range(row_idx));
            lines_col = lines_col.child(render_term_line(line, cursor_col, sel_range, line_h, t));
        }
    }

    let mut pane = div()
        .id(("edda-pane", pane_id.0))
        .relative()
        .flex_1()
        .w_full()
        .h_full()
        .min_w_0()
        .min_h_0()
        .overflow_hidden()
        .cursor(CursorStyle::IBeam)
        .bg(t.bg_hsla())
        .border_t_2()
        .border_color(if multiple_panes && is_focused {
            t.border_active_hsla()
        } else {
            t.bg_hsla()
        })
        .px(px(app.config.window.padding_x))
        .py(px(app.config.window.padding_y))
        .flex()
        .flex_col()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |this, event: &MouseDownEvent, window, cx| {
                this.context_menu = None;
                this.focus_pane(pane_id, window, cx);
                if let Some((row, col)) = this.point_to_cell(pane_id, event.position) {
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
                            });
                            this.commit_primary_selection(cx);
                        }
                    } else if event.click_count >= 3 {
                        this.selection = Some(TextSelection {
                            pane_id,
                            anchor: (row, 0),
                            head: (row, usize::MAX),
                            dragging: false,
                        });
                        this.commit_primary_selection(cx);
                    } else {
                        this.selection = Some(TextSelection {
                            pane_id,
                            anchor: (row, col),
                            head: (row, col),
                            dragging: true,
                        });
                    }
                }
                cx.notify();
            }),
        )
        .on_mouse_down(
            MouseButton::Right,
            cx.listener(move |this, event: &MouseDownEvent, window, cx| {
                this.focus_pane(pane_id, window, cx);
                this.context_menu = Some(ContextMenuState {
                    pane_id,
                    position: event.position,
                });
                cx.notify();
            }),
        )
        .on_mouse_down(
            MouseButton::Middle,
            cx.listener(move |this, _, window, cx| {
                this.context_menu = None;
                this.focus_pane(pane_id, window, cx);
                this.paste_primary(pane_id, cx);
            }),
        )
        .on_scroll(cx.listener(move |this, event: &ScrollEvent, _, cx| {
            let delta_lines = match event.delta {
                ScrollDelta::Lines(pt) => (pt.y * 3.0).round() as i32,
                ScrollDelta::Pixels(pt) => (f32::from(pt.y) / 16.0).round() as i32,
            };
            if delta_lines != 0
                && let Some(session) = this.panes.get(&pane_id)
            {
                session.scroll_lines(delta_lines);
                cx.notify();
            }
        }))
        .child(lines_col);

    if let Some(snap) = snap {
        let cell_w = app.cell_width_px();
        let pad_x = app.config.window.padding_x;
        let pad_y = app.config.window.padding_y;
        for placement in &snap.images {
            let left = pad_x + placement.col as f32 * cell_w;
            let top = pad_y + placement.vis_row * line_h;
            let width = placement.cols * cell_w;
            let height = placement.rows * line_h;
            pane = pane.child(
                div()
                    .absolute()
                    .left(px(left))
                    .top(px(top))
                    .w(px(width))
                    .h(px(height))
                    .overflow_hidden()
                    .child(
                        img(placement.image.clone())
                            .w(px(width))
                            .h(px(height))
                            .object_fit(ObjectFit::Contain),
                    ),
            );
        }

        if snap.display_offset > 0 {
            pane = pane.child(
                div()
                    .absolute()
                    .top(px(8.0))
                    .right(px(12.0))
                    .px(px(8.0))
                    .py(px(2.0))
                    .rounded(px(999.0))
                    .bg(t.tab_active_hsla())
                    .border_1()
                    .border_color(t.accent_hsla())
                    .text_size(px(11.0))
                    .text_color(t.accent_hsla())
                    .child(format!("↑ {}/{}", snap.display_offset, snap.history_size)),
            );
        } else if snap.exited {
            pane = pane.child(
                div()
                    .absolute()
                    .bottom(px(10.0))
                    .right(px(12.0))
                    .px(px(10.0))
                    .py(px(4.0))
                    .rounded(px(6.0))
                    .bg(t.tab_active_hsla())
                    .border_1()
                    .border_color(t.danger_hsla())
                    .text_size(px(11.0))
                    .text_color(t.danger_hsla())
                    .child("Proceso terminado — pulsa cualquier tecla para cerrar"),
            );
        }
    }

    pane
}

fn push_merged_highlight(
    highlights: &mut Vec<(Range<usize>, HighlightStyle)>,
    range: Range<usize>,
    style: HighlightStyle,
) {
    if range.start >= range.end || style == HighlightStyle::default() {
        return;
    }
    if let Some((last_range, last_style)) = highlights.last_mut()
        && last_range.end == range.start
        && *last_style == style
    {
        last_range.end = range.end;
        return;
    }
    highlights.push((range, style));
}

fn render_term_line(
    line: &TermLine,
    cursor_col: Option<usize>,
    sel_range: Option<(usize, usize)>,
    line_h: f32,
    t: Theme,
) -> Div {
    let mut text = String::new();
    let mut highlights: Vec<(Range<usize>, HighlightStyle)> = Vec::new();
    let mut current_col = 0usize;
    let needs_per_char = cursor_col.is_some() || sel_range.is_some();

    for span in &line.spans {
        let (fg, bg) = t.resolve_span_colors(span.fg, span.bg);
        let base_style = HighlightStyle {
            color: Some(fg),
            background_color: bg,
            font_weight: span.bold.then_some(FontWeight::BOLD),
            font_style: span.italic.then_some(FontStyle::Italic),
            underline: span.underline.then(|| UnderlineStyle {
                thickness: px(1.0),
                color: Some(fg),
                wavy: false,
            }),
            ..Default::default()
        };

        if needs_per_char {
            for ch in span.text.chars() {
                let w = ch.width().unwrap_or(1);
                let start = text.len();
                text.push(ch);
                let end = text.len();
                let is_cursor = cursor_col == Some(current_col);
                let is_selected =
                    sel_range.is_some_and(|(sc, ec)| current_col >= sc && current_col < ec);
                let style = if is_cursor {
                    HighlightStyle {
                        color: Some(t.bg_hsla()),
                        background_color: Some(t.cursor_hsla()),
                        ..base_style
                    }
                } else if is_selected {
                    HighlightStyle {
                        color: Some(t.fg_hsla()),
                        background_color: Some(t.selection_bg_hsla()),
                        ..base_style
                    }
                } else {
                    base_style
                };
                push_merged_highlight(&mut highlights, start..end, style);
                current_col += w;
            }
        } else {
            let start = text.len();
            text.push_str(&span.text);
            let end = text.len();
            push_merged_highlight(&mut highlights, start..end, base_style);
            for ch in span.text.chars() {
                current_col += ch.width().unwrap_or(1);
            }
        }
    }

    if let Some(c_col) = cursor_col
        && c_col >= current_col
    {
        let pad = c_col - current_col;
        for _ in 0..pad {
            text.push(' ');
        }
        let start = text.len();
        text.push(' ');
        let end = text.len();
        push_merged_highlight(
            &mut highlights,
            start..end,
            HighlightStyle {
                color: Some(t.bg_hsla()),
                background_color: Some(t.cursor_hsla()),
                ..Default::default()
            },
        );
    }

    if text.is_empty() {
        return div().h(px(line_h)).w_full().flex_shrink_0();
    }

    div()
        .h(px(line_h))
        .w_full()
        .flex_shrink_0()
        .whitespace_nowrap()
        .overflow_hidden()
        .text_color(t.fg_hsla())
        .child(StyledText::new(text).with_highlights(highlights))
}
