//! Terminal split-pane tree (with draggable resize dividers), search highlights,
//! Ctrl+Click URL opener, and styled cell-grid + image renderer.

use std::ops::Range;

use gpui::{
    AnyElement, Context, CursorStyle, Div, FontStyle, FontWeight, HighlightStyle,
    InteractiveElement, IntoElement, MouseButton, MouseDownEvent, ObjectFit, ParentElement,
    ScrollDelta, ScrollEvent, SharedString, Styled, StyledImage, StyledText, UnderlineStyle, div,
    img, px, relative,
};
use unicode_width::UnicodeWidthChar;

use crate::app::{BroadcastMode, EddaApp, SplitDragState, group_color};
use crate::pane::{PaneId, PaneNode, SplitAxis};
use crate::pty::{SearchMatch, TermLine};
use crate::selection::{TextSelection, word_bounds_at};
use crate::theme::Theme;
use crate::ui::context_menu::ContextMenuTarget;

pub fn render_pane_node(
    app: &EddaApp,
    node: &PaneNode,
    focused_pane: PaneId,
    multiple_panes: bool,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> AnyElement {
    match node {
        PaneNode::Leaf(pane_id) => render_terminal_pane(
            app,
            *pane_id,
            *pane_id == focused_pane,
            multiple_panes,
            t,
            cx,
        )
        .into_any_element(),
        PaneNode::Split {
            id: split_id,
            axis,
            ratio,
            first,
            second,
        } => {
            let is_horiz = *axis == SplitAxis::Horizontal;
            let sid = *split_id;
            let ax = *axis;
            let r1 = (*ratio).clamp(0.15, 0.85);
            let r2 = 1.0 - r1;

            let first_wrap = if is_horiz {
                div()
                    .w(relative(r1))
                    .h_full()
                    .min_w_0()
                    .min_h_0()
                    .flex()
                    .child(render_pane_node(
                        app,
                        first,
                        focused_pane,
                        multiple_panes,
                        t,
                        cx,
                    ))
            } else {
                div()
                    .h(relative(r1))
                    .w_full()
                    .min_w_0()
                    .min_h_0()
                    .flex()
                    .child(render_pane_node(
                        app,
                        first,
                        focused_pane,
                        multiple_panes,
                        t,
                        cx,
                    ))
            };

            let second_wrap = if is_horiz {
                div()
                    .w(relative(r2))
                    .h_full()
                    .min_w_0()
                    .min_h_0()
                    .flex()
                    .child(render_pane_node(
                        app,
                        second,
                        focused_pane,
                        multiple_panes,
                        t,
                        cx,
                    ))
            } else {
                div()
                    .h(relative(r2))
                    .w_full()
                    .min_w_0()
                    .min_h_0()
                    .flex()
                    .child(render_pane_node(
                        app,
                        second,
                        focused_pane,
                        multiple_panes,
                        t,
                        cx,
                    ))
            };

            // Draggable split divider (5px hit area with crisp 1px center line)
            let divider = if is_horiz {
                div()
                    .id(("edda-split-div", sid.0))
                    .w(px(5.0))
                    .h_full()
                    .flex_shrink_0()
                    .flex()
                    .justify_center()
                    .cursor(CursorStyle::ResizeLeftRight)
                    .hover(move |s| s.bg(t.accent_hsla().opacity(0.25)))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, _| {
                            this.split_drag = Some(SplitDragState {
                                split_id: sid,
                                axis: ax,
                            });
                        }),
                    )
                    .child(div().w(px(1.0)).h_full().bg(t.border_hsla()))
            } else {
                div()
                    .id(("edda-split-div", sid.0))
                    .h(px(5.0))
                    .w_full()
                    .flex_shrink_0()
                    .flex()
                    .items_center()
                    .cursor(CursorStyle::ResizeUpDown)
                    .hover(move |s| s.bg(t.accent_hsla().opacity(0.25)))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, _| {
                            this.split_drag = Some(SplitDragState {
                                split_id: sid,
                                axis: ax,
                            });
                        }),
                    )
                    .child(div().h(px(1.0)).w_full().bg(t.border_hsla()))
            };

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

            container
                .child(first_wrap)
                .child(divider)
                .child(second_wrap)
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
    let font_family = app.font_family.clone();
    let snap = app.snapshots.get(&pane_id);
    let active_sel = app.selection.filter(|s| s.pane_id == pane_id);

    let search_matches: &[SearchMatch] = if is_focused {
        app.search
            .as_ref()
            .map(|s| s.matches.as_slice())
            .unwrap_or(&[])
    } else {
        &[]
    };
    let active_match = if is_focused {
        app.search
            .as_ref()
            .and_then(|s| s.matches.get(s.current).copied())
    } else {
        None
    };

    let mut lines_col = div()
        .flex_1()
        .w_full()
        .min_w_0()
        .min_h_0()
        .overflow_hidden()
        .flex()
        .flex_col()
        .font_family(font_family)
        .text_size(px(app.font_size_px()))
        .line_height(px(line_h));

    let active_live_filter = app
        .live_filter
        .as_ref()
        .filter(|f| f.pane_id == pane_id && !f.input.text.trim().is_empty());
    let diff_baseline = app.pane_diff_baselines.get(&pane_id);
    let split_diff_ref_snap = app
        .tabs
        .get(app.active_tab)
        .filter(|tab| tab.split_diff && !tab.zoomed)
        .map(|tab| tab.root.first_leaf())
        .filter(|&first| first != pane_id)
        .and_then(|first| app.snapshots.get(&first));

    if let Some(filter) = active_live_filter {
        if filter.matched_lines.is_empty() {
            lines_col = lines_col.child(
                div()
                    .pt(px(8.0))
                    .text_color(t.muted_hsla())
                    .child(SharedString::from(format!(
                        "Sin líneas coincidentes para «{}» (Esc para volver)",
                        filter.input.text.trim()
                    ))),
            );
        } else {
            let viewport_rows = snap.map_or(40, |s| s.lines.len().max(1));
            let query_lower = if filter.compiled_regex.is_none() {
                filter.input.text.trim().to_lowercase()
            } else {
                String::new()
            };
            let mut row_matches = Vec::new();
            for line in filter.visible_slice(viewport_rows) {
                find_line_query_matches(
                    line,
                    &query_lower,
                    filter.compiled_regex.as_ref(),
                    &mut row_matches,
                );
                lines_col = lines_col.child(render_term_line(
                    line,
                    None,
                    None,
                    &row_matches,
                    None,
                    line_h,
                    t,
                ));
            }
        }
    } else if let Some(snap) = snap {
        let mut match_cursor = if search_matches.is_empty() {
            0
        } else {
            search_matches.partition_point(|m| m.abs_row < snap.viewport_top_abs)
        };
        let diff_green: gpui::Hsla = gpui::rgb(t.ansi[2]).into();
        let diff_amber: gpui::Hsla = gpui::rgb(t.ansi[3]).into();

        for (row_idx, line) in snap.lines.iter().enumerate() {
            let cursor_col = if snap.cursor_visible && is_focused && row_idx == snap.cursor_row {
                Some(snap.cursor_col)
            } else {
                None
            };
            let sel_range = active_sel.and_then(|s| s.row_range(row_idx));
            let abs_row = snap.viewport_top_abs + row_idx as i64;
            while match_cursor < search_matches.len()
                && search_matches[match_cursor].abs_row < abs_row
            {
                match_cursor += 1;
            }
            let row_match_start = match_cursor;
            while match_cursor < search_matches.len()
                && search_matches[match_cursor].abs_row == abs_row
            {
                match_cursor += 1;
            }
            let row_matches = &search_matches[row_match_start..match_cursor];
            let row_active_match = active_match
                .filter(|m| m.abs_row == abs_row)
                .map(|m| (m.start_col, m.end_col));

            let row_el = render_term_line(
                line,
                cursor_col,
                sel_range,
                row_matches,
                row_active_match,
                line_h,
                t,
            );

            let diff_tint = if let Some(base) = diff_baseline {
                let prev_plain = base.get(row_idx).map(String::as_str).unwrap_or("");
                if !term_line_eq_str(line, prev_plain) {
                    Some(diff_green)
                } else {
                    None
                }
            } else if let Some(ref_snap) = split_diff_ref_snap {
                let differs = match ref_snap.lines.get(row_idx) {
                    Some(ref_line) => !term_line_eq_line(line, ref_line),
                    None => !term_line_eq_str(line, ""),
                };
                if differs {
                    Some(diff_amber)
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(tint) = diff_tint {
                lines_col = lines_col.child(
                    div()
                        .w_full()
                        .h(px(line_h))
                        .flex_shrink_0()
                        .bg(tint.opacity(0.11))
                        .border_l_2()
                        .border_color(tint.opacity(0.85))
                        .child(row_el),
                );
            } else {
                lines_col = lines_col.child(row_el);
            }
        }
    }

    let pane_group = app.pane_groups.get(&pane_id).copied();
    let is_broadcast_target = app.is_pane_broadcast_target(pane_id);
    let top_border_color = if is_broadcast_target {
        match app.broadcast {
            BroadcastMode::Group(g) => group_color(g, t),
            _ => t.danger_hsla(),
        }
    } else if multiple_panes && is_focused {
        t.border_active_hsla()
    } else {
        t.bg_hsla()
    };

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
        .border_color(top_border_color)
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
                    // Ctrl + Left-click opens URL / OSC 8 hyperlink
                    if event.modifiers.control
                        && let Some(url) = this
                            .panes
                            .get(&pane_id)
                            .and_then(|s| s.url_at(row, col))
                    {
                        open_external_url(&url);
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
                    } else if let Some((drag_row, drag_col)) =
                        this.point_to_cell(pane_id, event.position)
                    {
                        this.selection = Some(TextSelection {
                            pane_id,
                            anchor: (drag_row, drag_col),
                            head: (drag_row, drag_col),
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
                if let Some((row, col)) = this.point_to_cell_click(pane_id, event.position)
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
        .on_scroll(cx.listener(move |this, event: &ScrollEvent, window, cx| {
            let delta_lines = match event.delta {
                ScrollDelta::Lines(pt) => (pt.y * 3.0).round() as i32,
                ScrollDelta::Pixels(pt) => (f32::from(pt.y) / 16.0).round() as i32,
            };
            if delta_lines == 0 {
                return;
            }
            if event.modifiers.control && !event.modifiers.alt && !event.modifiers.platform {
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
                                event.modifiers.shift,
                                event.modifiers.alt,
                                event.modifiers.control,
                            );
                        }
                    }
                    return;
                }
                if session.alt_screen_active() {
                    let seq: &[u8] = if delta_lines > 0 { b"\x1b[A" } else { b"\x1b[B" };
                    let steps = delta_lines.unsigned_abs().clamp(1, 5);
                    for _ in 0..steps {
                        session.write_input(seq);
                    }
                    return;
                }
            }
            this.scroll_pane_lines(pane_id, delta_lines, cx);
        }))
        .child(lines_col);

    let is_shared = app.shared_panes.contains(&pane_id);
    let has_diff_baseline = diff_baseline.is_some();
    let has_split_diff = split_diff_ref_snap.is_some();
    if pane_group.is_some() || is_shared || has_diff_baseline || has_split_diff {
        let mut badges = div()
            .absolute()
            .top(px(6.0))
            .right(px(10.0))
            .flex()
            .items_center()
            .gap(px(4.0));
        if has_diff_baseline {
            let diff_color: gpui::Hsla = gpui::rgb(t.ansi[2]).into();
            badges = badges.child(
                div()
                    .id(("pane-diff-badge", pane_id.0))
                    .px(px(6.0))
                    .py(px(1.0))
                    .rounded(px(4.0))
                    .bg(diff_color.opacity(0.20))
                    .border_1()
                    .border_color(diff_color.opacity(0.75))
                    .cursor_pointer()
                    .text_size(px(10.0))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(diff_color)
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            this.toggle_pane_diff_baseline(pane_id, cx);
                        }),
                    )
                    .child("DIFF ×"),
            );
        }
        if has_split_diff {
            let split_color: gpui::Hsla = gpui::rgb(t.ansi[3]).into();
            badges = badges.child(
                div()
                    .id(("pane-sdiff-badge", pane_id.0))
                    .px(px(6.0))
                    .py(px(1.0))
                    .rounded(px(4.0))
                    .bg(split_color.opacity(0.20))
                    .border_1()
                    .border_color(split_color.opacity(0.75))
                    .cursor_pointer()
                    .text_size(px(10.0))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(split_color)
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            cx.stop_propagation();
                            this.toggle_split_diff(cx);
                        }),
                    )
                    .child("SPLIT DIFF ×"),
            );
        }
        if is_shared {
            let ai_color = t.accent_hsla();
            badges = badges.child(
                div()
                    .px(px(6.0))
                    .py(px(1.0))
                    .rounded(px(4.0))
                    .bg(ai_color.opacity(0.20))
                    .border_1()
                    .border_color(ai_color.opacity(0.75))
                    .text_size(px(10.0))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(ai_color)
                    .child("AI"),
            );
        }
        if let Some(group) = pane_group {
            let g_color = group_color(group, t);
            badges = badges.child(
                div()
                    .px(px(6.0))
                    .py(px(1.0))
                    .rounded(px(4.0))
                    .bg(g_color.opacity(if is_broadcast_target { 0.28 } else { 0.14 }))
                    .border_1()
                    .border_color(g_color.opacity(if is_broadcast_target { 1.0 } else { 0.55 }))
                    .text_size(px(10.0))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(g_color)
                    .child(SharedString::from(format!("G{group}"))),
            );
        }
        pane = pane.child(badges);
    }

    if active_live_filter.is_none()
        && let Some(snap) = snap
    {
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

        if snap.display_offset > 0 && snap.history_size > 0 {
            let total_lines = (snap.lines.len() + snap.history_size) as f32;
            let visible_ratio = (snap.lines.len() as f32 / total_lines).clamp(0.08, 0.9);
            let scroll_frac = 1.0 - (snap.display_offset as f32 / snap.history_size as f32).clamp(0.0, 1.0);
            let track_h = (snap.lines.len() as f32 * line_h).max(40.0);
            let thumb_h = (track_h * visible_ratio).max(20.0);
            let thumb_top = pad_y + (track_h - thumb_h) * scroll_frac;

            pane = pane
                .child(
                    div()
                        .absolute()
                        .right(px(3.0))
                        .top(px(thumb_top))
                        .w(px(4.0))
                        .h(px(thumb_h))
                        .rounded(px(999.0))
                        .bg(t.accent_hsla().opacity(0.55)),
                )
                .child(
                    div()
                        .absolute()
                        .top(px(8.0))
                        .right(px(14.0))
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
    app.tui_mouse_down = Some((pane_id, button));
    session.send_mouse_event(
        button,
        col,
        row,
        true,
        false,
        event.modifiers.shift,
        event.modifiers.alt,
        event.modifiers.control,
    );
    true
}

fn open_external_url(url: &str) {
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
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

fn build_line_text_and_highlights(
    line: &TermLine,
    cursor_col: Option<usize>,
    sel_range: Option<(usize, usize)>,
    row_matches: &[SearchMatch],
    row_active_match: Option<(usize, usize)>,
    t: Theme,
) -> (String, Vec<(Range<usize>, HighlightStyle)>) {
    let text_cap: usize = line.spans.iter().map(|s| s.text.len()).sum();
    let mut text = String::with_capacity(text_cap);
    let mut highlights: Vec<(Range<usize>, HighlightStyle)> = Vec::new();
    let mut current_col = 0usize;
    let mut prev_col = 0usize;
    let has_row_match = !row_matches.is_empty();
    let needs_per_char = cursor_col.is_some() || sel_range.is_some() || has_row_match;
    let mut row_match_idx = 0usize;
    let default_fg = t.fg_hsla();

    for span in &line.spans {
        let (fg, bg) = t.resolve_span_colors(span.fg, span.bg);
        let base_style = HighlightStyle {
            color: (fg != default_fg).then_some(fg),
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
                let char_col = if w == 0 {
                    prev_col
                } else {
                    prev_col = current_col;
                    current_col
                };
                let start = text.len();
                text.push(ch);
                let end = text.len();
                let is_cursor = cursor_col == Some(char_col);
                let is_selected =
                    sel_range.is_some_and(|(sc, ec)| char_col >= sc && char_col < ec);
                let is_active_match =
                    row_active_match.is_some_and(|(sc, ec)| char_col >= sc && char_col < ec);
                while row_match_idx < row_matches.len()
                    && row_matches[row_match_idx].end_col <= char_col
                {
                    row_match_idx += 1;
                }
                let is_any_match = !is_active_match
                    && row_matches
                        .get(row_match_idx)
                        .is_some_and(|m| char_col >= m.start_col && char_col < m.end_col);

                let style = if is_cursor {
                    HighlightStyle {
                        color: Some(t.bg_hsla()),
                        background_color: Some(t.cursor_hsla()),
                        ..base_style
                    }
                } else if is_active_match {
                    HighlightStyle {
                        color: Some(t.bar_hsla()),
                        background_color: Some(t.accent_hsla()),
                        ..base_style
                    }
                } else if is_any_match || is_selected {
                    HighlightStyle {
                        color: Some(default_fg),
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

    (text, highlights)
}

fn render_term_line(
    line: &TermLine,
    cursor_col: Option<usize>,
    sel_range: Option<(usize, usize)>,
    row_matches: &[SearchMatch],
    row_active_match: Option<(usize, usize)>,
    line_h: f32,
    t: Theme,
) -> Div {
    if line.spans.is_empty() && cursor_col.is_none() {
        return div().h(px(line_h)).w_full().flex_shrink_0();
    }

    let (text, highlights) = build_line_text_and_highlights(
        line,
        cursor_col,
        sel_range,
        row_matches,
        row_active_match,
        t,
    );

    if text.is_empty() {
        return div().h(px(line_h)).w_full().flex_shrink_0();
    }

    let styled = if highlights.is_empty() {
        StyledText::new(text)
    } else {
        StyledText::new(text).with_highlights(highlights)
    };

    div()
        .h(px(line_h))
        .w_full()
        .flex_shrink_0()
        .flex()
        .items_center()
        .whitespace_nowrap()
        .overflow_hidden()
        .text_color(t.fg_hsla())
        .child(styled)
}

/// Zero-allocation check whether `line`'s concatenated plain text equals `other`.
fn term_line_eq_str(line: &TermLine, other: &str) -> bool {
    let mut rest = other;
    for span in &line.spans {
        let Some(next) = rest.strip_prefix(span.text.as_str()) else {
            return false;
        };
        rest = next;
    }
    rest.is_empty()
}

/// Zero-allocation check whether two `TermLine`s have identical plain text regardless of span splits.
fn term_line_eq_line(a: &TermLine, b: &TermLine) -> bool {
    let mut ai = 0usize;
    let mut bi = 0usize;
    let mut a_rem: &[u8] = &[];
    let mut b_rem: &[u8] = &[];
    loop {
        while a_rem.is_empty() && ai < a.spans.len() {
            a_rem = a.spans[ai].text.as_bytes();
            ai += 1;
        }
        while b_rem.is_empty() && bi < b.spans.len() {
            b_rem = b.spans[bi].text.as_bytes();
            bi += 1;
        }
        if a_rem.is_empty() && b_rem.is_empty() {
            return true;
        }
        if a_rem.is_empty() || b_rem.is_empty() {
            return false;
        }
        let n = a_rem.len().min(b_rem.len());
        if a_rem[..n] != b_rem[..n] {
            return false;
        }
        a_rem = &a_rem[n..];
        b_rem = &b_rem[n..];
    }
}

/// Finds all case-insensitive occurrences of `query_lower` (or `regex` when provided) in `line`
/// and writes their display-column ranges into `out`.
fn find_line_query_matches(
    line: &TermLine,
    query_lower: &str,
    regex: Option<&regex::Regex>,
    out: &mut Vec<SearchMatch>,
) {
    out.clear();
    if (regex.is_none() && query_lower.is_empty()) || line.spans.is_empty() {
        return;
    }

    let cap: usize = line.spans.iter().map(|s| s.text.len()).sum();
    let mut text = String::with_capacity(cap);
    let mut byte_to_col: Vec<(usize, usize, usize)> = Vec::with_capacity(cap);
    let mut col = 0usize;

    for span in &line.spans {
        for ch in span.text.chars() {
            let w = ch.width().unwrap_or(1);
            let start_b = text.len();
            if regex.is_some() {
                text.push(ch);
            } else if ch.is_ascii() {
                text.push(ch.to_ascii_lowercase());
            } else {
                for lc in ch.to_lowercase() {
                    text.push(lc);
                }
            }
            byte_to_col.push((start_b, col, col + w));
            col += w;
        }
    }

    let push_range = |match_start_b: usize, match_end_b: usize, out: &mut Vec<SearchMatch>| {
        if match_start_b >= match_end_b {
            return;
        }
        let start_idx = byte_to_col
            .partition_point(|&(b, _, _)| b <= match_start_b)
            .saturating_sub(1);
        let end_idx = byte_to_col
            .partition_point(|&(b, _, _)| b < match_end_b)
            .saturating_sub(1);
        let start_col = byte_to_col[start_idx].1;
        let end_col = byte_to_col[end_idx].2;
        if start_col < end_col {
            out.push(SearchMatch {
                abs_row: 0,
                start_col,
                end_col,
            });
        }
    };

    if let Some(re) = regex {
        for m in re.find_iter(&text) {
            push_range(m.start(), m.end(), out);
        }
        return;
    }

    let mut search_from = 0usize;
    while search_from < text.len() {
        let Some(rel) = text[search_from..].find(query_lower) else {
            break;
        };
        let match_start_b = search_from + rel;
        let match_end_b = match_start_b + query_lower.len();
        push_range(match_start_b, match_end_b, out);
        search_from = match_end_b;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pty::TermSpan;
    use crate::theme::TermColor;

    fn line_from_parts(parts: &[&str]) -> TermLine {
        TermLine {
            spans: parts
                .iter()
                .map(|s| TermSpan {
                    text: (*s).to_owned(),
                    fg: TermColor::DefaultFg,
                    bg: None,
                    bold: false,
                    italic: false,
                    underline: false,
                })
                .collect(),
        }
    }

    #[test]
    fn zero_alloc_term_line_comparisons() {
        let a = line_from_parts(&["foo", "", "bar"]);
        let b = line_from_parts(&["fo", "ob", "ar"]);
        let c = line_from_parts(&["foo", "baz"]);
        let empty = line_from_parts(&[]);

        assert!(term_line_eq_str(&a, "foobar"));
        assert!(!term_line_eq_str(&a, "foo"));
        assert!(!term_line_eq_str(&a, "foobar!"));
        assert!(term_line_eq_str(&empty, ""));
        assert!(!term_line_eq_str(&empty, "x"));

        assert!(term_line_eq_line(&a, &b));
        assert!(!term_line_eq_line(&a, &c));
        assert!(term_line_eq_line(&empty, &line_from_parts(&[""])));
        assert!(!term_line_eq_line(&empty, &a));
    }

    #[test]
    fn live_filter_query_matches_across_spans_and_unicode() {
        let line = line_from_parts(&["ERR", "OR: failed ", "error"]);
        let mut out = Vec::new();
        find_line_query_matches(&line, "error", None, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!((out[0].start_col, out[0].end_col), (0, 5));
        assert_eq!((out[1].start_col, out[1].end_col), (14, 19));

        // CJK wide char (width 2) before match
        let wide = line_from_parts(&["中", "Test"]);
        find_line_query_matches(&wide, "test", None, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].start_col, out[0].end_col), (2, 6));

        // Multi-char lowercase expansion ('İ' -> "i\u{0307}") maps interior match start to base col.
        let expanded = line_from_parts(&["İx"]);
        find_line_query_matches(&expanded, "\u{0307}x", None, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].start_col, out[0].end_col), (0, 2));

        // Regex mode highlights pattern matches across spans.
        let re = regex::RegexBuilder::new("err[a-z]+|failed")
            .case_insensitive(true)
            .build()
            .unwrap();
        find_line_query_matches(&line, "", Some(&re), &mut out);
        assert_eq!(out.len(), 3);
        assert_eq!((out[0].start_col, out[0].end_col), (0, 5));
        assert_eq!((out[1].start_col, out[1].end_col), (7, 13));
        assert_eq!((out[2].start_col, out[2].end_col), (14, 19));
    }

    #[test]
    fn combining_marks_stay_attached_to_base_cell_and_plain_lines_skip_highlights() {
        let theme = crate::theme::THEMES[0];

        // Plain default-styled line without cursor/selection/search emits zero highlight runs.
        let plain = line_from_parts(&["hello world"]);
        let (text, highlights) =
            build_line_text_and_highlights(&plain, None, None, &[], None, theme);
        assert_eq!(text, "hello world");
        assert!(highlights.is_empty());

        // Combining acute on 'e' stays merged with col 0 for cursor and does not leak to col 1.
        let combining = line_from_parts(&["e\u{0301}x"]);
        let (text, hl_col0) =
            build_line_text_and_highlights(&combining, Some(0), None, &[], None, theme);
        assert_eq!(text, "e\u{0301}x");
        assert_eq!(hl_col0.len(), 1);
        assert_eq!(&text[hl_col0[0].0.clone()], "e\u{0301}");

        let (_, hl_col1) =
            build_line_text_and_highlights(&combining, Some(1), None, &[], None, theme);
        assert_eq!(hl_col1.len(), 1);
        assert_eq!(&text[hl_col1[0].0.clone()], "x");
    }
}
