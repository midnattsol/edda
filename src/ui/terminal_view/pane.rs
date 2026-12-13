//! Individual terminal pane viewport, prepaint HiDPI metrics, badges, and mouse forwarding.

use gpui::{
    AnyElement, Context, CursorStyle, FontWeight, InteractiveElement, IntoElement, MouseButton,
    MouseDownEvent, ObjectFit, ParentElement, ScrollDelta, ScrollEvent, SharedString, Styled,
    StyledImage, div, img, px,
};

use crate::app::{BroadcastMode, EddaApp, group_color};
use crate::i18n::strings;
use crate::pane::PaneId;
use crate::pty::SearchMatch;
use crate::selection::{TextSelection, word_bounds_at};
use crate::theme::Theme;
use crate::ui::context_menu::ContextMenuTarget;

use super::canvas::render_terminal_canvas;
use super::decor::resolve_cursor_paint_spec;
use super::lines::{find_line_query_matches, render_term_line};

pub(super) fn render_terminal_pane(
    app: &EddaApp,
    pane_id: PaneId,
    is_focused: bool,
    multiple_panes: bool,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let s = strings(app.language());
    let line_h = app.line_height_px();
    let font_family = app.font_family.clone();
    let snap = app.snapshots.get(&pane_id);
    let active_sel = app.selection.filter(|sel| sel.pane_id == pane_id);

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

    let font_size_px = app.font_size_px();
    let painted_layouts = app.painted_layouts.clone();
    let render_caches = app.render_caches.clone();

    let active_live_filter = app
        .live_filter
        .as_ref()
        .filter(|f| f.pane_id == pane_id && !f.input.text.trim().is_empty());
    let hover_link = app
        .hovered_link
        .as_ref()
        .filter(|h| h.pane_id == pane_id && active_live_filter.is_none() && !app.has_active_overlay())
        .map(|h| (h.row, h.start_col, h.end_col));
    let diff_baseline = app.pane_diff_baselines.get(&pane_id);

    let lines_col: AnyElement = if let Some(filter) = active_live_filter {
        let mut col = div()
            .flex_1()
            .w_full()
            .min_w_0()
            .min_h_0()
            .overflow_hidden()
            .flex()
            .flex_col()
            .font_family(font_family)
            .text_size(px(font_size_px))
            .line_height(px(line_h));
        if filter.matched_lines.is_empty() {
            col = col.child(
                div()
                    .pt(px(8.0))
                    .text_color(t.muted_hsla())
                    .child(SharedString::from(format!(
                        "{} «{}» {}",
                        s.pane_no_matching_lines,
                        filter.input.text.trim(),
                        s.pane_esc_to_return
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
                col = col.child(render_term_line(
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
        col.into_any_element()
    } else if let Some(snap) = snap {
        let cursor = resolve_cursor_paint_spec(
            snap.cursor_visible,
            is_focused,
            snap.cursor_shape,
            app.cursor_blink_visible(),
            snap.cursor_row,
            snap.cursor_col,
        );
        render_terminal_canvas(
            pane_id,
            std::sync::Arc::clone(snap),
            cursor,
            hover_link,
            active_sel,
            search_matches,
            active_match,
            font_family,
            font_size_px,
            app.config.font.ligatures,
            line_h,
            t,
            painted_layouts,
            render_caches,
        )
    } else {
        div().flex_1().w_full().min_w_0().min_h_0().into_any_element()
    };

    let pane_group = app.pane_groups.get(&pane_id).copied();
    let is_broadcast_target = app.is_pane_broadcast_target(pane_id);
    let is_dimmed = multiple_panes && !is_focused && !is_broadcast_target;

    let mut pane = div()
        .id(("edda-pane", pane_id.0))
        .relative()
        .flex_1()
        .w_full()
        .h_full()
        .min_w_0()
        .min_h_0()
        .overflow_hidden()
        .cursor(if hover_link.is_some() {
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
                    // Ctrl + Left-click opens URL / OSC 8 hyperlink / file:line(:col) in $EDITOR
                    if event.modifiers.control
                        && let Some(link) = this
                            .panes
                            .get(&pane_id)
                            .and_then(|p| p.link_at(row, col))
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
                        this.selection = Some(TextSelection {
                            pane_id,
                            anchor: (drag_row, drag_col),
                            head: (drag_row, drag_col),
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
                    .child(s.pane_process_exited),
            );
        }
    }

    if is_dimmed {
        pane = pane.child(
            div()
                .absolute()
                .inset_0()
                .bg(t.bar_hsla().opacity(0.32)),
        );
    } else if is_broadcast_target {
        let broadcast_color = match app.broadcast {
            BroadcastMode::Group(g) => group_color(g, t),
            _ => t.danger_hsla(),
        };
        pane = pane.child(
            div()
                .absolute()
                .inset_0()
                .border_2()
                .border_color(broadcast_color.opacity(0.75)),
        );
    }

    let grant_scope = app.pane_grant_scope(pane_id);
    let is_shared = grant_scope != tieline::CapabilityScope::None;
    let has_diff_baseline = diff_baseline.is_some();
    if pane_group.is_some() || is_shared || has_diff_baseline {
        let mut badges = div()
            .absolute()
            .top(px(6.0))
            .right(px(10.0))
            .flex()
            .items_center()
            .gap(px(4.0));
        if has_diff_baseline {
            let diff_color = t.success_hsla();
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
                            this.clear_pane_diff_baseline(pane_id, cx);
                        }),
                    )
                    .child(s.pane_diff_ready),
            );
        }
        if is_shared {
            let (ai_label, ai_color): (&'static str, gpui::Hsla) = match grant_scope {
                tieline::CapabilityScope::ReadOnly => ("AI RO", t.info_hsla()),
                _ => ("AI RW", t.accent_hsla()),
            };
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
                    .child(ai_label),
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
        && snap.history_size > 0
    {
        let track_h = app
            .pane_rect(pane_id)
            .map_or(300.0, |(_, _, _, ph)| (ph - 12.0).max(1.0));
        let (metrics_top, thumb_h, _) = EddaApp::scrollbar_metrics(
            snap.lines.len(),
            snap.history_size,
            snap.display_offset,
            track_h,
        );
        let active_drag = app.scrollbar_drag.filter(|sb| sb.pane_id == pane_id);
        let thumb_top = active_drag.map_or(metrics_top, |sb| sb.current_top_px);
        let thumb_bg = if active_drag.is_some() {
            t.accent_hsla().opacity(0.75)
        } else if snap.display_offset > 0 {
            t.fg_hsla().opacity(0.36)
        } else {
            t.fg_hsla().opacity(0.14)
        };
        let is_dragging = active_drag.is_some();
        pane = pane.child(
            div()
                .id(("edda-pane-sb", pane_id.0))
                .absolute()
                .top(px(6.0))
                .bottom(px(6.0))
                .right(px(2.0))
                .w(px(8.0))
                .cursor(CursorStyle::Arrow)
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, event: &MouseDownEvent, _, cx| {
                        cx.stop_propagation();
                        this.begin_scrollbar_drag(pane_id, f32::from(event.position.y), cx);
                    }),
                )
                .child(
                    div()
                        .absolute()
                        .left(px(1.5))
                        .right(px(1.5))
                        .top(px(thumb_top))
                        .h(px(thumb_h))
                        .rounded(px(3.0))
                        .bg(thumb_bg)
                        .hover(move |s| {
                            if is_dragging {
                                s
                            } else {
                                s.bg(t.fg_hsla().opacity(0.50))
                            }
                        }),
                ),
        );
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

