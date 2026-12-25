//! Individual terminal pane viewport, prepaint HiDPI metrics, badges, and mouse forwarding.

use std::ops::Range;

use gpui::{
    AnyElement, App, Bounds, ClipboardItem, Context, CursorStyle, ElementInputHandler, Entity,
    InputHandler, InteractiveElement, IntoElement, MouseButton, MouseDownEvent, MouseMoveEvent,
    ObjectFit, ParentElement, Pixels, Point, ScrollDelta, ScrollEvent, SharedString,
    StatefulInteractiveElement, Styled, StyledImage, TextInputConfiguration, UTF16Selection,
    Window, canvas, div, img, px,
};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

use crate::app::{BroadcastMode, EddaApp, group_color};
use crate::i18n::strings;
use crate::pane::PaneId;
use crate::pty::{SearchMatch, TermSnapshot};
use crate::selection::{TextSelection, word_bounds_at};
use crate::theme::Theme;
use crate::ui::context_menu::ContextMenuTarget;
use crate::ui::ds;

use super::canvas::{
    CanvasFont, FilterContent, TerminalOverlay, render_live_filter_canvas, render_terminal_canvas,
};
use super::decor::resolve_cursor_paint_spec;

mod input;
use input::TerminalInputHandler;
#[cfg(test)]
use input::{accumulate_scroll_lines, snap_wide_col_start};
#[cfg(test)]
mod tests;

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
    let terminal_theme = snap.map_or(t, |s| t.for_terminal(s.colors));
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
        .filter(|h| {
            h.pane_id == pane_id && active_live_filter.is_none() && !app.has_active_overlay()
        })
        .map(|h| (h.row, h.start_col, h.end_col));
    let diff_baseline = app.pane_diff_baselines.get(&pane_id);

    let lines_col: AnyElement = if let Some(filter) = active_live_filter {
        if filter.matched_lines.is_empty() {
            div()
                .flex_1()
                .w_full()
                .min_w_0()
                .min_h_0()
                .overflow_hidden()
                .font_family(font_family.clone())
                .text_size(px(font_size_px))
                .line_height(px(line_h))
                .pt(ds::space::md())
                .text_color(t.muted_hsla())
                .child(SharedString::from(format!(
                    "{} «{}» {}",
                    s.pane_no_matching_lines,
                    filter.input.text.trim(),
                    s.pane_esc_to_return
                )))
                .into_any_element()
        } else {
            let viewport_rows = snap.map_or(40, |s| s.lines.len().max(1));
            let query_lower = if filter.compiled_regex.is_none() {
                filter.input.text.trim().to_lowercase()
            } else {
                String::new()
            };
            render_live_filter_canvas(
                pane_id,
                FilterContent {
                    lines: filter.matched_lines.clone(),
                    visible: filter.visible_range(viewport_rows),
                    query_lower,
                    compiled_regex: filter.compiled_regex.clone(),
                },
                CanvasFont {
                    font_family: font_family.clone(),
                    font_size_px,
                    cell_w: app.cell_width_px(),
                    ligatures: app.config.font.ligatures,
                    line_h,
                },
                terminal_theme,
                app.render_caches.clone(),
            )
        }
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
            TerminalOverlay {
                cursor,
                hover_link,
                active_sel,
                search_matches,
                active_match,
            },
            CanvasFont {
                font_family: font_family.clone(),
                font_size_px,
                cell_w: app.cell_width_px(),
                ligatures: app.config.font.ligatures,
                line_h,
            },
            terminal_theme,
            painted_layouts,
            render_caches,
        )
    } else {
        div()
            .flex_1()
            .w_full()
            .min_w_0()
            .min_h_0()
            .into_any_element()
    };

    let pane_group = app.pane_groups.get(&pane_id).copied();
    let is_broadcast_target = app.is_pane_broadcast_target(pane_id);
    let is_dimmed = multiple_panes && !is_focused && !is_broadcast_target;

    let mut pane =
        input::surface(app, pane_id, hover_link.is_some(), terminal_theme, cx).child(lines_col);

    if active_live_filter.is_none()
        && let Some(snap) = snap
    {
        let cell_w = app
            .painted_layouts
            .borrow()
            .get(&pane_id)
            .and_then(|l| l.cell_w)
            .unwrap_or_else(|| app.cell_width_px());
        let pad_x = app.config.window.padding_x;
        let pad_y = app.config.window.padding_y;
        let pane_bounds = app.pane_rect(pane_id);
        for placement in &snap.images {
            let left = pad_x + placement.col as f32 * cell_w;
            let top = pad_y + placement.vis_row * line_h;
            let raw_w = placement.cols * cell_w;
            let raw_h = placement.rows * line_h;
            let Some((clip_left, clip_top, clip_w, clip_h)) =
                clip_image_rect(left, top, raw_w, raw_h, pad_x, pad_y, pane_bounds)
            else {
                continue;
            };
            let Some(frame) = app.terminal_images.resolve(&placement.image) else {
                continue;
            };
            pane = pane.child(
                div()
                    .absolute()
                    .left(px(clip_left))
                    .top(px(clip_top))
                    .w(px(clip_w))
                    .h(px(clip_h))
                    .overflow_hidden()
                    .child(
                        img(frame)
                            .absolute()
                            .left(px(left - clip_left))
                            .top(px(top - clip_top))
                            .w(px(raw_w))
                            .h(px(raw_h))
                            .object_fit(ObjectFit::Contain),
                    ),
            );
        }

        if snap.exited {
            let is_ssh = app.pane_ssh.contains_key(&pane_id);
            let label: SharedString = if is_ssh {
                format!("{}{}", s.pane_process_exited, s.pane_reconnect).into()
            } else {
                s.pane_process_exited.into()
            };
            let mut badge = div()
                .id(("pane-exited", pane_id.0))
                .absolute()
                .bottom(ds::space::lg())
                .right(ds::space::lg())
                .px(ds::space::md())
                .py(ds::space::xs())
                .rounded(ds::radius::md())
                .bg(t.panel_hsla())
                .border_1()
                .border_color(if is_ssh {
                    t.accent_hsla()
                } else {
                    t.danger_hsla()
                })
                .text_size(ds::text::xs())
                .text_color(if is_ssh {
                    t.accent_hsla()
                } else {
                    t.danger_hsla()
                })
                .child(label);
            if is_ssh {
                badge = badge.cursor_pointer().on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, window, cx| {
                        this.reconnect_ssh_pane(pane_id, window, cx);
                    }),
                );
            }
            pane = pane.child(badge);
        }

        if is_focused
            && !app.has_active_overlay()
            && app.renaming.is_none()
            && let Some(preedit) = app.ime_marked_text.as_deref().filter(|s| !s.is_empty())
        {
            let left = pad_x + snap.cursor_col as f32 * cell_w;
            let top = pad_y + snap.cursor_row as f32 * line_h;
            pane = pane.child(
                div()
                    .absolute()
                    .left(px(left))
                    .top(px(top))
                    .h(px(line_h))
                    .bg(t.panel_hsla())
                    .border_b_2()
                    .border_color(t.accent_hsla())
                    .font_family(font_family)
                    .text_size(px(font_size_px))
                    .line_height(px(line_h))
                    .text_color(t.fg_hsla())
                    .whitespace_nowrap()
                    .child(SharedString::from(preedit.to_owned())),
            );
        }
    }

    if is_focused && !app.has_active_overlay() && app.renaming.is_none() {
        let focus = app.focus.clone();
        let entity = cx.entity();
        pane = pane.child(
            canvas(
                |_, _, _| {},
                move |bounds, _, window, cx| {
                    window.handle_input(&focus, TerminalInputHandler::new(bounds, entity), cx);
                },
            )
            .absolute()
            .inset_0(),
        );
    }

    if is_dimmed {
        pane = pane.child(div().absolute().inset_0().bg(t.bar_hsla().opacity(0.07)));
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

    if app
        .context_menu
        .as_ref()
        .is_some_and(|m| m.hovered_send_target == Some(pane_id))
    {
        pane = pane.child(
            div()
                .absolute()
                .inset_0()
                .bg(t.accent_hsla().opacity(0.08))
                .border_2()
                .border_color(t.accent_hsla()),
        );
    }

    let grant_scope = app.pane_grant_scope(pane_id);
    let is_shared = app.config.control.enabled && grant_scope != tieline::CapabilityScope::None;
    let has_diff_baseline = diff_baseline.is_some();
    if pane_group.is_some() || is_shared || has_diff_baseline {
        let mut badges = div()
            .absolute()
            .top(ds::space::sm())
            .right(ds::space::md())
            .flex()
            .items_center()
            .gap(ds::space::xs());
        if has_diff_baseline {
            let diff_color = t.success_hsla();
            badges = badges.child(
                ds::tinted_badge(s.pane_diff_ready, diff_color)
                    .id(("pane-diff-badge", pane_id.0))
                    .cursor_pointer()
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, _, cx| {
                            cx.stop_propagation();
                            this.clear_pane_diff_baseline(pane_id, cx);
                        }),
                    ),
            );
        }
        if is_shared {
            use crate::ui::titlebar::icons;
            let glyph = if grant_scope.allows_write() {
                icons::PENCIL
            } else {
                icons::EYE
            };
            badges = badges.child(
                div()
                    .id(("pane-access", pane_id.0))
                    .size(px(22.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(ds::radius::md())
                    .cursor_pointer()
                    .hover(move |style| style.bg(t.row_hover_hsla()))
                    .child(icons::icon(glyph, 15., t.muted_hsla()))
                    .tooltip(ds::tooltip(
                        crate::ui::context_menu::access_tooltip(app, pane_id),
                        t,
                    ))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, event: &MouseDownEvent, window, cx| {
                            cx.stop_propagation();
                            this.focus_pane(pane_id, window, cx);
                            this.open_context_menu(
                                ContextMenuTarget::Pane(pane_id),
                                event.position,
                                cx,
                            );
                            if let Some(menu) = this.context_menu.as_mut() {
                                menu.access_only = true;
                            }
                        }),
                    ),
            );
        }
        if let Some(group) = pane_group {
            let g_color = group_color(group, t);
            let badge = ds::tinted_badge(format!("G{group}"), g_color);
            badges = badges.child(if is_broadcast_target {
                badge.bg(g_color.opacity(0.28)).border_color(g_color)
            } else {
                badge
            });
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
        let dragging = active_drag.is_some();
        let scrolled = snap.display_offset > 0;
        let color = move |hovered| ds::scrollbar::thumb_color(t, dragging, hovered, scrolled);
        pane = pane.child(
            div()
                .id(("edda-pane-sb", pane_id.0))
                .absolute()
                .top(ds::space::sm())
                .bottom(ds::space::sm())
                .right(ds::space::xxs())
                .w(ds::space::md())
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
                        .left(px(ds::scrollbar::INSET))
                        .right(px(ds::scrollbar::INSET))
                        .top(px(thumb_top))
                        .h(px(thumb_h))
                        .rounded(ds::radius::xs())
                        .bg(color(false))
                        .hover(move |s| s.bg(color(true))),
                ),
        );
    }

    pane
}

/// Clips a terminal image placement rect to the padded pane viewport.
///
/// Clamps `left`/`top` against `pad_x`/`pad_y` even when `pane_bounds` is `None`,
/// and returns `None` if the clipped rectangle has non-positive width or height.
pub(crate) fn clip_image_rect(
    left: f32,
    top: f32,
    raw_w: f32,
    raw_h: f32,
    pad_x: f32,
    pad_y: f32,
    pane_bounds: Option<(f32, f32, f32, f32)>,
) -> Option<(f32, f32, f32, f32)> {
    if !(left.is_finite()
        && top.is_finite()
        && raw_w.is_finite()
        && raw_h.is_finite()
        && pad_x.is_finite()
        && pad_y.is_finite()
        && raw_w > 0.0
        && raw_h > 0.0)
    {
        return None;
    }
    let cl = left.max(pad_x);
    let ct = top.max(pad_y);
    let (cr, cb) = if let Some((_, _, pw, ph)) = pane_bounds {
        if !pw.is_finite() || !ph.is_finite() {
            return None;
        }
        (
            (left + raw_w).min(pw - pad_x),
            (top + raw_h).min(ph - pad_y),
        )
    } else {
        (left + raw_w, top + raw_h)
    };
    let cw = cr - cl;
    let ch = cb - ct;
    if cw.is_finite() && ch.is_finite() && cw > 0.0 && ch > 0.0 {
        Some((cl, ct, cw, ch))
    } else {
        None
    }
}
