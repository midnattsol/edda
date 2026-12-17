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
    for span in &line.spans {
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
                t,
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
            t,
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
        .child(lines_col);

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
            pane = pane.child(
                div()
                    .absolute()
                    .left(px(clip_left))
                    .top(px(clip_top))
                    .w(px(clip_w))
                    .h(px(clip_h))
                    .overflow_hidden()
                    .child(
                        img(placement.image.clone())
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
    let is_shared = grant_scope != tieline::CapabilityScope::None;
    let has_diff_baseline = diff_baseline.is_some();
    let pane_prot = app.pane_protection(pane_id);
    let show_pane_shield = pane_prot.protected
        || app.config.security.sandbox.mode != crate::config::SandboxModeConfig::Off;
    if pane_group.is_some() || is_shared || has_diff_baseline || show_pane_shield {
        let mut badges = div()
            .absolute()
            .top(ds::space::sm())
            .right(ds::space::md())
            .flex()
            .items_center()
            .gap(ds::space::xs());
        if show_pane_shield {
            let cov = crate::ui::titlebar::pane_coverage_summary(app, Some(pane_id));
            let variant = ds::ShieldVariant::from_posture(pane_prot.protected, cov.headline);
            let group_name = app
                .tabs
                .iter()
                .find(|tb| tb.root.contains(pane_id))
                .and_then(|tb| tb.group_id)
                .and_then(|gid| app.tab_group(gid))
                .map(|g| g.name.as_str());
            let tip = crate::ui::titlebar::execution_coverage_tooltip(
                pane_prot,
                group_name,
                &cov,
                app.language(),
            );
            badges = badges.child(
                ds::shield_indicator(
                    ("edda-pane-shield", pane_id.0),
                    variant,
                    13.0,
                    true,
                    app.language(),
                    t,
                )
                .tooltip(ds::tooltip(tip, t)),
            );
        }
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
            let (ai_label, ai_color): (&'static str, gpui::Hsla) = match grant_scope {
                tieline::CapabilityScope::ReadOnly => ("AI RO", t.info_hsla()),
                _ => ("AI RW", t.accent_hsla()),
            };
            badges = badges.child(ds::tinted_badge(ai_label, ai_color));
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
                        .left(px(1.5))
                        .right(px(1.5))
                        .top(px(thumb_top))
                        .h(px(thumb_h))
                        .rounded(ds::radius::xs())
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

#[cfg(test)]
mod tests {
    use gpui::{ScrollDelta, point, px};

    use super::{accumulate_scroll_lines, clip_image_rect};

    #[test]
    fn clip_image_rect_in_bounds() {
        let res = clip_image_rect(
            20.0,
            30.0,
            120.0,
            80.0,
            10.0,
            8.0,
            Some((0.0, 0.0, 400.0, 300.0)),
        );
        assert_eq!(res, Some((20.0, 30.0, 120.0, 80.0)));
    }

    #[test]
    fn clip_image_rect_scrolled_partially_above_and_below() {
        // Partially scrolled above top padding (top = -12, pad_y = 8 => 20px cropped off top)
        let above = clip_image_rect(
            20.0,
            -12.0,
            120.0,
            80.0,
            10.0,
            8.0,
            Some((0.0, 0.0, 400.0, 300.0)),
        );
        assert_eq!(above, Some((20.0, 8.0, 120.0, 60.0)));

        // Partially scrolled below bottom padding (ph = 300, pad_y = 8 => bottom edge = 292)
        let below = clip_image_rect(
            20.0,
            250.0,
            120.0,
            80.0,
            10.0,
            8.0,
            Some((0.0, 0.0, 400.0, 300.0)),
        );
        assert_eq!(below, Some((20.0, 250.0, 120.0, 42.0)));

        // Partially scrolled past right edge
        let right = clip_image_rect(
            350.0,
            30.0,
            120.0,
            80.0,
            10.0,
            8.0,
            Some((0.0, 0.0, 400.0, 300.0)),
        );
        assert_eq!(right, Some((350.0, 30.0, 40.0, 80.0)));
    }

    #[test]
    fn clip_image_rect_completely_off_screen_returns_none() {
        assert_eq!(
            clip_image_rect(
                20.0,
                -80.0,
                120.0,
                80.0,
                10.0,
                8.0,
                Some((0.0, 0.0, 400.0, 300.0))
            ),
            None
        );
        assert_eq!(
            clip_image_rect(
                20.0,
                295.0,
                120.0,
                80.0,
                10.0,
                8.0,
                Some((0.0, 0.0, 400.0, 300.0))
            ),
            None
        );
        assert_eq!(
            clip_image_rect(
                390.0,
                30.0,
                120.0,
                80.0,
                10.0,
                8.0,
                Some((0.0, 0.0, 400.0, 300.0))
            ),
            None
        );
        assert_eq!(
            clip_image_rect(
                20.0,
                30.0,
                0.0,
                80.0,
                10.0,
                8.0,
                Some((0.0, 0.0, 400.0, 300.0))
            ),
            None
        );
    }

    #[test]
    fn clip_image_rect_narrow_or_short_pane_returns_none() {
        // pw == 2 * pad_x -> zero inner width
        assert_eq!(
            clip_image_rect(
                10.0,
                8.0,
                100.0,
                80.0,
                10.0,
                8.0,
                Some((0.0, 0.0, 20.0, 300.0))
            ),
            None
        );
        // pw < 2 * pad_x -> negative inner width
        assert_eq!(
            clip_image_rect(
                10.0,
                8.0,
                100.0,
                80.0,
                10.0,
                8.0,
                Some((0.0, 0.0, 12.0, 300.0))
            ),
            None
        );
        // ph <= 2 * pad_y
        assert_eq!(
            clip_image_rect(
                10.0,
                8.0,
                100.0,
                80.0,
                10.0,
                8.0,
                Some((0.0, 0.0, 400.0, 16.0))
            ),
            None
        );
    }

    #[test]
    fn clip_image_rect_without_pane_bounds_still_clamps_to_padding() {
        // In-bounds with None
        assert_eq!(
            clip_image_rect(20.0, 30.0, 120.0, 80.0, 10.0, 8.0, None),
            Some((20.0, 30.0, 120.0, 80.0))
        );
        // Partially above pad_y and left of pad_x
        assert_eq!(
            clip_image_rect(4.0, -10.0, 100.0, 50.0, 10.0, 8.0, None),
            Some((10.0, 8.0, 94.0, 32.0))
        );
        // Completely clipped above pad_y even with pane_bounds == None
        assert_eq!(
            clip_image_rect(20.0, -50.0, 100.0, 50.0, 10.0, 8.0, None),
            None
        );
        // Completely clipped left of pad_x even with pane_bounds == None
        assert_eq!(
            clip_image_rect(-95.0, 20.0, 100.0, 50.0, 10.0, 8.0, None),
            None
        );
    }

    #[test]
    fn clip_image_rect_non_finite_inputs_return_none() {
        let bounds = Some((0.0, 0.0, 400.0, 300.0));
        assert_eq!(
            clip_image_rect(f32::NAN, 30.0, 100.0, 80.0, 10.0, 8.0, bounds),
            None
        );
        assert_eq!(
            clip_image_rect(20.0, f32::NAN, 100.0, 80.0, 10.0, 8.0, bounds),
            None
        );
        assert_eq!(
            clip_image_rect(20.0, 30.0, f32::NAN, 80.0, 10.0, 8.0, bounds),
            None
        );
        assert_eq!(
            clip_image_rect(20.0, 30.0, 100.0, f32::NAN, 10.0, 8.0, bounds),
            None
        );
        assert_eq!(
            clip_image_rect(20.0, 30.0, 100.0, 80.0, f32::NAN, 8.0, bounds),
            None
        );
        assert_eq!(
            clip_image_rect(20.0, 30.0, 100.0, 80.0, 10.0, f32::NAN, bounds),
            None
        );
        assert_eq!(
            clip_image_rect(
                20.0,
                30.0,
                100.0,
                80.0,
                10.0,
                8.0,
                Some((0.0, 0.0, f32::NAN, 300.0))
            ),
            None
        );
        assert_eq!(
            clip_image_rect(
                20.0,
                30.0,
                100.0,
                80.0,
                10.0,
                8.0,
                Some((0.0, 0.0, 400.0, f32::NAN))
            ),
            None
        );
        assert_eq!(
            clip_image_rect(20.0, 30.0, f32::INFINITY, 80.0, 10.0, 8.0, None),
            None
        );
        assert_eq!(
            clip_image_rect(20.0, 30.0, 100.0, f32::INFINITY, 10.0, 8.0, None),
            None
        );
        assert_eq!(
            clip_image_rect(f32::NEG_INFINITY, 30.0, 100.0, 80.0, 10.0, 8.0, bounds),
            None
        );
        assert_eq!(
            clip_image_rect(
                20.0,
                30.0,
                100.0,
                80.0,
                10.0,
                8.0,
                Some((0.0, 0.0, f32::INFINITY, 300.0))
            ),
            None
        );
    }

    #[test]
    fn accumulate_scroll_lines_accumulates_fractional_pixels_and_resets_cleanly() {
        let mut accum = 0.0;
        let line_h = 20.0;

        // Sub-line trackpad events accumulate across calls until reaching 1 line step.
        assert_eq!(
            accumulate_scroll_lines(
                &mut accum,
                ScrollDelta::Pixels(point(px(0.0), px(8.0))),
                line_h
            ),
            0
        );
        assert!((accum - 8.0).abs() < 1e-5);
        assert_eq!(
            accumulate_scroll_lines(
                &mut accum,
                ScrollDelta::Pixels(point(px(0.0), px(8.0))),
                line_h
            ),
            0
        );
        assert!((accum - 16.0).abs() < 1e-5);
        assert_eq!(
            accumulate_scroll_lines(
                &mut accum,
                ScrollDelta::Pixels(point(px(0.0), px(8.0))),
                line_h
            ),
            1
        );
        assert!((accum - 4.0).abs() < 1e-5);

        // Direction reversal discards the prior positive remainder.
        assert_eq!(
            accumulate_scroll_lines(
                &mut accum,
                ScrollDelta::Pixels(point(px(0.0), px(-10.0))),
                line_h
            ),
            0
        );
        assert!((accum - (-10.0)).abs() < 1e-5);
        assert_eq!(
            accumulate_scroll_lines(
                &mut accum,
                ScrollDelta::Pixels(point(px(0.0), px(-15.0))),
                line_h
            ),
            -1
        );
        assert!((accum - (-5.0)).abs() < 1e-5);

        // Zero and non-finite pixel deltas do not disturb the accumulator.
        assert_eq!(
            accumulate_scroll_lines(
                &mut accum,
                ScrollDelta::Pixels(point(px(0.0), px(0.0))),
                line_h
            ),
            0
        );
        assert_eq!(
            accumulate_scroll_lines(
                &mut accum,
                ScrollDelta::Pixels(point(px(0.0), px(f32::NAN))),
                line_h
            ),
            0
        );
        assert!((accum - (-5.0)).abs() < 1e-5);

        // Discrete line deltas reset accumulator and preserve sign for small non-zero values.
        assert_eq!(
            accumulate_scroll_lines(&mut accum, ScrollDelta::Lines(point(0.0, 0.1)), line_h),
            1
        );
        assert_eq!(accum, 0.0);
        assert_eq!(
            accumulate_scroll_lines(&mut accum, ScrollDelta::Lines(point(0.0, -0.1)), line_h),
            -1
        );
        assert_eq!(
            accumulate_scroll_lines(&mut accum, ScrollDelta::Lines(point(0.0, 2.0)), line_h),
            6
        );
        assert_eq!(
            accumulate_scroll_lines(&mut accum, ScrollDelta::Lines(point(0.0, 0.0)), line_h),
            0
        );
    }

    #[test]
    fn snap_wide_col_start_includes_wide_char_from_second_cell() {
        use crate::pty::{TermCursorShape, TermLine, TermSnapshot, TermSpan};
        use crate::selection::TextSelection;
        use crate::theme::TermColor;

        let snap = TermSnapshot {
            generation: 1,
            title: String::new(),
            cursor_col: 0,
            cursor_row: 0,
            cursor_visible: false,
            cursor_shape: TermCursorShape::Block,
            cursor_blinking: false,
            display_offset: 0,
            history_size: 0,
            viewport_top_abs: 0,
            exited: false,
            progress: None,
            last_exit_code: None,
            osc7: None,
            lines: vec![
                TermLine {
                    spans: vec![TermSpan {
                        text: "a中x".to_owned(),
                        fg: TermColor::DefaultFg,
                        ..Default::default()
                    }],
                },
                TermLine {
                    spans: vec![TermSpan {
                        text: "👨‍💻 ok".to_owned(),
                        fg: TermColor::DefaultFg,
                        ..Default::default()
                    }],
                },
            ],
            images: Vec::new(),
        };

        // Row 0: "a" at col 0, "中" at [1, 3), "x" at col 3.
        assert_eq!(super::snap_wide_col_start(Some(&snap), 0, 0), 0);
        assert_eq!(super::snap_wide_col_start(Some(&snap), 0, 1), 1);
        assert_eq!(super::snap_wide_col_start(Some(&snap), 0, 2), 1);
        assert_eq!(super::snap_wide_col_start(Some(&snap), 0, 3), 3);

        let anchor_col = super::snap_wide_col_start(Some(&snap), 0, 2);
        let sel = TextSelection {
            pane_id: crate::pane::PaneId(1),
            anchor: (0, anchor_col),
            head: (0, 4),
            dragging: false,
            rectangular: false,
        };
        assert_eq!(sel.extract_text(&snap).as_deref(), Some("中x"));

        // Row 1: "👨‍💻" at [0, 2). Dragging from 2nd cell (col 1) snaps to col 0.
        assert_eq!(super::snap_wide_col_start(Some(&snap), 1, 1), 0);
    }
}
