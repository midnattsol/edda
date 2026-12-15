//! Mission Control — full-viewport adaptive Exposé grid for monitoring & interacting
//! with every open terminal pane across all tabs and tab groups.

mod bars;
mod card;
mod card_footer;
mod card_header;
mod card_menu;
mod chrome;
mod state;
#[cfg(test)]
mod tests;
mod toolbar;
mod widgets;

use gpui::{
    Context, FontWeight, InteractiveElement, MouseButton, ParentElement, ScrollEvent, SharedString,
    StatefulInteractiveElement, Styled, Window, div, px,
};

use crate::app::EddaApp;
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::TITLEBAR_HEIGHT;

#[cfg(unix)]
pub use state::sort_detached_sessions;
pub use state::{
    MissionControlState, StatusFilter, collect_mission_cards_with_counts, filter_detached_sessions,
    next_grant_scope,
};

use bars::render_secondary_bars;
use card::render_pane_card;
use card_menu::render_card_context_menu;
use chrome::{render_footer_and_drawer, render_new_pane_ghost_card};
use state::{GridDensity, adjust_lightness};
use toolbar::render_header_bar;

/// Keep the last panel's launcher available even when another overlay closes.
pub(crate) fn render_empty(app: &EddaApp, t: Theme, cx: &mut Context<EddaApp>) -> gpui::Div {
    let has_sessions = !app.detached_sessions.is_empty();
    let extra = if has_sessions { 30. + ds::space::LG } else { 0. };
    div()
        .flex_1()
        .min_h_0()
        .bg(adjust_lightness(t.bar_hsla(), -0.04))
        .p(ds::space::xl())
        .flex()
        .flex_col()
        .gap(ds::space::lg())
        .child(
            div()
                .text_size(ds::text::xl())
                .font_weight(FontWeight::BOLD)
                .child("Mission Control"),
        )
        .child(
            div()
                .flex_1()
                .min_h_0()
                .flex()
                .items_center()
                .justify_center()
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .items_center()
                        .gap(ds::space::lg())
                        .size_full()
                        .max_w(px(440.))
                        .max_h(px(280. + extra))
                        .child(
                            div()
                                .w_full()
                                .flex_1()
                                .min_h_0()
                                .flex()
                                .child(render_new_pane_ghost_card(
                                    None, "Enter", app.font_family.clone(), app.language(), t, cx,
                                )),
                        )
                        .children(has_sessions.then(|| toolbar::detached_button(app, false, t, cx))),
                ),
        )
}

pub fn render_mission_control(
    app: &mut EddaApp,
    t: Theme,
    window: &Window,
    cx: &mut Context<EddaApp>,
) -> Option<gpui::Stateful<gpui::Div>> {
    let (mut cards, counts) =
        collect_mission_cards_with_counts(app, app.mission_control.as_ref()?, t);
    let total = cards.len();
    let size = window.viewport_size();
    app.mission_control
        .as_mut()?
        .set_viewport(size.width.into(), size.height.into(), total);
    let state = app.mission_control.as_mut()?;
    state.preview_panes.clear();
    if state.status_filter != StatusFilter::Detached {
        let visible = state.visible_range(total);
        state.preview_panes.extend(cards[visible].iter().map(|card| card.pane_id));
    }
    app.refresh_mission_previews();
    let state = app.mission_control.as_ref()?;
    let mono_font = app.font_family.clone();
    let lang = app.language();
    let s = crate::i18n::strings(lang);
    let (cols, vis_rows) = state.grid(total);
    let selected = if total == 0 {
        0
    } else {
        state.selected.min(total - 1)
    };
    let active_pins = state
        .pinned_panes
        .iter()
        .filter(|pid| app.panes.contains_key(pid))
        .count();
    let focus_active = state.focus_mode && active_pins > 0;
    let is_live_any = state
        .interactive_pane
        .is_some_and(|pid| app.panes.contains_key(&pid));

    let canvas_bg = adjust_lightness(t.bar_hsla(), -0.04);
    let terminal_bg = adjust_lightness(t.bg_hsla(), -0.025);
    let control_bg = t.bar_hsla().opacity(0.8);
    let group_for_new = state.group_filter;

    let header = render_header_bar(
        app,
        state,
        &cards,
        &counts,
        active_pins,
        focus_active,
        terminal_bg,
        control_bg,
        t,
        cx,
    );
    let (group_bar, broadcast_bar) = render_secondary_bars(app, state, &cards, terminal_bg, t, cx);
    let gap = if state.density == GridDensity::Compact {
        ds::space::md()
    } else {
        ds::space::lg()
    };
    let mut grid = div()
        .flex()
        .flex_col()
        .gap(gap)
        .flex_1()
        .min_h(px(0.0))
        .overflow_hidden();

    let has_groups = !app.tab_groups.is_empty();
    let show_ghost_new = state.filter.text.trim().is_empty()
        && state.status_filter == StatusFilter::All
        && !focus_active;
    let render_cols = if total == 1 && show_ghost_new && state.width >= 600. {
        2
    } else {
        cols
    };

    if state.status_filter == StatusFilter::Detached {
        let is_en = lang == crate::i18n::Language::En;
        if app.detached_sessions.is_empty() {
            grid = grid.child(
                div()
                    .flex_1()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_size(ds::text::xl())
                    .text_color(t.muted_hsla())
                    .child(if is_en {
                        "No detached sessions in background daemon."
                    } else {
                        "No hay sesiones en segundo plano en el daemon."
                    }),
            );
        } else {
            let filtered_detached =
                state::filter_detached_sessions(&app.detached_sessions, &state.filter.text);
            let count = filtered_detached.len();
            if count > 0 {
                use crate::ui::ds::{ButtonTone, compact_button, space};
                let restore = if is_en { "Reattach" } else { "Recuperar" };
                let terminate = if is_en { "Terminate" } else { "Terminar" };
                let actions = div()
                    .flex()
                    .flex_shrink_0()
                    .items_center()
                    .gap(space::md())
                    .child(
                        div()
                            .flex_1()
                            .text_color(t.muted_hsla())
                            .text_size(ds::text::base())
                            .child(format!("{count} / {}", app.detached_sessions.len())),
                    )
                    .child(
                        compact_button(
                            "mc-detached-reattach-all",
                            format!("{restore} ({count})"),
                            ButtonTone::Accent,
                            t,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, window, cx| {
                                cx.stop_propagation();
                                this.reattach_filtered_sessions(window, cx);
                            }),
                        ),
                    )
                    .child(
                        compact_button(
                            "mc-detached-kill-all",
                            format!("{terminate} ({count})…"),
                            ButtonTone::Danger,
                            t,
                        )
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                cx.stop_propagation();
                                this.request_terminate_detached(None, cx);
                            }),
                        ),
                    );
                grid = grid.child(actions);
            }
            if filtered_detached.is_empty() {
                grid = grid.child(
                    div()
                        .flex_1()
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(ds::text::xl())
                        .text_color(t.muted_hsla())
                        .child(s.mc_empty_filters),
                );
            } else {
                let det_selected = state
                    .selected
                    .min(filtered_detached.len().saturating_sub(1));
                let mut list_col = div()
                    .id("mc-detached-list")
                    .track_scroll(&state.detached_scroll)
                    .flex_1()
                    .min_h(px(0.0))
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .gap(ds::space::md())
                    .w_full();
                for (det_idx, det) in filtered_detached.iter().enumerate() {
                    let daemon_id = det.daemon_pane_id;
                    let is_det_selected = det_idx == det_selected;
                    let proc_lbl = det.process_name.as_deref().unwrap_or("shell").to_owned();
                    let cwd_lbl = det
                        .cwd
                        .as_deref()
                        .map(state::shorten_display_cwd)
                        .unwrap_or_else(|| "~".to_owned());
                    let age_lbl = state::format_detached_age(det.detached_secs, is_en);
                    let mem_lbl = if det.memory_bytes > 0 {
                        format!(
                            " · {}",
                            crate::platform::format_memory_bytes(det.memory_bytes)
                        )
                    } else {
                        String::new()
                    };
                    let meta = format!("id:{daemon_id} · {age_lbl}{mem_lbl}");
                    list_col = list_col.child(
                        div()
                            .id(("mc-detached-row", daemon_id))
                            .w_full()
                            .flex_shrink_0()
                            .px(ds::space::lg())
                            .py(ds::space::md())
                            .rounded(ds::radius::lg())
                            .bg(if is_det_selected {
                                t.accent_hsla().opacity(0.08)
                            } else {
                                t.tab_active_hsla()
                            })
                            .border_1()
                            .border_color(if is_det_selected {
                                t.accent_hsla()
                            } else {
                                t.border_hsla()
                            })
                            .hover(move |st| st.border_color(t.accent_hsla().opacity(0.7)))
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(
                                    move |this, event: &gpui::MouseDownEvent, window, cx| {
                                        cx.stop_propagation();
                                        if event.click_count >= 2 {
                                            this.reattach_detached_session(daemon_id, window, cx);
                                        } else if let Some(mc) = this.mission_control.as_mut() {
                                            mc.selected = det_idx;
                                            cx.notify();
                                        }
                                    },
                                ),
                            )
                            .flex()
                            .items_center()
                            .justify_between()
                            .flex_wrap()
                            .gap(ds::space::lg())
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .gap(ds::space::xxs())
                                    .min_w(px(0.0))
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(ds::space::md())
                                            .child(
                                                div()
                                                    .text_size(ds::text::lg())
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(t.fg_hsla())
                                                    .child(SharedString::from(proc_lbl)),
                                            )
                                            .child(
                                                div()
                                                    .text_size(ds::text::sm())
                                                    .text_color(t.muted_hsla())
                                                    .min_w_0()
                                                    .truncate()
                                                    .child(SharedString::from(cwd_lbl)),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_size(ds::text::xs())
                                            .text_color(t.muted_hsla())
                                            .child(SharedString::from(meta)),
                                    ),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(ds::space::sm())
                                    .child(
                                        div()
                                            .id(("mc-detached-reattach", daemon_id))
                                            .px(ds::space::md())
                                            .py(ds::space::xs())
                                            .rounded(ds::radius::md())
                                            .bg(t.accent_hsla().opacity(0.18))
                                            .border_1()
                                            .border_color(t.accent_hsla().opacity(0.6))
                                            .hover(move |st| st.bg(t.accent_hsla().opacity(0.32)))
                                            .cursor_pointer()
                                            .text_size(ds::text::sm())
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(t.accent_hsla())
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(move |this, _, window, cx| {
                                                    cx.stop_propagation();
                                                    this.reattach_detached_session(
                                                        daemon_id, window, cx,
                                                    );
                                                }),
                                            )
                                            .child(if is_en {
                                                "Reattach ↵"
                                            } else {
                                                "Recuperar ↵"
                                            }),
                                    )
                                    .child(
                                        div()
                                            .id(("mc-detached-kill", daemon_id))
                                            .px(ds::space::md())
                                            .py(ds::space::xs())
                                            .rounded(ds::radius::md())
                                            .bg(t.danger_hsla().opacity(0.12))
                                            .border_1()
                                            .border_color(t.danger_hsla().opacity(0.45))
                                            .hover(move |st| st.bg(t.danger_hsla().opacity(0.24)))
                                            .cursor_pointer()
                                            .text_size(ds::text::sm())
                                            .text_color(t.danger_hsla())
                                            .on_mouse_down(
                                                MouseButton::Left,
                                                cx.listener(move |this, _, _, cx| {
                                                    cx.stop_propagation();
                                                    this.request_terminate_detached(
                                                        Some(daemon_id),
                                                        cx,
                                                    );
                                                }),
                                            )
                                            .child(if is_en {
                                                "Terminate…"
                                            } else {
                                                "Terminar…"
                                            }),
                                    ),
                            ),
                    );
                }
                grid = grid.child(list_col);
            }
        }
    } else if app.tabs.is_empty() && show_ghost_new {
        grid = grid.child(render_new_pane_ghost_card(
            None, "Ctrl+N", mono_font.clone(), lang, t, cx,
        ));
    } else if cards.is_empty() {
        grid = grid.child(
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_size(ds::text::xl())
                .text_color(t.muted_hsla())
                .child(s.mc_empty_filters),
        );
    } else {
        let visible = state.visible_range(total);
        let start_idx = visible.start;
        state::populate_card_previews(&mut cards[visible.clone()], app, state);
        let visible_slice = &cards[visible];
        let mut ghost_placed = false;

        for (row_offset, chunk) in visible_slice.chunks(cols).enumerate() {
            let mut row_el = div()
                .flex()
                .flex_row()
                .gap(gap)
                .w_full()
                .flex_1()
                .min_h(px(0.0));
            for (col_idx, card) in chunk.iter().enumerate() {
                let global_idx = start_idx + row_offset * cols + col_idx;
                let is_selected = global_idx == selected;
                let is_live = state.interactive_pane == Some(card.pane_id);
                let is_pinned = state.is_pinned(card.pane_id);
                let is_replying = state.replying_pane == Some(card.pane_id);
                row_el = row_el.child(render_pane_card(
                    card,
                    global_idx,
                    total,
                    state.history.contains_key(&card.pane_id),
                    is_selected,
                    is_live,
                    is_pinned,
                    is_replying,
                    state.density,
                    has_groups,
                    &state.reply_input,
                    mono_font.clone(),
                    app.config.font.ligatures,
                    terminal_bg,
                    lang,
                    t,
                    cx,
                ));
            }
            for _ in chunk.len()..render_cols {
                if show_ghost_new && !ghost_placed {
                    ghost_placed = true;
                    row_el = row_el.child(render_new_pane_ghost_card(
                        group_for_new,
                        "Ctrl+N",
                        mono_font.clone(),
                        lang,
                        t,
                        cx,
                    ));
                } else {
                    row_el = row_el.child(div().flex_1());
                }
            }
            grid = grid.child(row_el);
        }
    }

    let total_rows = total.div_ceil(cols);

    let (shortcuts_drawer, footer_bar) = render_footer_and_drawer(
        state,
        total_rows,
        vis_rows,
        is_live_any,
        mono_font.clone(),
        lang,
        t,
        cx,
    );
    let mut container = div()
        .id("edda-mission-control-backdrop")
        .occlude()
        .absolute()
        .top(px(TITLEBAR_HEIGHT))
        .left_0()
        .right_0()
        .bottom_0()
        .bg(canvas_bg)
        .px(if state.width < 670. {
            ds::space::md()
        } else {
            ds::space::xl()
        })
        .py(ds::space::md())
        .flex()
        .flex_col()
        .gap(ds::space::lg())
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    if std::mem::take(&mut mc.more_open) || mc.card_menu.take().is_some() {
                        cx.notify();
                        return;
                    }
                    if mc.interactive_pane.take().is_some() || mc.filter_focused {
                        mc.filter_focused = false;
                        cx.notify();
                        return;
                    }
                }
                this.mission_control = None;
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .on_mouse_down(
            MouseButton::Right,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut()
                    && mc.card_menu.take().is_some()
                {
                    cx.notify();
                }
            }),
        )
        .on_scroll(cx.listener(move |this, event: &ScrollEvent, _, cx| {
            cx.stop_propagation();
            if let Some(mc) = this.mission_control.as_mut()
                && mc.status_filter != StatusFilter::Detached
                && mc.card_menu.is_none() && !mc.more_open
                && mc.interactive_pane.is_none() && mc.replying_pane.is_none()
                && let delta = mc.wheel.steps(None, event.delta, false)
                && delta != 0 && mc.scroll_rows(-delta, total)
            {
                cx.notify();
            }
        }))
        .child(header);

    if state.status_filter != StatusFilter::Detached
        && let Some(gbar) = group_bar
    {
        container = container.child(gbar);
    }
    if let Some(bar) = broadcast_bar {
        container = container.child(bar);
    }

    container = container.child(grid);

    if let Some(drawer) = shortcuts_drawer {
        container = container.child(drawer);
    }

    container = container.child(footer_bar);

    if let Some(menu) = state.card_menu {
        container = container.child(render_card_context_menu(
            app, state, menu, mono_font, t, window, cx,
        ));
    }

    Some(container)
}
