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
    Context, InteractiveElement, IntoElement, MouseButton, ParentElement, ScrollEvent,
    SharedString, Styled, Window, div, px,
};

use crate::app::EddaApp;
use crate::theme::Theme;
use crate::ui::ds::TITLEBAR_HEIGHT;
use crate::ui::scroll_delta_steps;

pub use state::{
    MissionControlState, StatusFilter, adaptive_grid_cols, collect_mission_cards_with_counts,
    next_grant_scope,
};

use bars::render_secondary_bars;
use card::render_pane_card;
use card_menu::render_card_context_menu;
use chrome::{render_footer_and_drawer, render_new_pane_ghost_card};
use state::{GridDensity, adjust_lightness};
use toolbar::render_header_bar;

pub fn render_mission_control(
    app: &EddaApp,
    state: &MissionControlState,
    mono_font: SharedString,
    t: Theme,
    window: &Window,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let (cards, counts) = collect_mission_cards_with_counts(app, state, t);
    let lang = app.language();
    let s = crate::i18n::strings(lang);
    let total = cards.len();
    let cols = adaptive_grid_cols(total, state.density);
    let vis_rows = state.density.visible_rows();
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
    let (group_bar, broadcast_bar) = render_secondary_bars(app, state, total, terminal_bg, t, cx);
    let mut grid = div()
        .flex()
        .flex_col()
        .gap(px(if state.density == GridDensity::Compact {
            10.0
        } else {
            14.0
        }))
        .flex_1()
        .min_h(px(0.0))
        .overflow_hidden();

    let has_groups = !app.tab_groups.is_empty();
    let show_ghost_new = state.filter.text.trim().is_empty()
        && state.status_filter == StatusFilter::All
        && !focus_active;
    let render_cols = if total == 1 && show_ghost_new {
        2
    } else {
        cols
    };

    if cards.is_empty() {
        grid = grid.child(
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(13.5))
                .text_color(t.muted_hsla())
                .child(s.mc_empty_filters),
        );
    } else {
        let start_idx = state.scroll_row * cols;
        let visible_slice = &cards[start_idx.min(cards.len())..];
        let total_rows = total.div_ceil(cols);
        let rows_to_show = total_rows.min(vis_rows);
        let row_gap = if state.density == GridDensity::Compact {
            10.0
        } else {
            14.0
        };
        let mut ghost_placed = false;

        for (row_offset, chunk) in visible_slice.chunks(cols).take(rows_to_show).enumerate() {
            let mut row_el = div()
                .flex()
                .flex_row()
                .gap(px(row_gap))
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
                    is_selected,
                    is_live,
                    is_pinned,
                    is_replying,
                    state.density,
                    has_groups,
                    &state.reply_input,
                    mono_font.clone(),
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
        .px(px(22.0))
        .py(px(14.0))
        .flex()
        .flex_col()
        .gap(px(12.0))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    if mc.card_menu.take().is_some() {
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
            let delta = scroll_delta_steps(event.delta);
            if delta != 0
                && let Some(mc) = this.mission_control.as_mut()
                && mc.scroll_rows(delta, total)
            {
                cx.notify();
            }
        }))
        .child(header);

    if let Some(gbar) = group_bar {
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
            app,
            state,
            menu,
            mono_font,
            t,
            window,
            cx,
        ));
    }

    container
}
