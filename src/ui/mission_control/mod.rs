//! Mission Control — full-viewport adaptive Exposé grid for monitoring & interacting
//! with every open terminal pane across all tabs and tab groups.

mod bars;
mod card;
mod card_footer;
mod card_header;
mod card_menu;
mod chrome;
mod detached;
mod gallery;
mod layout;
mod perspective;
mod state;
#[cfg(test)]
mod tests;
mod toolbar;
mod widgets;

use gpui::{
    Context, FontWeight, InteractiveElement, MouseButton, ParentElement, ScrollEvent, Styled,
    Window, div, px,
};

use crate::app::EddaApp;
use crate::theme::Theme;
use crate::ui::ds;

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
use state::adjust_lightness;
use toolbar::render_header_bar;

/// Keep the last panel's launcher available even when another overlay closes.
pub(crate) fn render_empty(app: &EddaApp, t: Theme, cx: &mut Context<EddaApp>) -> gpui::Div {
    let has_sessions = !app.detached_sessions.is_empty();
    let extra = if has_sessions {
        30. + ds::space::LG
    } else {
        0.
    };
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
                        .child(div().w_full().flex_1().min_h_0().flex().child(
                            render_new_pane_ghost_card(
                                None,
                                "Enter",
                                app.font_family.clone(),
                                app.language(),
                                t,
                                cx,
                            ),
                        ))
                        .children(has_sessions.then(|| toolbar::detached_button(app, t, cx))),
                ),
        )
}

pub fn render_mission_control(
    app: &mut EddaApp,
    t: Theme,
    window: &Window,
    cx: &mut Context<EddaApp>,
) -> Option<gpui::Stateful<gpui::Div>> {
    let current = app.mission_control.as_ref()?;
    let detached = current.status_filter == StatusFilter::Detached;
    let (mut cards, counts) = if detached {
        Default::default()
    } else {
        collect_mission_cards_with_counts(app, current, t)
    };
    let total = cards.len();
    let size = window.viewport_size();
    app.mission_control
        .as_mut()?
        .set_viewport(size.width.into(), size.height.into(), total);
    let state = app.mission_control.as_mut()?;
    if let Some((started, _)) = state.transition {
        if started.elapsed().as_millis() < 380 {
            window.request_animation_frame();
        } else {
            state.transition = None;
        }
    }
    let sessions = if detached {
        filter_detached_sessions(&app.detached_sessions, &state.filter.text)
    } else {
        Vec::new()
    };
    let shown = if detached { sessions.len() } else { total };
    // Keep the keyboard target visible if an earlier tab closes or urgency changes.
    if state.gallery
        && let Some(id) = state.interactive_pane
    {
        if let Some(index) = cards.iter().position(|card| card.pane_id == id) {
            state.selected = index;
        } else {
            state.exit_live();
        }
    }
    state.clamp_selection(shown);
    state.gallery_order.clear();
    if state.gallery && !detached {
        state
            .gallery_order
            .extend(cards.iter().map(|card| card.pane_id));
    }
    let ghost = !detached
        && state.filter.text.trim().is_empty()
        && state.status_filter == StatusFilter::All
        && !(state.focus_mode
            && state
                .pinned_panes
                .iter()
                .any(|id| app.panes.contains_key(id)));
    let layout = layout::Layout::new(state, shown, ghost);
    state.preview_panes.clear();
    if !detached {
        state.preview_panes.extend(
            layout
                .indices
                .iter()
                .filter_map(|&i| cards.get(i).map(|c| c.pane_id)),
        );
    }
    let background = if detached {
        Some(detached::session_cards(
            app,
            app.mission_control.as_ref()?,
            &sessions,
            &layout,
            t,
            cx,
        ))
    } else {
        app.refresh_mission_previews();
        None
    };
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

    let canvas_bg = gpui::linear_gradient(
        180.,
        gpui::linear_color_stop(t.bg_hsla(), 0.),
        gpui::linear_color_stop(t.bar_hsla(), 1.),
    );
    let terminal_bg = t.bg_hsla().blend(t.bar_hsla().opacity(0.42));
    let control_bg = t.bar_hsla().opacity(0.8);
    let group_for_new = state.group_filter;

    let header = render_header_bar(
        app,
        state,
        &cards,
        shown,
        &counts,
        active_pins,
        focus_active,
        control_bg,
        t,
        cx,
    );
    let (group_bar, broadcast_bar) = render_secondary_bars(app, state, &cards, terminal_bg, t, cx);
    let mut grid = div().flex().flex_col().flex_1().min_h_0().overflow_hidden();
    let has_groups = !app.tab_groups.is_empty();
    if let Some(background) = background {
        grid = background;
    } else if app.tabs.is_empty() && ghost {
        grid = grid.child(render_new_pane_ghost_card(
            None,
            "Ctrl+N",
            mono_font.clone(),
            lang,
            t,
            cx,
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
        let mut stage = layout::stage();
        for &global_idx in &layout.indices {
            let slot = layout.slot(global_idx);
            let Some(card) = cards.get_mut(global_idx) else {
                stage = stage.child(slot.child(render_new_pane_ghost_card(
                    group_for_new,
                    "Ctrl+N",
                    mono_font.clone(),
                    lang,
                    t,
                    cx,
                )));
                continue;
            };
            state::populate_card_previews(std::slice::from_mut(card), app, state);
            let is_selected = global_idx == selected;
            let is_live = state.interactive_pane == Some(card.pane_id);
            let is_pinned = state.is_pinned(card.pane_id);
            let is_replying = state.replying_pane == Some(card.pane_id);
            let mut slot = if state.gallery && !is_selected {
                slot.child(perspective::side(
                    layout.projection(global_idx),
                    card.title.clone(),
                    std::mem::take(&mut card.preview),
                    mono_font.clone(),
                    t,
                ))
            } else {
                let pane = render_pane_card(
                    card,
                    global_idx,
                    total,
                    state.history.contains_key(&card.pane_id),
                    state.gallery,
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
                );

                slot.child(pane)
            };
            let pane_id = card.pane_id;
            if state.gallery && !is_selected {
                slot = slot.child(
                    div()
                        .absolute()
                        .inset_0()
                        .occlude()
                        .cursor_pointer()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |app, _, _, cx| {
                                cx.stop_propagation();
                                if let Some(mc) = &mut app.mission_control {
                                    mc.select_gallery(global_idx, Some(pane_id));
                                    cx.notify();
                                }
                            }),
                        ),
                );
            }
            stage = stage.child(slot);
        }
        if state.gallery {
            let card = &cards[selected];
            let details = card.cwd.as_deref().unwrap_or_default();
            grid = grid.child(gallery::heading(
                &card.title,
                details,
                selected,
                total,
                lang,
                state,
                t,
            ));
        }
        grid = grid.child(stage);
        if state.gallery && total > 1 {
            grid = grid.child(gallery::rail(state, total, t, cx, &cards, |i| {
                let card = &cards[i];
                let lines = app
                    .snapshots
                    .get(&card.pane_id)
                    .map(|s| s.lines.as_slice())
                    .unwrap_or_default();
                gallery::miniature(lines, &card.title, t)
            }));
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
    let footer_bar = if state.gallery
        && !state.filter_focused
        && !state.broadcast_mode
        && state.replying_pane.is_none()
        && !state.show_shortcuts
        && let Some(card) = cards.get(selected)
    {
        gallery::footer(card, is_live_any, lang, t, cx)
    } else {
        footer_bar
    };
    let mut container = div()
        .id("edda-mission-control-backdrop")
        .occlude()
        .absolute()
        .top_0()
        .left_0()
        .right_0()
        .bottom_0()
        .bg(canvas_bg)
        .px(if state.width < 670. {
            ds::space::md()
        } else {
            ds::space::xl()
        })
        .pb(ds::space::md())
        .flex()
        .flex_col()
        .gap(ds::space::md())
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
                && mc.card_menu.is_none()
                && !mc.more_open
                && (mc.gallery || mc.interactive_pane.is_none())
                && mc.replying_pane.is_none()
                && let delta = mc.wheel.steps(None, event.delta, false)
                && delta != 0
                && mc.scroll_rows(-delta, shown)
            {
                if mc.gallery && mc.interactive_pane.is_some() {
                    this.focus_gallery_selection();
                }
                cx.notify();
            }
        }))
        .children(state.gallery.then(|| {
            div()
                .absolute()
                .left(gpui::relative(0.25))
                .top(gpui::relative(0.23))
                .w(gpui::relative(0.5))
                .h(gpui::relative(0.25))
                .rounded_full()
                .shadow(vec![gpui::BoxShadow {
                    color: t.fg_hsla().opacity(0.075),
                    offset: gpui::point(px(0.), px(0.)),
                    blur_radius: px((state.width * 0.18).min(300.)),
                    spread_radius: px(12.),
                    inset: false,
                }])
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

    if !detached || !state.gallery || state.show_shortcuts || shown == 0 {
        container = container.child(footer_bar);
    }

    if let Some(menu) = state.card_menu {
        container = container.child(render_card_context_menu(
            app, state, menu, mono_font, t, window, cx,
        ));
    }

    Some(container)
}
