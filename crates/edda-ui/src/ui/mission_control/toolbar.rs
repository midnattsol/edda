//! Mission Control top header toolbar, tab-group filter strip, and broadcast bar.

use gpui::{
    Context, Div, FontWeight, Hsla, InteractiveElement, IntoElement, MouseButton, ParentElement,
    StatefulInteractiveElement, Styled, div, px,
};

use crate::app::EddaApp;
use crate::pane::PaneId;
use crate::pty::PaneLiveStatus;
use crate::theme::Theme;
use crate::ui::{ds, titlebar::icons};

use super::state::{
    GridDensity, MissionCard, MissionControlState, MissionCounts, SortMode, StatusFilter,
};
use crate::ui::ds::toolbar::{filter_pill, status_badge, toolbar_toggle};

pub(super) fn detached_button(
    app: &EddaApp,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl gpui::IntoElement {
    let count = app.detached_sessions.len();
    let en = app.language() == crate::i18n::Language::En;
    let on_click = cx.listener(|this, _: &gpui::MouseDownEvent, _, cx| {
        cx.stop_propagation();
        if this.mission_control.is_none() {
            // Opening the full overview also refreshes the session list.
            this.toggle_mission_control(cx);
        } else {
            this.refresh_detached_sessions(cx);
        }
        if let Some(mc) = this.mission_control.as_mut() {
            mc.status_filter.toggle(StatusFilter::Detached);
            mc.reset_view();
        }
        cx.notify();
    });
    let action = match (en, count) {
        (true, 1) => "Resume session",
        (true, _) => "Resume sessions",
        (false, 1) => "Recuperar sesión",
        (false, _) => "Recuperar sesiones",
    };
    ds::button::quiet_action("mc-resume-sessions", t)
        .flex_shrink_0()
        .gap(ds::space::sm())
        .text_size(ds::text::sm())
        .text_color(t.muted_hsla())
        .on_mouse_down(MouseButton::Left, on_click)
        .child(format!("{action} ({count})"))
        .child(
            ds::controls::chevron()
                .text_color(t.muted_hsla())
                .with_transformation(gpui::Transformation::rotate(gpui::radians(
                    -std::f32::consts::FRAC_PI_2,
                ))),
        )
        .into_any_element()
}

pub(super) struct OverviewCounts<'a> {
    pub(super) cards: &'a [MissionCard],
    pub(super) total: usize,
    pub(super) counts: &'a MissionCounts,
    pub(super) active_pins: usize,
    pub(super) focus_active: bool,
}

mod overview;
pub(super) fn render_header_bar(
    app: &EddaApp,
    state: &MissionControlState,
    overview: OverviewCounts<'_>,
    control_bg: Hsla,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let s = crate::i18n::strings(app.language());

    let en = app.language() == crate::i18n::Language::En;
    let narrow = state.width < 1020.;
    let tiny = state.width < 670.;
    let filter_active =
        state.filter_focused && state.replying_pane.is_none() && !state.broadcast_mode;
    let icon_button = |id: &'static str, image, tip: &'static str| {
        div()
            .id(id)
            .size(px(31.))
            .flex_shrink_0()
            .rounded(ds::radius::md())
            .flex()
            .items_center()
            .justify_center()
            .cursor_pointer()
            .hover(move |style| style.bg(t.fg_hsla().opacity(0.08)))
            .tooltip(ds::tooltip(tip.to_owned(), t))
            .child(icons::icon(image, 18., t.fg_hsla().opacity(0.82)))
    };
    let mut tools = div()
        .flex()
        .flex_shrink_0()
        .items_center()
        .gap(ds::space::xxs());
    if filter_active || !state.filter.text.is_empty() {
        tools = tools.child(
            div()
                .w(px(if tiny { 92. } else { 158. }))
                .h(px(30.))
                .px(ds::space::md())
                .rounded(ds::radius::md())
                .bg(t.fg_hsla().opacity(0.06))
                .flex()
                .items_center()
                .overflow_hidden()
                .text_size(ds::text::sm())
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        cx.stop_propagation();
                        if let Some(mc) = this.mission_control.as_mut() {
                            mc.focus_search();
                            this.reset_cursor_blink(cx);
                            cx.notify();
                        }
                    }),
                )
                .child(state.filter.render_scrollable(
                    "mc-filter-input",
                    Some(s.mc_filter_placeholder),
                    filter_active && app.cursor_blink_visible(),
                    t,
                )),
        );
    }
    tools = tools.child(agents_button(app, en, t, cx));
    let group_for_new = state.group_filter;
    tools = tools
        .child(
            icon_button(
                "mc-search",
                icons::SEARCH,
                if en { "Search" } else { "Buscar" },
            )
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| {
                    cx.stop_propagation();
                    if let Some(mc) = this.mission_control.as_mut() {
                        mc.focus_search();
                        this.reset_cursor_blink(cx);
                        cx.notify();
                    }
                }),
            ),
        )
        .child(
            icon_button("mc-new-tab", icons::ADD, s.mc_new_btn).on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    cx.stop_propagation();
                    if let Some(gid) = group_for_new {
                        this.new_tab_in_group(gid, window, cx);
                    } else {
                        this.new_tab(window, cx);
                    }
                    cx.notify();
                }),
            ),
        );

    let back = icon_button(
        "mc-close",
        icons::BACK,
        if en { "Back (Esc)" } else { "Volver (Esc)" },
    )
    .on_mouse_down(
        MouseButton::Left,
        cx.listener(|this, _, window, cx| {
            cx.stop_propagation();
            this.mission_control = None;
            window.focus(&this.focus, cx);
            cx.notify();
        }),
    );
    let detached = state.status_filter == StatusFilter::Detached;
    let mut bar = div()
        .flex_shrink_0()
        .h(px(if tiny { 42. } else { 51. }))
        .border_b_1()
        .border_color(t.fg_hsla().opacity(0.07))
        .flex()
        .items_center()
        .gap(ds::space::sm());
    // Mission Control owns the top row. Reserve space for AppKit's traffic lights.
    #[cfg(target_os = "macos")]
    {
        bar = bar.pl(px(72.));
    }
    bar = bar
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .child(back);
    if !tiny {
        bar = bar.child(
            div()
                .flex_shrink_0()
                .text_size(ds::text::title())
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.fg_hsla())
                .child("Mission Control"),
        );
    }
    let tab = |id: &'static str, label: &'static str, count: Option<usize>, active: bool| {
        div()
            .id(id)
            .h_full()
            .flex_shrink_0()
            .flex()
            .items_center()
            .gap(ds::space::sm())
            .border_b_1()
            .border_color(t.fg_hsla().opacity(if active { 0.85 } else { 0. }))
            .text_color(if active { t.fg_hsla() } else { t.muted_hsla() })
            .text_size(ds::text::lg())
            .hover(move |style| style.text_color(t.fg_hsla()))
            .cursor_pointer()
            .child(label)
            .child(
                div()
                    .text_size(ds::text::xs())
                    .text_color(t.muted_hsla())
                    .child(count.map_or_else(|| "—".to_owned(), |n| n.to_string())),
            )
    };
    let mut tabs = div().h_full().flex().items_center().gap(ds::space::xl());
    let panes = if detached {
        app.panes.len()
    } else {
        overview.counts.total
    };
    tabs = tabs.child(
        tab(
            "mc-panels",
            if en { "Panels" } else { "Paneles" },
            Some(panes),
            !detached,
        )
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|app, _, window, cx| {
                cx.stop_propagation();
                if app.tabs.is_empty() {
                    app.mission_control = None;
                    window.focus(&app.focus, cx);
                } else if let Some(mc) = &mut app.mission_control {
                    mc.status_filter = StatusFilter::All;
                    mc.focus_mode = false;
                    mc.filter_focused = false;
                    mc.reset_view();
                }
                cx.notify();
            }),
        ),
    );
    if detached || !app.detached_sessions.is_empty() {
        tabs = tabs.child(
            tab(
                "mc-background",
                if en {
                    "Background"
                } else if tiny {
                    "Sesiones"
                } else {
                    "En segundo plano"
                },
                (!app.daemon_status.inventory_unknown()).then_some(app.detached_sessions.len()),
                detached,
            )
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|app, _, _, cx| {
                    cx.stop_propagation();
                    if let Some(mc) = &mut app.mission_control {
                        mc.status_filter = StatusFilter::Detached;
                        mc.exit_live();
                        mc.filter_focused = false;
                        mc.more_open = false;
                        mc.reset_view();
                    }
                    app.refresh_detached_sessions(cx);
                    cx.notify();
                }),
            ),
        );
    }
    let wrap = state.width < 830. || narrow && (filter_active || !state.filter.text.is_empty());
    let drag = crate::ui::titlebar::drag_space(cx);
    #[cfg(not(target_os = "macos"))]
    let controls = crate::ui::titlebar::window_controls(state.width, t, cx).h(px(36.));
    let mut top_row = None;
    if wrap {
        bar = bar.h(px(42.)).child(drag);
        #[cfg(not(target_os = "macos"))]
        {
            bar = bar.child(controls);
        }
        top_row = Some(bar);
        let row = div()
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .flex()
            .flex_wrap()
            .items_center()
            .gap(ds::space::xs())
            .child(tabs.h(px(36.)))
            .child(div().flex_1());
        bar = row;
        // Stack the tools under the title when horizontal space is limited.
    } else {
        bar = bar
            .child(drag)
            .child(tabs)
            .child(crate::ui::titlebar::drag_space(cx));
        #[cfg(not(target_os = "macos"))]
        {
            tools = tools
                .child(
                    div()
                        .mx(px(6.))
                        .w(px(1.))
                        .h(px(16.))
                        .bg(t.fg_hsla().opacity(0.12)),
                )
                .child(controls);
        }
    }
    let finish = |bar: Div| {
        let row = bar.child(tools);
        if let Some(top) = top_row {
            div()
                .flex_shrink_0()
                .flex()
                .flex_col()
                .child(top)
                .child(row)
        } else {
            row
        }
    };
    if detached {
        let total = overview.total;
        if total > 1 {
            let controls = super::detached::bulk_actions(
                en,
                total,
                app.detached_sessions.len(),
                app.daemon_status.can_terminate(),
                t,
                cx,
            );
            bar = bar.child(options(state, controls, en, t, cx));
        }
        return finish(bar);
    }
    let controls = overview::controls(app, state, overview, control_bg, t, cx);
    finish(bar.child(options(state, controls, en, t, cx)))
}

fn options(
    state: &MissionControlState,
    controls: Div,
    en: bool,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let more = div()
        .id("mc-more")
        .size(px(31.))
        .flex()
        .items_center()
        .justify_center()
        .rounded(ds::radius::md())
        .cursor_pointer()
        .text_size(ds::text::lg())
        .text_color(t.muted_hsla())
        .tooltip(ds::tooltip(
            if en {
                "Filters and actions"
            } else {
                "Filtros y acciones"
            },
            t,
        ))
        .hover(move |style| style.bg(t.fg_hsla().opacity(0.08)).text_color(t.fg_hsla()))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.more_open = !mc.more_open;
                    mc.exit_live();
                    cx.notify();
                }
            }),
        )
        .child("•••");
    let mut options = div().relative().child(more);
    if state.more_open {
        let menu = ds::popover_shell("mc-more-options", t)
            .w(px(270.))
            .p(ds::space::md())
            .gap(ds::space::md())
            .child(controls);
        options = options.child(
            gpui::deferred(
                gpui::anchored()
                    .snap_to_window_with_margin(ds::space::md())
                    .offset(gpui::point(px(0.), px(34.)))
                    .child(menu),
            )
            .with_priority(1),
        );
    }
    options
}

pub(super) fn run_clean_done<C>(
    ctx: &mut C,
    close_ids: &[PaneId],
    pane_count: fn(&C) -> usize,
    contains: fn(&C, PaneId) -> bool,
    has_pending_close: fn(&C) -> bool,
    close_pane: fn(&mut C, PaneId),
) -> Option<usize> {
    let mut closed = 0usize;
    for &pid in close_ids {
        if pane_count(ctx) <= 1 || has_pending_close(ctx) {
            break;
        }
        if contains(ctx, pid) {
            close_pane(ctx, pid);
            if !contains(ctx, pid) {
                closed += 1;
            }
            if has_pending_close(ctx) {
                break;
            }
        }
    }
    (closed > 0 && !has_pending_close(ctx)).then_some(closed)
}

fn agents_button(
    app: &EddaApp,
    en: bool,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> gpui::Stateful<gpui::Div> {
    let unread = app.coordination.board.pending.iter().sum::<usize>();
    let title = if en { "Agents" } else { "Agentes" };
    ds::compact_button(
        "mc-agent-board",
        if unread > 0 {
            format!("{title} · {unread}")
        } else {
            title.to_owned()
        },
        ds::ButtonTone::Neutral,
        t,
    )
    .on_mouse_down(
        MouseButton::Left,
        cx.listener(|app, _, _, cx| {
            cx.stop_propagation();
            app.open_coordination(cx);
        }),
    )
}
