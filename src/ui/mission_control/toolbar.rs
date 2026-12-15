//! Mission Control top header toolbar, tab-group filter strip, and broadcast bar.

use gpui::{
    Context, Div, FontWeight, Hsla, InteractiveElement, IntoElement, MouseButton, ParentElement,
    SharedString, StatefulInteractiveElement, Styled, div, px,
};

use crate::app::EddaApp;
use crate::pane::PaneId;
use crate::pty::PaneLiveStatus;
use crate::theme::Theme;
use crate::ui::{ds, titlebar::icons};

use super::state::{
    GridDensity, MissionCard, MissionControlState, MissionCounts, SortMode, StatusFilter,
};
use super::widgets::{filter_pill, status_badge, toolbar_toggle};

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
    div()
        .id("mc-resume-sessions")
        .h(px(30.))
        .flex_shrink_0()
        .px(ds::space::md())
        .rounded(ds::radius::md())
        .flex()
        .items_center()
        .gap(ds::space::sm())
        .text_size(ds::text::sm())
        .text_color(t.muted_hsla())
        .hover(move |s| s.bg(t.fg_hsla().opacity(0.06)).text_color(t.fg_hsla()))
        .cursor_pointer()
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

#[allow(clippy::too_many_arguments)]
pub(super) fn render_header_bar(
    app: &EddaApp,
    state: &MissionControlState,
    cards: &[MissionCard],
    total: usize,
    counts: &MissionCounts,
    active_pins: usize,
    focus_active: bool,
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
                .child(state.filter.render_styled_with_caret(
                    Some(s.mc_filter_placeholder),
                    false,
                    filter_active && app.cursor_blink_visible(),
                    t,
                )),
        );
    }
    let selected_pane = cards.get(state.selected).map(|card| card.pane_id);
    let view_tip = match (state.gallery, en) {
        (true, true) => "Switch to Windows",
        (false, true) => "Switch to Gallery",
        (true, false) => "Cambiar a Ventanas",
        (false, false) => "Cambiar a Galería",
    };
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
            icon_button(
                "mc-view",
                if state.gallery {
                    icons::GRID
                } else {
                    icons::GALLERY
                },
                view_tip,
            )
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    if let Some(mc) = this.mission_control.as_mut() {
                        mc.exit_live();
                        mc.switch_view();
                        if mc.gallery
                            && !mc.filter_focused
                            && !mc.broadcast_mode
                            && mc.replying_pane.is_none()
                        {
                            mc.select_gallery(mc.selected, selected_pane);
                        }
                        this.mission_windows = !mc.gallery;
                        this.config.save_mission_windows(this.mission_windows);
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
                .text_size(px(15.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.fg_hsla())
                .child("Mission Control"),
        );
    }
    let tab = |id: &'static str, label: &'static str, count: usize, active: bool| {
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
            .text_size(px(13.))
            .hover(move |style| style.text_color(t.fg_hsla()))
            .cursor_pointer()
            .child(label)
            .child(
                div()
                    .text_size(px(11.))
                    .text_color(t.muted_hsla())
                    .child(count.to_string()),
            )
    };
    let mut tabs = div().h_full().flex().items_center().gap(ds::space::xl());
    let panes = if detached {
        app.panes.len()
    } else {
        counts.total
    };
    tabs = tabs.child(
        tab(
            "mc-panels",
            if en { "Panels" } else { "Paneles" },
            panes,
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
                    app.focus_gallery_selection();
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
                app.detached_sessions.len(),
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
        if total > 1 {
            let controls =
                super::detached::bulk_actions(en, total, app.detached_sessions.len(), t, cx);
            bar = bar.child(options(state, controls, en, t, cx));
        }
        return finish(bar);
    }
    let (cols, rows) = state.grid(total);
    let green = t.success_hsla();
    let amber = t.warning_hsla();
    let red = t.error_hsla();
    let cyan = t.info_hsla();
    let mut summary_pills = div().flex().items_center().gap(ds::space::xs());
    summary_pills = summary_pills.child(filter_pill(
        "mc-sf-all",
        format!(
            "{} {}",
            counts.total,
            if counts.total == 1 {
                s.mc_pane_sg
            } else {
                s.mc_pane_pl
            }
        ),
        None,
        t.fg_hsla(),
        state.status_filter == StatusFilter::All && !focus_active,
        cx.listener(|this, _, _, cx| {
            cx.stop_propagation();
            if let Some(mc) = this.mission_control.as_mut() {
                mc.status_filter = StatusFilter::All;
                mc.focus_mode = false;
                mc.card_menu = None;
                mc.reset_view();
                cx.notify();
            }
        }),
    ));
    if active_pins > 0 {
        summary_pills = summary_pills.child(
            div()
                .flex()
                .items_center()
                .gap(ds::space::xxs())
                .child(filter_pill(
                    "mc-focus-toggle",
                    format!("◎ Focus ({active_pins})"),
                    None,
                    t.accent_hsla(),
                    focus_active,
                    cx.listener(|this, _, _, cx| {
                        cx.stop_propagation();
                        if let Some(mc) = this.mission_control.as_mut() {
                            mc.focus_mode = !mc.focus_mode;
                            mc.card_menu = None;
                            mc.reset_view();
                            cx.notify();
                        }
                    }),
                ))
                .child(
                    div()
                        .id("mc-focus-clear")
                        .w(px(18.0))
                        .h(px(18.0))
                        .rounded_full()
                        .hover(move |s| s.bg(t.fg_hsla().opacity(0.10)).text_color(t.fg_hsla()))
                        .cursor_pointer()
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_size(ds::text::xs())
                        .text_color(t.muted_hsla())
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _, _, cx| {
                                cx.stop_propagation();
                                if let Some(mc) = this.mission_control.as_mut() {
                                    mc.pinned_panes.clear();
                                    mc.focus_mode = false;
                                    mc.card_menu = None;
                                    mc.reset_view();
                                    cx.notify();
                                }
                            }),
                        )
                        .child("×"),
                ),
        );
    }
    if counts.working > 0 || state.status_filter == StatusFilter::Working {
        summary_pills = summary_pills.child(filter_pill(
            "mc-sf-working",
            format!("{} {}", counts.working, s.mc_working),
            Some(green),
            green,
            state.status_filter == StatusFilter::Working,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.status_filter.toggle(StatusFilter::Working);
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ));
    }
    if counts.needs_input > 0 || state.status_filter == StatusFilter::NeedsInput {
        summary_pills = summary_pills.child(filter_pill(
            "mc-sf-input",
            format!("{} {}", counts.needs_input, s.mc_waiting),
            Some(amber),
            amber,
            state.status_filter == StatusFilter::NeedsInput,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.status_filter.toggle(StatusFilter::NeedsInput);
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ));
    }
    if counts.failed > 0 || state.status_filter == StatusFilter::Failed {
        summary_pills = summary_pills.child(filter_pill(
            "mc-sf-failed",
            format!(
                "{} {}",
                counts.failed,
                if counts.failed == 1 {
                    s.mc_errors_singular
                } else {
                    s.mc_errors_plural
                }
            ),
            Some(red),
            red,
            state.status_filter == StatusFilter::Failed,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.status_filter.toggle(StatusFilter::Failed);
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ));
    }
    if counts.done > 0 || state.status_filter == StatusFilter::Done {
        summary_pills = summary_pills.child(filter_pill(
            "mc-sf-done",
            format!("{} {}", counts.done, s.mc_done),
            Some(t.accent_hsla()),
            t.accent_hsla(),
            state.status_filter == StatusFilter::Done,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.status_filter.toggle(StatusFilter::Done);
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ));
    }
    if counts.shared > 0 || state.status_filter == StatusFilter::Shared {
        summary_pills = summary_pills.child(filter_pill(
            "mc-sf-shared",
            format!("{} MCP", counts.shared),
            Some(cyan),
            cyan,
            state.status_filter == StatusFilter::Shared,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.status_filter.toggle(StatusFilter::Shared);
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ));
    }
    if counts.proposals > 0 || state.status_filter == StatusFilter::Proposals {
        summary_pills = summary_pills.child(filter_pill(
            "mc-sf-proposals",
            format!(
                "{} {}",
                counts.proposals,
                if counts.proposals == 1 {
                    s.mc_proposal_sg
                } else {
                    s.mc_proposal_pl
                }
            ),
            Some(amber),
            amber,
            state.status_filter == StatusFilter::Proposals,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.status_filter.toggle(StatusFilter::Proposals);
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ));
    }
    let subscribers = app.control_subscriber_count();
    if subscribers > 0 {
        summary_pills = summary_pills.child(status_badge(
            format!(
                "{subscribers} {}",
                if subscribers == 1 {
                    s.mc_subscriber_sg
                } else {
                    s.mc_subscriber_pl
                }
            ),
            cyan,
        ));
    }

    let view_controls = div()
        .flex()
        .items_center()
        .gap(ds::space::xxs())
        .p(ds::space::xxs())
        .rounded(ds::radius::md())
        .bg(control_bg)
        .border_1()
        .border_color(t.border_hsla().opacity(0.55))
        .child(toolbar_toggle(
            "mc-sort-toggle",
            match state.sort_mode {
                SortMode::Urgency => s.mc_sort_urgency.to_owned(),
                SortMode::TabOrder => s.mc_sort_tabs.to_owned(),
            },
            state.sort_mode == SortMode::Urgency,
            t,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(mc) = this.mission_control.as_mut() {
                    mc.sort_mode.toggle();
                    mc.reset_view();
                    cx.notify();
                }
            }),
        ))
        .children((!state.gallery).then(|| {
            toolbar_toggle(
                "mc-density-toggle",
                format!("⊞ {cols}×{rows}"),
                state.density == GridDensity::Compact,
                t,
                cx.listener(|this, _, _, cx| {
                    cx.stop_propagation();
                    if let Some(mc) = this.mission_control.as_mut() {
                        mc.density.toggle();
                        mc.reset_view();
                        cx.notify();
                    }
                }),
            )
        }));

    let active_pane_ids: Vec<PaneId> = cards
        .iter()
        .filter(|c| {
            matches!(
                c.status,
                PaneLiveStatus::Working { .. } | PaneLiveStatus::NeedsInput { .. }
            )
        })
        .map(|c| c.pane_id)
        .collect();
    let done_pane_ids: Vec<PaneId> = cards
        .iter()
        .filter(|c| matches!(c.status, PaneLiveStatus::Done))
        .map(|c| c.pane_id)
        .collect();

    let mut fleet_actions = div().flex().items_center().gap(ds::space::xs());
    if narrow {
        fleet_actions = fleet_actions.flex_wrap();
    }
    if total > 1 || state.broadcast_mode {
        let broadcast_active = state.broadcast_mode;
        let targets = cards.iter().map(|card| card.pane_id).collect::<Vec<_>>();
        let send = if app.language() == crate::i18n::Language::Es {
            "Enviar a varios"
        } else {
            "Broadcast"
        };
        let accent = t.accent_hsla();
        fleet_actions = fleet_actions.child(
            div()
                .id("mc-broadcast-toggle")
                .h(px(28.0))
                .px(ds::space::md())
                .rounded(ds::radius::md())
                .bg(if broadcast_active {
                    accent.opacity(0.22)
                } else {
                    t.fg_hsla().opacity(0.04)
                })
                .border_1()
                .border_color(if broadcast_active {
                    accent.opacity(0.65)
                } else {
                    t.border_hsla().opacity(0.55)
                })
                .hover(move |s| {
                    s.bg(if broadcast_active {
                        accent.opacity(0.28)
                    } else {
                        t.fg_hsla().opacity(0.09)
                    })
                })
                .cursor_pointer()
                .flex()
                .items_center()
                .text_size(ds::text::xs())
                .font_weight(FontWeight::MEDIUM)
                .text_color(if broadcast_active {
                    accent
                } else {
                    t.fg_hsla().opacity(0.85)
                })
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        if let Some(mc) = this.mission_control.as_mut() {
                            if mc.broadcast_mode {
                                mc.broadcast_mode = false;
                            } else {
                                mc.start_broadcast(targets.clone());
                            }
                            cx.notify();
                        }
                    }),
                )
                .child(SharedString::from(format!("{send} ({total})"))),
        );
    }
    if !active_pane_ids.is_empty() {
        let stop_ids = active_pane_ids;
        let count = stop_ids.len();
        fleet_actions = fleet_actions.child(
            div()
                .id("mc-stop-all")
                .h(px(28.0))
                .px(ds::space::md())
                .rounded(ds::radius::md())
                .bg(red.opacity(0.11))
                .border_1()
                .border_color(red.opacity(0.35))
                .hover(move |s| s.bg(red.opacity(0.20)).border_color(red.opacity(0.6)))
                .cursor_pointer()
                .flex()
                .items_center()
                .text_size(ds::text::xs())
                .font_weight(FontWeight::MEDIUM)
                .text_color(red)
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        for pid in &stop_ids {
                            if let Some(session) = this.panes.get(pid) {
                                session.write_input(b"\x03");
                            }
                        }
                        let s = crate::i18n::strings(this.language());
                        this.show_toast(
                            format!("{} {count} {}", s.mc_toast_ctrlc_sent, s.mc_pane_unit),
                            cx,
                        );
                    }),
                )
                .child(SharedString::from(format!("Ctrl+C ({count})"))),
        );
    }
    if !done_pane_ids.is_empty() {
        let close_ids = done_pane_ids;
        let count = close_ids.len();
        fleet_actions = fleet_actions.child(
            div()
                .id("mc-clean-done")
                .h(px(28.0))
                .px(ds::space::md())
                .rounded(ds::radius::md())
                .bg(t.fg_hsla().opacity(0.04))
                .border_1()
                .border_color(t.border_hsla().opacity(0.55))
                .hover(move |s| s.bg(t.fg_hsla().opacity(0.10)))
                .cursor_pointer()
                .flex()
                .items_center()
                .text_size(ds::text::xs())
                .font_weight(FontWeight::MEDIUM)
                .text_color(t.fg_hsla().opacity(0.85))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, window, cx| {
                        cx.stop_propagation();
                        let mut closed = 0usize;
                        for pid in &close_ids {
                            if this.panes.len() <= 1 {
                                break;
                            }
                            if this.panes.contains_key(pid) {
                                this.close_pane(*pid, window, cx);
                                closed += 1;
                            }
                        }
                        if closed > 0 {
                            let s = crate::i18n::strings(this.language());
                            this.show_toast(
                                format!(
                                    "{} {closed} {}",
                                    s.mc_toast_closed_prefix, s.mc_toast_done_panes
                                ),
                                cx,
                            );
                        }
                    }),
                )
                .child(SharedString::from(format!("{} ({count})", s.mc_clean))),
        );
    }

    let controls = div()
        .flex()
        .flex_col()
        .gap(ds::space::md())
        .child(summary_pills.flex_wrap())
        .child(view_controls)
        .child(fleet_actions.flex_wrap());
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
        .text_size(px(13.))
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
