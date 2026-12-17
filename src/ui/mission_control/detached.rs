//! Background sessions share the pane layout without attaching a PTY.
use super::state::{self, MissionControlState};
use crate::{
    app::EddaApp,
    i18n::{self, Language},
    theme::Theme,
    ui::ds,
};
use gpui::{
    Context, Div, FontWeight, InteractiveElement, MouseButton, ParentElement,
    StatefulInteractiveElement, Styled, div, px,
};

pub(super) fn display_id(id: u64) -> String {
    if id < 100_000 {
        format!("#{id}")
    } else {
        format!("…{:05}", id % 100_000)
    }
}

fn action(
    id: impl Into<gpui::ElementId>,
    label: impl Into<gpui::SharedString>,
    danger: bool,
    t: Theme,
) -> gpui::Stateful<Div> {
    let btn = if danger {
        ds::button::quiet_action_tone(id, t.error_hsla())
    } else {
        ds::button::quiet_action(id, t).text_color(t.fg_hsla())
    };
    btn.flex_shrink_0().h(px(28.)).child(label.into())
}

pub(super) fn session_cards(
    app: &EddaApp,
    state: &MissionControlState,
    sessions: &[&crate::app::DetachedSessionInfo],
    layout: &super::layout::Layout,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let en = app.language() == Language::En;
    let total = app.detached_sessions.len();
    let count = sessions.len();
    let body = div().flex_1().min_h_0().flex().justify_center();
    if count == 0 {
        let message = if app.daemon_status.inventory_unknown() {
            if en {
                "Background session status unavailable"
            } else {
                "Estado de las sesiones no disponible"
            }
        } else if total > 0 {
            i18n::strings(app.language()).mc_empty_filters
        } else if en {
            "No background sessions"
        } else {
            "No hay sesiones en segundo plano"
        };
        return body
            .items_center()
            .text_color(t.muted_hsla())
            .child(message);
    }

    let home = state.cached_home_dir();
    let selected = state.selected.min(count - 1);
    let mut stage = super::layout::stage();
    for index in layout.indices.clone() {
        let session = sessions[index];
        let id = session.daemon_pane_id;
        let active = index == selected;
        let path = session
            .cwd
            .as_deref()
            .map(|raw| state::shorten_display_cwd_with_home(raw, home))
            .unwrap_or_default();
        let process = session.process_name.as_deref().unwrap_or("…").to_owned();
        let age = session
            .detached_secs
            .map(|secs| state::format_detached_age(secs, en));
        let memory = if session.memory_bytes > 0 {
            crate::platform::format_memory_bytes(session.memory_bytes)
        } else {
            String::new()
        };
        let project = session
            .cwd
            .as_deref()
            .and_then(|path| path.rsplit(['/', '\\']).find(|p| !p.is_empty()))
            .unwrap_or(&process)
            .to_owned();
        let meta = match age {
            Some(age) if !memory.is_empty() => format!("{age}    ·    {memory}"),
            Some(age) => age,
            None => memory,
        };
        let info = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .overflow_hidden()
            .justify_center()
            .gap(ds::space::sm())
            .child(
                div()
                    .truncate()
                    .font_weight(FontWeight::MEDIUM)
                    .text_size(ds::text::heading())
                    .text_color(t.fg_hsla())
                    .child(project),
            )
            .child(
                div()
                    .truncate()
                    .id(("mc-path", id))
                    .tooltip(ds::tooltip(session.cwd.clone().unwrap_or_default(), t))
                    .font_family(app.font_family.clone())
                    .child(path),
            )
            .child(div().truncate().text_size(ds::text::xs()).child(meta));
        let actions = div()
            .flex()
            .flex_shrink_0()
            .items_center()
            .justify_end()
            .gap(ds::space::xxs())
            .child(
                action(
                    ("mc-detached-reattach", id),
                    if en { "Resume" } else { "Recuperar" },
                    false,
                    t,
                )
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |app, _, window, cx| {
                        cx.stop_propagation();
                        app.reattach_detached_session(id, window, cx);
                    }),
                ),
            )
            .children(app.daemon_status.can_terminate().then(|| {
                action(
                    ("mc-detached-kill", id),
                    if en { "Terminate…" } else { "Terminar…" },
                    true,
                    t,
                )
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |app, _, _, cx| {
                        cx.stop_propagation();
                        app.request_terminate_detached(Some(id), cx);
                    }),
                )
            }));
        #[cfg(unix)]
        let detached_prot = app.detached_session_protection(id);
        #[cfg(not(unix))]
        let detached_prot = (
            edda::protection::ProtectionOverride::Inherit,
            edda::protection::ProtectionOrigin::None,
            false,
        );
        let (prot_override, prot_origin, is_protected) = detached_prot;
        let prot_tip = is_protected.then(|| {
            crate::ui::titlebar::protection_tooltip(
                edda::protection::EffectiveProtection {
                    protected: true,
                    origin: prot_origin,
                    override_mode: prot_override,
                },
                None,
                app.language(),
            )
        });
        let row = div()
            .id(("mc-session", id))
            .size_full()
            .flex()
            .flex_col()
            .overflow_hidden()
            .rounded(ds::radius::xl())
            .border_1()
            .border_color(t.fg_hsla().opacity(if active { 0.45 } else { 0.10 }))
            .bg(t.bg_hsla().blend(t.bar_hsla().opacity(0.42)))
            .text_color(t.muted_hsla())
            .hover(move |s| s.border_color(t.fg_hsla().opacity(0.35)))
            .cursor_pointer()
            .text_size(ds::text::base())
            .p(ds::space::lg())
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(ds::space::xs())
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(ds::space::xs())
                            .min_w_0()
                            .children(prot_tip.map(|tip| {
                                let sid = edda::execution::ExecutionSessionId::new(format!(
                                    "daemon-pane-{id}"
                                ));
                                let snap =
                                    app.execution_coordinator.coverage_registry().snapshot(&sid);
                                let headline = if app.daemon_status.inventory_unknown() {
                                    edda::execution::ExecutionCoverage::Unknown
                                } else {
                                    edda::execution::aggregate_coverage_headline(&snap).headline
                                };
                                ds::shield_indicator(
                                    ("mc-detached-shield", id),
                                    ds::ShieldVariant::from_posture(true, headline),
                                    14.0,
                                    false,
                                    app.language(),
                                    t,
                                )
                                .tooltip(ds::tooltip(tip, t))
                            }))
                            .child(div().min_w_0().truncate().child(process)),
                    )
                    .child(
                        div()
                            .id(("mc-session-id", id))
                            .tooltip(ds::tooltip(format!("#{id}"), t))
                            .child(display_id(id)),
                    ),
            )
            .child(info)
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |app, event: &gpui::MouseDownEvent, window, cx| {
                    cx.stop_propagation();
                    if event.click_count >= 2 {
                        app.reattach_detached_session(id, window, cx);
                    } else if let Some(mc) = app.mission_control.as_mut() {
                        mc.selected = index;
                        cx.notify();
                    }
                }),
            );
        stage = stage.child(layout.slot(index).child(row.child(actions)));
    }
    body.flex_col().child(stage)
}
pub(super) fn bulk_actions(
    en: bool,
    count: usize,
    total: usize,
    can_terminate: bool,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let labels = match (en, count == total) {
        (true, true) => ("Resume all", "Terminate all…"),
        (true, false) => ("Resume matches", "Terminate matches…"),
        (false, true) => ("Recuperar todas", "Terminar todas…"),
        (false, false) => ("Recuperar filtradas", "Terminar filtradas…"),
    };
    div()
        .flex()
        .flex_col()
        .gap(ds::space::xs())
        .child(
            action("mc-detached-reattach-all", labels.0, false, t).on_mouse_down(
                MouseButton::Left,
                cx.listener(|app, _, window, cx| {
                    cx.stop_propagation();
                    if let Some(mc) = &mut app.mission_control {
                        mc.more_open = false;
                    }
                    app.reattach_filtered_sessions(window, cx);
                }),
            ),
        )
        .children(can_terminate.then(|| {
            action("mc-detached-kill-all", labels.1, true, t).on_mouse_down(
                MouseButton::Left,
                cx.listener(|app, _, _, cx| {
                    cx.stop_propagation();
                    if let Some(mc) = &mut app.mission_control {
                        mc.more_open = false;
                    }
                    app.request_terminate_detached(None, cx);
                }),
            )
        }))
}
