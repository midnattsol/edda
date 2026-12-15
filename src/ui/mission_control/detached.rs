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
    let hover = if danger { t.danger_hsla() } else { t.fg_hsla() };
    div()
        .id(id)
        .flex_shrink_0()
        .flex()
        .items_center()
        .h(px(28.))
        .px(ds::space::md())
        .rounded(ds::radius::md())
        .text_size(ds::text::base())
        .text_color(if danger { t.muted_hsla() } else { t.fg_hsla() })
        .cursor_pointer()
        .hover(move |s| s.bg(hover.opacity(0.09)).text_color(hover))
        .child(label.into())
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
        let message = if total > 0 {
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

    let selected = state.selected.min(count - 1);
    let mut stage = super::layout::stage();
    for &index in &layout.indices {
        let session = sessions[index];
        let id = session.daemon_pane_id;
        let active = index == selected;
        let path = session
            .cwd
            .as_deref()
            .map(state::shorten_display_cwd)
            .unwrap_or_default();
        let process = session.process_name.as_deref().unwrap_or("…").to_owned();
        let age = state::format_detached_age(session.detached_secs, en);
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
        let meta = if memory.is_empty() {
            age
        } else {
            format!("{age}    ·    {memory}")
        };
        if state.gallery && !active {
            let side = super::perspective::side(
                layout.projection(index),
                format!("{project}   ·   {process}"),
                Vec::new(),
                app.font_family.clone(),
                t,
            );
            stage = stage.child(
                layout.slot(index).child(
                    div()
                        .size_full()
                        .cursor_pointer()
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |app, _, _, cx| {
                                cx.stop_propagation();
                                if let Some(mc) = &mut app.mission_control {
                                    mc.selected = index;
                                    cx.notify();
                                }
                            }),
                        )
                        .child(side),
                ),
            );
            continue;
        }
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
                    .text_size(if active && state.gallery {
                        px(26.)
                    } else {
                        px(17.)
                    })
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
            .child(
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
                ),
            );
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
                    .child(div().truncate().child(process))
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
        stage = stage.child(layout.slot(index).child(if !state.gallery {
            row.child(actions)
        } else {
            row
        }));
    }
    let mut body = body.flex_col().gap(ds::space::sm());
    if state.gallery {
        let session = sessions[selected];
        let title = session
            .cwd
            .as_deref()
            .and_then(|path| path.rsplit(['/', '\\']).find(|p| !p.is_empty()))
            .or(session.process_name.as_deref())
            .unwrap_or("…");
        let detail = state::format_detached_age(session.detached_secs, en);
        body = body.child(super::gallery::heading(
            title,
            &detail,
            selected,
            count,
            app.language(),
            state,
            t,
        ));
    }
    body = body.child(stage);
    if state.gallery && count > 1 {
        body = body.child(super::gallery::rail(state, count, t, cx, &[], |i| {
            let item = sessions[i];
            super::gallery::miniature(&[], &display_id(item.daemon_pane_id), t)
        }));
    }
    if state.gallery {
        let session = sessions[selected];
        let id = session.daemon_pane_id;
        body = body.child(
            div()
                .flex()
                .flex_shrink_0()
                .items_center()
                .gap(ds::space::md())
                .pt(px(10.))
                .border_t_1()
                .border_color(t.fg_hsla().opacity(0.08))
                .child(
                    div()
                        .flex_1()
                        .truncate()
                        .text_size(px(13.))
                        .text_color(t.muted_hsla())
                        .child(format!(
                            "{}   ·   {}",
                            session.process_name.as_deref().unwrap_or("…"),
                            display_id(id)
                        )),
                )
                .child(
                    action(
                        "mc-stop",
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
                    ),
                )
                .child(
                    super::gallery::primary(if en { "Resume  ↵" } else { "Recuperar  ↵" }, t)
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |app, _, window, cx| {
                                cx.stop_propagation();
                                app.reattach_detached_session(id, window, cx);
                            }),
                        ),
                ),
        );
    }
    body
}
pub(super) fn bulk_actions(
    en: bool,
    count: usize,
    total: usize,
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
        .child(
            action("mc-detached-kill-all", labels.1, true, t).on_mouse_down(
                MouseButton::Left,
                cx.listener(|app, _, _, cx| {
                    cx.stop_propagation();
                    if let Some(mc) = &mut app.mission_control {
                        mc.more_open = false;
                    }
                    app.request_terminate_detached(None, cx);
                }),
            ),
        )
}
