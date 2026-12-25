use super::*;
use crate::ui::ds::{ButtonTone, picker, radius, text};
use crate::ui::titlebar::icons;
use gpui::{FontWeight, prelude::FluentBuilder};

pub(in crate::ui::context_menu) fn render(
    app: &EddaApp,
    editor: &AccessEditor,
    t: Theme,
    window: &Window,
    cx: &mut Context<EddaApp>,
) -> Stateful<Div> {
    let s = strings(app.language());
    let id = editor.id;
    let height = f32::from(window.viewport_size().height);
    let compact = height < 540.;
    let top = if height < 380. { 0. } else { TITLEBAR_HEIGHT };
    let available = (height - top - if compact { 12. } else { 24. }).max(150.);
    let header = div()
        .flex()
        .items_center()
        .gap(space::md())
        .flex_shrink_0()
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .gap(space::xxs())
                .when(!compact, |title| {
                    title.child(
                        div()
                            .text_size(text::sm())
                            .text_color(t.muted_hsla())
                            .child(format!("{} · {}", s.ctx_ai_access, s.access_destination)),
                    )
                })
                .child(
                    div()
                        .truncate()
                        .text_size(text::heading())
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(if compact {
                            format!("{} · {}", s.ctx_ai_access, editor.target)
                        } else {
                            editor.target.clone()
                        }),
                ),
        )
        .child(
            ds::button::quiet_action("access-copy-id", t)
                .flex_shrink_0()
                .gap(space::sm())
                .bg(t.bg_hsla().opacity(0.35))
                .child(format!("ID {}", id.0))
                .child(icons::icon(icons::COPY, 14., t.muted_hsla()))
                .tooltip(ds::tooltip(
                    format!(
                        "{} · {}\n{}",
                        s.access_destination, editor.target, s.copy_pane_id
                    ),
                    t,
                ))
                .on_click(cx.listener(move |app, _, _, cx| app.copy_pane_id(id, cx))),
        )
        .child(
            ds::button::quiet_action("access-close", t)
                .child(icons::icon(icons::CLOSE, 15., t.muted_hsla()))
                .tooltip(ds::tooltip(s.btn_close, t))
                .on_click(cx.listener(|app, _, window, cx| app.close_access(window, cx))),
        );
    let mut panel = ds::modal_shell("access-editor", px(530.), t)
        .max_h(px(available))
        .p(if compact { space::md() } else { space::lg() })
        .gap(if compact { space::xs() } else { space::md() })
        .text_size(text::lg())
        .text_color(t.fg_hsla())
        .child(header)
        .child(ds::surface::divider(t));
    if let Some(client) = &editor.review {
        panel = review::render(panel, app, editor, client, compact, t, cx);
    } else {
        panel = chooser(panel, app, editor, available, t, cx);
    }
    ds::modal_backdrop("access-backdrop", false)
        .occlude()
        .pt(px(top))
        .items_center()
        .justify_center()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|app, _, window, cx| app.close_access(window, cx)),
        )
        .on_mouse_down(
            MouseButton::Right,
            cx.listener(|app, _, window, cx| app.back_from_access(window, cx)),
        )
        .child(panel)
}

fn chooser(
    panel: Stateful<Div>,
    app: &EddaApp,
    editor: &AccessEditor,
    available: f32,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Stateful<Div> {
    let s = strings(app.language());
    let search = picker::search(t)
        .flex_shrink_0()
        .rounded(radius::md())
        .border_1()
        .border_color(t.accent_hsla().opacity(0.7))
        .bg(t.bg_hsla().opacity(0.6))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .child(editor.input.render_scrollable(
                    "access-search",
                    Some(s.access_search),
                    true,
                    t,
                )),
        )
        .child(
            ds::button::quiet_action("access-refresh", t)
                .child(icons::icon(icons::RELOAD, 15., t.muted_hsla()))
                .tooltip(ds::tooltip(format!("{} · Ctrl+R", s.access_refresh), t))
                .on_click(cx.listener(|app, _, window, cx| {
                    window.focus(&app.focus, cx);
                    app.load_access_clients(cx);
                })),
        );
    let mut list = div().flex().flex_col().gap(space::xs());
    let help = if editor.loading.is_some() {
        Some(s.access_loading)
    } else if editor.filtered.is_empty() {
        Some(s.access_no_results)
    } else if editor.clients.len() == 1 && editor.input.text.trim().is_empty() {
        Some(s.access_empty)
    } else {
        None
    };
    if let Some(message) = help {
        list = list.child(
            div()
                .flex_shrink_0()
                .p(space::md())
                .text_color(t.muted_hsla())
                .child(message),
        );
    }
    for (pos, &index) in editor.filtered.iter().enumerate() {
        let client = &editor.clients[index];
        let selected = editor.selected == Some(pos);
        let current = editor
            .current
            .is_some_and(|access| access.agent == client.fp);
        let row = picker::row(("access-client", index))
            .h(px(50.))
            .flex_shrink_0()
            .when(selected, |row| row.bg(t.row_selected_hsla()))
            .when(!selected, |row| {
                row.hover(move |st| st.bg(t.row_hover_hsla()))
            })
            .child(client_details(client, t))
            .when(current, |row| {
                row.child(ds::tinted_badge(s.access_current, t.accent_hsla()))
            })
            .child(icons::icon(icons::GROUP_CLOSED, 15., t.muted_hsla()))
            .on_click(cx.listener(move |app, _, window, cx| {
                if let Some(editor) = app.editor_mut() {
                    editor.choose(index);
                    window.focus(&app.focus, cx);
                    cx.notify();
                }
            }));
        list = list.child(row);
    }
    let has_access = editor.current.is_some();
    let chrome = if available < 490. { 134. } else { 186. } + if has_access { 38. } else { 0. };
    let height =
        ((editor.clients.len().clamp(3, 7) * 54) as f32).min((available - chrome).max(56.));
    let mut panel = panel
        .child(
            div()
                .flex_shrink_0()
                .text_size(text::xl())
                .font_weight(FontWeight::MEDIUM)
                .child(s.access_choose),
        )
        .child(search)
        .child(
            div()
                .flex()
                .flex_col()
                .min_h_0()
                .h(px(height))
                .child(editor.scroll.render("access-clients", list, t)),
        );
    if let Some(current) = editor.current {
        let name = editor
            .recipient(current.agent, s)
            .unwrap_or_else(|| client_name(app, current.agent, s));
        let offline = current.agent.is_some()
            && editor.loading.is_none()
            && !editor.clients.iter().any(|c| c.fp == current.agent);
        let status = if offline {
            format!("{} · {name}", s.access_offline)
        } else {
            let expires = app.pane_policies.get(&editor.id).and_then(|p| p.expires);
            format!(
                "{} · {name} · {} · {}",
                s.access_current,
                label(app, editor.id, s),
                time_left(expires, s)
            )
        };
        panel = panel.child(
            div()
                .flex_shrink_0()
                .flex()
                .gap(space::md())
                .items_center()
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(text::sm())
                        .id("access-status")
                        .tooltip(ds::tooltip(status.clone(), t))
                        .child(status),
                )
                .child(
                    ds::compact_button("access-revoke", s.access_revoke, ButtonTone::Danger, t)
                        .on_click(
                            cx.listener(|app, _, window, cx| app.apply_access(true, window, cx)),
                        ),
                ),
        );
    }
    panel.child(
        div()
            .flex_shrink_0()
            .flex()
            .justify_between()
            .gap(space::md())
            .text_size(text::xs())
            .text_color(t.muted_hsla())
            .child(s.access_keys_hint)
            .child(editor.selected.map_or_else(String::new, |i| {
                format!("{} / {}", i + 1, editor.filtered.len())
            })),
    )
}

pub(super) fn client_details(client: &Client, t: Theme) -> Div {
    div()
        .flex()
        .flex_1()
        .min_w_0()
        .items_center()
        .gap(space::md())
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .gap(space::xxs())
                .child(
                    div()
                        .truncate()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_size(text::xl())
                        .child(client.name.clone()),
                )
                .when(!client.source.is_empty(), |content| {
                    content.child(
                        div()
                            .truncate()
                            .text_size(text::base())
                            .text_color(t.muted_hsla())
                            .child(client.source.clone()),
                    )
                }),
        )
        .when_some(client.fp, |row, fp| {
            row.child(
                div()
                    .flex_shrink_0()
                    .text_size(text::sm())
                    .text_color(t.muted_hsla())
                    .child(format!("PID {}", fp.pid)),
            )
        })
}
