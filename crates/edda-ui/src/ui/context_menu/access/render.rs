use super::*;
use crate::ui::ds::{picker, radius, text};
use crate::ui::titlebar::icons;
use gpui::{FontWeight, prelude::FluentBuilder};

// Keep the same bounds when filtering, changing the recipient or expanding
// custom permissions. Only the results and permission controls scroll.
pub(in crate::ui::context_menu) fn render(
    app: &EddaApp,
    editor: &AccessEditor,
    t: Theme,
    window: &Window,
    cx: &mut Context<EddaApp>,
) -> Stateful<Div> {
    let viewport = window.viewport_size();
    let layout = Layout::new(viewport.width.into(), viewport.height.into());
    let gap = layout.section_gap();
    // ScrollArea reserves a trailing gutter for its scrollbar. Line the
    // controls up with the header and footer, even when it is hidden.
    let scroll_gutter = space::lg();
    let mut body = div()
        .flex()
        .flex_1()
        .min_h_0()
        .gap(gap)
        .when(!layout.compact, |body| body.mr(-scroll_gutter));
    let mut recipients = div()
        .flex()
        .flex_col()
        .min_h_0()
        .min_w_0()
        .gap(layout.label_gap());
    if layout.columns {
        let gutter = if layout.roomy { px(24.) } else { space::xl() };
        body = body.gap(gutter);
        recipients = recipients
            .w(gpui::relative(0.39))
            .flex_shrink_0()
            .pr(gutter - scroll_gutter)
            .border_r_1()
            .border_color(t.border_hsla());
    } else {
        body = body.flex_col();
        recipients = recipients.h(layout.recipients_height()).flex_shrink_0();
    }
    let search = app.focus.is_focused(window);
    body = body
        .child(chooser(recipients, app, editor, layout, search, t, cx))
        .child(review::permissions(app, editor, layout, t, cx));
    let panel = ds::modal_shell("access-editor", px(layout.width), t)
        .h(px(layout.height))
        .p(layout.padding())
        .gap(if layout.roomy { space::xl() } else { gap })
        .text_size(text::lg())
        .text_color(t.fg_hsla())
        .child(header(app, editor, layout, t, cx))
        .child(ds::surface::divider(t).my_0())
        .child(body);
    let panel = review::footer(panel, app, editor, layout, t, cx);
    ds::modal_backdrop("access-backdrop", false)
        .occlude()
        .pt(px(layout.top))
        .items_center()
        .justify_center()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|app, _, window, cx| app.close_access(window, cx)),
        )
        .on_mouse_down(
            MouseButton::Right,
            cx.listener(|app, _, window, cx| app.close_access(window, cx)),
        )
        .child(panel)
}

fn header(
    app: &EddaApp,
    editor: &AccessEditor,
    layout: Layout,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let s = strings(app.language());
    let id = editor.id;
    let service = crate::control::service_id(std::process::id());
    let target = format!("{} · {}", editor.target, app.window_label());
    div()
        .flex()
        .items_center()
        .gap(layout.label_gap())
        .flex_shrink_0()
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .gap(space::xxs())
                .when(layout.inline_header(), |row| {
                    row.flex_row().items_center().gap(space::lg())
                })
                .child(
                    div()
                        .flex_shrink_0()
                        .truncate()
                        .text_size(if layout.compact {
                            text::xl()
                        } else {
                            text::heading()
                        })
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(s.ctx_ai_access),
                )
                .child(
                    div()
                        .id("access-target")
                        .truncate()
                        .text_size(if layout.compact {
                            text::sm()
                        } else {
                            text::lg()
                        })
                        .text_color(t.muted_hsla())
                        .tooltip(ds::tooltip(target.clone(), t))
                        .child(target),
                ),
        )
        .child(
            ds::button::quiet_action("access-copy-ref", t)
                .flex_shrink_0()
                .text_size(text::sm())
                .text_color(t.muted_hsla())
                .tooltip(ds::tooltip(s.copy_pane_ref, t))
                .child(service)
                .on_click(cx.listener(move |app, _, _, cx| app.copy_pane_reference(id, cx))),
        )
        .child(
            ds::button::quiet_action("access-copy-id", t)
                .flex_shrink_0()
                .gap(space::md())
                .when(layout.roomy, |btn| btn.px(space::lg()).h(px(34.)))
                .bg(t.bg_hsla().opacity(0.35))
                .child(format!("{} #{}", s.pane_label, id.0))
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
        )
}

fn chooser(
    panel: Div,
    app: &EddaApp,
    editor: &AccessEditor,
    layout: Layout,
    focused: bool,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let s = strings(app.language());
    let compact = layout.compact;
    let search = picker::search(t)
        .h(layout.control_height())
        .mr(space::lg())
        .flex_shrink_0()
        .rounded(radius::md())
        .border_1()
        .border_color(if focused {
            t.accent_hsla().opacity(0.7)
        } else {
            t.border_hsla()
        })
        .bg(t.bg_hsla().opacity(0.6))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|app, _, window, cx| {
                window.focus(&app.focus, cx);
                cx.notify();
            }),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .child(editor.input.render_scrollable(
                    "access-search",
                    Some(s.access_search),
                    focused,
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
    let mut list = div().flex().flex_col().gap(layout.label_gap());
    let help = if editor.loading.is_some() {
        Some(s.access_loading)
    } else if editor.filtered.is_empty() {
        Some(s.access_no_results)
    } else {
        None
    };
    if let Some(message) = help {
        list = list.child(
            div()
                .flex_shrink_0()
                .p(space::sm())
                .text_size(text::md())
                .text_color(t.muted_hsla())
                .child(message),
        );
    }
    for (pos, &index) in editor.filtered.iter().enumerate() {
        let client = &editor.clients[index];
        let highlighted = editor.selected == Some(pos);
        let chosen = editor.chosen == Some(index);
        let mut details = format!("{}\n{}", client.name, client.source);
        if let Some(fp) = client.fp {
            details.push_str(&format!("\nPID {}", fp.pid));
        }
        let row = picker::row(("access-client", index))
            .h(px(if compact {
                44.
            } else if layout.roomy {
                64.
            } else {
                56.
            }))
            .when(layout.roomy, |row| {
                row.px(space::lg()).rounded(radius::lg())
            })
            .flex_shrink_0()
            .border_1()
            .border_color(gpui::transparent_black())
            .when(chosen, |row| {
                row.bg(t.row_selected_hsla())
                    .border_color(t.accent_hsla().opacity(0.6))
            })
            .when(!chosen && highlighted && focused, |row| {
                row.bg(t.row_hover_hsla())
            })
            .when(!chosen, |row| {
                row.hover(move |st| st.bg(t.row_hover_hsla()))
            })
            .tooltip(ds::tooltip(details, t))
            .child(client_details(client, layout, t))
            .child(
                div()
                    .flex_shrink_0()
                    .size(px(14.))
                    .rounded_full()
                    .border_1()
                    .border_color(if chosen {
                        t.accent_hsla()
                    } else {
                        t.muted_hsla().opacity(0.55)
                    })
                    .flex()
                    .items_center()
                    .justify_center()
                    .when(chosen, |mark| {
                        mark.child(div().size(px(8.)).rounded_full().bg(t.accent_hsla()))
                    }),
            )
            .on_click(cx.listener(move |app, _, window, cx| {
                if let Some(editor) = app.editor_mut() {
                    editor.choose(index);
                    window.focus(&app.focus, cx);
                    cx.notify();
                }
            }));
        list = list.child(row);
    }
    // Keep the first result at scroll index zero, even when it is the
    // only available choice. Don't count "All clients" as a connected app.
    if !compact && editor.clients.len() == 1 && editor.input.text.is_empty() {
        list = list.child(
            div()
                .flex_shrink_0()
                .pt(layout.label_gap())
                .text_size(text::md())
                .text_color(t.muted_hsla())
                .child(s.access_empty),
        );
    }
    let mut panel = panel
        .when(!compact, |p| {
            p.child(
                super::section_title(s.access_choose, t)
                    .mr(space::lg())
                    .when(editor.filtered.len() > 1, |title| {
                        title.child(
                            div()
                                .text_size(text::sm())
                                .text_color(t.muted_hsla())
                                .child(editor.selected.map_or_else(String::new, |i| {
                                    format!("{} / {}", i + 1, editor.filtered.len())
                                })),
                        )
                    }),
            )
        })
        .child(search)
        .child(
            div()
                .flex()
                .flex_col()
                .min_h_0()
                .flex_1()
                .child(editor.scroll.render("access-clients", list, t)),
        );
    if let Some(current) = editor.current
        && !compact
    {
        let name = editor
            .recipient(current.agent, s)
            .unwrap_or_else(|| client_name(app, current.agent, s));
        let offline = current.agent.is_some()
            && editor.loading.is_none()
            && !editor.clients.iter().any(|c| c.fp == current.agent);
        let expires = app.pane_policies.get(&editor.id).and_then(|p| p.expires);
        let status = if offline {
            s.access_offline.to_owned()
        } else {
            format!("{} · {}", label(app, editor.id, s), time_left(expires, s))
        };
        panel = panel.child(
            div()
                .flex_shrink_0()
                .mr(space::lg())
                .border_t_1()
                .border_color(t.border_hsla())
                .pt(layout.label_gap())
                .text_size(text::sm())
                .text_color(t.muted_hsla())
                .child(
                    div()
                        .flex()
                        .justify_between()
                        .gap(space::md())
                        .child(s.access_current)
                        .child(
                            div()
                                .truncate()
                                .when(offline, |row| row.text_color(t.warning_hsla()))
                                .child(status.clone()),
                        ),
                )
                .child(
                    div()
                        .id("access-status")
                        .truncate()
                        .text_color(t.fg_hsla())
                        .tooltip(ds::tooltip(format!("{name}\n{status}"), t))
                        .child(name),
                ),
        );
    }
    panel
}

fn client_details(client: &Client, layout: Layout, t: Theme) -> Div {
    let source = if let Some(fp) = client.fp
        && client.source.is_empty()
    {
        format!("PID {}", fp.pid)
    } else {
        client.source.clone()
    };
    div()
        .flex()
        .flex_1()
        .min_w_0()
        .flex_col()
        .gap(if layout.roomy {
            space::xs()
        } else {
            space::xxs()
        })
        .child(
            div()
                .flex()
                .items_center()
                .gap(space::xs())
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_size(text::xl())
                        .child(client.name.clone()),
                )
                .when_some(
                    client
                        .fp
                        .filter(|_| !client.terminal && client.pane.is_some()),
                    |row, fp| {
                        row.child(
                            div()
                                .flex_shrink_0()
                                .text_size(text::sm())
                                .text_color(t.muted_hsla())
                                .child(format!("PID {}", fp.pid)),
                        )
                    },
                ),
        )
        .child(
            div()
                .truncate()
                .text_size(text::base())
                .text_color(t.muted_hsla())
                .child(source),
        )
}
