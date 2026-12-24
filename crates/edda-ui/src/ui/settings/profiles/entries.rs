//! Inline environment and credential rows in the profile editor.
use super::*;
use crate::ui::ds::{
    controls::{disclosure, disclosure_row},
    menu_row, popover_shell, surface,
};
use gpui::{anchored, deferred, point, px};

pub(super) fn section(
    mut body: Div,
    d: &Draft,
    kind: Kind,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let tr = |en, es| if lang == Language::Es { es } else { en };
    let (id, label, add, hint) = match kind {
        Kind::Variable => (
            "profile-variables",
            tr("Environment variables", "Variables de entorno"),
            tr("+ Add variable", "+ Añadir variable"),
            tr("Plain text in config.toml", "Texto plano en config.toml"),
        ),
        Kind::Secret => (
            "profile-secrets",
            tr("Secrets", "Secretos"),
            tr("+ Add secret", "+ Añadir secreto"),
            tr("System keyring", "Llavero del sistema"),
        ),
    };
    let section = d.section(kind);
    let open = section.open;
    body = body.child(disclosure(
        id,
        label,
        section.rows.len(),
        open,
        t,
        cx.listener(move |app, _, _, cx| {
            let Some(d) = draft_mut(app) else { return };
            if d.saving {
                return;
            }
            d.menu = None;
            d.focus = None;
            d.section_mut(kind).open = !open;
            cx.notify();
        }),
    ));
    for &i in &section.rows {
        body = body.child(disclosure_row(
            ("profile-entry", i),
            open,
            entry(d, kind, i, lang, t, cx),
        ));
    }
    let footer = div()
        .flex()
        .items_center()
        .justify_between()
        .px(space::md())
        .border_b_1()
        .border_color(t.border_hsla().opacity(0.45))
        .child(
            quiet_action_tone((id, 1usize), t.accent_hsla())
                .child(add)
                .on_click(cx.listener(move |app, _, window, cx| {
                    window.focus(&app.focus, cx);
                    let Some(st) = app.settings_overlay.as_mut() else {
                        return;
                    };
                    let Some(d) = st.draft.as_mut() else {
                        return;
                    };
                    if d.saving {
                        return;
                    }
                    let index = d.add(kind);
                    if let Some((_, row)) = d
                        .visible_fields()
                        .into_iter()
                        .find(|&(key, _)| key == index)
                    {
                        st.page_scroll.handle.scroll_to_item(row + 1);
                    }
                    cx.notify()
                })),
        )
        .child(
            div()
                .text_size(text::lg())
                .text_color(t.muted_hsla())
                .child(hint),
        );
    body.child(disclosure_row((id, 2usize), open, footer))
}

fn entry(
    d: &Draft,
    kind: Kind,
    i: usize,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> gpui::Stateful<Div> {
    let tr = |en, es| if lang == Language::Es { es } else { en };
    let secret = kind == Kind::Secret;
    let stored = d.stored(i);
    let is_local = !secret && d.local_vars.contains(&i);
    let key = &d.fields[i].text;
    let editing = d.focus == Some(i) || d.focus == Some(i + 1) || key.trim().is_empty();
    let mut row = div()
        .id(("profile-entry-row", i))
        .group("profile-entry")
        .flex()
        .items_center()
        .gap(space::md())
        .pl(space::lg())
        .text_size(text::xl())
        .text_color(t.fg_hsla());
    if !editing && !d.saving {
        let target_field = i + usize::from(stored);
        row = row.cursor_pointer().on_mouse_down(
            MouseButton::Left,
            cx.listener(move |app, _, window, cx| {
                cx.stop_propagation();
                window.focus(&app.focus, cx);
                let Some(d) = draft_mut(app) else { return };
                if d.saving {
                    return;
                }
                d.menu = None;
                d.focus = Some(target_field);
                if let Some(f) = d.fields.get_mut(target_field) {
                    f.cursor = f.char_len();
                    f.anchor = None;
                }
                cx.notify();
            }),
        );
    }
    let label = if editing && !stored {
        field(
            d,
            i,
            if secret {
                tr("Secret", "Secreto")
            } else {
                "AWS_PROFILE"
            },
            t,
            cx,
        )
        .flex_1()
        .into_any_element()
    } else {
        let mut key_wrap = div()
            .flex_1()
            .min_w_0()
            .flex()
            .items_center()
            .gap(space::xs())
            .child(div().min_w_0().truncate().child(key.clone()));
        if is_local {
            key_wrap =
                key_wrap.child(crate::ui::ds::badge::subtle_badge(d.initial_os, t).flex_shrink_0());
        }
        key_wrap.into_any_element()
    };
    let value = if editing {
        let placeholder = if stored {
            tr("Keep stored value", "Conservar valor")
        } else {
            tr("Value", "Valor")
        };
        field(d, i + 1, placeholder, t, cx)
            .flex_1()
            .into_any_element()
    } else {
        let value = if secret {
            "••••••••".to_string()
        } else {
            d.fields[i + 1].text.clone()
        };
        div()
            .flex_1()
            .min_w_0()
            .truncate()
            .text_color(t.muted_hsla())
            .child(value)
            .into_any_element()
    };
    row = row.child(label).child(value);
    let active = d.menu == Some(i);
    let trigger = quiet_action(("entry-more", i), t)
        .child("⋯")
        .opacity(if active { 1. } else { 0. })
        .group_hover("profile-entry", |s| s.opacity(1.))
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_click(cx.listener(move |app, _, _, cx| {
            let Some(d) = draft_mut(app) else { return };
            if d.saving {
                return;
            }
            d.menu = (!active).then_some(i);
            d.confirm_delete = false;
            cx.notify()
        }));
    let mut anchor = div().relative().flex_shrink_0().child(trigger);
    if active {
        let mut menu = popover_shell(("entry-menu", i), t)
            .w(px(206.))
            .px(space::xs())
            .on_mouse_down_out(cx.listener(|app, _, _, cx| {
                if let Some(d) = draft_mut(app) {
                    d.menu = None;
                    cx.notify()
                }
            }))
            .child(
                menu_row(0, ("entry-edit", i), true, false, t)
                    .child(tr("Edit", "Editar"))
                    .on_click(cx.listener(move |app, _, window, cx| {
                        window.focus(&app.focus, cx);
                        let Some(d) = draft_mut(app) else { return };
                        if d.saving {
                            return;
                        }
                        d.menu = None;
                        d.focus = Some(i + usize::from(stored));
                        cx.notify()
                    })),
            )
            .child(
                menu_row(1, ("entry-remove", i), true, false, t)
                    .child(if stored {
                        tr("Remove from profile", "Eliminar del perfil")
                    } else {
                        tr("Remove", "Eliminar")
                    })
                    .on_click(cx.listener(move |app, _, _, cx| {
                        let Some(d) = draft_mut(app) else { return };
                        if d.saving {
                            return;
                        }
                        d.remove_row(kind, i, false);
                        cx.notify()
                    })),
            );
        if stored {
            let erase = if d.confirm_delete {
                tr("Confirm deletion on save", "Confirmar borrado al guardar")
            } else {
                tr("Delete from keyring…", "Borrar del llavero…")
            };
            menu = menu.child(
                menu_row(2, ("entry-erase", i), true, true, t)
                    .child(erase)
                    .on_click(cx.listener(move |app, _, _, cx| {
                        let Some(d) = draft_mut(app) else { return };
                        if d.saving {
                            return;
                        }
                        if d.confirm_delete {
                            d.remove_row(kind, i, true)
                        } else {
                            d.confirm_delete = true
                        }
                        cx.notify()
                    })),
            );
        }
        anchor = anchor.child(
            deferred(
                anchored()
                    .offset(point(px(-174.), px(2.)))
                    .snap_to_window_with_margin(space::md())
                    .child(surface::fade_in("entry-menu-in", menu)),
            )
            .with_priority(2),
        );
    }
    row.child(anchor)
}
