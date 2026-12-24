use super::*;

pub(super) fn field(
    d: &Draft,
    i: usize,
    placeholder: &str,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> gpui::Stateful<Div> {
    let selected = d.focus == Some(i);
    let source = &d.fields[i];
    let mask;
    let input = if d.masked(i) {
        mask = source.masked();
        &mask
    } else {
        source
    };
    input.render_field(
        text_field(("profile-field", i), selected, t),
        Some(placeholder),
        selected,
        t,
        cx,
        move |app| {
            let d = draft_mut(app)?;
            if d.saving {
                return None;
            }
            d.focus = Some(i);
            d.fields.get_mut(i)
        },
    )
}

fn actions() -> Div {
    div().flex().items_center().gap(space::sm()).flex_shrink_0()
}

pub(in crate::ui::settings) fn header(
    st: &SettingsOverlayState,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let tr = |en, es| if lang == Language::Es { es } else { en };
    let Some(d) = &st.draft else { return div() };
    let saving = d.saving;
    let mut bar = div()
        .flex()
        .min_w_0()
        .items_center()
        .justify_end()
        .gap(space::sm());
    if !d.error.is_empty() {
        bar = bar.child(
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .text_size(text::lg())
                .text_color(t.error_hsla())
                .child(d.error.clone()),
        );
    }
    let cancel_btn = quiet_action("profile-cancel", t)
        .flex_shrink_0()
        .tab_index(isize::MAX - 2)
        .focus(move |s| s.border_color(t.accent_hsla()))
        .child(tr("Cancel", "Cancelar"));
    let cancel_btn = if saving {
        cancel_btn.opacity(0.45).cursor_default()
    } else {
        cancel_btn.on_click(cx.listener(|app, _, _, cx| {
            let Some(st) = app.settings_overlay.as_mut() else {
                return;
            };
            if st.draft.as_ref().is_some_and(|d| d.saving) {
                return;
            }
            st.draft = None;
            st.page_scroll.handle.set_offset(Default::default());
            cx.notify()
        }))
    };
    let save_label = if saving {
        tr("Saving…", "Guardando…")
    } else {
        tr("Save", "Guardar")
    };
    let save_btn = quiet_action_tone("profile-save", t.accent_hsla())
        .flex_shrink_0()
        .tab_index(isize::MAX - 1)
        .focus(move |s| s.border_color(t.accent_hsla()))
        .child(save_label);
    let save_btn = if saving {
        save_btn.opacity(0.6).cursor_default()
    } else {
        save_btn.on_click(cx.listener(|app, _, _, cx| {
            if let Err(e) = save(app, false, cx)
                && let Some(d) = draft_mut(app)
            {
                d.error = e;
                cx.notify()
            }
        }))
    };
    bar.child(cancel_btn).child(save_btn)
}

pub(in crate::ui::settings) fn render(
    app: &EddaApp,
    st: &SettingsOverlayState,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let tr = |en, es| if lang == Language::Es { es } else { en };
    let mut body = div().flex().flex_col().text_color(t.fg_hsla());
    let Some(d) = &st.draft else {
        body = body.child(row_shell(
            tr("Terminal profiles", "Perfiles de terminal"),
            Some(tr(
                "Right-click + or use the command palette to open a profile.",
                "Abre un perfil con clic derecho en + o desde la paleta.",
            )),
            quiet_action_tone("new-profile", t.accent_hsla())
                .child(tr("+ New profile", "+ Nuevo perfil"))
                .on_click(cx.listener(|app, _, _, cx| {
                    let Some(s) = app.settings_overlay.as_mut() else {
                        return;
                    };
                    s.draft = Some(Draft::new(
                        None,
                        Profile::default(),
                        app.config.terminal.shell.as_deref(),
                    ));
                    s.page_scroll.handle.set_offset(Default::default());
                    cx.notify()
                }))
                .into_any_element(),
            app.config.profiles.is_empty(),
            t,
        ));
        for (i, (id, p)) in app.config.profiles.iter().enumerate() {
            let edit = id.clone();
            let color = p
                .rgb()
                .map(|n| gpui::rgb(n).into())
                .unwrap_or_else(|| t.tab_group_color(p.color_idx()));
            let label = div()
                .flex()
                .flex_1()
                .min_w_0()
                .items_center()
                .gap(space::sm())
                .child(status_dot(color, 9.))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .child(app.profile_label(id).to_owned()),
                );
            let buttons = actions().child(
                quiet_action(("edit-profile", i), t)
                    .child(tr("Edit", "Editar"))
                    .on_click(cx.listener(move |app, _, _, cx| {
                        let Some(p) = app.config.profiles.get(&edit) else {
                            return;
                        };
                        let draft = Draft::new(
                            Some(edit.clone()),
                            p.clone(),
                            app.config.terminal.shell.as_deref(),
                        );
                        let Some(s) = app.settings_overlay.as_mut() else {
                            return;
                        };
                        s.draft = Some(draft);
                        s.page_scroll.handle.set_offset(Default::default());
                        cx.notify()
                    })),
            );
            body = body.child(row_shell(
                label,
                None,
                buttons.into_any_element(),
                i + 1 == app.config.profiles.len(),
                t,
            ));
        }
        return body;
    };
    let saving = d.saving;
    let id = if let Some(id) = &d.original {
        div()
            .min_w_0()
            .truncate()
            .text_size(text::xl())
            .text_color(t.muted_hsla())
            .child(id.clone())
            .into_any_element()
    } else {
        field(d, ID, "acme", t, cx).into_any_element()
    };
    let mut colors = div().flex().items_center().gap(space::xxs());
    for (i, name) in COLORS.iter().enumerate() {
        let swatch = color_swatch(
            ("profile-color", i),
            t.tab_group_color(i as u8),
            *name == d.profile.color,
            t,
        )
        .tab_index(2);
        let swatch = if saving {
            swatch.cursor_default()
        } else {
            swatch.on_click(cx.listener(move |app, _, _, cx| {
                let Some(d) = draft_mut(app) else { return };
                if d.saving {
                    return;
                }
                d.profile.color = name.to_string();
                cx.notify()
            }))
        };
        colors = colors.child(swatch);
    }
    let local = if cfg!(windows) {
        tr("On Windows", "En Windows")
    } else if cfg!(target_os = "macos") {
        tr("On macOS", "En macOS")
    } else {
        tr("On Linux", "En Linux")
    };
    let inherited_hint = |inherited: Option<&str>, current: &TextInput| {
        (inherited.is_some() && current.text.trim().is_empty()).then_some(tr(
            "Inherited from shared profile",
            "Heredado del perfil compartido",
        ))
    };
    let shell_hint = if d.inherited_shell().is_some() && d.fields[SHELL].text.trim().is_empty() {
        Some(tr(
            "Using shared shell (local override optional)",
            "Usa shell compartido (override local opcional)",
        ))
    } else {
        Some(local)
    };
    body = body
        .child(row_shell(
            tr("Identifier", "Identificador"),
            Some(tr(
                "Used by the CLI and workspaces",
                "Para la CLI y los espacios de trabajo",
            )),
            id,
            false,
            t,
        ))
        .child(row_shell(
            tr("Name", "Nombre"),
            None,
            field(d, NAME, "Acme", t, cx).into_any_element(),
            false,
            t,
        ))
        .child(row_shell(
            tr("Group color", "Color del grupo"),
            None,
            colors.into_any_element(),
            false,
            t,
        ))
        .child(row_shell(
            "Shell",
            shell_hint,
            field(
                d,
                SHELL,
                d.inherited_shell().unwrap_or(tr("Default", "Por defecto")),
                t,
                cx,
            )
            .into_any_element(),
            false,
            t,
        ))
        .child(row_shell(
            tr("Working directory", "Directorio inicial"),
            inherited_hint(d.inherited_cwd(), &d.fields[DIR]),
            field(d, DIR, d.inherited_cwd().unwrap_or("~/code"), t, cx).into_any_element(),
            false,
            t,
        ))
        .child(row_shell(
            tr("Startup command", "Comando de inicio"),
            inherited_hint(d.inherited_startup(), &d.fields[HOOK]).or(Some(tr(
                "Only run trusted code",
                "Ejecuta solo código de confianza",
            ))),
            field(
                d,
                HOOK,
                d.inherited_startup().unwrap_or(tr("Optional", "Opcional")),
                t,
                cx,
            )
            .into_any_element(),
            false,
            t,
        ));
    for kind in [Kind::Variable, Kind::Secret] {
        body = entries::section(body, d, kind, lang, t, cx);
    }
    if d.original.is_some() {
        let delete_row = (6 + d.variables.rows.len() + 2 + d.secrets.rows.len() + 2) as isize;
        let del_btn = quiet_action_tone("profile-delete", t.error_hsla())
            .tab_index(delete_row)
            .focus(move |s| s.border_color(t.accent_hsla()))
            .child(if d.deleting {
                tr("Confirm deletion", "Confirmar borrado")
            } else {
                tr("Delete", "Eliminar")
            });
        let del_btn = if saving {
            del_btn.opacity(0.45).cursor_default()
        } else {
            del_btn.on_click(cx.listener(|app, _, _, cx| {
                let Some(d) = draft_mut(app) else { return };
                if d.saving {
                    return;
                }
                if d.deleting {
                    if let Err(e) = save(app, true, cx)
                        && let Some(d) = draft_mut(app)
                    {
                        d.error = e;
                    }
                } else {
                    d.deleting = true
                }
                cx.notify()
            }))
        };
        body = body.child(row_shell(
            tr("Delete profile", "Eliminar perfil"),
            Some(tr(
                "Stored credentials will be kept",
                "Se conservarán las credenciales guardadas",
            )),
            del_btn.into_any_element(),
            true,
            t,
        ))
    }
    body
}
