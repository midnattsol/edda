use super::*;
use ds::{button::confirmation_button, space};
use gpui::{InteractiveElement, MouseButton, PathPromptOptions, Stateful};
use std::{path::Path, rc::Rc, time::Duration};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Plan {
    pub source: PathBuf,
    digest: String,
    pub target: PathBuf,
    id: String,
    name: String,
    version: String,
    pub update: bool,
}

pub(super) fn inspect(source: &Path, target: &Path, en: bool) -> Result<Plan, String> {
    if !source.join("plugin.toml").is_file() {
        return Err(if en {
            "Choose a folder containing plugin.toml."
        } else {
            "Elige una carpeta que contenga plugin.toml."
        }
        .into());
    }
    let valid = edda::plugin_host::load_and_validate_manifest(source).map_err(|e| e.to_string())?;
    if target
        .canonicalize()
        .as_deref()
        .unwrap_or(target)
        .starts_with(&valid.plugin_root)
    {
        return Err(if en {
            "Choose a package outside the installation directory tree."
        } else {
            "La carpeta elegida contiene el destino de instalación."
        }
        .into());
    }
    let m = valid.manifest;
    let dest = target.join(&m.id);
    let update = dest.try_exists().map_err(|e| e.to_string())?;
    if update {
        // Never treat a legacy executable or unrelated directory as an update.
        let installed = std::fs::read_to_string(dest.join("plugin.toml"))
            .ok()
            .and_then(|raw| toml::from_str::<toml::Value>(&raw).ok());
        if dest.is_symlink()
            || installed.as_ref().and_then(|v| v.get("id")?.as_str()) != Some(m.id.as_str())
        {
            return Err(if en {
                "The destination already belongs to another file or folder."
            } else {
                "Ya existe un archivo o carpeta diferente en el destino."
            }
            .into());
        }
    }
    Ok(Plan {
        source: valid.plugin_root,
        digest: valid.entrypoint_sha256,
        target: target.to_owned(),
        id: m.id,
        name: m.name,
        version: m.version,
        update,
    })
}

#[derive(Default, Debug, Clone)]
pub(in crate::ui::settings) struct Installer {
    input: TextInput,
    request: Rc<()>,
    plan: Option<Plan>,
    error: Option<String>,
    busy: bool,
    focus: usize,
}

fn current(app: &mut EddaApp) -> Option<&mut Installer> {
    app.settings_overlay.as_mut()?.plugins_ui.installer.as_mut()
}

fn dismiss(app: &mut EddaApp, cx: &mut Context<EddaApp>) {
    if let Some(st) = app.settings_overlay.as_mut()
        && st.plugins_ui.installer.as_ref().is_some_and(|i| !i.busy)
    {
        st.plugins_ui.installer = None;
        cx.notify();
    }
}

fn preview(dialog: &mut Installer, en: bool, cx: &mut Context<EddaApp>) {
    dialog.request = Rc::new(());
    dialog.plan = None;
    dialog.error = None;
    cx.notify();
    let raw = dialog.input.text.trim();
    if raw.is_empty() {
        return;
    }
    let Some(target) = crate::plugins::plugins_dir() else {
        dialog.error = Some(
            if en {
                "Plugins directory unavailable."
            } else {
                "Carpeta de plugins no disponible."
            }
            .into(),
        );
        return;
    };
    let source = PathBuf::from(raw);
    let source = match (source.strip_prefix("~"), std::env::home_dir()) {
        (Ok(rest), Some(home)) => home.join(rest),
        _ => source,
    };
    // Discard work when the user types again or closes the dialog.
    let pending = Rc::downgrade(&dialog.request);
    cx.spawn(async move |this, cx| {
        cx.background_executor()
            .timer(Duration::from_millis(250))
            .await;
        if pending.upgrade().is_none() {
            return;
        }
        let result = cx
            .background_executor()
            .spawn(async move { inspect(&source, &target, en) })
            .await;
        let _ = this.update(cx, |app, cx| {
            if let Some(dialog) = current(app)
                && pending.ptr_eq(&Rc::downgrade(&dialog.request))
            {
                match result {
                    Ok(plan) => dialog.plan = Some(plan),
                    Err(e) => dialog.error = Some(e),
                }
                cx.notify();
            }
        });
    })
    .detach();
}

fn browse(app: &mut EddaApp, cx: &mut Context<EddaApp>) {
    let en = app.language() == Language::En;
    let Some(dialog) = current(app).filter(|d| !d.busy) else {
        return;
    };
    let request = Rc::downgrade(&dialog.request);
    let picker = cx.prompt_for_paths(PathPromptOptions {
        files: false,
        directories: true,
        multiple: false,
        prompt: Some(
            if en {
                "Select folder"
            } else {
                "Seleccionar carpeta"
            }
            .into(),
        ),
    });
    cx.spawn(async move |this, cx| {
        let result = picker.await;
        let _ = this.update(cx, |app, cx| {
            let Some(d) =
                current(app).filter(|d| !d.busy && request.ptr_eq(&Rc::downgrade(&d.request)))
            else {
                return;
            };
            match result {
                Ok(Ok(Some(paths))) => {
                    if let Some(path) = paths.first().and_then(|p| p.to_str()) {
                        d.input = TextInput::new(path, false);
                        d.focus = 0;
                        preview(d, en, cx);
                    }
                }
                Ok(Ok(None)) => {}
                _ => {
                    d.error = Some(
                        if en {
                            "Folder picker unavailable. Enter the path manually."
                        } else {
                            "Selector no disponible. Escribe la ruta manualmente."
                        }
                        .into(),
                    );
                    cx.notify();
                }
            }
        });
    })
    .detach();
}

fn submit(app: &mut EddaApp, cx: &mut Context<EddaApp>) {
    let Some(d) = current(app).filter(|d| !d.busy) else {
        return;
    };
    let Some(plan) = d.plan.clone() else {
        return;
    };
    d.busy = true;
    d.error = None;
    cx.notify();
    run_local_plugin_op(app, plan, cx);
}

pub(super) fn finish(app: &mut EddaApp, msg: String, is_err: bool, cx: &mut Context<EddaApp>) {
    if let Some(st) = app.settings_overlay.as_mut()
        && let Some(d) = st.plugins_ui.installer.as_mut().filter(|d| d.busy)
    {
        if is_err {
            d.busy = false;
            d.error = Some(msg);
            cx.notify();
            return;
        }
        st.plugins_ui.installer = None;
        st.page_scroll.handle.set_offset(Default::default());
    }
    app.show_toast(msg, cx);
}

pub(super) fn handle_key(app: &mut EddaApp, event: &KeyDownEvent, cx: &mut Context<EddaApp>) {
    let en = app.language() == Language::En;
    let Some(d) = current(app).filter(|d| !d.busy) else {
        return;
    };
    match event.keystroke.key.as_str() {
        "escape" => dismiss(app, cx),
        "tab" => {
            d.focus = (d.focus
                + if event.keystroke.modifiers.shift {
                    3
                } else {
                    1
                })
                % 4;
            cx.notify();
        }
        "enter" | "space" if d.focus == 1 => browse(app, cx),
        "enter" | "space" if d.focus == 2 => dismiss(app, cx),
        "enter" | "space" if d.focus == 3 => submit(app, cx),
        "enter" => submit(app, cx),
        _ if d.focus == 0 => match d.input.handle_key(event, cx) {
            TextInputOutcome::TextChanged => preview(d, en, cx),
            TextInputOutcome::Updated => cx.notify(),
            TextInputOutcome::Ignored => {}
        },
        _ => {}
    }
}

pub(in crate::ui::settings) fn render(
    state: &super::super::SettingsOverlayState,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Option<Stateful<Div>> {
    let d = state.plugins_ui.installer.as_ref()?;
    let en = lang == Language::En;
    let tr = |a: &'static str, b: &'static str| if en { a } else { b };
    let field = d.input.render_field(
        text_field("plugin-path", d.focus == 0, t).flex_1(),
        Some(tr("/path/to/plugin", "/ruta/al/plugin")),
        d.focus == 0,
        t,
        cx,
        |app| {
            let d = current(app).filter(|d| !d.busy)?;
            d.focus = 0;
            Some(&mut d.input)
        },
    );
    let update = d.plan.as_ref().is_some_and(|p| p.update);
    let label = if d.busy {
        tr("Working…", "Procesando…")
    } else if update {
        tr("Update", "Actualizar")
    } else {
        tr("Install", "Instalar")
    };
    let primary = confirmation_button("plugin-submit", label, ButtonTone::Accent, d.focus == 3, t);
    let primary = if d.busy || d.plan.is_none() {
        primary.opacity(0.45).cursor_default()
    } else {
        primary.on_click(cx.listener(|app, _, _, cx| submit(app, cx)))
    };
    let (msg, color) = if let Some(error) = &d.error {
        (error.clone(), t.error_hsla())
    } else if let Some(plan) = &d.plan {
        (
            format!("{}  ·  v{}  ·  {}", plan.name, plan.version, plan.id),
            t.muted_hsla(),
        )
    } else if d.input.text.trim().is_empty() {
        (String::new(), t.muted_hsla())
    } else {
        (
            tr("Checking plugin…", "Comprobando plugin…").to_owned(),
            t.muted_hsla(),
        )
    };
    let dialog = ds::modal_shell("plugin-installer", px(476.), t)
        .p(space::xl())
        .gap(space::md())
        .text_color(t.fg_hsla())
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_size(text::heading())
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(tr("Install local plugin", "Instalar plugin local")),
                )
                .child(
                    ds::button::quiet_action("plugin-close", t)
                        .text_size(text::heading())
                        .child("×")
                        .on_click(cx.listener(|app, _, _, cx| dismiss(app, cx))),
                ),
        )
        .child(
            div()
                .text_size(text::xl())
                .text_color(t.muted_hsla())
                .child(tr(
                    "Choose a folder containing plugin.toml or enter its path.",
                    "Elige una carpeta con plugin.toml o escribe su ruta.",
                )),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(space::md())
                .child(field)
                .child(
                    confirmation_button(
                        "plugin-browse",
                        tr("Browse…", "Explorar…"),
                        ButtonTone::Neutral,
                        d.focus == 1,
                        t,
                    )
                    .on_click(cx.listener(|app, _, _, cx| browse(app, cx))),
                ),
        )
        .child(
            div()
                .id("plugin-preview")
                .min_h(px(20.))
                .text_size(text::lg())
                .text_color(color)
                .truncate()
                .tooltip(ds::tooltip(msg.clone(), t))
                .child(msg),
        )
        .child(
            div()
                .flex()
                .justify_end()
                .gap(space::md())
                .child(
                    confirmation_button(
                        "plugin-cancel",
                        tr("Cancel", "Cancelar"),
                        ButtonTone::Neutral,
                        d.focus == 2,
                        t,
                    )
                    .on_click(cx.listener(|app, _, _, cx| dismiss(app, cx))),
                )
                .child(primary),
        );
    Some(
        ds::modal_backdrop("plugin-backdrop", true)
            .occlude()
            .items_center()
            .justify_center()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|app, _, _, cx| {
                    cx.stop_propagation();
                    dismiss(app, cx)
                }),
            )
            .child(dialog),
    )
}
