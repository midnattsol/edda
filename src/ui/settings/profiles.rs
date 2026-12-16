//! Profile drafts are kept separate from configuration until explicitly saved.
use super::{SettingsOverlayState, SettingsTab};
use crate::ui::{
    ds::{
        button::quiet_action,
        controls::{checkbox, color_swatch, row_shell, text_field},
        space, status_dot, text,
    },
    text_input::TextInput,
};
use crate::{
    app::EddaApp,
    i18n::Language,
    profiles::{COLORS, Profile},
    theme::Theme,
};
use gpui::{
    Context, Div, InteractiveElement, IntoElement, KeyDownEvent, MouseButton, ParentElement,
    StatefulInteractiveElement, Styled, div,
};

const ID: usize = 0;
const NAME: usize = 1;
const SHELL: usize = 2;
const DIR: usize = 3;
const HOOK: usize = 4;
mod credentials;
mod entries;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Variable,
    Secret,
}

#[derive(Clone, Default)]
struct Section {
    open: bool,
    // Stable field indices keep pending edits and focus intact across removals.
    rows: Vec<usize>,
}

#[derive(Clone)]
pub(crate) struct Draft {
    original: Option<String>,
    profile: Profile,
    default_shell: String,
    fields: Vec<TextInput>,
    initial_fields: usize,
    variables: Section,
    secrets: Section,
    delete_keys: Vec<String>,
    menu: Option<usize>,
    confirm_delete: bool,
    focus: Option<usize>,
    field_scroll: gpui::ScrollHandle,
    deleting: bool,
    error: String,
}
impl std::fmt::Debug for Draft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Profile draft")
    }
}

fn target(shell: Option<&str>) -> &'static str {
    if cfg!(windows)
        && shell.is_some_and(|s| crate::wsl::is_wsl_executable(&crate::wsl::parse_shell_spec(s).0))
    {
        "wsl"
    } else {
        std::env::consts::OS
    }
}
impl Draft {
    fn new(id: Option<String>, mut profile: Profile, default_shell: Option<&str>) -> Self {
        let default_shell = default_shell
            .map(str::to_owned)
            .unwrap_or_else(crate::platform::default_shell);
        let shell = profile.local_mut(std::env::consts::OS).shell.clone();
        let os = target(
            shell
                .as_deref()
                .or(profile.common.shell.as_deref())
                .or(Some(&default_shell)),
        );
        let local = profile.local_mut(os).clone();
        let mut fields = [
            id.clone().unwrap_or_default(),
            profile.name.clone(),
            shell.unwrap_or_default(),
            local.cwd.unwrap_or_default(),
            local.startup.unwrap_or_default(),
        ]
        .into_iter()
        .map(|s| TextInput::new(s, false))
        .collect::<Vec<_>>();
        let mut variables = Section::default();
        let mut secrets = Section::default();
        for (k, v) in &profile.common.env {
            variables.rows.push(fields.len());
            fields.extend([TextInput::new(k, false), TextInput::new(v, false)]);
        }
        for name in &profile.secrets {
            secrets.rows.push(fields.len());
            fields.extend([TextInput::new(name, false), TextInput::default()]);
        }
        let focus = Some(if id.is_some() { NAME } else { ID });
        Self {
            original: id,
            default_shell,
            profile,
            initial_fields: fields.len(),
            fields,
            variables,
            secrets,
            delete_keys: vec![],
            menu: None,
            confirm_delete: false,
            focus,
            field_scroll: Default::default(),
            deleting: false,
            error: String::new(),
        }
    }
    fn section(&self, kind: Kind) -> &Section {
        match kind {
            Kind::Variable => &self.variables,
            Kind::Secret => &self.secrets,
        }
    }
    fn section_mut(&mut self, kind: Kind) -> &mut Section {
        match kind {
            Kind::Variable => &mut self.variables,
            Kind::Secret => &mut self.secrets,
        }
    }
    fn add(&mut self, kind: Kind) -> usize {
        let i = self.fields.len();
        self.fields
            .extend([TextInput::default(), TextInput::default()]);
        self.section_mut(kind).rows.push(i);
        self.focus = Some(i);
        i
    }
    fn stored(&self, i: usize) -> bool {
        i < self.initial_fields && self.secrets.rows.contains(&i)
    }
    fn remove_row(&mut self, kind: Kind, i: usize, erase: bool) {
        if erase && self.stored(i) {
            self.delete_keys.push(self.fields[i].text.clone());
        }
        self.section_mut(kind).rows.retain(|&row| row != i);
        self.fields[i].clear();
        self.fields[i + 1].clear();
        self.focus = None;
        self.menu = None;
    }
    fn visible_fields(&self) -> Vec<(usize, usize)> {
        let mut order = Vec::new();
        for i in usize::from(self.original.is_some())..=HOOK {
            order.push((i, if i <= NAME { i } else { i + 2 }));
        }
        let mut row = 7;
        for section in [&self.variables, &self.secrets] {
            row += 1;
            // Folded rows still occupy child indices while their height animates to zero.
            for &i in &section.rows {
                if section.open {
                    if !self.stored(i) {
                        order.push((i, row));
                    }
                    order.push((i + 1, row));
                }
                row += 1;
            }
            row += 1;
        }
        order
    }
    fn masked(&self, i: usize) -> bool {
        self.secrets.rows.iter().any(|&key| key + 1 == i)
    }

    fn data(&self) -> Result<(String, Profile), String> {
        let get = |i: usize| self.fields[i].text.trim().to_owned();
        let opt = |i| {
            let v = get(i);
            (!v.is_empty()).then_some(v)
        };
        let id = get(ID);
        let mut p = self.profile.clone();
        p.name = get(NAME);
        let shell = opt(SHELL);
        let os = target(
            shell
                .as_deref()
                .or(p.common.shell.as_deref())
                .or(Some(&self.default_shell)),
        );
        p.local_mut(std::env::consts::OS).shell = shell;
        let o = p.local_mut(os);
        o.cwd = opt(DIR);
        o.startup = opt(HOOK);
        p.common.env.clear();
        for &i in &self.variables.rows {
            let key = get(i);
            let value = &self.fields[i + 1].text;
            if key.is_empty() && value.is_empty() {
                continue;
            }
            if p.common.env.insert(key.clone(), value.clone()).is_some() {
                return Err(format!("Duplicate: {key}"));
            }
        }
        p.secrets.clear();
        for &i in &self.secrets.rows {
            let key = get(i);
            let value = &self.fields[i + 1].text;
            if key.is_empty() && value.is_empty() {
                continue;
            }
            if key.is_empty() || value.contains('\0') {
                return Err("Invalid secret".into());
            }
            if self
                .delete_keys
                .iter()
                .any(|k| k.eq_ignore_ascii_case(&key))
            {
                return Err(format!("Pending deletion: {key}"));
            }
            p.secrets.push(key);
        }
        p.resolve(&id, std::env::consts::OS, &self.default_shell)?;
        Ok((id, p))
    }
}

fn draft(app: &mut EddaApp) -> &mut Draft {
    app.settings_overlay
        .as_mut()
        .unwrap()
        .draft
        .as_mut()
        .unwrap()
}

fn save(app: &mut EddaApp, remove: bool, cx: &mut Context<EddaApp>) -> Result<(), String> {
    let d = app
        .settings_overlay
        .as_ref()
        .and_then(|s| s.draft.as_ref())
        .ok_or("Missing editor")?;
    let mut config = app.config.clone();
    if remove {
        let id = d.original.as_ref().ok_or("Missing ID")?;
        if app.panes.values().any(|p| p.profile.as_ref() == Some(id))
            || config
                .workspaces
                .values()
                .any(|w| w.tabs.iter().any(|t| t.profile.as_ref() == Some(id)))
        {
            return Err(if app.language() == Language::Es {
                "Perfil en uso en una terminal o espacio de trabajo"
            } else {
                "Profile in use by a terminal or workspace"
            }
            .into());
        }
        config.profiles.remove(id);
    } else {
        let (id, p) = d.data()?;
        if d.original.is_none() && config.profiles.contains_key(&id) {
            return Err(format!(
                "ID: {id} · {}",
                if app.language() == Language::Es {
                    "ya existe"
                } else {
                    "already exists"
                }
            ));
        }
        config.profiles.insert(id, p);
    }
    let path = crate::config::EddaConfig::config_path().ok_or("Missing config path")?;
    if remove {
        config.save_to(&path)?;
    } else {
        credentials::save(d, app.language(), || config.save_to(&path))?;
    }
    app.discard_pending_config_save();
    for group in &mut app.tab_groups {
        let Some(id) = &group.profile else { continue };
        let Some(old) = app.config.profiles.get(id) else {
            continue;
        };
        if let Some(p) = config.profiles.get(id) {
            if group.name == old.label(id) {
                group.name = p.label(id).to_owned();
            }
            if group.color_idx == old.color_idx() {
                group.color_idx = p.color_idx();
            }
        } else {
            group.profile = None;
        }
    }
    app.config = config;
    let st = app.settings_overlay.as_mut().unwrap();
    st.draft = None;
    st.page_scroll.set_offset(Default::default());
    cx.notify();
    Ok(())
}

pub(crate) fn handle_key(
    app: &mut EddaApp,
    event: &KeyDownEvent,
    cx: &mut Context<EddaApp>,
) -> bool {
    let Some(st) = app
        .settings_overlay
        .as_mut()
        .filter(|s| s.active_tab == SettingsTab::Profiles)
    else {
        return false;
    };
    let Some(d) = st.draft.as_mut() else {
        return false;
    };
    let key = event.keystroke.key.as_str();
    if key == "escape" {
        if d.menu.take().is_some() {
            cx.notify();
            return true;
        }
        if d.focus.is_some_and(|i| i > HOOK) {
            d.focus = None;
            cx.notify();
            return true;
        }
        st.draft = None;
        st.page_scroll.set_offset(Default::default());
        cx.notify();
        return true;
    }
    if d.menu.is_some() {
        return true;
    }
    let Some(index) = d.focus.or_else(|| (key == "tab").then_some(HOOK)) else {
        return false;
    };
    match key {
        "tab" | "enter" => {
            let order = d.visible_fields();
            let current = order.iter().position(|&(i, _)| i == index).unwrap_or(0);
            if key == "enter" && index > HOOK && (index - HOOK) % 2 == 0 {
                d.focus = None;
                cx.notify();
                return true;
            }
            let step = if event.keystroke.modifiers.shift {
                order.len() - 1
            } else {
                1
            };
            let (next, row) = order[(current + step) % order.len()];
            d.focus = Some(next);
            st.page_scroll.scroll_to_item(row);
        }
        "c" | "x"
            if d.masked(index)
                && (event.keystroke.modifiers.platform || event.keystroke.modifiers.control) => {}
        "pageup" | "pagedown" => return false,
        _ => {
            d.fields[index].handle_key(event, cx);
        }
    }
    cx.notify();
    true
}

fn field(
    d: &Draft,
    i: usize,
    placeholder: &'static str,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> gpui::Stateful<Div> {
    let selected = d.focus == Some(i);
    let source = &d.fields[i];
    let mask;
    let input = if d.masked(i) {
        mask = TextInput {
            text: "•".repeat(source.char_len()),
            cursor: source.cursor,
            anchor: source.anchor,
        };
        &mask
    } else {
        source
    };
    let content = input.render_styled_with_caret(Some(placeholder), false, selected, t);
    let content = if selected {
        // TextInput places the caret immediately after the optional leading text.
        d.field_scroll.scroll_to_item(usize::from(input.cursor > 0));
        content
            .id(("profile-text", i))
            .w_full()
            .overflow_x_scroll()
            .track_scroll(&d.field_scroll)
            .into_any_element()
    } else {
        content.into_any_element()
    };
    text_field(("profile-field", i), selected, t)
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |app, _, window, cx| {
                cx.stop_propagation();
                window.focus(&app.focus, cx);
                let d = draft(app);
                d.focus = Some(i);
                d.fields[i].cursor = d.fields[i].char_len();
                d.fields[i].anchor = None;
                cx.notify()
            }),
        )
        .child(content)
}

fn actions() -> Div {
    div().flex().items_center().gap(space::sm()).flex_shrink_0()
}

pub(super) fn header(
    st: &SettingsOverlayState,
    lang: Language,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> Div {
    let tr = |en, es| if lang == Language::Es { es } else { en };
    let Some(d) = &st.draft else { return div() };
    let mut bar = div().flex().min_w_0().items_center().gap(space::sm());
    if !d.error.is_empty() {
        bar = bar.child(
            div()
                .min_w_0()
                .text_size(text::xs())
                .text_color(t.error_hsla())
                .child(d.error.clone()),
        );
    }
    bar.child(
        quiet_action("profile-cancel", t)
            .child(tr("Cancel", "Cancelar"))
            .on_click(cx.listener(|app, _, _, cx| {
                let st = app.settings_overlay.as_mut().unwrap();
                st.draft = None;
                st.page_scroll.set_offset(Default::default());
                cx.notify()
            })),
    )
    .child(
        quiet_action("profile-save", t)
            .text_color(t.accent_hsla())
            .child(tr("Save", "Guardar"))
            .on_click(cx.listener(|app, _, _, cx| {
                if let Err(e) = save(app, false, cx) {
                    draft(app).error = e;
                    cx.notify()
                }
            })),
    )
}

pub(super) fn render(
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
            quiet_action("new-profile", t)
                .text_color(t.accent_hsla())
                .child(tr("+ New profile", "+ Nuevo perfil"))
                .on_click(cx.listener(|app, _, _, cx| {
                    let s = app.settings_overlay.as_mut().unwrap();
                    s.draft = Some(Draft::new(
                        None,
                        Profile::default(),
                        app.config.terminal.shell.as_deref(),
                    ));
                    s.page_scroll.set_offset(Default::default());
                    cx.notify()
                }))
                .into_any_element(),
            app.config.profiles.is_empty(),
            t,
        ));
        for (i, (id, p)) in app.config.profiles.iter().enumerate() {
            let open = id.clone();
            let edit = id.clone();
            let color = p
                .rgb()
                .map(|n| gpui::rgb(n).into())
                .unwrap_or_else(|| t.tab_group_color(p.color_idx()));
            let label = actions()
                .child(status_dot(color, 9.))
                .child(div().truncate().child(app.profile_label(id)));
            let buttons = actions()
                .child(
                    quiet_action(("edit-profile", i), t)
                        .child(tr("Edit", "Editar"))
                        .on_click(cx.listener(move |app, _, _, cx| {
                            let Some(p) = app.config.profiles.get(&edit) else {
                                return;
                            };
                            let s = app.settings_overlay.as_mut().unwrap();
                            s.draft = Some(Draft::new(
                                Some(edit.clone()),
                                p.clone(),
                                app.config.terminal.shell.as_deref(),
                            ));
                            s.page_scroll.set_offset(Default::default());
                            cx.notify()
                        })),
                )
                .child(
                    quiet_action(("open-profile", i), t)
                        .child(tr("Open", "Abrir"))
                        .on_click(cx.listener(move |app, _, window, cx| {
                            app.open_profile(&open, window, cx)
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
    let id = if let Some(id) = &d.original {
        div()
            .text_size(text::base())
            .text_color(t.muted_hsla())
            .child(id.clone())
            .into_any_element()
    } else {
        field(d, ID, "acme", t, cx).into_any_element()
    };
    let mut colors = div().flex().items_center().gap(space::xxs());
    for (i, name) in COLORS.iter().enumerate() {
        colors = colors.child(
            color_swatch(
                ("profile-color", i),
                t.tab_group_color(i as u8),
                *name == d.profile.color,
                t,
            )
            .on_click(cx.listener(move |app, _, _, cx| {
                draft(app).profile.color = name.to_string();
                cx.notify()
            })),
        );
    }
    let local = if cfg!(windows) {
        tr("On Windows", "En Windows")
    } else if cfg!(target_os = "macos") {
        tr("On macOS", "En macOS")
    } else {
        tr("On Linux", "En Linux")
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
            tr("Production", "Producción"),
            Some(tr("Show PROD on tabs", "Muestra PROD en las pestañas")),
            checkbox(
                0,
                "profile-prod",
                d.profile.production,
                t,
                cx.listener(|app, _, _, cx| {
                    let p = &mut draft(app).profile;
                    p.production = !p.production;
                    cx.notify()
                }),
            ),
            false,
            t,
        ))
        .child(row_shell(
            "Shell",
            Some(local),
            field(d, SHELL, tr("Default", "Por defecto"), t, cx).into_any_element(),
            false,
            t,
        ))
        .child(row_shell(
            tr("Working directory", "Directorio inicial"),
            None,
            field(d, DIR, "~/code", t, cx).into_any_element(),
            false,
            t,
        ))
        .child(row_shell(
            tr("Startup command", "Comando de inicio"),
            Some(tr(
                "Only run trusted code",
                "Ejecuta solo código de confianza",
            )),
            field(d, HOOK, tr("Optional", "Opcional"), t, cx).into_any_element(),
            false,
            t,
        ));
    for kind in [Kind::Variable, Kind::Secret] {
        body = entries::section(body, d, kind, lang, t, cx);
    }
    if d.original.is_some() {
        body = body.child(row_shell(
            tr("Delete profile", "Eliminar perfil"),
            Some(tr(
                "Stored credentials will be kept",
                "Se conservarán las credenciales guardadas",
            )),
            quiet_action("profile-delete", t)
                .text_color(t.error_hsla())
                .child(if d.deleting {
                    tr("Confirm deletion", "Confirmar borrado")
                } else {
                    tr("Delete", "Eliminar")
                })
                .on_click(cx.listener(|app, _, _, cx| {
                    if draft(app).deleting {
                        if let Err(e) = save(app, true, cx) {
                            draft(app).error = e;
                        }
                    } else {
                        draft(app).deleting = true
                    }
                    cx.notify()
                }))
                .into_any_element(),
            true,
            t,
        ))
    }
    body
}

#[test]
fn multiple_secrets_are_masked_and_never_serialized() {
    let mut d = Draft::new(None, Profile::default(), Some("bash"));
    d.fields[ID].text = "client".into();
    for key in ["TOKEN", "API_KEY"] {
        let i = d.add(Kind::Secret);
        d.fields[i].text = key.into();
        d.fields[i + 1].text = "sensitive-test-value".into();
        assert!(d.masked(i + 1));
    }
    let (_, p) = d.data().unwrap();
    assert_eq!(p.secrets, ["TOKEN", "API_KEY"]);
    assert!(
        !toml::to_string(&p)
            .unwrap()
            .contains("sensitive-test-value")
    );
    assert!(!format!("{d:?}").contains("sensitive-test-value"));
    let i = d.add(Kind::Variable);
    d.fields[i].text = "TOKEN".into();
    assert!(d.data().is_err());
}

#[test]
fn unlink_and_erase_have_different_effects() {
    let p = Profile {
        secrets: vec!["A".into(), "B".into()],
        ..Default::default()
    };
    let mut d = Draft::new(Some("demo".into()), p, Some("bash"));
    let rows = d.secrets.rows.clone();
    d.remove_row(Kind::Secret, rows[0], false);
    d.remove_row(Kind::Secret, rows[1], true);
    assert!(d.data().unwrap().1.secrets.is_empty());
    assert_eq!(d.delete_keys, ["B"]);
}

#[test]
fn folded_entries_skip_tab_navigation_without_losing_edits() {
    let mut d = Draft::new(None, Profile::default(), Some("bash"));
    d.fields[ID].text = "client".into();
    let var = d.add(Kind::Variable);
    d.fields[var].text = "AWS_PROFILE".into();
    d.fields[var + 1].text = "example".into();
    let key = d.add(Kind::Secret);
    d.fields[key].text = "CLIENT_TOKEN".into();
    d.fields[key + 1].text = "sample".into();
    d.secrets.open = true;
    assert!(!d.visible_fields().iter().any(|&(i, _)| i == var));
    assert_eq!(d.visible_fields().last(), Some(&(key + 1, 11)));
    d.secrets.open = false;
    assert_eq!(d.visible_fields().last(), Some(&(HOOK, 6)));
    let (_, p) = d.data().unwrap();
    assert_eq!(p.common.env["AWS_PROFILE"], "example");
    assert_eq!(p.secrets, ["CLIENT_TOKEN"]);
}
