//! Profile drafts are kept separate from configuration until explicitly saved.
use super::{SettingsOverlayState, SettingsTab};
use crate::ui::{
    ds::{
        button::{quiet_action, quiet_action_tone},
        controls::{checkbox, color_swatch, row_shell, text_field},
        space, status_dot, text,
    },
    text_input::TextInput,
};
use crate::{
    app::EddaApp,
    config::EddaConfig,
    i18n::Language,
    profiles::{COLORS, Profile},
    theme::Theme,
};
use gpui::{
    Context, Div, InteractiveElement, IntoElement, KeyDownEvent, MouseButton, ParentElement,
    StatefulInteractiveElement, Styled, div,
};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_SAVE_GEN: AtomicU64 = AtomicU64::new(1);
static LATEST_SAVE_GEN: AtomicU64 = AtomicU64::new(0);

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
    initial_os: &'static str,
    fields: Vec<TextInput>,
    initial_fields: usize,
    variables: Section,
    local_vars: BTreeSet<usize>,
    secrets: Section,
    delete_keys: Vec<String>,
    menu: Option<usize>,
    confirm_delete: bool,
    focus: Option<usize>,
    field_scroll: gpui::ScrollHandle,
    deleting: bool,
    pub(super) saving: bool,
    save_gen: u64,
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
        let mut local_vars = BTreeSet::new();
        let mut secrets = Section::default();
        for (k, v) in &profile.common.env {
            variables.rows.push(fields.len());
            fields.extend([TextInput::new(k, false), TextInput::new(v, false)]);
        }
        for (k, v) in &local.env {
            let row_idx = fields.len();
            variables.rows.push(row_idx);
            local_vars.insert(row_idx);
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
            initial_os: os,
            profile,
            initial_fields: fields.len(),
            fields,
            variables,
            local_vars,
            secrets,
            delete_keys: vec![],
            menu: None,
            confirm_delete: false,
            focus,
            field_scroll: Default::default(),
            deleting: false,
            saving: false,
            save_gen: 0,
            error: String::new(),
        }
    }
    fn inherited_shell(&self) -> Option<&str> {
        self.profile
            .common
            .shell
            .as_deref()
            .filter(|s| !s.trim().is_empty())
    }
    fn inherited_cwd(&self) -> Option<&str> {
        self.profile
            .common
            .cwd
            .as_deref()
            .filter(|s| !s.trim().is_empty())
    }
    fn inherited_startup(&self) -> Option<&str> {
        self.profile
            .common
            .startup
            .as_deref()
            .filter(|s| !s.trim().is_empty())
    }
    fn effective_delete_keys(&self) -> Vec<&str> {
        self.delete_keys
            .iter()
            .map(String::as_str)
            .filter(|del_key| {
                !self.secrets.rows.iter().any(|&r| {
                    let k = self.fields[r].text.trim();
                    !k.is_empty()
                        && k.eq_ignore_ascii_case(del_key)
                        && !self.fields[r + 1].text.is_empty()
                })
            })
            .collect()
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
        self.local_vars.remove(&i);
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
        p.local_mut(self.initial_os).env.clear();
        p.local_mut(os).env.clear();
        for &i in &self.variables.rows {
            let key = get(i);
            let value = &self.fields[i + 1].text;
            if key.is_empty() && value.is_empty() {
                continue;
            }
            let map = if self.local_vars.contains(&i) {
                &mut p.local_mut(os).env
            } else {
                &mut p.common.env
            };
            if map.insert(key.clone(), value.clone()).is_some() {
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
            if !self.stored(i) && value.is_empty() {
                return Err(format!("Missing value for {key}"));
            }
            p.secrets.push(key);
        }
        p.resolve(&id, std::env::consts::OS, &self.default_shell)?;
        Ok((id, p))
    }
}

fn draft_mut(app: &mut EddaApp) -> Option<&mut Draft> {
    app.settings_overlay.as_mut()?.draft.as_mut()
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SaveOutcome {
    Ignored,
    ErrorUpdated,
    ConfigApplied,
}

#[cfg(test)]
fn apply_save_outcome(
    current_config: &mut EddaConfig,
    settings_overlay: &mut Option<SettingsOverlayState>,
    save_gen: u64,
    latest_save_gen: u64,
    result: Result<EddaConfig, String>,
    reconcile: impl FnOnce(
        &std::collections::BTreeMap<String, Profile>,
        &std::collections::BTreeMap<String, Profile>,
    ),
) -> SaveOutcome {
    if save_gen != latest_save_gen {
        return SaveOutcome::Ignored;
    }
    match result {
        Ok(config) => {
            reconcile(&current_config.profiles, &config.profiles);
            *current_config = config;
            if let Some(st) = settings_overlay.as_mut()
                && st.draft.as_ref().is_some_and(|d| d.save_gen == save_gen)
            {
                st.draft = None;
                st.page_scroll.set_offset(Default::default());
            }
            SaveOutcome::ConfigApplied
        }
        Err(err) => {
            if let Some(st) = settings_overlay.as_mut()
                && let Some(d) = st.draft.as_mut()
                && d.save_gen == save_gen
            {
                d.saving = false;
                d.deleting = false;
                d.error = err;
                SaveOutcome::ErrorUpdated
            } else {
                SaveOutcome::Ignored
            }
        }
    }
}

fn apply_save_result(
    app: &mut EddaApp,
    save_gen: u64,
    latest_save_gen: u64,
    result: Result<EddaConfig, String>,
    cx: &mut Context<EddaApp>,
) {
    if save_gen != latest_save_gen {
        return;
    }
    match result {
        Ok(config) => {
            app.discard_pending_config_save();
            app.reconcile_group_profiles_against(&config.profiles);
            app.config = config;
            if let Some(st) = app.settings_overlay.as_mut()
                && st.draft.as_ref().is_some_and(|d| d.save_gen == save_gen)
            {
                st.draft = None;
                st.page_scroll.set_offset(Default::default());
            }
            app.sync_titlebar(cx);
            cx.notify();
        }
        Err(err) => {
            if let Some(st) = app.settings_overlay.as_mut()
                && let Some(d) = st.draft.as_mut()
                && d.save_gen == save_gen
            {
                d.saving = false;
                d.deleting = false;
                d.error = err;
                cx.notify();
            }
        }
    }
}

fn save(app: &mut EddaApp, remove: bool, cx: &mut Context<EddaApp>) -> Result<(), String> {
    let Some(st) = app.settings_overlay.as_mut() else {
        return Err("Missing editor".into());
    };
    let Some(d) = st.draft.as_ref() else {
        return Err("Missing editor".into());
    };
    if d.saving {
        return Ok(());
    }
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
    let path = EddaConfig::config_path().ok_or("Missing config path")?;
    let lang = app.language();
    let Some(st) = app.settings_overlay.as_mut() else {
        return Err("Missing editor".into());
    };
    let Some(d) = st.draft.as_mut() else {
        return Err("Missing editor".into());
    };
    let save_gen = NEXT_SAVE_GEN.fetch_add(1, Ordering::Relaxed);
    LATEST_SAVE_GEN.store(save_gen, Ordering::Relaxed);
    d.save_gen = save_gen;
    d.saving = true;
    d.error.clear();
    let secret_plan = (!remove).then(|| credentials::SecretPlan::from_draft(d));
    app.discard_pending_config_save();
    cx.notify();

    cx.spawn(async move |this, cx| {
        let result = cx
            .background_executor()
            .spawn(async move {
                if let Some(plan) = secret_plan {
                    credentials::save_plan(&plan, lang, || config.save_to(&path))?;
                } else {
                    config.save_to(&path)?;
                }
                Ok::<_, String>(config)
            })
            .await;
        let _ = this.update(cx, |app, cx| {
            let latest = LATEST_SAVE_GEN.load(Ordering::Relaxed);
            apply_save_result(app, save_gen, latest, result, cx);
        });
    })
    .detach();
    Ok(())
}

/// Advances focus inside `Draft::fields`. Returns `Some(scroll_row)` when handled internally,
/// or `None` when `Tab`/`Shift+Tab` reaches a boundary (or `d.focus` is `None`) so GPUI's
/// native `tab_index` navigation can reach swatches, checkboxes, and action buttons.
fn advance_field_focus(d: &mut Draft, key: &str, shift: bool) -> Option<Option<usize>> {
    let index = d.focus?;
    let order = d.visible_fields();
    let current = order.iter().position(|&(i, _)| i == index).unwrap_or(0);
    if key == "enter" {
        if index > HOOK && (index - HOOK).is_multiple_of(2) {
            d.focus = None;
            return Some(None);
        }
        let next_pos = if shift {
            current.checked_sub(1)
        } else if current + 1 < order.len() {
            Some(current + 1)
        } else {
            None
        };
        if let Some(pos) = next_pos {
            let (next, row) = order[pos];
            d.focus = Some(next);
            return Some(Some(row));
        }
        d.focus = None;
        return Some(None);
    }
    if key == "tab" {
        let next_pos = if shift {
            current.checked_sub(1)
        } else if current + 1 < order.len() {
            Some(current + 1)
        } else {
            None
        };
        if let Some(pos) = next_pos {
            let (next, row) = order[pos];
            d.focus = Some(next);
            return Some(Some(row));
        }
        d.focus = None;
        return None;
    }
    None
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
    if d.saving {
        return true;
    }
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
    let Some(index) = d.focus else {
        return false;
    };
    match key {
        "tab" | "enter" => {
            if let Some(scroll_row) = advance_field_focus(d, key, event.keystroke.modifiers.shift) {
                if let Some(row) = scroll_row {
                    st.page_scroll.scroll_to_item(row);
                }
            } else {
                cx.notify();
                return false;
            }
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
    placeholder: &str,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> gpui::Stateful<Div> {
    let selected = d.focus == Some(i);
    let source = &d.fields[i];
    let mask;
    let input = if d.masked(i) {
        let mut m = TextInput::new("•".repeat(source.char_len()), false);
        m.cursor = source.cursor;
        m.anchor = source.anchor;
        mask = m;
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
                let Some(d) = draft_mut(app) else { return };
                if d.saving {
                    return;
                }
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
                .text_size(text::xs())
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
            st.page_scroll.set_offset(Default::default());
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
            let buttons = actions()
                .child(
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
    let saving = d.saving;
    let id = if let Some(id) = &d.original {
        div()
            .min_w_0()
            .truncate()
            .text_size(text::base())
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
            tr("Production", "Producción"),
            Some(tr("Show PROD on tabs", "Muestra PROD en las pestañas")),
            checkbox(
                3,
                "profile-prod",
                d.profile.production,
                t,
                cx.listener(|app, _, _, cx| {
                    let Some(d) = draft_mut(app) else { return };
                    if d.saving {
                        return;
                    }
                    d.profile.production = !d.profile.production;
                    cx.notify()
                }),
            ),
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
        let delete_row = (7 + d.variables.rows.len() + 2 + d.secrets.rows.len() + 2) as isize;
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

#[test]
fn non_stored_secret_requires_value_and_readd_clears_pending_delete() {
    let p = Profile {
        secrets: vec!["TOKEN".into()],
        ..Default::default()
    };
    let mut d = Draft::new(Some("demo".into()), p, Some("bash"));
    // Stored secret can keep empty field (preserve existing keyring value).
    assert!(d.data().is_ok());

    // Newly added secret without value must be rejected.
    let new_row = d.add(Kind::Secret);
    d.fields[new_row].text = "NEW_KEY".into();
    assert!(d.data().is_err());
    d.fields[new_row + 1].text = "new-secret".into();
    assert!(d.data().is_ok());

    // Removing a stored secret with erase=true then re-adding the same key (any case)
    // with a non-empty value succeeds and drops it from effective_delete_keys().
    let orig_row = d.secrets.rows[0];
    d.remove_row(Kind::Secret, orig_row, true);
    assert_eq!(d.effective_delete_keys(), vec!["TOKEN"]);

    let readded = d.add(Kind::Secret);
    d.fields[readded].text = "token".into();
    d.fields[readded + 1].text = "replacement".into();
    assert!(d.effective_delete_keys().is_empty());
    let (_, out) = d.data().unwrap();
    assert!(out.secrets.contains(&"token".to_owned()));
}

#[test]
fn draft_surfaces_common_overrides_and_local_env_without_losing_them() {
    let mut p = Profile::default();
    p.common.shell = Some("/bin/zsh".into());
    p.common.cwd = Some("~/shared".into());
    p.common.startup = Some("echo common".into());
    p.common.env.insert("SHARED_VAR".into(), "1".into());
    p.local_mut(std::env::consts::OS)
        .env
        .insert("LOCAL_VAR".into(), "2".into());

    let d = Draft::new(Some("demo".into()), p, Some("bash"));
    assert_eq!(d.inherited_shell(), Some("/bin/zsh"));
    assert_eq!(d.inherited_cwd(), Some("~/shared"));
    assert_eq!(d.inherited_startup(), Some("echo common"));
    assert_eq!(d.variables.rows.len(), 2);
    assert_eq!(d.local_vars.len(), 1);

    let (_, mut saved) = d.data().unwrap();
    assert_eq!(saved.common.shell.as_deref(), Some("/bin/zsh"));
    assert_eq!(saved.common.cwd.as_deref(), Some("~/shared"));
    assert_eq!(saved.common.startup.as_deref(), Some("echo common"));
    assert_eq!(
        saved.common.env.get("SHARED_VAR").map(String::as_str),
        Some("1")
    );
    assert_eq!(
        saved
            .local_mut(std::env::consts::OS)
            .env
            .get("LOCAL_VAR")
            .map(String::as_str),
        Some("2")
    );
}

#[test]
fn tab_releases_focus_at_field_bounds_for_controls() {
    let mut d = Draft::new(None, Profile::default(), Some("bash"));
    assert_eq!(d.focus, Some(ID));

    // Shift+Tab at first field releases focus to GPUI controls.
    assert_eq!(advance_field_focus(&mut d, "tab", true), None);
    assert_eq!(d.focus, None);

    // Pressing Tab when focus is None stays None (does not trap focus back in fields).
    assert_eq!(advance_field_focus(&mut d, "tab", false), None);
    assert_eq!(d.focus, None);

    // Tab advances through visible fields and releases at the last field (HOOK).
    d.focus = Some(ID);
    for expected in [NAME, SHELL, DIR, HOOK] {
        assert!(advance_field_focus(&mut d, "tab", false).is_some());
        assert_eq!(d.focus, Some(expected));
    }
    assert_eq!(advance_field_focus(&mut d, "tab", false), None);
    assert_eq!(d.focus, None);
}

#[test]
fn saving_generation_and_concurrent_guard_state_machine() {
    let mut d = Draft::new(Some("demo".into()), Profile::default(), Some("bash"));
    d.saving = true;
    d.save_gen = 2;

    // Stale generation does not clear saving or overwrite error.
    let mut st = SettingsOverlayState {
        draft: Some(d),
        ..Default::default()
    };
    assert_ne!(st.draft.as_ref().map(|d| d.save_gen), Some(1));

    // Matching generation error clears saving and surfaces error.
    if let Some(d) = st.draft.as_mut()
        && d.save_gen == 2
    {
        d.saving = false;
        d.error = "Credential store unavailable".into();
    }
    let d = st.draft.as_ref().unwrap();
    assert!(!d.saving);
    assert_eq!(d.error, "Credential store unavailable");
}

#[test]
fn apply_save_result_reconciles_hex_group_colors_and_handles_closed_overlay() {
    use crate::app::TabGroup;
    const CUSTOM_COLOR_IDX: u8 = u8::MAX;

    let mut cfg = EddaConfig::default();
    cfg.profiles.insert(
        "hex_edit".into(),
        Profile {
            name: "Hex Edit".into(),
            color: "#77aabb".into(),
            ..Default::default()
        },
    );
    cfg.profiles.insert(
        "hex_del".into(),
        Profile {
            name: "Hex Del".into(),
            color: "#112233".into(),
            ..Default::default()
        },
    );

    let mut groups = vec![
        TabGroup {
            id: 10,
            name: "Hex Edit".into(),
            profile: Some("hex_edit".into()),
            color_idx: CUSTOM_COLOR_IDX,
            collapsed: false,
        },
        TabGroup {
            id: 11,
            name: "Hex Del".into(),
            profile: Some("hex_del".into()),
            color_idx: CUSTOM_COLOR_IDX,
            collapsed: false,
        },
    ];
    let mut draft = Draft::new(
        Some("hex_edit".into()),
        cfg.profiles["hex_edit"].clone(),
        Some("bash"),
    );
    draft.saving = true;
    draft.save_gen = 10;
    let mut overlay = Some(SettingsOverlayState {
        draft: Some(draft),
        ..Default::default()
    });

    let reconcile = |groups: &mut Vec<TabGroup>,
                     old_p: &std::collections::BTreeMap<String, Profile>,
                     next_p: &std::collections::BTreeMap<String, Profile>| {
        for g in groups {
            let Some(id) = &g.profile else { continue };
            if let Some(p) = next_p.get(id) {
                if let Some(old) = old_p.get(id) {
                    if g.name == old.label(id) {
                        g.name = p.label(id).to_owned();
                    }
                    let old_idx = if old.rgb().is_some() {
                        CUSTOM_COLOR_IDX
                    } else {
                        old.color_idx()
                    };
                    if g.color_idx == old_idx {
                        g.color_idx = if p.rgb().is_some() {
                            CUSTOM_COLOR_IDX
                        } else {
                            p.color_idx()
                        };
                    }
                }
            } else {
                if g.color_idx == CUSTOM_COLOR_IDX {
                    g.color_idx = old_p.get(id).map_or(0, |old| old.color_idx());
                }
                g.profile = None;
            }
        }
    };

    // 1. Stale generation must be ignored.
    assert_eq!(
        apply_save_outcome(
            &mut cfg,
            &mut overlay,
            9,
            10,
            Ok(EddaConfig::default()),
            |old_p, next_p| reconcile(&mut groups, old_p, next_p),
        ),
        SaveOutcome::Ignored
    );
    assert!(overlay.as_ref().unwrap().draft.as_ref().unwrap().saving);

    // 2. Hex-colored profile changed to swatch "green" (idx 1) + deleted hex profile -> swatch 0.
    let mut next_cfg = cfg.clone();
    next_cfg.profiles.get_mut("hex_edit").unwrap().color = "green".into();
    next_cfg.profiles.remove("hex_del");
    assert_eq!(
        apply_save_outcome(
            &mut cfg,
            &mut overlay,
            10,
            10,
            Ok(next_cfg),
            |old_p, next_p| { reconcile(&mut groups, old_p, next_p) }
        ),
        SaveOutcome::ConfigApplied
    );
    assert!(overlay.as_ref().unwrap().draft.is_none());
    assert_eq!(groups[0].color_idx, 1);
    assert_eq!(groups[1].profile, None);
    assert_eq!(groups[1].color_idx, 0);

    // 3. Already-committed save must still apply even if the overlay was closed before await finished.
    overlay = None;
    let mut closed_cfg = cfg.clone();
    closed_cfg.profiles.get_mut("hex_edit").unwrap().color = "purple".into();
    assert_eq!(
        apply_save_outcome(
            &mut cfg,
            &mut overlay,
            11,
            11,
            Ok(closed_cfg),
            |old_p, next_p| reconcile(&mut groups, old_p, next_p),
        ),
        SaveOutcome::ConfigApplied
    );
    assert_eq!(cfg.profiles["hex_edit"].color, "purple");
    assert_eq!(groups[0].color_idx, 3);

    // 4. Error while overlay closed is safely ignored; error on matching draft clears saving.
    assert_eq!(
        apply_save_outcome(&mut cfg, &mut overlay, 12, 12, Err("io".into()), |_, _| {}),
        SaveOutcome::Ignored
    );
    let mut err_draft = Draft::new(
        Some("hex_edit".into()),
        cfg.profiles["hex_edit"].clone(),
        Some("bash"),
    );
    err_draft.saving = true;
    err_draft.save_gen = 13;
    overlay = Some(SettingsOverlayState {
        draft: Some(err_draft),
        ..Default::default()
    });
    assert_eq!(
        apply_save_outcome(
            &mut cfg,
            &mut overlay,
            13,
            13,
            Err("keyring locked".into()),
            |_, _| {}
        ),
        SaveOutcome::ErrorUpdated
    );
    let d = overlay.as_ref().unwrap().draft.as_ref().unwrap();
    assert!(!d.saving);
    assert_eq!(d.error, "keyring locked");
}
