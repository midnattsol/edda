//! Profile drafts are kept separate from configuration until explicitly saved.
use super::controls::{quiet_action, quiet_action_tone};
use super::{SettingsOverlayState, SettingsTab};
use crate::ui::{
    ds::{
        controls::{color_swatch, row_shell, text_field},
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
mod view;
use view::field;
pub(super) use view::{header, render};
#[cfg(test)]
mod tests;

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
            order.push((i, if i <= NAME { i } else { i + 1 }));
        }
        let mut row = 6;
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
                st.page_scroll.handle.set_offset(Default::default());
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
            app.sync_event_access(None);
            if let Some(st) = app.settings_overlay.as_mut()
                && st.draft.as_ref().is_some_and(|d| d.save_gen == save_gen)
            {
                st.draft = None;
                st.page_scroll.handle.set_offset(Default::default());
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
    let broker = app.credential_broker_handle();
    let audit_log = edda::security_runtime::global_security_runtime()
        .map(|rt| std::sync::Arc::clone(&rt.audit_log))
        .or_else(|| app.audit_log.clone());
    app.discard_pending_config_save();
    cx.notify();

    cx.spawn(async move |this, cx| {
        let result = cx
            .background_executor()
            .spawn(async move {
                if let Some(plan) = secret_plan {
                    credentials::save_plan_with_broker(
                        &plan,
                        lang,
                        &broker,
                        audit_log.as_deref(),
                        || config.save_to(&path),
                    )?;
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
    if super::plugins::handle_key(app, event, cx) {
        return true;
    }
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
        st.page_scroll.handle.set_offset(Default::default());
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
                    st.page_scroll.handle.scroll_to_item(row);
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
