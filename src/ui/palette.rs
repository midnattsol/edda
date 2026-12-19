//! Quick Command Palette (`Ctrl+Shift+P`) for actions and live theme switching.

use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement, ScrollEvent,
    SharedString, StatefulInteractiveElement, Styled, Window, div, prelude::FluentBuilder, px,
};

use crate::app::EddaApp;
use crate::config::{KeybindingsConfig, SnippetConfig};
use crate::i18n::{Language, strings};
use crate::pane::SplitAxis;
use crate::theme::{THEMES, Theme};
use crate::ui::ds;
use crate::ui::ds::{picker, space, text};
use crate::ui::text_input::TextInput;
use crate::ui::{format_shortcut, scroll_delta_steps, shortcut_badge};

const MAX_VISIBLE_ROWS: usize = 9;

#[derive(Debug, Clone)]
pub struct PaletteState {
    pub input: TextInput,
    pub selected: usize,
    pub snippets_only: bool,
    profiles_only: bool,
    entries: Vec<PaletteEntry>,
    filtered: Vec<usize>,
}

#[derive(Debug, Clone)]
pub enum PaletteAction {
    OpenProfile(String),
    ManageProfiles,
    NewTab,
    NewWindow,
    SplitRight,
    SplitDown,
    ToggleZoom,
    ToggleBroadcast,
    ToggleBroadcastAll,
    JumpAttention,
    CopyForLlm,
    PasteRedacted,
    OpenSearch,
    OpenLiveFilter,
    TogglePaneDiff,
    ToggleSplitDiff,
    OpenHistory,
    ClearTerminal,
    OpenSettings,
    ReloadConfig,
    MoveTabLeft,
    MoveTabRight,
    GroupActiveTab,
    ToggleActiveGroupCollapsed,
    UngroupActiveTab,
    ToggleMissionControl,
    OpenCoordination,
    OpenSshConnect,
    DetachTmux,
    SetTheme(usize),
    SetLanguage(Language),
    OpenWslTab(usize),
    SplitWslRight(usize),
    ReopenClosedTab,
    DetachPaneToTab,
    SendToAgent,
    ToggleTabProtection,
    ProtectActiveGroup,
    UnprotectActiveGroup,
    OpenSecuritySettings,
    OpenPluginsSettings,
    OpenAuditHistory,
    RunSnippet(SnippetConfig),
    LaunchPlugin(String, std::path::PathBuf),
    PluginCommand {
        plugin_id: String,
        command_id: String,
        title: String,
    },
}

#[derive(Debug, Clone)]
pub struct PaletteEntry {
    pub label: SharedString,
    pub hint: SharedString,
    search_key: String,
    pub action: PaletteAction,
}

impl PaletteEntry {
    fn new(label: impl Into<String>, hint: impl Into<String>, action: PaletteAction) -> Self {
        let label = label.into();
        let hint = hint.into();
        let mut search_key = String::with_capacity(label.len() + hint.len() + 1);
        search_key.push_str(&label.to_lowercase());
        search_key.push('\0');
        search_key.push_str(&hint.to_lowercase());
        Self {
            label: SharedString::from(label),
            hint: SharedString::from(hint),
            search_key,
            action,
        }
    }
}

impl PaletteState {
    #[cfg(test)]
    pub fn new(kb: &KeybindingsConfig) -> Self {
        Self::new_for_lang_with_snippets(kb, Language::default(), &[])
    }

    pub fn new_with_snippets(
        kb: &KeybindingsConfig,
        lang: Language,
        snippets: &[SnippetConfig],
    ) -> Self {
        Self::new_for_lang_with_snippets(kb, lang, snippets)
    }

    pub fn new_snippets_only(snippets: &[SnippetConfig], lang: Language) -> Self {
        let paste_lbl = strings(lang).pal_snippet_paste;
        let entries: Vec<PaletteEntry> = snippets
            .iter()
            .filter(|s| !s.name.trim().is_empty() && !s.text.is_empty())
            .map(|snip| {
                let label = match snip.category.as_deref() {
                    Some(cat) => format!("{cat} · {}", snip.name),
                    None => snip.name.clone(),
                };
                let mut e = PaletteEntry::new(
                    label,
                    if snip.run { "↵" } else { paste_lbl },
                    PaletteAction::RunSnippet(snip.clone()),
                );
                e.search_key.push('\0');
                e.search_key.push_str(&snip.text.to_lowercase());
                e
            })
            .collect();
        let filtered = (0..entries.len()).collect();
        Self {
            input: TextInput::default(),
            selected: 0,
            profiles_only: false,
            snippets_only: true,
            entries,
            filtered,
        }
    }

    #[cfg(test)]
    pub fn new_for_lang(kb: &KeybindingsConfig, lang: Language) -> Self {
        Self::new_for_lang_with_snippets(kb, lang, &[])
    }

    pub fn new_for_lang_with_snippets(
        kb: &KeybindingsConfig,
        lang: Language,
        snippets: &[SnippetConfig],
    ) -> Self {
        let s = strings(lang);
        let mut entries = Vec::with_capacity(27 + THEMES.len());
        entries.extend([
            PaletteEntry::new(
                s.ctx_new_tab,
                format_shortcut(&kb.new_tab),
                PaletteAction::NewTab,
            ),
            PaletteEntry::new(
                s.pal_new_window,
                format_shortcut(&kb.new_window),
                PaletteAction::NewWindow,
            ),
            PaletteEntry::new(
                s.ctx_split_right,
                format_shortcut(&kb.split_right),
                PaletteAction::SplitRight,
            ),
            PaletteEntry::new(
                s.ctx_split_down,
                format_shortcut(&kb.split_down),
                PaletteAction::SplitDown,
            ),
            PaletteEntry::new(
                s.pal_toggle_zoom,
                format_shortcut(&kb.toggle_zoom),
                PaletteAction::ToggleZoom,
            ),
            PaletteEntry::new(
                s.pal_toggle_broadcast,
                format_shortcut(&kb.toggle_broadcast),
                PaletteAction::ToggleBroadcast,
            ),
            PaletteEntry::new(
                s.pal_toggle_broadcast_all,
                "",
                PaletteAction::ToggleBroadcastAll,
            ),
            PaletteEntry::new(
                s.pal_copy_llm,
                format_shortcut(&kb.copy_for_llm),
                PaletteAction::CopyForLlm,
            ),
            PaletteEntry::new(
                s.pal_paste_redacted,
                format_shortcut(&kb.paste_redacted),
                PaletteAction::PasteRedacted,
            ),
            PaletteEntry::new(
                s.pal_jump_attention,
                format_shortcut(&kb.jump_attention),
                PaletteAction::JumpAttention,
            ),
            PaletteEntry::new(
                s.ctx_search_scrollback,
                format_shortcut(&kb.search),
                PaletteAction::OpenSearch,
            ),
            PaletteEntry::new(
                s.pal_live_filter,
                format_shortcut(&kb.live_filter),
                PaletteAction::OpenLiveFilter,
            ),
            PaletteEntry::new(
                s.pal_diff_before_after,
                format_shortcut(&kb.toggle_diff),
                PaletteAction::TogglePaneDiff,
            ),
            PaletteEntry::new(s.pal_split_diff, "", PaletteAction::ToggleSplitDiff),
            PaletteEntry::new(
                s.pal_coordination,
                "Mission Control",
                PaletteAction::OpenCoordination,
            ),
            PaletteEntry::new(
                s.pal_mission_control,
                format_shortcut(&kb.mission_control),
                PaletteAction::ToggleMissionControl,
            ),
            PaletteEntry::new(
                s.pal_ssh_connect,
                format_shortcut(&kb.ssh_connect),
                PaletteAction::OpenSshConnect,
            ),
            PaletteEntry::new(s.pal_detach_tmux, "", PaletteAction::DetachTmux),
            PaletteEntry::new(
                s.pal_history_search,
                format_shortcut(&kb.history_search),
                PaletteAction::OpenHistory,
            ),
            PaletteEntry::new(s.ctx_clear_terminal, "", PaletteAction::ClearTerminal),
            PaletteEntry::new(
                s.pal_move_tab_left,
                "Ctrl+Shift+PgUp",
                PaletteAction::MoveTabLeft,
            ),
            PaletteEntry::new(
                s.pal_move_tab_right,
                "Ctrl+Shift+PgDn",
                PaletteAction::MoveTabRight,
            ),
            PaletteEntry::new(s.pal_group_active_tab, "", PaletteAction::GroupActiveTab),
            PaletteEntry::new(
                s.pal_toggle_group_collapsed,
                "",
                PaletteAction::ToggleActiveGroupCollapsed,
            ),
            PaletteEntry::new(
                s.pal_ungroup_active_tab,
                "",
                PaletteAction::UngroupActiveTab,
            ),
            PaletteEntry::new(
                s.pal_open_settings,
                format_shortcut(&kb.open_settings),
                PaletteAction::OpenSettings,
            ),
            PaletteEntry::new(
                s.pal_open_security,
                s.pal_hint_security,
                PaletteAction::OpenSecuritySettings,
            ),
            PaletteEntry::new(
                s.pal_open_plugins,
                s.pal_hint_plugins,
                PaletteAction::OpenPluginsSettings,
            ),
            PaletteEntry::new(
                s.pal_audit_history,
                format!("Ctrl+Shift+A · {}", s.pal_hint_audit),
                PaletteAction::OpenAuditHistory,
            ),
            PaletteEntry::new(
                s.pal_toggle_tab_protection,
                s.pal_hint_protected,
                PaletteAction::ToggleTabProtection,
            ),
            PaletteEntry::new(
                s.pal_protect_group_all,
                s.pal_hint_protected,
                PaletteAction::ProtectActiveGroup,
            ),
            PaletteEntry::new(
                s.pal_unprotect_group_all,
                s.pal_hint_protected,
                PaletteAction::UnprotectActiveGroup,
            ),
            PaletteEntry::new(
                s.pal_reload_config,
                format_shortcut(&kb.reload_config),
                PaletteAction::ReloadConfig,
            ),
        ]);

        for (idx, theme) in THEMES.iter().enumerate() {
            entries.push(PaletteEntry::new(
                format!("{}: {}", s.pal_theme_prefix, theme.label),
                theme.id,
                PaletteAction::SetTheme(idx),
            ));
        }
        entries.push(PaletteEntry::new(
            "Idioma: Español",
            Language::Es.code(),
            PaletteAction::SetLanguage(Language::Es),
        ));
        entries.push(PaletteEntry::new(
            "Language: English",
            Language::En.code(),
            PaletteAction::SetLanguage(Language::En),
        ));
        let is_en = lang == Language::En;
        for (idx, distro) in crate::wsl::wsl_distros().iter().enumerate() {
            entries.push(PaletteEntry::new(
                if is_en {
                    format!("New tab: WSL ({distro})")
                } else {
                    format!("Nueva pestaña: WSL ({distro})")
                },
                "wsl",
                PaletteAction::OpenWslTab(idx),
            ));
            entries.push(PaletteEntry::new(
                if is_en {
                    format!("Split right: WSL ({distro})")
                } else {
                    format!("Dividir a la derecha: WSL ({distro})")
                },
                "wsl",
                PaletteAction::SplitWslRight(idx),
            ));
        }
        entries.push(PaletteEntry::new(
            s.pal_reopen_closed_tab,
            if cfg!(target_os = "macos") {
                "Cmd+Shift+U"
            } else {
                "Ctrl+Shift+U"
            },
            PaletteAction::ReopenClosedTab,
        ));
        entries.push(PaletteEntry::new(
            s.pal_detach_pane,
            "split",
            PaletteAction::DetachPaneToTab,
        ));
        entries.push(PaletteEntry::new(
            s.pal_send_to_agent,
            "ai",
            PaletteAction::SendToAgent,
        ));
        for snip in snippets {
            if !snip.name.trim().is_empty() && !snip.text.is_empty() {
                let title = match snip.category.as_deref() {
                    Some(cat) => format!("Snippet · {cat}: {}", snip.name),
                    None => format!("Snippet: {}", snip.name),
                };
                entries.push(PaletteEntry::new(
                    title,
                    if snip.run { "↵" } else { s.pal_snippet_paste },
                    PaletteAction::RunSnippet(snip.clone()),
                ));
            }
        }
        for plugin in crate::plugins::discover_plugins() {
            entries.push(PaletteEntry::new(
                format!("Plugin: {}", plugin.name),
                "plugin",
                PaletteAction::LaunchPlugin(plugin.name, plugin.path),
            ));
        }
        for plugin in edda::plugin_host::global_plugin_host().list_plugins() {
            if !plugin.enabled
                || !matches!(
                    plugin.state,
                    edda::plugin_host::PluginState::Available
                        | edda::plugin_host::PluginState::Active
                )
                || !plugin
                    .capabilities
                    .contains(&edda::plugin_host::PluginCapability::CommandsRegister)
            {
                continue;
            }
            let Some(manifest) = &plugin.manifest else {
                continue;
            };
            let mut seen_cmd_ids = std::collections::BTreeSet::new();
            for act in &manifest.contributions.actions {
                if act.surface != edda::plugin_host::ActionSurface::Palette {
                    continue;
                }
                let title = match lang {
                    Language::En => act.label_en.clone(),
                    Language::Es => act.label_es.clone(),
                };
                seen_cmd_ids.insert(act.command_id.clone());
                entries.push(PaletteEntry::new(
                    format!("{}: {title}", plugin.name),
                    plugin.id.clone(),
                    PaletteAction::PluginCommand {
                        plugin_id: plugin.id.clone(),
                        command_id: act.command_id.clone(),
                        title,
                    },
                ));
            }
            for cmd in &manifest.contributions.commands {
                if seen_cmd_ids.contains(&cmd.id) {
                    continue;
                }
                let title = match lang {
                    Language::En => cmd.title_en.clone(),
                    Language::Es => cmd.title_es.clone(),
                };
                entries.push(PaletteEntry::new(
                    title.clone(),
                    plugin.name.clone(),
                    PaletteAction::PluginCommand {
                        plugin_id: plugin.id.clone(),
                        command_id: cmd.id.clone(),
                        title,
                    },
                ));
            }
        }

        let filtered = (0..entries.len()).collect();
        Self {
            input: TextInput::default(),
            selected: 0,
            profiles_only: false,
            snippets_only: false,
            entries,
            filtered,
        }
    }

    pub fn profiles(config: &crate::config::EddaConfig, lang: Language) -> Self {
        let mut state = Self {
            input: TextInput::default(),
            selected: 0,
            profiles_only: true,
            snippets_only: false,
            entries: Vec::new(),
            filtered: Vec::new(),
        };
        state.add_profiles(config, lang);
        state
    }

    pub fn add_profiles(&mut self, config: &crate::config::EddaConfig, lang: Language) {
        let s = strings(lang);
        for (id, p) in &config.profiles {
            self.entries.push(PaletteEntry::new(
                format!("{} · {}", s.pal_open_profile, p.label(id)),
                id,
                PaletteAction::OpenProfile(id.clone()),
            ));
        }
        self.entries.push(PaletteEntry::new(
            s.pal_manage_profiles,
            "",
            PaletteAction::ManageProfiles,
        ));
        self.refilter();
    }

    pub fn refilter(&mut self) {
        self.filtered.clear();
        let q = self.input.text.trim().to_lowercase();
        if q.is_empty() {
            self.filtered.extend(0..self.entries.len());
        } else {
            for (idx, entry) in self.entries.iter().enumerate() {
                if entry.search_key.contains(&q) {
                    self.filtered.push(idx);
                }
            }
        }
        self.selected = 0;
    }

    pub fn move_selection(&mut self, delta: isize, wrap: bool) -> bool {
        let count = self.filtered.len();
        if count == 0 || delta == 0 {
            return false;
        }
        let next = if wrap {
            (self.selected as isize + delta).rem_euclid(count as isize) as usize
        } else {
            (self.selected as isize + delta).clamp(0, (count - 1) as isize) as usize
        };
        if next != self.selected {
            self.selected = next;
            true
        } else {
            false
        }
    }

    pub fn selected_action(&self) -> Option<PaletteAction> {
        let idx = *self
            .filtered
            .get(self.selected.min(self.filtered.len().saturating_sub(1)))?;
        self.entries.get(idx).map(|e| e.action.clone())
    }
}

fn on_active_pane(
    app: &mut EddaApp,
    cx: &mut Context<EddaApp>,
    operation: impl FnOnce(&mut EddaApp, crate::pane::PaneId, &mut Context<EddaApp>),
) {
    if let Some(id) = app.active_pane_id() {
        operation(app, id, cx);
    }
}

pub fn execute_action(
    app: &mut EddaApp,
    action: PaletteAction,
    window: &mut Window,
    cx: &mut Context<EddaApp>,
) {
    match action {
        PaletteAction::OpenProfile(id) => app.open_profile(&id, window, cx),
        PaletteAction::ManageProfiles => app.manage_profiles(cx),
        PaletteAction::NewTab => {
            app.new_tab(window, cx);
        }
        PaletteAction::NewWindow => {
            cx.defer(crate::open_window);
        }
        PaletteAction::SplitRight => {
            app.split_active(SplitAxis::Horizontal, window, cx);
        }
        PaletteAction::SplitDown => {
            app.split_active(SplitAxis::Vertical, window, cx);
        }
        PaletteAction::ToggleZoom => {
            app.toggle_zoom(window, cx);
        }
        PaletteAction::ToggleBroadcast => {
            app.toggle_broadcast(cx);
        }
        PaletteAction::ToggleBroadcastAll => {
            app.toggle_broadcast_all(cx);
        }
        PaletteAction::JumpAttention => {
            app.jump_to_next_attention(window, cx);
        }
        PaletteAction::CopyForLlm => {
            app.copy_for_llm(cx);
        }
        PaletteAction::PasteRedacted => on_active_pane(app, cx, EddaApp::paste_redacted),
        PaletteAction::OpenSearch => {
            app.open_search(cx);
        }
        PaletteAction::OpenLiveFilter => {
            app.open_live_filter(cx);
        }
        PaletteAction::TogglePaneDiff => {
            on_active_pane(app, cx, EddaApp::toggle_pane_diff_baseline)
        }
        PaletteAction::ToggleSplitDiff => {
            app.toggle_split_diff(cx);
        }
        PaletteAction::OpenHistory => {
            app.open_history(cx);
        }
        PaletteAction::ClearTerminal => {
            if let Some(id) = app.active_pane_id() {
                app.clear_pane(id);
            }
        }
        PaletteAction::OpenSettings => {
            app.toggle_settings(cx);
        }
        PaletteAction::ReloadConfig => {
            app.reload_config(window, cx);
        }
        PaletteAction::MoveTabLeft => {
            app.move_active_tab(-1, cx);
        }
        PaletteAction::MoveTabRight => {
            app.move_active_tab(1, cx);
        }
        PaletteAction::GroupActiveTab => {
            app.create_tab_group_for_tab(app.active_tab, false, cx);
        }
        PaletteAction::ToggleActiveGroupCollapsed => {
            if let Some(gid) = app.tabs.get(app.active_tab).and_then(|t| t.group_id) {
                app.toggle_tab_group_collapsed(gid, window, cx);
            }
        }
        PaletteAction::UngroupActiveTab => {
            app.assign_tab_to_group(app.active_tab, None, cx);
        }
        PaletteAction::OpenCoordination => app.open_coordination(cx),
        PaletteAction::ToggleMissionControl => {
            app.toggle_mission_control(cx);
        }
        PaletteAction::OpenSshConnect => {
            app.open_ssh_overlay(cx);
        }
        PaletteAction::DetachTmux => {
            app.detach_active_tmux(cx);
        }
        PaletteAction::SetTheme(idx) => {
            app.set_theme_index(idx, cx);
        }
        PaletteAction::SetLanguage(lang) => {
            app.set_language(lang, cx);
        }
        PaletteAction::OpenWslTab(idx) => {
            if let Some(distro) = crate::wsl::wsl_distros().get(idx) {
                app.open_wsl_tab(distro, window, cx);
            }
        }
        PaletteAction::SplitWslRight(idx) => {
            if let Some(distro) = crate::wsl::wsl_distros().get(idx) {
                app.split_wsl(distro, SplitAxis::Horizontal, window, cx);
            }
        }
        PaletteAction::ReopenClosedTab => {
            app.reopen_closed_tab(window, cx);
        }
        PaletteAction::DetachPaneToTab => {
            if let Some(pid) = app.active_pane_id() {
                app.detach_pane_to_tab(pid, window, cx);
            }
        }
        PaletteAction::SendToAgent => app.send_active_to_first_agent(window, cx),
        PaletteAction::ToggleTabProtection => {
            app.toggle_tab_protection(app.active_tab, cx);
        }
        PaletteAction::ProtectActiveGroup => {
            if let Some(gid) = app.tabs.get(app.active_tab).and_then(|t| t.group_id) {
                app.protect_all_tabs_in_group(gid, cx);
            } else {
                let eff = app.tab_protection(app.active_tab);
                if !eff.protected {
                    app.toggle_tab_protection(app.active_tab, cx);
                }
            }
        }
        PaletteAction::UnprotectActiveGroup => {
            if let Some(gid) = app.tabs.get(app.active_tab).and_then(|t| t.group_id) {
                app.unprotect_group_and_inherited_tabs(gid, cx);
            } else {
                let eff = app.tab_protection(app.active_tab);
                if eff.protected {
                    app.toggle_tab_protection(app.active_tab, cx);
                }
            }
        }
        PaletteAction::OpenSecuritySettings => {
            if app.settings_overlay.is_none() {
                app.toggle_settings(cx);
            }
            if let Some(st) = app.settings_overlay.as_mut() {
                st.active_tab = crate::ui::settings::SettingsTab::Security;
                st.open_dropdown = None;
                cx.notify();
            }
        }
        PaletteAction::OpenPluginsSettings => {
            if app.settings_overlay.is_none() {
                app.toggle_settings(cx);
            }
            if let Some(st) = app.settings_overlay.as_mut() {
                st.active_tab = crate::ui::settings::SettingsTab::Plugins;
                st.open_dropdown = None;
            }
            crate::ui::settings::plugins::ensure_legacy_plugins_loaded_async(app, cx);
            cx.notify();
        }
        PaletteAction::OpenAuditHistory => {
            app.open_audit_history(cx);
        }
        PaletteAction::RunSnippet(snippet) => app.run_snippet(&snippet, cx),
        PaletteAction::LaunchPlugin(name, path) => app.launch_plugin(name, &path, window, cx),
        PaletteAction::PluginCommand {
            plugin_id,
            command_id,
            title,
        } => {
            let active_tab_ext = app.tabs.get(app.active_tab).map(|tab| {
                edda::protection::format_external_id(edda::protection::ExternalEntityId::tab(
                    app.window_id,
                    tab.id,
                ))
            });
            let active_pane_ext = app.active_pane_id().map(|pid| {
                edda::protection::format_external_id(edda::protection::ExternalEntityId::pane(
                    app.window_id,
                    pid.0,
                ))
            });
            let prot = app.tab_protection(app.active_tab);
            app.sync_bridge_snapshot();
            let args = serde_json::json!({
                "tab_id": active_tab_ext,
                "pane_id": active_pane_ext,
                "protected": prot.protected,
            });
            cx.spawn(async move |this, cx| {
                let res = cx
                    .background_executor()
                    .spawn(async move {
                        edda::plugin_host::global_plugin_host().trigger_command(
                            &plugin_id,
                            &command_id,
                            args,
                        )
                    })
                    .await;
                let _ = this.update(cx, |app, cx| {
                    let notifs = edda::plugin_host::global_plugin_host().drain_notifications();
                    for n in &notifs {
                        app.show_toast(format!("{}: {}", n.title, n.body), cx);
                    }
                    if let Err(err) = res {
                        app.show_toast(format!("{title}: {err}"), cx);
                    } else if notifs.is_empty() {
                        app.show_toast(title, cx);
                    }
                    cx.notify();
                });
            })
            .detach();
        }
    }
}

pub fn render(
    app: &EddaApp,
    state: &PaletteState,
    height: f32,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let s = strings(app.language());
    let total = state.filtered.len();
    let selected = state.selected.min(total.saturating_sub(1));
    let mono_font = app.font_family.clone();

    // Sliding window so pressing Down scrolls smoothly through all commands & themes.
    let limit = ds::surface::visible_rows(
        height,
        192.,
        if state.snippets_only { 54. } else { 36. },
        MAX_VISIBLE_ROWS,
    );
    let window_start = (selected + 1).saturating_sub(limit);
    let window_end = (window_start + limit).min(total);

    let mut list = picker::list();

    let active_tab_prot = app.tab_protection(app.active_tab);
    let active_cov = crate::ui::titlebar::pane_coverage_summary(app, app.active_pane_id());
    let active_group_prot = app
        .tabs
        .get(app.active_tab)
        .and_then(|tb| tb.group_id)
        .is_some_and(|gid| {
            app.group_protection_summary(gid) != edda::protection::GroupProtectionSummary::None
        });

    for (vis_idx, &entry_idx) in state.filtered[window_start..window_end].iter().enumerate() {
        let idx = window_start + vis_idx;
        let entry = &state.entries[entry_idx];
        let is_sel = idx == selected;
        let action = entry.action.clone();
        let show_shield = match &entry.action {
            PaletteAction::ToggleTabProtection => active_tab_prot.protected,
            PaletteAction::ProtectActiveGroup | PaletteAction::UnprotectActiveGroup => {
                active_group_prot
            }
            PaletteAction::OpenProfile(id) => {
                app.config.security.auto_protect_profile_ids.contains(id)
            }
            _ => false,
        };
        let preview = match (&entry.action, state.snippets_only) {
            (PaletteAction::RunSnippet(snip), true) => Some(snip.text.replace('\n', " ")),
            _ => None,
        };
        let mut row = picker::row(("edda-pal-item", entry_idx))
            .gap(space::lg())
            .text_size(text::lg())
            .font_weight(FontWeight::MEDIUM)
            .text_color(t.fg_hsla())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, window, cx| {
                    cx.stop_propagation();
                    this.palette = None;
                    execute_action(this, action.clone(), window, cx);
                    window.focus(&this.focus, cx);
                }),
            );
        if show_shield {
            row = row.child(ds::shield_indicator(
                ("edda-pal-item-shield", entry_idx),
                ds::ShieldVariant::from_posture(true, active_cov.headline),
                14.0,
                false,
                app.language(),
                t,
            ));
        }
        row = if let Some(prev) = preview {
            row.py(space::sm()).child(
                div()
                    .flex()
                    .flex_col()
                    .min_w_0()
                    .flex_1()
                    .gap(space::xxs())
                    .child(div().min_w_0().truncate().child(entry.label.clone()))
                    .child(
                        div()
                            .font_family(mono_font.clone())
                            .text_size(text::xs())
                            .font_weight(FontWeight::NORMAL)
                            .text_color(t.fg_hsla().opacity(if is_sel { 0.78 } else { 0.58 }))
                            .truncate()
                            .child(SharedString::from(prev)),
                    ),
            )
        } else {
            row.h(px(34.0)).child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .child(entry.label.clone()),
            )
        };

        if !entry.hint.is_empty() {
            row = row.child(shortcut_badge(
                entry.hint.clone(),
                mono_font.clone(),
                true,
                t,
            ));
        }

        list = list.child(picker::selection(
            row,
            ("palette-selection", entry_idx),
            is_sel,
            t,
        ));
    }

    let footer_text = if total == 0 {
        if state.snippets_only && state.entries.is_empty() {
            let dir = if cfg!(windows) {
                "%APPDATA%\\edda\\snippets\\"
            } else {
                "~/.config/edda/snippets/"
            };
            if app.language() == Language::En {
                format!("No snippets yet · add .toml files in {dir}")
            } else {
                format!("Sin snippets aún · añade archivos .toml en {dir}")
            }
        } else {
            s.pal_empty_footer.to_owned()
        }
    } else {
        format!("{}/{total} · {}", selected + 1, s.pal_footer_hint)
    };

    let modal = picker::panel("edda-palette", px(480.0), t)
        .on_scroll(cx.listener(|this, event: &ScrollEvent, _, cx| {
            cx.stop_propagation();
            let delta = scroll_delta_steps(event.delta);
            if delta != 0
                && let Some(st) = this.palette.as_mut()
                && st.move_selection(delta, false)
            {
                cx.notify();
            }
        }))
        .child(
            picker::search(t)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(state.input.render_scrollable(
                            "palette-input",
                            Some(if state.profiles_only {
                                s.pal_search_profiles
                            } else if state.snippets_only {
                                s.pal_search_snippets
                            } else {
                                s.pal_placeholder
                            }),
                            true,
                            t,
                        )),
                )
                .when(active_tab_prot.protected, |bar| {
                    let group_name = app
                        .tabs
                        .get(app.active_tab)
                        .and_then(|tb| tb.group_id)
                        .and_then(|gid| app.tab_group(gid))
                        .map(|g| g.name.as_str());
                    let cov = &active_cov;
                    let tip = crate::ui::titlebar::execution_coverage_tooltip(
                        active_tab_prot,
                        group_name,
                        cov,
                        app.language(),
                    );
                    let variant = ds::ShieldVariant::from_posture(true, cov.headline);
                    bar.child(
                        ds::shield_indicator(
                            "edda-palette-active-shield",
                            variant,
                            14.0,
                            true,
                            app.language(),
                            t,
                        )
                        .tooltip(ds::tooltip(tip, t)),
                    )
                }),
        )
        .child(list)
        .child(picker::footer(footer_text, t));

    let backdrop = picker::backdrop("edda-palette-backdrop", space::palette_top())
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                this.palette = None;
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .on_mouse_down(
            MouseButton::Right,
            cx.listener(|this, _, window, cx| {
                this.palette = None;
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .child(modal);

    if app.config.security.reduced_motion.is_reduced() {
        backdrop.into_any_element()
    } else {
        ds::surface::fade_in("palette-open", backdrop).into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn palette_uses_dynamic_keybindings_and_caches_filter() {
        let kb = KeybindingsConfig {
            new_tab: "alt+t".to_owned(),
            ..Default::default()
        };
        let mut st = PaletteState::new(&kb);
        assert!(st.entries.iter().any(|e| e.hint.as_ref() == "Alt+T"));

        st.input.insert_str("alt+t");
        st.refilter();
        assert_eq!(st.filtered.len(), 1);
        assert!(matches!(st.selected_action(), Some(PaletteAction::NewTab)));

        st.input.clear();
        st.refilter();
        assert_eq!(st.filtered.len(), st.entries.len());
        assert!(st.move_selection(-1, true));
        assert_eq!(st.selected, st.entries.len() - 1);
    }

    #[test]
    fn palette_localizes_entries_for_en_and_es() {
        let kb = KeybindingsConfig::default();
        let paste_snippet = [SnippetConfig {
            name: "Deploy".to_owned(),
            text: "echo deploy".to_owned(),
            run: false,
            category: None,
        }];
        let en = PaletteState::new_for_lang_with_snippets(&kb, Language::En, &paste_snippet);
        let es = PaletteState::new_for_lang_with_snippets(&kb, Language::Es, &paste_snippet);
        assert!(
            PaletteState::new_for_lang(&kb, Language::Es)
                .entries
                .iter()
                .any(|e| e.label.as_ref() == "Nueva pestaña")
        );

        assert!(en.entries.iter().any(|e| e.label.as_ref() == "New tab"));
        assert!(
            en.entries
                .iter()
                .any(|e| e.label.as_ref().starts_with("Theme: "))
        );
        assert!(en.entries.iter().any(
            |e| matches!(e.action, PaletteAction::RunSnippet(_)) && e.hint.as_ref() == "paste"
        ));
        assert!(
            es.entries
                .iter()
                .any(|e| e.label.as_ref() == "Nueva pestaña")
        );
        assert!(
            es.entries
                .iter()
                .any(|e| e.label.as_ref().starts_with("Tema: "))
        );
        assert!(es.entries.iter().any(
            |e| matches!(e.action, PaletteAction::RunSnippet(_)) && e.hint.as_ref() == "pegar"
        ));
        assert!(!es.entries.iter().any(
            |e| matches!(e.action, PaletteAction::RunSnippet(_)) && e.hint.as_ref() == "paste"
        ));

        for st in [&en, &es] {
            assert!(st.entries.iter().any(|e| matches!(
                e.action,
                PaletteAction::SetLanguage(Language::En)
            ) && e.label.as_ref() == "Language: English"));
            assert!(st.entries.iter().any(|e| matches!(
                e.action,
                PaletteAction::SetLanguage(Language::Es)
            ) && e.label.as_ref() == "Idioma: Español"));
        }
    }
}
