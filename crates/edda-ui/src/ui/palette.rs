//! Quick Command Palette (`Ctrl+Shift+P`) for actions and live theme switching.

use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement, ScrollEvent,
    SharedString, StatefulInteractiveElement, Styled, Window, div, prelude::FluentBuilder, px,
};

use crate::app::EddaApp;
use crate::config::{KeybindingsConfig, SnippetConfig};
use crate::i18n::{Language, strings};
use crate::pane::{PaneId, SplitAxis};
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
    Copy,
    CopyForLlm,
    CopyPaneId(PaneId),
    CopyPaneReference(PaneId),
    OpenPaneAccess(PaneId),
    GoToPane(PaneId),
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
            PaletteEntry::new(s.ctx_copy, format_shortcut(&kb.copy), PaletteAction::Copy),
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
        if self.filter_pane_ids(&q) {
            self.selected = 0;
            return;
        }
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

mod actions;
mod panes;
mod render;
pub use actions::execute_action;
pub use render::render;
#[cfg(test)]
mod tests;
