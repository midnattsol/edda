use super::{EddaApp, TabGroup, TabGroupId};
use crate::i18n::Language;
use crate::pane::PaneId;
use gpui::{Context, Window};
use std::path::Path;

fn preferred_group<'a>(
    groups: &'a mut [TabGroup],
    id: &str,
    active: Option<TabGroupId>,
) -> Option<&'a mut TabGroup> {
    groups
        .iter_mut()
        .filter(|g| g.profile.as_deref() == Some(id))
        .min_by_key(|g| Some(g.id) != active)
}

impl EddaApp {
    pub fn set_group_profile(
        &mut self,
        gid: TabGroupId,
        profile: Option<String>,
        cx: &mut Context<Self>,
    ) {
        let Some(group) = self.tab_groups.iter_mut().find(|g| g.id == gid) else {
            return;
        };
        if group.profile == profile {
            return;
        }
        if let Some(id) = &profile {
            let Some(p) = self.config.profiles.get(id) else {
                return;
            };
            if group.name.is_empty()
                || group.profile.as_ref().is_some_and(|old| {
                    self.config
                        .profiles
                        .get(old)
                        .is_some_and(|prev| group.name == prev.label(old))
                })
            {
                group.name = p.label(id).to_owned();
            }
            group.color_idx = p.color_idx();
        }
        group.profile = profile;
        cx.notify();
    }

    pub fn profile_of(&self, pane: PaneId) -> Option<&str> {
        self.panes.get(&pane)?.profile.as_deref()
    }

    pub(super) fn profile_group(&mut self, id: &str) -> Option<TabGroupId> {
        let p = self.config.profiles.get(id)?;
        let active = self.tabs.get(self.active_tab).and_then(|tab| tab.group_id);
        if let Some(g) = preferred_group(&mut self.tab_groups, id, active) {
            g.collapsed = false;
            return Some(g.id);
        }
        let name = p.label(id).to_owned();
        let color_idx = p.color_idx();
        let gid = self.alloc_id();
        self.tab_groups.push(TabGroup {
            id: gid,
            name,
            profile: Some(id.into()),
            color_idx,
            collapsed: false,
        });
        Some(gid)
    }

    pub fn group_color(&self, g: &TabGroup, t: crate::theme::Theme) -> gpui::Hsla {
        g.profile
            .as_ref()
            .and_then(|id| self.config.profiles.get(id))
            .filter(|p| p.color_idx() == g.color_idx)
            .and_then(|p| p.rgb())
            .map(|rgb| gpui::rgb(rgb).into())
            .unwrap_or_else(|| t.tab_group_color(g.color_idx))
    }

    pub(super) fn spawn_profile_tab(
        &mut self,
        id: &str,
        base: &Path,
        group: Option<TabGroupId>,
        cx: &mut Context<Self>,
    ) -> bool {
        let result = self.spawn_configured(base, None, Some(id), true);
        let pane = match result {
            Ok(pane) => pane,
            Err(error) => {
                self.show_toast(error, cx);
                return false;
            }
        };
        let gid = group.or_else(|| self.profile_group(id));
        self.push_pane_tab(pane);
        if let Some(gid) = gid {
            self.assign_tab_to_group(self.active_tab, Some(gid), cx);
        }
        true
    }

    pub fn open_profile(&mut self, id: &str, window: &Window, cx: &mut Context<Self>) {
        let dir = crate::platform::home_dir().unwrap_or_else(|| self.active_cwd());
        if self.spawn_profile_tab(id, &dir, None, cx) {
            self.close_overlays(cx);
            self.commit_layout_change(window, cx);
        }
    }

    pub fn open_profile_picker(&mut self, cx: &mut Context<Self>) {
        self.close_overlays(cx);
        self.palette = Some(crate::ui::palette::PaletteState::profiles(
            &self.config,
            self.language(),
        ));
        cx.notify();
    }
    pub fn manage_profiles(&mut self, cx: &mut Context<Self>) {
        if self.settings_overlay.is_none() {
            self.toggle_settings(cx)
        }
        if let Some(s) = self.settings_overlay.as_mut() {
            s.active_tab = crate::ui::settings::SettingsTab::Profiles;
        }
        cx.notify();
    }
    pub fn profile_label(&self, id: &str) -> String {
        let Some(p) = self.config.profiles.get(id) else {
            return id.to_owned();
        };
        let name = p.label(id);
        if p.production {
            format!("PROD · {name}")
        } else {
            name.to_owned()
        }
    }
    pub(super) fn profile_warning(&self) -> String {
        if self.language() == Language::Es {
            "Hay varios perfiles. Repite la acción para confirmar la difusión entre perfiles."
        } else {
            "Multiple profiles. Repeat to confirm cross-profile broadcast."
        }
        .into()
    }
}

#[test]
fn profile_launch_prefers_active_matching_group_then_first() {
    let group = |id, profile: Option<&str>| TabGroup {
        id,
        profile: profile.map(str::to_owned),
        name: "Shared name".into(),
        color_idx: 0,
        collapsed: false,
    };
    let mut groups = [
        group(1, None),
        group(2, Some("demo")),
        group(3, Some("demo")),
        group(4, Some("other")),
    ];
    for (active, expected) in [(None, 2), (Some(1), 2), (Some(3), 3), (Some(4), 2)] {
        assert_eq!(
            preferred_group(&mut groups, "demo", active).unwrap().id,
            expected
        );
    }
    assert!(preferred_group(&mut groups, "new", None).is_none());
}

#[test]
fn old_profile_group_setting_is_accepted_but_retired() {
    let profile: crate::profiles::Profile =
        toml::from_str("auto_group = false\nname = 'Demo'").unwrap();
    assert_eq!(profile.name, "Demo");
    assert!(!toml::to_string(&profile).unwrap().contains("auto_group"));
}
