use super::{EddaApp, TabGroup, TabGroupId};
use crate::i18n::Language;
use crate::pane::PaneId;
use crate::profiles::Profile;
use gpui::{Context, Window};
use std::collections::BTreeMap;
use std::path::Path;

// Scoped to a single launch. Never retain credential values in the app or config.
pub(super) type Prepared = BTreeMap<String, Result<crate::profiles::Overrides, String>>;

pub(crate) const CUSTOM_PROFILE_COLOR_IDX: u8 = u8::MAX;

pub(crate) fn profile_group_color_idx(p: &Profile) -> u8 {
    if p.rgb().is_some() {
        CUSTOM_PROFILE_COLOR_IDX
    } else {
        p.color_idx()
    }
}

pub(super) fn set_group_profile_in(
    groups: &mut [TabGroup],
    profiles: &BTreeMap<String, Profile>,
    gid: TabGroupId,
    profile: Option<String>,
) -> bool {
    let Some(group) = groups.iter_mut().find(|g| g.id == gid) else {
        return false;
    };
    if group.profile == profile {
        return false;
    }
    if let Some(id) = &profile {
        let Some(p) = profiles.get(id) else {
            return false;
        };
        if group.name.is_empty()
            || group.profile.as_ref().is_some_and(|old| {
                profiles
                    .get(old)
                    .is_some_and(|prev| group.name == prev.label(old))
            })
        {
            group.name = p.label(id).to_owned();
        }
        group.color_idx = profile_group_color_idx(p);
    } else if group.color_idx == CUSTOM_PROFILE_COLOR_IDX {
        group.color_idx = 0;
    }
    group.profile = profile;
    true
}

pub(super) fn reconcile_group_profiles_in(
    groups: &mut [TabGroup],
    old_profiles: &BTreeMap<String, Profile>,
    next_profiles: &BTreeMap<String, Profile>,
) {
    for group in groups {
        let Some(id) = &group.profile else {
            continue;
        };
        if let Some(p) = next_profiles.get(id) {
            if let Some(old) = old_profiles.get(id) {
                if group.name == old.label(id) {
                    group.name = p.label(id).to_owned();
                }
                if group.color_idx == profile_group_color_idx(old) {
                    group.color_idx = profile_group_color_idx(p);
                }
            }
        } else {
            if group.color_idx == CUSTOM_PROFILE_COLOR_IDX {
                group.color_idx = old_profiles.get(id).map_or(0, |old| old.color_idx());
            }
            group.profile = None;
        }
    }
}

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
        if set_group_profile_in(&mut self.tab_groups, &self.config.profiles, gid, profile) {
            self.sync_titlebar(cx);
            cx.notify();
        }
    }

    pub(crate) fn reconcile_group_profiles_against(
        &mut self,
        next_profiles: &BTreeMap<String, Profile>,
    ) {
        reconcile_group_profiles_in(&mut self.tab_groups, &self.config.profiles, next_profiles);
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
        let color_idx = profile_group_color_idx(p);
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
        if g.color_idx == CUSTOM_PROFILE_COLOR_IDX
            && let Some(rgb) = g
                .profile
                .as_ref()
                .and_then(|id| self.config.profiles.get(id))
                .and_then(|p| p.rgb())
        {
            return gpui::rgb(rgb).into();
        }
        t.tab_group_color(g.color_idx)
    }

    pub(super) fn prepare_profiles(
        &mut self,
        ids: impl IntoIterator<Item = String>,
        window: &Window,
        cx: &mut Context<Self>,
        action: impl FnOnce(&mut Self, &Window, &mut Context<Self>, &Prepared) + 'static,
    ) {
        let requested: BTreeMap<_, _> = ids
            .into_iter()
            .filter_map(|id| {
                let profile = self.config.profiles.get(&id)?;
                (!profile.secrets.is_empty()).then(|| (id, profile.clone()))
            })
            .collect();
        if requested.is_empty() {
            action(self, window, cx, &Prepared::new());
            return;
        }
        let shell = self.config.terminal.shell.clone();
        cx.spawn_in(window, async move |this, cx| {
            let (requested, shell, prepared) = cx
                .background_executor()
                .spawn(async move {
                    let default = shell.clone().unwrap_or_else(crate::platform::default_shell);
                    let prepared = requested
                        .iter()
                        .map(|(id, p)| (id.clone(), p.launch(id, &default)))
                        .collect::<Prepared>();
                    (requested, shell, prepared)
                })
                .await;
            let _ = this.update_in(cx, |app, window, cx| {
                if shell != app.config.terminal.shell
                    || requested
                        .iter()
                        .any(|(id, p)| app.config.profiles.get(id) != Some(p))
                {
                    app.show_toast(
                        match app.language() {
                            Language::Es => "El perfil ha cambiado. Vuelve a intentarlo.",
                            Language::En => "Profile changed. Please try again.",
                        }
                        .to_owned(),
                        cx,
                    );
                    return;
                }
                action(app, window, cx, &prepared);
            });
        })
        .detach();
    }

    pub(super) fn spawn_profile_tab(
        &mut self,
        prepared: &Prepared,
        id: &str,
        base: &Path,
        group: Option<TabGroupId>,
        cx: &mut Context<Self>,
    ) -> bool {
        let result = self.spawn_configured(base, None, Some((id, prepared)), true);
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
        let id = id.to_owned();
        self.prepare_profiles(
            Some(id.clone()),
            window,
            cx,
            move |app, window, cx, prepared| {
                if app.spawn_profile_tab(prepared, &id, &dir, None, cx) {
                    app.close_overlays(cx);
                    app.commit_layout_change(window, cx);
                }
            },
        );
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
        self.sync_titlebar(cx);
        cx.notify();
    }
    pub fn profile_label(&self, id: &str) -> String {
        let Some(p) = self.config.profiles.get(id) else {
            return if self.language() == Language::Es {
                format!("⚠ {id} (eliminado)")
            } else {
                format!("⚠ {id} (removed)")
            };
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
