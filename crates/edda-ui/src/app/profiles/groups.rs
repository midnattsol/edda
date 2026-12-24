use super::*;

impl EddaApp {
    pub fn set_group_profile(
        &mut self,
        gid: TabGroupId,
        profile: Option<String>,
        cx: &mut Context<Self>,
    ) {
        if set_group_profile_in(&mut self.tab_groups, &self.config.profiles, gid, profile) {
            self.sync_bridge_snapshot();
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

    pub(crate) fn is_migrated_protected_profile(&self, profile_id: &str) -> bool {
        self.config
            .security
            .auto_protect_profile_ids
            .contains(profile_id)
    }

    pub(in crate::app) fn profile_group(&mut self, id: &str) -> Option<TabGroupId> {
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
            default_protected: false,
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
}
