use super::*;

impl EddaApp {
    /// Resolves ALL affected panes, tabs, groups, profiles, and protection states across the window
    /// without silently falling back to `self.active_pane_id()` when any explicit target was given.
    pub(in crate::app) fn resolve_control_targets(
        &self,
        req: &ControlRequest,
        meta: &ControlMetaContext,
    ) -> ResolvedControlTargets {
        let mut panes = Vec::new();
        let mut tab_ids = Vec::new();
        let mut group_names = Vec::new();
        let mut profile_names = Vec::new();

        let explicit_pane = match req {
            ControlRequest::Send { pane_id, .. } | ControlRequest::ProposeSend { pane_id, .. } => {
                Some(*pane_id)
            }
            ControlRequest::Read { pane_id, .. }
            | ControlRequest::Status { pane_id }
            | ControlRequest::Wait { pane_id, .. }
            | ControlRequest::SpawnSplit { pane_id, .. }
            | ControlRequest::Notify { pane_id, .. } => *pane_id,
            ControlRequest::Describe
            | ControlRequest::Whoami
            | ControlRequest::List
            | ControlRequest::SpawnTab { .. } => None,
        };

        if let Some(pid) = explicit_pane {
            push_unique_pane(&mut panes, PaneId(pid));
        }
        for &pid in &meta.target_panes {
            push_unique_pane(&mut panes, PaneId(pid));
        }

        if let ControlRequest::SpawnTab { group: Some(g), .. } = req {
            push_unique_str(&mut group_names, g);
        }
        for g in &meta.target_groups {
            push_unique_str(&mut group_names, g);
        }
        if let Some(ref p) = meta.target_profile {
            push_unique_str(&mut profile_names, p);
        }
        if let Some(tid) = meta.target_tab {
            push_unique_u64(&mut tab_ids, tid);
        }

        // Expand tab, group, and profile targets to all matching panes inside this window.
        for tab in &self.tabs {
            let group_info = tab
                .group_id
                .and_then(|gid| self.tab_groups.iter().find(|g| g.id == gid));
            let tab_group_name = group_info.map(|g| g.name.as_str());
            let tab_group_profile = group_info.and_then(|g| g.profile.as_deref());

            let matches_tab = meta.target_tab == Some(tab.id);
            let matches_group =
                tab_group_name.is_some_and(|gn| group_names.iter().any(|target| target == gn));
            let matches_profile =
                tab_group_profile.is_some_and(|pn| profile_names.iter().any(|target| target == pn));

            if matches_tab || matches_group || matches_profile {
                push_unique_u64(&mut tab_ids, tab.id);
                tab.root
                    .for_each_leaf(&mut |pid| push_unique_pane(&mut panes, pid));
            } else if !profile_names.is_empty() {
                tab.root.for_each_leaf(&mut |pid| {
                    if let Some(sess) = self.panes.get(&pid)
                        && let Some(ref sp) = sess.profile
                        && profile_names.iter().any(|target| target == sp)
                    {
                        push_unique_pane(&mut panes, pid);
                    }
                });
            }
        }

        let has_explicit_target = explicit_pane.is_some()
            || !meta.target_panes.is_empty()
            || !group_names.is_empty()
            || !profile_names.is_empty()
            || meta.target_tab.is_some();

        // Only fall back to active_pane_id() when the request legitimately omits ALL targets.
        if !has_explicit_target
            && matches!(
                req,
                ControlRequest::Read { pane_id: None, .. }
                    | ControlRequest::Status { pane_id: None }
                    | ControlRequest::Notify { pane_id: None, .. }
                    | ControlRequest::SpawnSplit { pane_id: None, .. }
            )
            && let Some(active) = self.active_pane_id()
        {
            push_unique_pane(&mut panes, active);
        }

        // Enrich tab_ids, group_names, and profile_names from all resolved panes.
        for &pid in &panes {
            if let Some(sess) = self.panes.get(&pid)
                && let Some(ref prof) = sess.profile
            {
                push_unique_str(&mut profile_names, prof);
            }
            if let Some(tab) = self.tabs.iter().find(|t| t.root.contains(pid)) {
                push_unique_u64(&mut tab_ids, tab.id);
                if let Some(gid) = tab.group_id
                    && let Some(group) = self.tab_groups.iter().find(|g| g.id == gid)
                {
                    push_unique_str(&mut group_names, &group.name);
                    if let Some(ref prof) = group.profile {
                        push_unique_str(&mut profile_names, prof);
                    }
                }
            }
        }

        let mut any_protected = false;
        let mut primary_protection = edda::protection::EffectiveProtection::default();

        for &pid in &panes {
            let eff = self.pane_protection(pid);
            if eff.protected {
                if !any_protected {
                    primary_protection = eff;
                }
                any_protected = true;
            }
        }
        for gname in &group_names {
            let live_prot = self
                .tab_groups
                .iter()
                .find(|g| g.name == *gname)
                .is_some_and(|g| g.default_protected);
            let cfg_prot = self
                .config
                .groups
                .get(gname)
                .and_then(|g| g.default_protected)
                .unwrap_or(false);
            if live_prot || cfg_prot {
                if !any_protected {
                    primary_protection = edda::protection::EffectiveProtection {
                        protected: true,
                        origin: edda::protection::ProtectionOrigin::GroupDefault,
                        override_mode: edda::protection::ProtectionOverride::Inherit,
                    };
                }
                any_protected = true;
            }
        }
        for pname in &profile_names {
            if self
                .config
                .security
                .auto_protect_profile_ids
                .contains(pname)
            {
                if !any_protected {
                    primary_protection = edda::protection::EffectiveProtection {
                        protected: true,
                        origin: edda::protection::ProtectionOrigin::MigratedProfile,
                        override_mode: edda::protection::ProtectionOverride::Protected,
                    };
                }
                any_protected = true;
            }
        }

        ResolvedControlTargets {
            panes,
            tab_ids,
            group_names,
            profile_names,
            any_protected,
            primary_protection,
        }
    }

    pub(super) fn collect_control_scoped_policy_rules(
        &self,
        hook: edda::execution::ExecutionHookKind,
        targets: &ResolvedControlTargets,
    ) -> Vec<edda::policy::ScopedPolicyRule> {
        let groups = targets
            .group_names
            .iter()
            .map(|name| crate::app::PanePolicyScope {
                group: Some(name.clone()),
                profile: None,
            });
        let profiles = targets
            .profile_names
            .iter()
            .map(|id| crate::app::PanePolicyScope {
                profile: Some(id.clone()),
                group: None,
            });
        Self::rules_for_scopes(&self.config, hook, groups.chain(profiles))
    }

    pub(super) fn effective_control_minimum_coverage_policies(
        &self,
        targets: &ResolvedControlTargets,
    ) -> Vec<edda::execution::ExecutionPolicy> {
        let merge_cov = |slot: &mut Option<edda::execution::ExecutionCoverage>,
                         cand: Option<edda::execution::ExecutionCoverage>| {
            if let Some(c) = cand {
                *slot = Some(match *slot {
                    Some(prev) if prev.strength_rank() >= c.strength_rank() => prev,
                    _ => c,
                });
            }
        };

        let mut min_cov = self.config.security.policy.minimum_coverage;
        for pname in &targets.profile_names {
            if let Some(prof) = self.config.profiles.get(pname)
                && let Some(pol) = &prof.policy
            {
                merge_cov(&mut min_cov, pol.minimum_coverage);
            }
            let eff_sb = self
                .config
                .effective_sandbox(None, Some(pname.as_str()), None, None);
            merge_cov(&mut min_cov, eff_sb.minimum_coverage);
        }
        for gname in &targets.group_names {
            if let Some(grp) = self.config.groups.get(gname)
                && let Some(pol) = &grp.policy
            {
                merge_cov(&mut min_cov, pol.minimum_coverage);
            }
            let eff_sb = self
                .config
                .effective_sandbox(None, None, Some(gname.as_str()), None);
            merge_cov(&mut min_cov, eff_sb.minimum_coverage);
        }
        let global_sb = self.config.effective_sandbox(None, None, None, None);
        merge_cov(&mut min_cov, global_sb.minimum_coverage);

        let enforcement = match self.config.security.policy.enforcement {
            Some(edda::policy::PolicyEnforcement::Advisory) => {
                edda::execution::EnforcementLevel::Advisory
            }
            _ => edda::execution::EnforcementLevel::Mandatory,
        };
        match min_cov {
            Some(cov) => vec![edda::execution::ExecutionPolicy::new(
                "edda:configured-min-coverage",
                edda::execution::ExecutionScope::Global,
                enforcement,
                Some(cov),
            )],
            None => Vec::new(),
        }
    }

    pub(super) fn control_observed_coverage(
        &self,
        session_id: &edda::execution::ExecutionSessionId,
        primary_pane: Option<PaneId>,
        domain: edda::execution::CoverageDomain,
    ) -> edda::execution::ExecutionCoverage {
        let reg_cov = self
            .execution_coordinator
            .coverage_registry()
            .snapshot(session_id)
            .get(domain);
        if reg_cov != edda::execution::ExecutionCoverage::Unknown {
            return reg_cov;
        }
        if let Some(pid) = primary_pane
            && self.panes.contains_key(&pid)
        {
            return self.pane_execution_coverage(Some(pid), domain);
        }
        if domain == edda::execution::CoverageDomain::ProcessTree {
            edda::execution::ExecutionCoverage::Observed
        } else {
            self.pane_execution_coverage(None, domain)
        }
    }

    pub(in crate::app) fn current_control_revalidation_state(
        &self,
        req: &ControlRequest,
        meta: &ControlMetaContext,
    ) -> (edda::protection::ScopeTargetDigest, bool) {
        let targets = self.resolve_control_targets(req, meta);
        let window_scope = edda::execution::ScopeRef::new(
            edda::execution::ScopeKind::Custom("window".to_owned()),
            edda::protection::format_external_id(edda::protection::ExternalEntityId::window(
                self.window_id,
            )),
        );
        let mut digest_pairs: Vec<(
            edda::execution::ScopeRef,
            edda::protection::EffectiveProtection,
        )> = Vec::new();
        for &pid in &targets.panes {
            let prot = self.pane_protection(pid);
            let pane_scope = edda::execution::ScopeRef::terminal(format!(
                "win:{}:pane:{}",
                self.window_id, pid.0
            ));
            digest_pairs.push((pane_scope, prot));
        }
        for &tid in &targets.tab_ids {
            let tab_scope =
                edda::execution::ScopeRef::tab(format!("win:{}:tab:{tid}", self.window_id));
            let prot = self
                .tabs
                .iter()
                .find(|t| t.id == tid)
                .map(|t| self.tab_protection_for(t))
                .unwrap_or_default();
            digest_pairs.push((tab_scope, prot));
        }
        for gname in &targets.group_names {
            let grp_scope = edda::execution::ScopeRef::group(gname.clone());
            let grp_prot_flag = self
                .tab_groups
                .iter()
                .find(|g| g.name == *gname)
                .is_some_and(|g| g.default_protected)
                || self
                    .config
                    .groups
                    .get(gname)
                    .and_then(|g| g.default_protected)
                    .unwrap_or(false);
            let prot = edda::protection::EffectiveProtection {
                protected: grp_prot_flag,
                origin: if grp_prot_flag {
                    edda::protection::ProtectionOrigin::GroupDefault
                } else {
                    edda::protection::ProtectionOrigin::None
                },
                override_mode: edda::protection::ProtectionOverride::Inherit,
            };
            digest_pairs.push((grp_scope, prot));
        }
        for pname in &targets.profile_names {
            let prof_scope = edda::execution::ScopeRef::custom("profile", pname.clone());
            let prot_flag = self
                .config
                .security
                .auto_protect_profile_ids
                .contains(pname);
            let prot = edda::protection::EffectiveProtection {
                protected: prot_flag,
                origin: if prot_flag {
                    edda::protection::ProtectionOrigin::MigratedProfile
                } else {
                    edda::protection::ProtectionOrigin::None
                },
                override_mode: if prot_flag {
                    edda::protection::ProtectionOverride::Protected
                } else {
                    edda::protection::ProtectionOverride::Inherit
                },
            };
            digest_pairs.push((prof_scope, prot));
        }
        if digest_pairs.is_empty() {
            digest_pairs.push((window_scope, targets.primary_protection));
        }
        (
            edda::protection::ScopeTargetDigest::compute(self.protection_epoch, &digest_pairs),
            targets.any_protected,
        )
    }
}
