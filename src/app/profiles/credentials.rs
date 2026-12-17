use super::*;

impl EddaApp {
    pub(crate) fn credential_broker_handle(&self) -> Arc<RwLock<CredentialBroker>> {
        app_credential_broker(self)
    }

    pub(crate) fn build_prepare_profile_secrets_input(
        &self,
        requested: BTreeMap<String, Profile>,
        workspace_name: Option<String>,
    ) -> PrepareProfileSecretsInput {
        let target_pane = self.active_pane_id();
        self.build_prepare_profile_secrets_input_for(
            requested,
            workspace_name,
            target_pane,
            None,
            self.active_cwd(),
            self.tabs.get(self.active_tab).and_then(|t| t.group_id),
        )
    }

    pub(super) fn build_prepare_profile_secrets_input_for(
        &self,
        requested: BTreeMap<String, Profile>,
        workspace_name: Option<String>,
        target_pane: Option<PaneId>,
        session_override: Option<ExecutionSessionId>,
        base_cwd: PathBuf,
        group_id: Option<TabGroupId>,
    ) -> PrepareProfileSecretsInput {
        let session_id =
            session_override.unwrap_or_else(|| self.pane_execution_session_id(target_pane));
        let reg_cov = self
            .execution_coordinator
            .coverage_registry()
            .snapshot(&session_id)
            .get(CoverageDomain::CredentialAccess);
        let observed_coverage = if reg_cov == ExecutionCoverage::Unknown {
            self.pane_execution_coverage(target_pane, CoverageDomain::CredentialAccess)
        } else {
            reg_cov
        };
        let pane_ids: Vec<PaneId> = target_pane.into_iter().collect();
        let raw_digest = self.current_target_digest(&pane_ids);
        let target_digest = ScopeTargetDigest {
            epoch: raw_digest.epoch,
            scope_count: raw_digest.target_count,
            sha256_hex: raw_digest.sha256_hex,
        };
        let policy_hash = self.resolved_config_policy_hash();
        let pane_protected = target_pane.is_some_and(|pid| self.pane_protection(pid).protected);
        let tab_protected = self
            .tabs
            .get(self.active_tab)
            .is_some_and(|t| t.protection_override == ProtectionOverride::Protected);

        let mut any_protected = pane_protected || tab_protected;
        let mut any_protected_by_profile = BTreeMap::new();
        let mut policies_by_profile = BTreeMap::new();
        let mut rules_by_profile = BTreeMap::new();

        let active_group_id = group_id;

        for (prof_id, prof) in &requested {
            let prof_protected =
                pane_protected || tab_protected || self.is_migrated_protected_profile(prof_id);
            any_protected |= prof_protected;
            any_protected_by_profile.insert(prof_id.clone(), prof_protected);

            let mut policies = self.effective_minimum_coverage_policies(target_pane, Some(prof_id));
            if let Some(ws_name) = workspace_name.as_deref()
                && let Some(ws) = self.config.workspaces.get(ws_name)
                && let Some(pol) = &ws.policy
                && let Some(min_cov) = pol.minimum_coverage
            {
                let enforcement = match pol.enforcement.or(self.config.security.policy.enforcement)
                {
                    Some(edda::policy::PolicyEnforcement::Advisory) => {
                        edda::execution::EnforcementLevel::Advisory
                    }
                    _ => edda::execution::EnforcementLevel::Mandatory,
                };
                policies.push(ExecutionPolicy::new(
                    edda::execution::PolicyId::new(format!("workspace:{ws_name}")),
                    edda::execution::ExecutionScope::Workspace(ws_name.to_owned()),
                    enforcement,
                    Some(min_cov),
                ));
            }
            policies_by_profile.insert(prof_id.clone(), policies);

            let mut rules = Vec::new();
            let push_block = |dst: &mut Vec<ScopedPolicyRule>,
                              block: &crate::config::ScopedPolicyConfig,
                              level: PolicyScopeLevel,
                              scope_id: Option<String>| {
                if block.enabled == Some(false) {
                    return;
                }
                for r in &block.rules {
                    if r.applies_to_hook(Some(ExecutionHookKind::BeforeSecretAccess)) {
                        dst.push(r.to_scoped_rule(level, scope_id.clone()));
                    }
                }
            };

            push_block(
                &mut rules,
                &self.config.security.policy,
                PolicyScopeLevel::Global,
                None,
            );
            if let Some(ws_name) = workspace_name.as_deref()
                && let Some(ws) = self.config.workspaces.get(ws_name)
                && let Some(pol) = &ws.policy
            {
                push_block(
                    &mut rules,
                    pol,
                    PolicyScopeLevel::Workspace,
                    Some(ws_name.to_owned()),
                );
            }
            if let Some(pol) = &prof.policy {
                push_block(
                    &mut rules,
                    pol,
                    PolicyScopeLevel::Profile,
                    Some(prof_id.clone()),
                );
            }
            let matching_group = self
                .tab_groups
                .iter()
                .find(|g| g.profile.as_deref() == Some(prof_id))
                .or_else(|| {
                    active_group_id.and_then(|gid| self.tab_groups.iter().find(|g| g.id == gid))
                });
            if let Some(grp) = matching_group
                && let Some(grp_cfg) = self.config.groups.get(&grp.name)
                && let Some(pol) = &grp_cfg.policy
            {
                push_block(
                    &mut rules,
                    pol,
                    PolicyScopeLevel::Group,
                    Some(grp.name.clone()),
                );
            }
            rules_by_profile.insert(prof_id.clone(), rules);
        }

        let default_shell = self
            .config
            .terminal
            .shell
            .clone()
            .unwrap_or_else(crate::platform::default_shell);
        PrepareProfileSecretsInput {
            requested,
            default_shell,
            session_id,
            base_cwd,
            group_id: active_group_id,
            target_pane_id: target_pane,
            workspace_name,
            protection_epoch: self.protection_epoch,
            any_protected,
            any_protected_by_profile,
            target_digest,
            observed_coverage,
            policy_hash,
            policies_by_profile,
            rules_by_profile,
            allow_interactive_unprotected: true,
        }
    }

    pub(super) fn check_secret_launch_drift(
        &self,
        input: &PrepareProfileSecretsInput,
        shell_config: Option<&str>,
        start_pane_protected: bool,
        start_runtime_policy_epoch: Option<PolicyEpoch>,
    ) -> bool {
        if shell_config != self.config.terminal.shell.as_deref()
            || input
                .requested
                .iter()
                .any(|(id, p)| self.config.profiles.get(id) != Some(p))
        {
            return true;
        }
        let current_policy_hash = self.resolved_config_policy_hash();
        let current_pane_protected = input
            .target_pane_id
            .is_some_and(|pid| self.pane_protection(pid).protected);
        let current_runtime_policy_epoch = global_security_runtime().map(|rt| rt.policy_epoch());
        self.protection_epoch != input.protection_epoch
            || current_policy_hash != input.policy_hash
            || current_pane_protected != start_pane_protected
            || current_runtime_policy_epoch != start_runtime_policy_epoch
    }

    pub(in crate::app) fn prepare_profiles(
        &mut self,
        ids: impl IntoIterator<Item = String>,
        window: &Window,
        cx: &mut Context<Self>,
        action: impl FnOnce(&mut Self, &Window, &mut Context<Self>, &Prepared) + 'static,
    ) {
        self.prepare_profiles_with_tokens(ids, Vec::new(), window, cx, action);
    }
}
