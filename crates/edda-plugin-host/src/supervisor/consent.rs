use super::*;

impl PluginHost {
    pub fn list_plugins(&self) -> Vec<PluginRecordSnapshot> {
        let guard = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .plugins
            .values()
            .map(|p| {
                let (drop_live, ftl_live) = p.running.as_ref().map_or((0, 0), |r| {
                    (
                        r.conn.outbound_dropped_count(),
                        r.conn.frame_too_large_count(),
                    )
                });
                PluginRecordSnapshot {
                    id: p.id.clone(),
                    kind: p.kind,
                    name: p.name.clone(),
                    version: p.version.clone(),
                    author: p.author.clone(),
                    description: p.description.clone(),
                    plugin_root: p.plugin_root.clone(),
                    resolved_entrypoint: p
                        .validated
                        .as_ref()
                        .map(|v| v.resolved_entrypoint.clone()),
                    entrypoint_sha256: p.validated.as_ref().map(|v| v.entrypoint_sha256.clone()),
                    capability_fingerprint: p.capability_fingerprint.clone(),
                    negotiated_protocol: p
                        .validated
                        .as_ref()
                        .map(|v| v.negotiated_protocol_str.clone()),
                    capabilities: p
                        .validated
                        .as_ref()
                        .map(|v| v.capabilities.clone())
                        .unwrap_or_default(),
                    events: p
                        .validated
                        .as_ref()
                        .map(|v| v.events.clone())
                        .unwrap_or_default(),
                    policies: p
                        .validated
                        .as_ref()
                        .map(|v| v.policies.clone())
                        .unwrap_or_default(),
                    execution_policies: p
                        .validated
                        .as_ref()
                        .map(|v| v.execution_policies.clone())
                        .unwrap_or_default(),
                    state: p.state.clone(),
                    enabled: p.enabled,
                    stderr_lines: p.diagnostics.snapshot(),
                    outbound_dropped: p.total_outbound_dropped + drop_live,
                    frame_too_large_count: p.total_frame_too_large + ftl_live,
                    manifest: p.validated.as_ref().map(|v| v.manifest.clone()),
                }
            })
            .collect()
    }

    pub fn plugin_snapshot(&self, plugin_id: &str) -> Option<PluginRecordSnapshot> {
        self.list_plugins().into_iter().find(|p| p.id == plugin_id)
    }

    /// Approves the current manifest capabilities & binary fingerprint for `plugin_id`
    /// within this host application's isolated consent scope.
    pub fn approve_consent(&self, plugin_id: &str) -> Result<ConsentRecord, PluginHostError> {
        let mut guard = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (record, enable_now) = {
            let plugin = guard
                .plugins
                .get_mut(plugin_id)
                .ok_or_else(|| PluginHostError::NotFound(plugin_id.to_owned()))?;
            let validated = plugin.validated.as_ref().ok_or_else(|| {
                PluginHostError::Incompatible(format!("plugin '{plugin_id}' has invalid manifest"))
            })?;
            let fp = plugin
                .capability_fingerprint
                .clone()
                .ok_or_else(|| PluginHostError::Incompatible("missing fingerprint".to_owned()))?;
            let rec = ConsentRecord {
                capability_fingerprint: fp,
                granted_capabilities: validated
                    .capabilities
                    .iter()
                    .map(|c| c.as_str().to_owned())
                    .collect(),
                granted_events: validated
                    .events
                    .iter()
                    .map(|e| e.as_topic().to_owned())
                    .collect(),
                granted_policies: validated.policies.clone(),
                granted_execution_hooks: validated.execution_policies.clone(),
                entrypoint_sha256: validated.entrypoint_sha256.clone(),
                entrypoint_path: Some(validated.resolved_entrypoint.to_string_lossy().into_owned()),
            };
            plugin.enabled = true;
            plugin.state = PluginState::Available;
            plugin.recent_crashes.clear();
            (rec, true)
        };
        if enable_now {
            guard.disabled_unconsented.remove(plugin_id);
            guard.config.enabled_plugins.insert(plugin_id.to_owned());
            guard
                .config
                .consented_plugins
                .insert(plugin_id.to_owned(), record.clone());
        }
        self.refresh_policy_routes(&mut guard);
        recompute_on_event_counts(&guard.plugins, &self.shared.on_event_available_counts);
        Ok(record)
    }

    /// Revokes consent for `plugin_id`, stopping any running child process immediately.
    pub fn revoke_consent(&self, plugin_id: &str) {
        let stopped = {
            let mut guard = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.config.consented_plugins.remove(plugin_id);
            guard.config.enabled_plugins.remove(plugin_id);
            guard.disabled_unconsented.remove(plugin_id);
            if let Some(plugin) = guard.plugins.get_mut(plugin_id) {
                plugin.enabled = false;
                plugin.generation = plugin.generation.saturating_add(1);
                plugin.state = if plugin.validated.is_some() {
                    PluginState::PendingConsent
                } else {
                    plugin.state.clone()
                };
                let stopped = plugin.running.take().map(|mut r| {
                    r.expected_shutdown = true;
                    r
                });
                self.refresh_policy_routes(&mut guard);
                recompute_on_event_counts(&guard.plugins, &self.shared.on_event_available_counts);
                stopped
            } else {
                None
            }
        };
        self.shared.bus.unsubscribe(plugin_id);
        if let Some(run) = stopped {
            reap_running_process(run);
        }
    }

    pub fn disable_plugin(&self, plugin_id: &str) {
        let stopped = {
            let mut guard = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.config.enabled_plugins.remove(plugin_id);
            if !guard.config.consented_plugins.contains_key(plugin_id) {
                guard.disabled_unconsented.insert(plugin_id.to_owned());
            }
            if let Some(plugin) = guard.plugins.get_mut(plugin_id) {
                plugin.enabled = false;
                plugin.generation = plugin.generation.saturating_add(1);
                if plugin.validated.is_some() {
                    plugin.state = PluginState::Disabled;
                }
                let stopped = plugin.running.take().map(|mut r| {
                    r.expected_shutdown = true;
                    r
                });
                self.refresh_policy_routes(&mut guard);
                recompute_on_event_counts(&guard.plugins, &self.shared.on_event_available_counts);
                stopped
            } else {
                None
            }
        };
        self.shared.bus.unsubscribe(plugin_id);
        if let Some(run) = stopped {
            reap_running_process(run);
        }
    }

    pub fn enable_plugin(&self, plugin_id: &str) -> Result<PluginState, PluginHostError> {
        let mut guard = self
            .shared
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let config_consent = guard.config.consented_plugins.get(plugin_id).cloned();
        guard.disabled_unconsented.remove(plugin_id);
        guard.config.enabled_plugins.insert(plugin_id.to_owned());
        let plugin = guard
            .plugins
            .get_mut(plugin_id)
            .ok_or_else(|| PluginHostError::NotFound(plugin_id.to_owned()))?;
        let Some(validated) = plugin.validated.as_ref() else {
            return Err(PluginHostError::Incompatible(
                "plugin manifest is invalid or incompatible".to_owned(),
            ));
        };
        let fp = plugin.capability_fingerprint.as_deref().unwrap_or("");
        plugin.enabled = true;
        plugin.recent_crashes.clear();
        let next_state = match evaluate_execution_consent(
            config_consent.as_ref(),
            &validated.resolved_entrypoint,
            &validated.entrypoint_sha256,
            fp,
            &validated.capabilities,
            &validated
                .events
                .iter()
                .map(|e| e.as_topic().to_owned())
                .collect::<Vec<_>>(),
            &validated.execution_policies,
        ) {
            ConsentEvaluation::Valid => PluginState::Available,
            ConsentEvaluation::MissingConsent => PluginState::PendingConsent,
            ConsentEvaluation::ReconsentRequired { reasons } => {
                PluginState::PendingReconsent { reasons }
            }
        };
        plugin.state = next_state.clone();
        self.refresh_policy_routes(&mut guard);
        recompute_on_event_counts(&guard.plugins, &self.shared.on_event_available_counts);
        Ok(next_state)
    }

    /// Manually stops and restarts a consented, enabled plugin (also resetting any `CrashLoop` fault).
    pub fn restart_plugin(&self, plugin_id: &str) -> Result<(), PluginHostError> {
        let stopped = {
            let mut guard = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let consent = guard.config.consented_plugins.get(plugin_id).cloned();
            let plugin = guard
                .plugins
                .get_mut(plugin_id)
                .ok_or_else(|| PluginHostError::NotFound(plugin_id.to_owned()))?;
            if !plugin.enabled {
                return Err(PluginHostError::NotPermitted(
                    "plugin is disabled".to_owned(),
                ));
            }
            let validated = plugin.validated.as_ref().ok_or_else(|| {
                PluginHostError::Incompatible("plugin manifest is invalid".to_owned())
            })?;
            let fp = plugin.capability_fingerprint.as_deref().unwrap_or("");
            match evaluate_execution_consent(
                consent.as_ref(),
                &validated.resolved_entrypoint,
                &validated.entrypoint_sha256,
                fp,
                &validated.capabilities,
                &validated
                    .events
                    .iter()
                    .map(|e| e.as_topic().to_owned())
                    .collect::<Vec<_>>(),
                &validated.execution_policies,
            ) {
                ConsentEvaluation::Valid => {}
                ConsentEvaluation::MissingConsent => {
                    plugin.state = PluginState::PendingConsent;
                    return Err(PluginHostError::NotPermitted(
                        "plugin requires user consent".to_owned(),
                    ));
                }
                ConsentEvaluation::ReconsentRequired { reasons } => {
                    plugin.state = PluginState::PendingReconsent { reasons };
                    return Err(PluginHostError::NotPermitted(
                        "plugin requires re-consent".to_owned(),
                    ));
                }
            }
            plugin.recent_crashes.clear();
            plugin.generation = plugin.generation.saturating_add(1);
            plugin.state = PluginState::Available;
            let stopped = plugin.running.take().map(|mut r| {
                r.expected_shutdown = true;
                r
            });
            recompute_on_event_counts(&guard.plugins, &self.shared.on_event_available_counts);
            stopped
        };
        self.shared.bus.unsubscribe(plugin_id);
        if let Some(run) = stopped {
            reap_running_process(run);
        }
        self.activate_plugin(plugin_id).map(|_| ())
    }
}
