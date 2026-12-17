use super::*;

impl PluginHost {
    /// Discovers manifests from `config.search_dirs`, reconciles consent fingerprints, role separation,
    /// and lifecycle states, and stops any plugins that were disabled, removed, or require reconsent.
    pub fn reload(&self, config: PluginHostConfig) {
        self.shared.shutting_down.store(false, Ordering::Release);
        self.shared.bus.reopen();
        self.shared.ensure_supervisor_started();

        let discovered = discover_manifests_in_dirs(&config.search_dirs);
        let mut to_stop: Vec<(String, RunningProcess)> = Vec::new();
        let mut new_plugins: BTreeMap<String, ManagedPlugin> = BTreeMap::new();

        {
            let mut guard = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut old_plugins = std::mem::take(&mut guard.plugins);

            for entry in discovered {
                match entry {
                    DiscoveredManifestEntry::Valid(validated_box) => {
                        let validated = *validated_box;
                        let id = validated.manifest.id.clone();

                        if let Err(role_err) = validate_plugin_role(
                            validated.manifest.kind,
                            &validated.capabilities,
                            &validated.execution_policies,
                        ) {
                            if let Some(mut prev) = old_plugins.remove(&id)
                                && let Some(mut run) = prev.running.take()
                            {
                                run.expected_shutdown = true;
                                to_stop.push((id.clone(), run));
                            }
                            new_plugins.insert(
                                id.clone(),
                                ManagedPlugin {
                                    activation: Arc::default(),
                                    id,
                                    kind: validated.manifest.kind,
                                    name: validated.manifest.name,
                                    version: validated.manifest.version,
                                    author: validated.manifest.author,
                                    description: validated.manifest.description,
                                    plugin_root: validated.plugin_root,
                                    validated: None,
                                    capability_fingerprint: None,
                                    state: PluginState::Incompatible {
                                        reason: role_err.to_string(),
                                    },
                                    enabled: false,
                                    generation: 1,
                                    diagnostics: DiagnosticRingBuffer::new(),
                                    running: None,
                                    recent_crashes: VecDeque::new(),
                                    total_outbound_dropped: 0,
                                    total_frame_too_large: 0,
                                },
                            );
                            continue;
                        }

                        let fp = compute_manifest_fingerprint(
                            &validated,
                            &validated.entrypoint_sha256,
                            &self.shared.app_config,
                        );
                        let enabled = config.enabled_plugins.contains(&id);
                        let consent_eval = evaluate_execution_consent(
                            config.consented_plugins.get(&id),
                            &validated.resolved_entrypoint,
                            &validated.entrypoint_sha256,
                            &fp,
                            &validated.capabilities,
                            &validated
                                .events
                                .iter()
                                .map(|e| e.as_topic().to_owned())
                                .collect::<Vec<_>>(),
                            &validated.execution_policies,
                        );

                        let prev = old_plugins.remove(&id);
                        let diagnostics = prev
                            .as_ref()
                            .map(|p| p.diagnostics.clone())
                            .unwrap_or_default();
                        let recent_crashes = prev
                            .as_ref()
                            .map(|p| p.recent_crashes.clone())
                            .unwrap_or_default();
                        let total_outbound_dropped =
                            prev.as_ref().map_or(0, |p| p.total_outbound_dropped);
                        let total_frame_too_large =
                            prev.as_ref().map_or(0, |p| p.total_frame_too_large);
                        let prev_generation = prev.as_ref().map_or(1, |p| p.generation);
                        let prev_running = prev.and_then(|mut p| p.running.take());

                        let desired_state = match consent_eval {
                            ConsentEvaluation::MissingConsent => {
                                if guard.disabled_unconsented.contains(&id) {
                                    PluginState::Disabled
                                } else {
                                    PluginState::PendingConsent
                                }
                            }
                            ConsentEvaluation::Valid => {
                                if enabled {
                                    PluginState::Available
                                } else {
                                    PluginState::Disabled
                                }
                            }
                            ConsentEvaluation::ReconsentRequired { reasons } => {
                                if enabled {
                                    PluginState::PendingReconsent { reasons }
                                } else {
                                    PluginState::Disabled
                                }
                            }
                        };

                        let settings_unchanged = match (
                            guard.config.plugin_settings.get(&id),
                            config.plugin_settings.get(&id),
                        ) {
                            (None, None) => true,
                            (Some(a), Some(b)) => a == b,
                            (Some(m), None) | (None, Some(m)) => m.is_empty(),
                        };
                        let prev_locale = if guard.config.locale.trim().is_empty() {
                            "en"
                        } else {
                            guard.config.locale.trim()
                        };
                        let next_locale = if config.locale.trim().is_empty() {
                            "en"
                        } else {
                            config.locale.trim()
                        };
                        let init_env_unchanged = settings_unchanged
                            && prev_locale == next_locale
                            && guard.config.data_root == config.data_root;

                        let keep_running = match (&desired_state, &prev_running) {
                            (PluginState::Available, Some(run))
                                if run.conn.is_alive() && init_env_unchanged =>
                            {
                                guard
                                    .config
                                    .consented_plugins
                                    .get(&id)
                                    .is_some_and(|c| c.capability_fingerprint == fp)
                            }
                            _ => false,
                        };

                        let (final_state, running, plugin_generation) = if keep_running {
                            (PluginState::Active, prev_running, prev_generation)
                        } else {
                            if let Some(mut run) = prev_running {
                                run.expected_shutdown = true;
                                to_stop.push((id.clone(), run));
                            }
                            (desired_state, None, prev_generation.saturating_add(1))
                        };

                        new_plugins.insert(
                            id.clone(),
                            ManagedPlugin {
                                activation: Arc::default(),
                                id,
                                kind: validated.manifest.kind,
                                name: validated.manifest.name.clone(),
                                version: validated.manifest.version.clone(),
                                author: validated.manifest.author.clone(),
                                description: validated.manifest.description.clone(),
                                plugin_root: validated.plugin_root.clone(),
                                validated: Some(validated),
                                capability_fingerprint: Some(fp),
                                state: final_state,
                                enabled,
                                generation: plugin_generation,
                                diagnostics,
                                running,
                                recent_crashes,
                                total_outbound_dropped,
                                total_frame_too_large,
                            },
                        );
                    }
                    DiscoveredManifestEntry::Invalid(invalid_box) => {
                        let InvalidManifestEntry {
                            plugin_dir,
                            id_hint,
                            name_hint,
                            version_hint,
                            author_hint,
                            error,
                            ..
                        } = *invalid_box;
                        let id = id_hint.unwrap_or_else(|| {
                            plugin_dir
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or("invalid-plugin")
                                .to_owned()
                        });
                        if let Some(mut prev) = old_plugins.remove(&id)
                            && let Some(mut run) = prev.running.take()
                        {
                            run.expected_shutdown = true;
                            to_stop.push((id.clone(), run));
                        }
                        let state = if error.is_incompatible() {
                            PluginState::Incompatible {
                                reason: error.to_string(),
                            }
                        } else {
                            PluginState::Error {
                                message: error.to_string(),
                                crash_loop: false,
                            }
                        };
                        let unique_key = if new_plugins.contains_key(&id) {
                            format!("{id}#{}", plugin_dir.display())
                        } else {
                            id.clone()
                        };
                        new_plugins.insert(
                            unique_key,
                            ManagedPlugin {
                                activation: Arc::default(),
                                id,
                                kind: PluginKind::UtilityPlugin,
                                name: name_hint.unwrap_or_else(|| "Invalid Plugin".to_owned()),
                                version: version_hint.unwrap_or_else(|| "0.0.0".to_owned()),
                                author: author_hint.unwrap_or_else(|| "Unknown".to_owned()),
                                description: error.to_string(),
                                plugin_root: plugin_dir,
                                validated: None,
                                capability_fingerprint: None,
                                state,
                                enabled: false,
                                generation: 1,
                                diagnostics: DiagnosticRingBuffer::new(),
                                running: None,
                                recent_crashes: VecDeque::new(),
                                total_outbound_dropped: 0,
                                total_frame_too_large: 0,
                            },
                        );
                    }
                }
            }

            for (old_id, mut old_plugin) in old_plugins {
                if let Some(mut run) = old_plugin.running.take() {
                    run.expected_shutdown = true;
                    to_stop.push((old_id, run));
                }
            }

            guard.config = config;
            guard.plugins = new_plugins;
            self.refresh_policy_routes(&mut guard);
            recompute_on_event_counts(&guard.plugins, &self.shared.on_event_available_counts);
        }

        for (id, run) in to_stop {
            self.shared.bus.unsubscribe(&id);
            reap_running_process(run);
        }
    }

    pub(super) fn refresh_policy_routes(&self, inner: &mut HostInner) {
        let mut legacy_mask = 0usize;
        let mut exec_mask = 0usize;
        inner.policy_routes.clear();
        inner.execution_routes.clear();

        for p in inner.plugins.values().filter(|p| p.enabled) {
            let (Some(manifest), Some(consent)) =
                (&p.validated, inner.config.consented_plugins.get(&p.id))
            else {
                continue;
            };
            let has_eval_cap = (manifest
                .capabilities
                .contains(&PluginCapability::PolicyHook)
                && consent
                    .granted_capabilities
                    .iter()
                    .any(|c| c == PluginCapability::PolicyHook.as_str()))
                || (manifest
                    .capabilities
                    .contains(&PluginCapability::ExecutionEvaluate)
                    && consent
                        .granted_capabilities
                        .iter()
                        .any(|c| c == PluginCapability::ExecutionEvaluate.as_str()));
            if !has_eval_cap {
                continue;
            }
            let granted_hooks = consent.effective_execution_hooks();
            for &hook in &manifest.execution_policies {
                if !granted_hooks.contains(&hook) {
                    continue;
                }
                let overrides = &inner.config.policy_overrides;
                let cfg = overrides
                    .get(&format!("{}:{}", p.id, hook.as_str()))
                    .or_else(|| overrides.get(&p.id))
                    .copied()
                    .unwrap_or_default();
                if cfg.enabled {
                    inner
                        .execution_routes
                        .entry(hook)
                        .or_default()
                        .push((p.id.clone(), cfg.enforcement));
                    exec_mask |= hook.bit();
                    if let Some(legacy) = hook.to_legacy_policy_hook() {
                        inner
                            .policy_routes
                            .entry(legacy)
                            .or_default()
                            .push((p.id.clone(), cfg.enforcement));
                        legacy_mask |= legacy.bit();
                    }
                }
            }
        }
        self.shared
            .policy_mask
            .store(legacy_mask, Ordering::Release);
        self.shared
            .execution_hooks_mask
            .store(exec_mask, Ordering::Release);
        self.shared.policy_epoch.fetch_add(1, Ordering::Release);

        let coord = self
            .shared
            .coordinator
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        coord.set_interested_hooks_mask(exec_mask);
    }
}
