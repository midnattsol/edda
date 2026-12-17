use super::*;

impl PluginHost {
    pub fn start_startup_plugins(&self) {
        let ids: Vec<String> = {
            let guard = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .plugins
                .values()
                .filter(|p| {
                    p.enabled
                        && matches!(p.state, PluginState::Available)
                        && p.validated
                            .as_ref()
                            .is_some_and(|v| v.manifest.activation.on_startup)
                })
                .map(|p| p.id.clone())
                .collect()
        };
        for id in ids {
            let _ = self.activate_plugin(&id);
        }
    }

    pub fn trigger_workspace(&self, workspace_name: &str) {
        let ids: Vec<String> = {
            let guard = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .plugins
                .values()
                .filter(|p| {
                    p.enabled
                        && matches!(p.state, PluginState::Available)
                        && p.validated.as_ref().is_some_and(|v| {
                            v.manifest
                                .activation
                                .on_workspace
                                .iter()
                                .any(|ws| ws == workspace_name)
                        })
                })
                .map(|p| p.id.clone())
                .collect()
        };
        for id in ids {
            let _ = self.activate_plugin(&id);
        }
    }

    pub fn trigger_protected_mode(&self, any_protected: bool) {
        if !any_protected {
            return;
        }
        let ids: Vec<String> = {
            let guard = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .plugins
                .values()
                .filter(|p| {
                    p.enabled
                        && matches!(p.state, PluginState::Available)
                        && p.validated
                            .as_ref()
                            .is_some_and(|v| v.manifest.activation.on_protected_mode)
                })
                .map(|p| p.id.clone())
                .collect()
        };
        for id in ids {
            let _ = self.activate_plugin(&id);
        }
    }

    pub fn trigger_event(
        &self,
        kind: PluginEventKind,
        build_payload: impl FnOnce() -> PluginEventPayload,
    ) {
        if self.shared.shutting_down.load(Ordering::Acquire) {
            return;
        }
        let ids = self.shared.available_on_event_plugin_ids(kind);
        for id in ids {
            let _ = self.shared.activate_plugin(&id);
        }
        self.shared.bus.publish_with(kind, build_payload);
    }

    pub fn trigger_command(
        &self,
        plugin_id: &str,
        command_id: &str,
        args: serde_json::Value,
    ) -> Result<serde_json::Value, PluginHostError> {
        {
            let guard = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let plugin = guard
                .plugins
                .get(plugin_id)
                .ok_or_else(|| PluginHostError::NotFound(plugin_id.to_owned()))?;
            let validated = plugin.validated.as_ref().ok_or_else(|| {
                PluginHostError::Incompatible("plugin manifest invalid".to_owned())
            })?;
            if !validated
                .capabilities
                .contains(&PluginCapability::CommandsRegister)
            {
                return Err(PluginHostError::NotPermitted(
                    "plugin lacks 'commands.register' capability".to_owned(),
                ));
            }
            if matches!(plugin.state, PluginState::Available)
                && !validated.manifest.activation.on_command
            {
                return Err(PluginHostError::NotPermitted(
                    "plugin is not active and does not declare on_command activation".to_owned(),
                ));
            }
        }
        let conn = self.shared.activate_plugin(plugin_id)?;
        conn.request(
            "command.execute",
            serde_json::json!({
                "command_id": command_id,
                "args": args,
            }),
            COMMAND_EXECUTE_TIMEOUT,
        )
        .map_err(PluginHostError::Rpc)
    }

    /// Spawns and completes the `initialize` -> `initialized` handshake for an `Available` plugin,
    /// or returns the active [`RpcConnection`] if already running.
    pub fn activate_plugin(&self, plugin_id: &str) -> Result<Arc<RpcConnection>, PluginHostError> {
        self.shared.activate_plugin(plugin_id)
    }

    pub fn shutdown_all(&self) {
        let running_list: Vec<(String, RunningProcess)> = {
            let mut guard = self
                .shared
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.shared.shutting_down.store(true, Ordering::Release);
            guard.host_generation = guard.host_generation.saturating_add(1);
            let mut out = Vec::new();
            for (id, plugin) in &mut guard.plugins {
                if let Some(mut run) = plugin.running.take() {
                    run.expected_shutdown = true;
                    out.push((id.clone(), run));
                }
                if matches!(plugin.state, PluginState::Active) {
                    plugin.state = PluginState::Available;
                }
            }
            recompute_on_event_counts(&guard.plugins, &self.shared.on_event_available_counts);
            out
        };

        self.shared.bus.shutdown();

        for (_, run) in running_list {
            reap_running_process(run);
        }

        let sup_tx = {
            let mut guard = self
                .shared
                .supervisor_tx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.take()
        };
        if let Some(tx) = sup_tx {
            let _ = tx.send(SupervisorEvent::Shutdown);
        }
        let sup_handle = {
            let mut guard = self
                .shared
                .supervisor_handle
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.take()
        };
        if let Some(handle) = sup_handle {
            let _ = handle.join();
        }
    }
}
