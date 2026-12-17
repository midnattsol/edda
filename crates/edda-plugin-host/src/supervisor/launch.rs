use super::*;

impl HostShared {
    pub(super) fn available_on_event_plugin_ids(&self, kind: PluginEventKind) -> Vec<String> {
        let guard = self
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
                        v.activation_events.contains(&kind)
                            && kind.is_authorized_by(&v.capabilities)
                    })
            })
            .map(|p| p.id.clone())
            .collect()
    }

    pub(super) fn activate_on_event_with_payload(
        self: &Arc<Self>,
        kind: PluginEventKind,
        payload: &PluginEventPayload,
    ) {
        if self.shutting_down.load(Ordering::Acquire) {
            return;
        }
        let ids = self.available_on_event_plugin_ids(kind);
        for id in ids {
            if self.shutting_down.load(Ordering::Acquire) {
                break;
            }
            if let Ok(conn) = self.activate_plugin(&id) {
                let subscribed = {
                    let guard = self
                        .inner
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard.plugins.get(&id).is_some_and(|p| {
                        p.validated.as_ref().is_some_and(|v| {
                            v.events.contains(&kind) && kind.is_authorized_by(&v.capabilities)
                        }) && guard.config.consented_plugins.get(&id).is_some_and(|c| {
                            c.granted_events.iter().any(|ev| ev == kind.as_topic())
                        })
                    })
                };
                if subscribed {
                    let dispatched = crate::bus::DispatchedEvent {
                        seq: 0,
                        topic: kind,
                        payload: payload.clone(),
                    };
                    if let Ok(params) = serde_json::to_value(&dispatched) {
                        let _ = conn.notify("event.emit", params);
                    }
                }
            }
        }
    }

    pub(super) fn activate_plugin(
        self: &Arc<Self>,
        plugin_id: &str,
    ) -> Result<Arc<RpcConnection>, PluginHostError> {
        self.ensure_supervisor_started();
        if self.shutting_down.load(Ordering::Acquire) {
            return Err(PluginHostError::NotPermitted(
                "plugin host is shutting down".to_owned(),
            ));
        }

        // A lazy event and a policy request can both be the first user of
        // this process. Serialize their handshakes without holding HostInner.
        let activation = {
            let guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Arc::clone(
                &guard
                    .plugins
                    .get(plugin_id)
                    .ok_or_else(|| PluginHostError::NotFound(plugin_id.to_owned()))?
                    .activation,
            )
        };
        let _activation = activation
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let (
            validated,
            generation,
            host_gen,
            plugin_gen,
            diagnostics,
            data_dir,
            locale,
            settings,
            consent_record,
            expected_fp,
        ) = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if self.shutting_down.load(Ordering::Acquire) {
                return Err(PluginHostError::NotPermitted(
                    "plugin host is shutting down".to_owned(),
                ));
            }
            let host_gen = guard.host_generation;
            let next_gen = guard.next_generation;
            guard.next_generation = guard.next_generation.saturating_add(1);
            let locale = if guard.config.locale.trim().is_empty() {
                "en".to_owned()
            } else {
                guard.config.locale.clone()
            };
            let data_root = guard
                .config
                .data_root
                .clone()
                .unwrap_or_else(|| self.app_config.plugin_data_dir());
            let settings = guard
                .config
                .plugin_settings
                .get(plugin_id)
                .cloned()
                .unwrap_or_default();
            let consent_record = guard.config.consented_plugins.get(plugin_id).cloned();

            let plugin = guard
                .plugins
                .get_mut(plugin_id)
                .ok_or_else(|| PluginHostError::NotFound(plugin_id.to_owned()))?;

            if !Arc::ptr_eq(&activation, &plugin.activation) {
                return Err(PluginHostError::NotPermitted(
                    "plugin changed while waiting for activation".into(),
                ));
            }
            if let Some(run) = &plugin.running
                && run.conn.is_alive()
                && matches!(plugin.state, PluginState::Active)
            {
                return Ok(Arc::clone(&run.conn));
            }

            if !plugin.enabled {
                return Err(PluginHostError::NotPermitted(format!(
                    "plugin '{plugin_id}' is disabled"
                )));
            }
            if matches!(
                plugin.state,
                PluginState::Error {
                    crash_loop: true,
                    ..
                }
            ) {
                return Err(PluginHostError::NotPermitted(format!(
                    "plugin '{plugin_id}' is in CrashLoop state; manual restart required"
                )));
            }
            if let PluginState::Incompatible { reason } = &plugin.state {
                return Err(PluginHostError::Incompatible(reason.clone()));
            }
            if !matches!(
                plugin.state,
                PluginState::Available
                    | PluginState::Error {
                        crash_loop: false,
                        ..
                    }
            ) {
                return Err(PluginHostError::NotPermitted(format!(
                    "plugin '{plugin_id}' is not available (state={:?})",
                    plugin.state.kind()
                )));
            }
            let validated = plugin.validated.clone().ok_or_else(|| {
                PluginHostError::Incompatible("plugin manifest is invalid".to_owned())
            })?;
            let expected_fp = plugin.capability_fingerprint.clone().unwrap_or_default();

            (
                validated,
                next_gen,
                host_gen,
                plugin.generation,
                plugin.diagnostics.clone(),
                data_root.join(plugin_id),
                locale,
                settings,
                consent_record,
                expected_fp,
            )
        };

        let current_sha256 = hash_file_sha256(&validated.resolved_entrypoint)
            .map_err(PluginHostError::SpawnFailed)?;
        let current_events: Vec<String> = validated
            .events
            .iter()
            .map(|e| e.as_topic().to_owned())
            .collect();
        let current_fp =
            compute_manifest_fingerprint(&validated, &current_sha256, &self.app_config);
        if current_fp != expected_fp {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(plugin) = guard.plugins.get_mut(plugin_id) {
                plugin.state = PluginState::PendingReconsent {
                    reasons: vec!["plugin binary or fingerprint changed on disk".to_owned()],
                };
            }
            return Err(PluginHostError::NotPermitted(
                "plugin binary changed on disk; re-consent required".to_owned(),
            ));
        }
        match evaluate_execution_consent(
            consent_record.as_ref(),
            &validated.resolved_entrypoint,
            &current_sha256,
            &current_fp,
            &validated.capabilities,
            &current_events,
            &validated.execution_policies,
        ) {
            ConsentEvaluation::Valid => {}
            ConsentEvaluation::MissingConsent => {
                let mut guard = self
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(plugin) = guard.plugins.get_mut(plugin_id) {
                    plugin.state = PluginState::PendingConsent;
                }
                return Err(PluginHostError::NotPermitted(
                    "plugin has not been granted user consent".to_owned(),
                ));
            }
            ConsentEvaluation::ReconsentRequired { reasons } => {
                let mut guard = self
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(plugin) = guard.plugins.get_mut(plugin_id) {
                    plugin.state = PluginState::PendingReconsent {
                        reasons: reasons.clone(),
                    };
                }
                return Err(PluginHostError::NotPermitted(format!(
                    "plugin requires re-consent: {}",
                    reasons.join("; ")
                )));
            }
        }

        let Some(active_consent) = consent_record.as_ref() else {
            return Err(PluginHostError::NotPermitted(
                "plugin has not been granted user consent".to_owned(),
            ));
        };
        let granted_caps = consented_capabilities(&validated, active_consent);
        let authorized_events = consented_events(&validated, active_consent, &granted_caps);
        let authorized_event_topics: Vec<String> = authorized_events
            .iter()
            .map(|e| e.as_topic().to_owned())
            .collect();

        let _ = std::fs::create_dir_all(&data_dir);
        let host_app_id_env = if validated.negotiated_protocol >= (1, 1) {
            Some(self.app_config.app_id.as_str())
        } else {
            None
        };
        let clean_env = current_clean_env(
            plugin_id,
            &data_dir,
            &locale,
            &validated.negotiated_protocol_str,
            host_app_id_env,
        );

        let mut cmd = Command::new(&validated.resolved_entrypoint);
        cmd.args(&validated.manifest.entrypoints.args)
            .current_dir(&validated.plugin_root)
            .env_clear()
            .envs(&clean_env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| PluginHostError::SpawnFailed(e.to_string()))?;

        #[cfg(windows)]
        let job = win_job::WindowsJobObject::attach(&child);

        let Some(stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(PluginHostError::SpawnFailed(
                "missing child stdin pipe".to_owned(),
            ));
        };
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(PluginHostError::SpawnFailed(
                "missing child stdout pipe".to_owned(),
            ));
        };
        let Some(stderr) = child.stderr.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(PluginHostError::SpawnFailed(
                "missing child stderr pipe".to_owned(),
            ));
        };

        let bridge = Arc::new(HostRpcBridge {
            shared: Arc::clone(self),
        });
        let conn = RpcConnection::spawn_io(
            plugin_id.to_owned(),
            generation,
            stdin,
            stdout,
            stderr,
            bridge,
            diagnostics,
        );

        let (host_app_id, host_capabilities) = if validated.negotiated_protocol >= (1, 1) {
            (
                Some(self.app_config.app_id.as_str().to_owned()),
                self.app_config.host_capabilities.clone(),
            )
        } else {
            (None, Vec::new())
        };

        let init_params = InitializeParams {
            protocol_version: validated.negotiated_protocol_str.clone(),
            edda_version: env!("CARGO_PKG_VERSION").to_owned(),
            plugin_id: plugin_id.to_owned(),
            granted_capabilities: granted_caps.iter().map(|c| c.as_str().to_owned()).collect(),
            subscribed_events: authorized_event_topics,
            settings,
            locale,
            host_app_id,
            host_capabilities,
        };

        if let Err(err) = conn.initialize(&init_params) {
            let run = RunningProcess {
                generation,
                child,
                #[cfg(windows)]
                job,
                conn,
                expected_shutdown: true,
            };
            reap_running_process(run);
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !self.shutting_down.load(Ordering::Acquire)
                && guard.host_generation == host_gen
                && let Some(plugin) = guard.plugins.get_mut(plugin_id)
                && plugin.generation == plugin_gen
                && plugin.enabled
            {
                let crash_loop = record_crash_and_check_loop(plugin, Instant::now());
                if crash_loop {
                    plugin.state = PluginState::Error {
                        message: format!("crash loop during initialize: {err}"),
                        crash_loop: true,
                    };
                } else {
                    plugin.state = PluginState::Error {
                        message: format!("initialize failed: {err}"),
                        crash_loop: false,
                    };
                }
                recompute_on_event_counts(&guard.plugins, &self.on_event_available_counts);
            }
            return Err(PluginHostError::Rpc(err));
        }

        let mut old_run = None;
        let mut abort_run: Option<RunningProcess> = None;
        {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let still_valid = !self.shutting_down.load(Ordering::Acquire)
                && guard.host_generation == host_gen
                && guard.plugins.get(plugin_id).is_some_and(|p| {
                    p.generation == plugin_gen
                        && p.enabled
                        && matches!(
                            p.state,
                            PluginState::Available
                                | PluginState::Error {
                                    crash_loop: false,
                                    ..
                                }
                        )
                });
            if still_valid {
                let bus_ok = if authorized_events.is_empty() {
                    true
                } else {
                    let sink = Arc::new(RpcEventSink::new(Arc::clone(&conn)));
                    self.bus
                        .try_subscribe(plugin_id, &authorized_events, sink)
                        .is_ok()
                };
                if bus_ok {
                    if let Some(plugin) = guard.plugins.get_mut(plugin_id) {
                        old_run = plugin.running.take().map(|mut r| {
                            r.expected_shutdown = true;
                            r
                        });
                        plugin.running = Some(RunningProcess {
                            generation,
                            child,
                            #[cfg(windows)]
                            job,
                            conn: Arc::clone(&conn),
                            expected_shutdown: false,
                        });
                        plugin.state = PluginState::Active;
                        recompute_on_event_counts(&guard.plugins, &self.on_event_available_counts);
                    }
                } else {
                    abort_run = Some(RunningProcess {
                        generation,
                        child,
                        #[cfg(windows)]
                        job,
                        conn: Arc::clone(&conn),
                        expected_shutdown: true,
                    });
                }
            } else {
                abort_run = Some(RunningProcess {
                    generation,
                    child,
                    #[cfg(windows)]
                    job,
                    conn: Arc::clone(&conn),
                    expected_shutdown: true,
                });
            }
        }
        if let Some(old) = old_run {
            reap_running_process(old);
        }
        if let Some(abort) = abort_run {
            self.bus.unsubscribe(plugin_id);
            reap_running_process(abort);
            return Err(PluginHostError::NotPermitted(
                "host shut down or plugin state changed during activation".to_owned(),
            ));
        }

        Ok(conn)
    }

    pub(super) fn ensure_supervisor_started(self: &Arc<Self>) {
        let mut handle_guard = self
            .supervisor_handle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if handle_guard.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel::<SupervisorEvent>();
        {
            let mut tx_guard = self
                .supervisor_tx
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *tx_guard = Some(tx.clone());
        }

        let shared = Arc::clone(self);
        if let Ok(handle) = thread::Builder::new()
            .name("edda-plugin-supervisor".to_owned())
            .spawn(move || {
                run_supervisor_loop(shared, tx, rx);
            })
        {
            *handle_guard = Some(handle);
        }
    }
}
