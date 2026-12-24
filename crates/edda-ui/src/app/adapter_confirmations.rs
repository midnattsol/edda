use super::*;

pub(super) fn current_adapter_host_snapshot() -> edda::execution::HostContextSnapshot {
    let bridge =
        edda::plugin_host::EddaContextProviderBridge::new(Arc::clone(global_plugin_bridge())
            as Arc<dyn edda::plugin_host::PluginHostContextProvider>);
    edda::plugin_host::HostContextProvider::host_snapshot(&bridge)
}

pub(super) fn register_adapter_pending_entry(
    pending_id: &str,
    adapter_id: String,
    session_id: edda::execution::ExecutionSessionId,
    reason: String,
    ttl: Duration,
) {
    let cell = ADAPTER_CONFIRM_STATUSES.get_or_init(|| std::sync::Mutex::new(HashMap::new()));
    let mut guard = cell
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = Instant::now();
    guard.retain(|_, entry| entry.expires_at + Duration::from_secs(60) > now);
    if guard.len() >= 256 {
        let keys: Vec<String> = guard.keys().take(64).cloned().collect();
        for k in keys {
            guard.remove(&k);
        }
    }
    guard.insert(
        pending_id.to_owned(),
        AdapterPendingEntry {
            adapter_id,
            session_id,
            resolution: edda::plugin_host::adapters::BridgeConfirmResolution::Pending {
                pending_id: pending_id.to_owned(),
                reason: Some(reason),
            },
            expires_at: now + ttl,
        },
    );
}

pub(super) fn set_adapter_confirm_status(
    pending_id: &str,
    resolution: edda::plugin_host::adapters::BridgeConfirmResolution,
) {
    if let Some(cell) = ADAPTER_CONFIRM_STATUSES.get() {
        let mut guard = cell
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = guard.get_mut(pending_id) {
            entry.resolution = resolution;
        }
    }
}

pub(super) fn remove_adapter_pending_entry(pending_id: &str) {
    if let Some(cell) = ADAPTER_CONFIRM_STATUSES.get() {
        let mut guard = cell
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(pending_id);
    }
}

pub(super) fn update_shared_security_config(config: &EddaConfig) {
    let cell =
        SHARED_SECURITY_CONFIG.get_or_init(|| std::sync::RwLock::new(Arc::new(config.clone())));
    let mut guard = cell
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *guard = Arc::new(config.clone());
}

pub(super) fn register_adapter_confirm_sink(
    window_id: u64,
    tx: async_channel::Sender<PendingAdapterConfirmEnvelope>,
) {
    let cell = ADAPTER_CONFIRM_SINKS.get_or_init(Default::default);
    let mut guard = cell
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.retain(|_, s| !s.is_closed());
    guard.insert(window_id, tx);
}

pub(super) fn dispatch_adapter_confirm_to_ui(
    env: PendingAdapterConfirmEnvelope,
) -> Result<(), String> {
    let Some(cell) = ADAPTER_CONFIRM_SINKS.get() else {
        return Err("no interactive UI sink registered".to_owned());
    };
    let mut guard = cell
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.retain(|_, s| !s.is_closed());
    let (window_id, _) = adapter_owner(&env.request).ok_or("invalid adapter session")?;
    let Some(sink) = guard.get(&window_id).cloned() else {
        return Err("no active interactive window for adapter confirmation".to_owned());
    };
    drop(guard);
    sink.try_send(env)
        .map_err(|_| "adapter confirmation queue busy or closed".to_owned())
}

pub(super) fn pane_session_owner(
    session_id: &edda::execution::ExecutionSessionId,
) -> Option<(u64, PaneId)> {
    let (window, pane) = session_id
        .as_str()
        .strip_prefix("edda:win:")?
        .split_once(":pane:")?;
    Some((window.parse().ok()?, PaneId(pane.parse().ok()?)))
}

pub(super) fn adapter_owner(req: &edda::execution::ExecutionRequest) -> Option<(u64, PaneId)> {
    let owner = pane_session_owner(&req.session_id)?;
    for target in &req.targets {
        if let edda::execution::ExecutionTarget::Pane {
            window_id, pane_id, ..
        } = target
            && (*window_id, PaneId(*pane_id)) != owner
        {
            return None;
        }
    }
    Some(owner)
}

pub(super) fn adapter_scope(req: &edda::execution::ExecutionRequest) -> Option<PanePolicyScope> {
    let (window, pid) = adapter_owner(req)?;
    let entry = global_plugin_bridge()
        .windows
        .read()
        .ok()?
        .get(&window)?
        .clone();
    let snapshot = entry.read().ok()?;
    Some(snapshot.panes.get(&pid.0)?.scope.clone())
}

pub(super) fn install_adapter_bridge_providers(
    rt: &Arc<edda::security_runtime::ProductionSecurityRuntime>,
) {
    ADAPTER_PROVIDERS_INSTALLED.call_once(|| {
        let bridge_for_snapshot =
            edda::plugin_host::EddaContextProviderBridge::new(Arc::clone(global_plugin_bridge())
                as Arc<dyn edda::plugin_host::PluginHostContextProvider>);
        edda::plugin_host::set_adapter_host_snapshot_provider_for_runtime(
            rt,
            Some(Arc::new(move || {
                edda::plugin_host::HostContextProvider::host_snapshot(&bridge_for_snapshot)
            })),
        );
        edda::plugin_host::set_adapter_policy_provider_for_runtime(
            rt,
            Some(Arc::new(|req: &edda::execution::ExecutionRequest| {
                let cfg = SHARED_SECURITY_CONFIG
                    .get()
                    .and_then(|c| c.read().ok().map(|g| Arc::clone(&g)));
                let (Some(cfg), Some(scope)) = (cfg, adapter_scope(req)) else {
                    return (
                        Vec::new(),
                        vec![edda::policy::ScopedPolicyRule {
                            rule_id: "host:missing_adapter_scope".into(),
                            scope_level: edda::policy::PolicyScopeLevel::HostMandatory,
                            scope_id: None,
                            enforcement: edda::policy::PolicyEnforcement::Mandatory,
                            decision: edda::policy::PolicyDecisionKind::Deny,
                            reason: "Adapter session is no longer available".into(),
                            reason_es: None,
                            code: None,
                        }],
                    );
                };
                let policies = EddaApp::coverage_for_scope(
                    &cfg,
                    scope.profile.as_deref(),
                    scope.group.as_deref(),
                );
                let rules = EddaApp::rules_for_scopes(&cfg, req.hook, [scope]);
                (policies, rules)
            })),
        );
        let coord_for_confirm = Arc::clone(&rt.coordinator);
        edda::plugin_host::set_adapter_confirm_callback_for_runtime(
            rt,
            Some(Arc::new(
                move |confirm_req: &edda::plugin_host::AdapterConfirmRequest| {
                    let pending_id = format!(
                        "adapter-pending-{}",
                        NEXT_ADAPTER_PENDING_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    );
                    let adapter_id = confirm_req
                        .request
                        .identity
                        .adapter_id
                        .clone()
                        .unwrap_or_else(|| confirm_req.request.actor.id.to_string());
                    let reason = confirm_req
                        .verdict
                        .reasons
                        .first()
                        .map(|r| r.reason.clone())
                        .unwrap_or_else(|| "adapter confirmation required".to_owned());
                    register_adapter_pending_entry(
                        &pending_id,
                        adapter_id,
                        confirm_req.request.session_id.clone(),
                        reason.clone(),
                        PendingProtectionConfirm::default_ttl(),
                    );
                    let env = PendingAdapterConfirmEnvelope {
                        pending_id: pending_id.clone(),
                        request: confirm_req.request.clone(),
                        verdict: confirm_req.verdict.clone(),
                        preview: confirm_req.preview.clone(),
                        eval_policy_rev: coord_for_confirm.policy_revision(),
                    };
                    if let Err(err) = dispatch_adapter_confirm_to_ui(env) {
                        remove_adapter_pending_entry(&pending_id);
                        return edda::plugin_host::adapters::BridgeConfirmResolution::FailClosed {
                            reason: Some(err),
                        };
                    }
                    edda::plugin_host::adapters::BridgeConfirmResolution::Pending {
                        pending_id,
                        reason: Some(reason),
                    }
                },
            )),
        );
        edda::plugin_host::adapter_bridge::set_adapter_confirm_status_callback_for_runtime(
            rt,
            Some(Arc::new(
                |adapter_id: &str,
                 session_id: &edda::execution::ExecutionSessionId,
                 pending_id: &str| {
                    let Some(cell) = ADAPTER_CONFIRM_STATUSES.get() else {
                        return edda::plugin_host::adapters::BridgeConfirmResolution::Denied {
                            reason: "confirmation not found".to_owned(),
                            code: Some("confirmation_not_found".to_owned()),
                        };
                    };
                    let mut guard = cell
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let Some(entry) = guard.get_mut(pending_id) else {
                        return edda::plugin_host::adapters::BridgeConfirmResolution::Denied {
                            reason: "confirmation not found or expired".to_owned(),
                            code: Some("confirmation_not_found".to_owned()),
                        };
                    };
                    if crate::plugins::canonical_adapter_id(&entry.adapter_id)
                        != crate::plugins::canonical_adapter_id(adapter_id)
                        || &entry.session_id != session_id
                    {
                        return edda::plugin_host::adapters::BridgeConfirmResolution::Denied {
                            reason: "confirmation adapter or session mismatch".to_owned(),
                            code: Some("confirmation_scope_mismatch".to_owned()),
                        };
                    }
                    if Instant::now() > entry.expires_at
                        && matches!(
                            entry.resolution,
                            edda::plugin_host::adapters::BridgeConfirmResolution::Pending { .. }
                        )
                    {
                        entry.resolution =
                            edda::plugin_host::adapters::BridgeConfirmResolution::Denied {
                                reason: "adapter confirmation expired".to_owned(),
                                code: Some("confirmation_expired".to_owned()),
                            };
                    }
                    entry.resolution.clone()
                },
            )),
        );
    });
}

pub(super) fn current_supervision_seq() -> u64 {
    SUPERVISION_EVENT_SEQ.load(std::sync::atomic::Ordering::Acquire)
}

pub(super) fn wake_all_plugin_bridge_windows() {
    let bridge = global_plugin_bridge();
    if let Ok(wins) = bridge.windows.read() {
        for win in wins.values() {
            if let Ok(guard) = win.read() {
                let _ = guard.wake_tx.try_send(());
            }
        }
    }
}

pub(super) fn ensure_supervision_drainer_started(
    rt: &Arc<edda::security_runtime::ProductionSecurityRuntime>,
) {
    SUPERVISION_SHUTDOWN.store(false, std::sync::atomic::Ordering::Release);
    SUPERVISION_DRAINER_STARTED.call_once(|| {
        let weak_rt = Arc::downgrade(rt);
        let _ = std::thread::Builder::new()
            .name("edda-supervision-drain".to_owned())
            .spawn(move || {
                let mut last_verify = Instant::now();
                while !SUPERVISION_SHUTDOWN.load(std::sync::atomic::Ordering::Acquire) {
                    let Some(runtime) = weak_rt.upgrade() else {
                        break;
                    };
                    let mut changed = false;
                    if runtime
                        .process_supervisor
                        .wait_for_event(Duration::from_millis(500))
                        .is_some()
                    {
                        let _ = runtime.process_supervisor.drain_events();
                        changed = true;
                    }
                    if last_verify.elapsed() >= Duration::from_secs(5) {
                        last_verify = Instant::now();
                        let results = runtime.process_supervisor.verify_all_active();
                        if results.iter().any(|(_, v)| !v.is_verified()) {
                            changed = true;
                        }
                        if !runtime.process_supervisor.drain_events().is_empty() {
                            changed = true;
                        }
                    }
                    if !runtime
                        .coordinator
                        .coverage_registry()
                        .drain_events()
                        .is_empty()
                    {
                        changed = true;
                    }
                    if changed {
                        SUPERVISION_EVENT_SEQ.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                        wake_all_plugin_bridge_windows();
                    }
                }
            });
    });
}

pub(crate) fn stop_supervision_drainer() {
    SUPERVISION_SHUTDOWN.store(true, std::sync::atomic::Ordering::Release);
}
