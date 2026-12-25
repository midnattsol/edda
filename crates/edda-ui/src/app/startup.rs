use super::*;

impl EddaApp {
    pub fn new(
        config: EddaConfig,
        launch: LaunchArgs,
        restore: Option<crate::session::SavedWindow>,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let theme_idx = Theme::index_by_name(&config.theme);
        let terminal_palette = crate::pty::TerminalPalette::default();
        THEMES[theme_idx].sync_terminal_palette(&terminal_palette);
        let language = config.language;
        let font_family = layout::terminal_font(&config.font.family, cx);
        let available_fonts = Vec::new();
        let font_size = config.font.size;
        let blink_interval = Duration::from_millis(config.terminal.cursor_blink_interval_ms);
        let cell_width = measure_cell_width(&font_family, (font_size * PT_TO_PX).round(), cx);
        let focus = cx.focus_handle();
        let (wake_tx, wake_rx) = async_channel::bounded::<()>(1);
        let app_entity_id = cx.entity_id();
        let weak_self = cx.weak_entity();
        let titlebar = cx.new(|_| crate::ui::titlebar::TitlebarView::new(weak_self, app_entity_id));
        let window_id = edda::protection::next_global_window_id();
        let bridge_window = Arc::new(std::sync::RwLock::new(PluginBridgeWindow::new(
            window_id,
            wake_tx.clone(),
        )));

        let host = edda::plugin_host::global_plugin_host();
        let host_cfg = edda::plugin_host::HostAppConfig::edda_default();
        let security_runtime = crate::init_edda_security_runtime(&config);
        update_shared_security_config(&config);
        let (execution_coordinator, audit_log, process_supervisor, execution_sandbox, fs_mediator) =
            if let Some(rt) = &security_runtime {
                crate::plugins::sync_adapter_runtime_from_config(rt, &config);
                install_adapter_bridge_providers(rt);
                ensure_supervision_drainer_started(rt);
                let audit_log = if config.security.audit.enabled {
                    Some(Arc::clone(&rt.audit_log))
                } else {
                    None
                };
                let sandbox = if config.security.audit.enabled {
                    Arc::clone(&rt.sandbox)
                } else {
                    Arc::new(
                        edda::sandbox::ExecutionSandbox::new("edda")
                            .with_coverage_registry(rt.coordinator.shared_coverage_registry()),
                    )
                };
                (
                    Arc::clone(&rt.coordinator),
                    audit_log,
                    Some(Arc::clone(&rt.process_supervisor)),
                    sandbox,
                    rt.active_fs_mediator(),
                )
            } else {
                let execution_coordinator = host.execution_coordinator();
                let audit_log = Self::audit_log_from_config(&config.security.audit, &host_cfg);
                let shared_coverage = execution_coordinator.shared_coverage_registry();
                let process_supervisor = edda::process_supervision::ProcessSupervisor::new("edda")
                    .ok()
                    .map(|sup| {
                        if let Some(log) = &audit_log {
                            sup.attach_audit_log(Arc::clone(log));
                        }
                        sup.attach_coverage_registry(Arc::clone(&shared_coverage));
                        Arc::new(sup)
                    });
                let mut execution_sandbox = edda::sandbox::ExecutionSandbox::new("edda")
                    .with_coverage_registry(shared_coverage);
                if let Some(log) = &audit_log {
                    execution_sandbox = execution_sandbox.with_audit_log(Arc::clone(log));
                }
                let fs_mediator = Arc::new(Self::build_fs_mediator(
                    &config,
                    &host_cfg,
                    audit_log.clone(),
                ));
                (
                    execution_coordinator,
                    audit_log,
                    process_supervisor,
                    Arc::new(execution_sandbox),
                    fs_mediator,
                )
            };

        let mut app = Self {
            config,
            font_family,
            available_fonts,
            theme_idx,
            terminal_palette,
            language,
            font_size,
            cell_width,
            tabs: Vec::new(),
            session_meta: session_io::window_session_meta(),
            checkpoint: session_io::WorkspaceCheckpoint::new(cx),
            restored_session: None,
            tab_groups: Vec::new(),
            active_tab: 0,
            titlebar,
            titlebar_sync_pending: false,
            panes: HashMap::new(),
            snapshots: HashMap::new(),
            pane_groups: HashMap::new(),
            pane_policies: Default::default(),
            access_revisions: Default::default(),
            control_peers: Vec::new(),
            pane_grants: tieline::GrantTable::default(),
            has_pane_grants: false,
            pane_owners: HashMap::new(),
            pending_proposals: HashMap::new(),
            agent_audit_log: VecDeque::new(),
            pane_diff_baselines: HashMap::new(),
            control_server: None,
            broadcast: BroadcastMode::Off,
            broadcast_guard: Default::default(),
            pane_rects: HashMap::new(),
            painted_layouts: Rc::new(RefCell::new(HashMap::new())),
            render_caches: Rc::new(RefCell::new(HashMap::new())),
            split_rects: HashMap::new(),
            layout_version: 1,
            last_synced_layout: None,
            needs_focus_on_render: false,
            split_drag: None,
            scrollbar_drag: None,
            closed_tabs: Vec::new(),
            tui_mouse_down: None,
            last_tui_hover: None,
            last_tui_drag: None,
            pane_scroll_accum: HashMap::new(),
            selection: None,
            hovered_link: None,
            last_hover_cell: None,
            cursor_blink_on: true,
            cursor_blink_gen: 0,
            cursor_blink_deadline: Instant::now() + blink_interval,
            cursor_blink_task_active: false,
            cursor_blink_task: None,
            config_save_task: None,
            config_save_gen: 0,
            config_dirty: false,
            terminal_images: Default::default(),
            pending_dropped_images: Vec::new(),
            window_active: true,
            terminal_keys: Default::default(),
            context_menu: None,
            search: None,
            live_filter: None,
            live_filter_request: None,
            live_filter_pending: false,
            last_live_filter_at: None,
            live_filter_trailing_task: None,
            search_request: None,
            history_load_gen: 0,
            ssh_load_gen: 0,
            palette_load_gen: 0,
            detached_refresh_gen: 0,
            mc_telemetry_gen: 0,
            proc_scan: Default::default(),
            history: None,
            palette: None,
            diff_modal: None,
            coordination: Default::default(),
            mission_control: None,
            detached_sessions: Vec::new(),
            daemon_status: Default::default(),
            #[cfg(unix)]
            reattaching: Default::default(),
            settings_overlay: None,
            ssh_overlay: None,
            pane_ssh: HashMap::new(),
            recent_ssh_hosts: Vec::new(),
            pending_close: None,
            pending_close_protection: None,
            pending_close_opened_at: None,
            pending_close_revalidation: None,
            pending_close_gen: 0,
            window_id,
            gpui_window_id: window.window_handle().window_id(),
            protection_epoch: 1,
            protection_details_open: false,
            pending_protection_confirm: None,
            pending_operations: HashMap::new(),
            active_pending_op_id: None,
            audit_history: None,
            audit_history_load_gen: 0,
            security_runtime,
            execution_coordinator,
            audit_log,
            process_supervisor,
            execution_sandbox,
            fs_mediator,
            last_supervision_seq: current_supervision_seq(),
            plugin_notifications: VecDeque::new(),
            protected_write_grants: HashMap::new(),
            broadcast_protected_opt_in: None,
            mc_broadcast_protected_opt_in: None,
            #[cfg(unix)]
            daemon_protection_fallback: HashMap::new(),
            #[cfg(unix)]
            detached_protection: HashMap::new(),
            pending_adapters: HashMap::new(),
            bridge_window: Arc::clone(&bridge_window),
            tmux_gateways: HashMap::new(),
            tmux_pane_map: HashMap::new(),
            last_tmux_client_size: (0, 0),
            toast: None,
            renaming: None,
            ime_marked_text: None,
            last_primary: None,
            wake_tx,
            focus,
            clicked_tab_id: None,
            titlebar_drag_origin: None,
        };

        if app.config.control.enabled {
            app.start_control_server(cx);
        }
        register_plugin_bridge_window(window_id, Arc::clone(&bridge_window));
        // A newly placed adapter can request confirmation on its first RPC.
        let (adapter_confirm_tx, adapter_confirm_rx) =
            async_channel::bounded::<PendingAdapterConfirmEnvelope>(16);
        register_adapter_confirm_sink(window_id, adapter_confirm_tx);
        app.sync_bridge_snapshot();
        {
            cx.background_executor()
                .spawn(async move {
                    let host = edda::plugin_host::global_plugin_host();
                    host.start_startup_plugins();
                    use edda::plugin_host::PluginEventPayload as Event;
                    static READY: std::sync::Once = std::sync::Once::new();
                    READY.call_once(|| {
                        host.emit_event_or_activate(Event::AppReady { schema_version: 1 })
                    });
                    host.emit_event_or_activate(Event::WindowCreated {
                        schema_version: 1,
                        window_id: plugin_events::window_id(window_id),
                    });
                })
                .detach();
        }

        let start_dir = launch
            .working_dir
            .filter(|p| p.is_dir())
            .or_else(|| std::env::current_dir().ok())
            .or_else(crate::platform::home_dir)
            .unwrap_or_else(|| PathBuf::from("/"));
        let mut ids = Vec::new();
        if let Some(id) = &launch.profile {
            ids.push(id.clone());
        } else if let Some(name) = &launch.workspace {
            if let Some(ws) = app.config.workspaces.get(name) {
                ids.extend(ws.tabs.iter().filter_map(|tab| tab.profile.clone()));
            }
        } else if let Some(saved) = &restore {
            for tab in &saved.tabs {
                tab.root.collect_profiles(&mut ids);
            }
        }
        app.prepare_profiles(ids, window, cx, move |app, _, cx, prepared| {
            let launched = if let Some(id) = launch.profile.as_deref() {
                let (ok, err) = resolve_cli_profile_launch(id, |pid| {
                    if app.spawn_profile_tab(prepared, pid, &start_dir, None, cx) {
                        Ok(())
                    } else {
                        Err(app.toast.as_ref().map_or_else(
                            || "profile launch failed".to_owned(),
                            |(msg, _)| msg.clone(),
                        ))
                    }
                });
                if let Some(err) = err {
                    eprintln!("edda: {err}");
                }
                ok
            } else if let Some(ws_name) = launch.workspace.as_deref() {
                app.launch_workspace(ws_name, &start_dir, prepared, cx)
            } else {
                restore.is_some_and(|win| {
                    app.try_restore_workspace_session_interactive(win, prepared, &start_dir, cx)
                })
            };
            if !launched {
                let cmd_ref = launch
                    .command
                    .as_ref()
                    .map(|(prog, args)| (prog.as_str(), args.as_slice()));
                app.spawn_tab_with_command(&start_dir, cmd_ref, cx);
            }
            app.ensure_cursor_blink_task(cx);
            app.sync_titlebar(cx);
            cx.notify();
        });

        let (radar_tx, radar_rx) = async_channel::bounded::<()>(1);

        // A newly ready pane must not wait behind another pane's redraw deadline.
        let radar_kick = radar_tx.clone();
        cx.spawn(async move |this, cx| {
            while wake_rx.recv().await.is_ok() {
                let mut refresh = true;
                loop {
                    let res = this.update(cx, |app, cx| {
                        let (published, still_pending, radar_active) =
                            app.publish_ready_snapshots(cx, refresh);
                        let pruned = app.prune_exited_panes_headless(cx);
                        let seq = current_supervision_seq();
                        let sup_changed = seq != app.last_supervision_seq;
                        if sup_changed {
                            app.last_supervision_seq = seq;
                            app.sync_titlebar(cx);
                        }
                        if published || pruned || sup_changed {
                            cx.notify();
                        }
                        if radar_active {
                            let _ = radar_kick.try_send(());
                        }
                        still_pending
                    });
                    match res {
                        Ok(Some(delay)) => {
                            let timer = cx.background_executor().timer(delay);
                            match wake_before(&wake_rx, timer).await {
                                Some(event) => refresh = event,
                                None => return,
                            }
                        }
                        Ok(None) => break,
                        Err(_) => return,
                    }
                }
            }
        })
        .detach();

        // Task 1b: AdapterBridge non-blocking Confirm pump (never blocks GPUI thread or 1.5s bridge socket).
        cx.spawn(async move |this, cx| {
            while let Ok(env) = adapter_confirm_rx.recv().await {
                let updated = this.update(cx, |app, cx| {
                    let Some((owner, pid)) = adapter_owner(&env.request) else {
                        return;
                    };
                    if owner != app.window_id || !app.panes.contains_key(&pid) {
                        remove_adapter_pending_entry(&env.pending_id);
                        return;
                    }
                    let target_panes = vec![pid];
                    let preview = env
                        .preview
                        .or_else(|| env.request.preview.clone())
                        .unwrap_or_default();
                    let actor_fallback = env.request.actor.id.to_string();
                    let adapter_label = env
                        .request
                        .identity
                        .adapter_id
                        .as_deref()
                        .unwrap_or(&actor_fallback);
                    let title = format!("Confirm adapter action ({adapter_label})");
                    let summary = env
                        .verdict
                        .reasons
                        .first()
                        .map(|r| r.reason.clone())
                        .unwrap_or_else(|| format!("Action: {:?}", env.request.action));
                    let req = env.request;
                    let verdict = env.verdict;
                    let pending_id = env.pending_id;
                    let eval_policy_rev = env.eval_policy_rev;
                    app.enqueue_pending_operation(
                        req,
                        verdict,
                        (title, summary, preview, target_panes),
                        PendingOperationKind::AdapterToolCall {
                            pending_id,
                            eval_policy_rev,
                        },
                        cx,
                    );
                });
                if updated.is_err() {
                    break;
                }
            }
        })
        .detach();

        // Task 2: Independent low-frequency housekeeping for Agent Radar transitions & toast expiry.
        cx.spawn(async move |this, cx| {
            while radar_rx.recv().await.is_ok() {
                loop {
                    cx.background_executor()
                        .timer(Duration::from_millis(750))
                        .await;
                    let res = this.update(cx, |app, cx| {
                        let (published, _, radar_active) = app.publish_ready_snapshots(cx, true);
                        if published {
                            cx.notify();
                        }
                        radar_active
                    });
                    match res {
                        Ok(true) => continue,
                        Ok(false) => break,
                        Err(_) => return,
                    }
                }
            }
        })
        .detach();

        app.maybe_spawn_update_check(cx);
        app
    }
}

async fn wake_before(
    rx: &async_channel::Receiver<()>,
    timer: impl std::future::Future,
) -> Option<bool> {
    use std::task::Poll;
    let mut event = std::pin::pin!(rx.recv());
    let mut timer = std::pin::pin!(timer);
    std::future::poll_fn(|cx| {
        if let Poll::Ready(result) = event.as_mut().poll(cx) {
            return Poll::Ready(result.ok().map(|()| true));
        }
        timer.as_mut().poll(cx).map(|_| Some(false))
    })
    .await
}
