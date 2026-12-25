use super::*;

impl EddaApp {
    /// Asynchronously discovers live detached PTYs hosted on `edda daemon` (0 UI-thread blocking).
    pub fn refresh_detached_sessions(&mut self, cx: &mut gpui::Context<Self>) {
        self.detached_refresh_gen = self.detached_refresh_gen.wrapping_add(1);
        let req_gen = self.detached_refresh_gen;
        #[cfg(unix)]
        {
            cx.spawn(async move |this, cx| {
                // The launcher needs only the live daemon inventory. Do not gate it on
                // a system-wide process scan or publish partially populated filter results.
                let (status, detached, prot_map) = cx
                    .background_executor()
                    .spawn(async move {
                        let (status, panes) =
                            crate::daemon::client::inventory(&crate::daemon::daemon_socket_path());
                        let mut prot_map = HashMap::new();
                        let mut sessions: Vec<_> = panes
                            .into_iter()
                            .filter(|p| p.alive && p.attached_clients == Some(0))
                            .map(|p| {
                                prot_map.insert(
                                    p.id,
                                    (
                                        p.protection_override,
                                        p.protection_origin,
                                        p.effective_protected,
                                    ),
                                );
                                crate::app::DetachedSessionInfo {
                                    daemon_pane_id: p.id,
                                    shell_pid: p.shell_pid,
                                    detached_secs: p.detached_secs,
                                    process_name: None,
                                    cwd: None,
                                    memory_bytes: 0,
                                }
                            })
                            .collect();
                        crate::ui::mission_control::sort_detached_sessions(&mut sessions);
                        (status, sessions, prot_map)
                    })
                    .await;
                let need_details = this
                    .update(cx, |app, cx| {
                        if app.detached_refresh_gen != req_gen {
                            return false;
                        }
                        app.daemon_status = status;
                        for (daemon_id, (ov, orig, eff)) in prot_map {
                            if eff || ov != edda::protection::ProtectionOverride::Inherit {
                                app.detached_protection.insert(daemon_id, (ov, orig, eff));
                            } else if let Some(fallback) =
                                app.daemon_protection_fallback.get(&daemon_id)
                            {
                                app.detached_protection.insert(daemon_id, *fallback);
                            } else {
                                app.detached_protection.insert(daemon_id, (ov, orig, eff));
                            }
                        }
                        if detached.is_empty() {
                            app.detached_sessions.clear();
                            cx.notify();
                            return false;
                        }
                        if app.mission_control.is_none() && app.tabs.is_empty() {
                            app.detached_sessions.clone_from(&detached);
                            cx.notify();
                        }
                        true
                    })
                    .unwrap_or(false);
                if !need_details {
                    return;
                }
                let detached = cx
                    .background_executor()
                    .spawn(async move {
                        let mut detached = detached;
                        let tree = crate::platform::ProcessTreeSnapshot::capture();
                        for session in &mut detached {
                            let Some(pid) = session.shell_pid else {
                                continue;
                            };
                            session.cwd = crate::platform::process_cwd(pid)
                                .map(|path| path.to_string_lossy().into_owned());
                            session.memory_bytes = tree.subtree_memory_bytes(pid);
                            session.process_name = tree
                                .direct_child_names(pid)
                                .first()
                                .map(|name| (*name).to_owned())
                                .or_else(|| tree.process_name(pid).map(str::to_owned));
                        }
                        detached
                    })
                    .await;
                let _ = this.update(cx, |app, cx| {
                    if app.detached_refresh_gen != req_gen {
                        return;
                    }
                    app.detached_sessions = detached;
                    cx.notify();
                });
            })
            .detach();
        }
        #[cfg(not(unix))]
        {
            let _ = (cx, req_gen);
        }
    }

    /// Reattaches a single detached daemon PTY as a new tab and focuses it.
    pub fn reattach_detached_session(
        &mut self,
        daemon_pane_id: u64,
        window: &mut gpui::Window,
        cx: &mut gpui::Context<Self>,
    ) {
        if let Some(target) = self
            .detached_sessions
            .iter()
            .find(|d| d.daemon_pane_id == daemon_pane_id)
            .map(|d| (daemon_pane_id, d.shell_pid))
        {
            self.reattach_sessions(vec![target], window, cx);
        }
    }

    pub fn reattach_filtered_sessions(
        &mut self,
        window: &mut gpui::Window,
        cx: &mut gpui::Context<Self>,
    ) {
        self.reattach_sessions(self.filtered_detached_targets(), window, cx);
    }

    fn reattach_sessions(
        &mut self,
        targets: Vec<(u64, Option<u32>)>,
        window: &mut gpui::Window,
        cx: &mut gpui::Context<Self>,
    ) {
        #[cfg(not(unix))]
        let _ = (targets, window, cx);
        #[cfg(unix)]
        {
            let cell_w_f = self.cell_width_px();
            let cell_h_f = self.line_height_px();
            let cell_w = cell_w_f.round() as u16;
            let cell_h = cell_h_f.round() as u16;
            let vp = window.viewport_size();
            let border = if window.is_maximized() { 0.0 } else { 1.0 };
            let avail_w = (f32::from(vp.width) - border * 2.0).max(200.0);
            let avail_h = (f32::from(vp.height) - TITLEBAR_HEIGHT - border * 2.0).max(100.0);
            let (cols, rows) = estimate_cols_rows(
                avail_w,
                avail_h,
                self.config.window.padding_x,
                self.config.window.padding_y,
                cell_w_f,
                cell_h_f,
            );
            let history = self.config.terminal.effective_scrollback_lines();
            let events = self.pty_events();
            let targets: Vec<_> = targets
                .into_iter()
                .filter(|(id, _)| {
                    !self
                        .panes
                        .values()
                        .any(|pane| pane.daemon_pane_id() == Some(*id))
                })
                .filter(|(id, _)| self.reattaching.insert(*id))
                .collect();
            if targets.is_empty() {
                return;
            }
            let request_gen = self.mc_telemetry_gen;
            cx.spawn_in(window, async move |this, cx| {
                // Bound concurrent socket handshakes and preserve the selected order.
                for batch in targets.chunks(4) {
                    let jobs: Vec<_> = batch.iter().map(|&(id, expected)| {
                        let events = events.clone();
                        cx.background_executor().spawn(async move {
                            let session = PtySession::attach_daemon(id, crate::pty::TerminalSize { cols, rows, cell_w, cell_h }, history, events).ok()?;
                            // Dropping an unclaimed result (closed window, cancellation,
                            // stale listing) must leave the background process alive.
                            session.mark_detach_on_drop();
                            if session.shell_pid() != expected { return None; }
                            let snap = session.snapshot();
                            Some((session, snap))
                        })
                    }).collect();
                    for (&(id, _), job) in batch.iter().zip(jobs) {
                        let result = job.await;
                        if this
                            .update_in(cx, |app, window, cx| {
                                app.reattaching.remove(&id);
                                app.detached_sessions.retain(|d| d.daemon_pane_id != id);
                                let Some((session, snap)) = result else {
                                    return;
                                };
                                if session.is_exited() {
                                    return;
                                }
                                session.claim_reattached_session();
                                let (_, missing_profile) = resolve_existing_profile(
                                    session.profile.as_deref(),
                                    &app.config.profiles,
                                );
                                if let Some(missing) = missing_profile {
                                    let missing = missing.to_owned();
                                    eprintln!(
                                        "edda: profile '{missing}' no longer exists; keeping live pane identity"
                                    );

                                    let msg = if app.language() == crate::i18n::Language::En {
                                        format!("Profile '{missing}' no longer exists; existing shell retains its environment")
                                    } else {
                                        format!("El perfil '{missing}' ya no existe; la terminal conserva su entorno")
                                    };
                                    app.show_toast(msg, cx);
                                }
                                let pane_id = PaneId(app.alloc_id());
                                let group_id = session
                                    .profile
                                    .as_deref()
                                    .and_then(|id| app.profile_group(id));
                                let (det_ov, det_orig, det_eff) = {
                                    let existing = app.detached_session_protection(id);
                                    if existing.2
                                        || existing.0
                                            != edda::protection::ProtectionOverride::Inherit
                                    {
                                        existing
                                    } else {
                                        session.daemon_protection().unwrap_or(existing)
                                    }
                                };
                                let dest_group_default = group_id
                                    .and_then(|gid| app.tab_group(gid))
                                    .is_some_and(|g| g.default_protected);
                                let (mut protection_override, mut protection_origin_hint) =
                                    edda::protection::reopen_protection_for_destination(
                                        det_ov,
                                        det_orig,
                                        det_eff,
                                        dest_group_default,
                                    );
                                if protection_override
                                    == edda::protection::ProtectionOverride::Inherit
                                    && protection_origin_hint
                                        == edda::protection::ProtectionOrigin::None
                                    && session
                                        .profile
                                        .as_deref()
                                        .is_some_and(|pid| app.is_migrated_protected_profile(pid))
                                {
                                    protection_override =
                                        edda::protection::ProtectionOverride::Protected;
                                    protection_origin_hint =
                                        edda::protection::ProtectionOrigin::MigratedProfile;
                                }
                                let index = group_id
                                    .and_then(|gid| {
                                        app.tabs.iter().rposition(|t| t.group_id == Some(gid))
                                    })
                                    .map_or(app.tabs.len(), |i| i + 1);
                                if app.active_tab >= index && !app.tabs.is_empty() {
                                    app.active_tab += 1;
                                }
                                app.register_attached_daemon_pane_security(pane_id, &session);
                                app.panes.insert(pane_id, session);
                                app.snapshots.insert(pane_id, std::sync::Arc::new(snap));
                                let tab_id = app.alloc_id();
                                app.tabs.insert(
                                    index,
                                    Tab {
                                        keep_alive: true,
                                        id: tab_id,
                                        root: PaneNode::Leaf(pane_id),
                                        focused_pane: pane_id,
                                        custom_title: None,
                                        active_process: None,
                                        group_id,
                                        zoomed: false,
                                        needs_attention: false,
                                        progress: None,
                                        is_working: false,
                                        title_activity: Default::default(),
                                        protection_override,
                                        protection_origin_hint,
                                    },
                                );
                                app.sync_tab_panes_daemon_protection(index);
                                app.bump_protection_epoch();
                                app.emit_session_event(id,true);
                                // A delayed handshake must not steal focus after the
                                // user switches windows, starts editing or leaves this view.
                                if window.is_window_active()
                                    && app.mc_telemetry_gen == request_gen
                                    && app.pending_close.is_none()
                                    && app.mission_control.as_ref().is_some_and(|mc| {
                                        mc.status_filter
                                            == crate::ui::mission_control::StatusFilter::Detached
                                            && !mc.filter_focused
                                            && mc.card_menu.is_none()
                                            && !mc.broadcast_mode
                                            && mc.interactive_pane.is_none()
                                            && mc.replying_pane.is_none()
                                    })
                                {
                                    app.active_tab = index;
                                    app.mission_control = None;
                                    window.focus(&app.focus, cx);
                                }
                                app.commit_layout_change(window, cx);
                            })
                            .is_err()
                        {
                            return;
                        }
                    }
                }
                let _ = this.update(cx, |app, cx| {
                    app.refresh_detached_sessions(cx);
                    cx.notify();
                });
            }).detach();
        }
    }

    fn filtered_detached_targets(&self) -> Vec<(u64, Option<u32>)> {
        let Some(mc) = self.mission_control.as_ref() else {
            return Vec::new();
        };
        crate::ui::mission_control::filter_detached_sessions(
            &self.detached_sessions,
            &mc.filter.text,
        )
        .into_iter()
        .map(|d| (d.daemon_pane_id, d.shell_pid))
        .collect()
    }

    pub fn request_terminate_detached(
        &mut self,
        single: Option<u64>,
        cx: &mut gpui::Context<Self>,
    ) {
        if !self.daemon_status.can_terminate() {
            if let Some(reason) = crate::i18n::daemon_notice(self.daemon_status, self.language()) {
                self.show_toast(reason.to_owned(), cx);
            }
            return;
        }
        let mut targets = self.filtered_detached_targets();
        if let Some(id) = single {
            targets.retain(|(pane_id, _)| *pane_id == id);
        }
        if !targets.is_empty() {
            self.set_pending_close(crate::app::PendingClose::Detached(targets), cx);
            cx.notify();
        }
    }

    pub(in crate::app) fn terminate_detached(
        &mut self,
        targets: Vec<(u64, Option<u32>)>,
        cx: &mut gpui::Context<Self>,
    ) {
        cx.notify();
        #[cfg(not(unix))]
        let _ = targets;
        #[cfg(unix)]
        cx.spawn(async move |this, cx| {
            let (failed, total) = cx
                .background_executor()
                .spawn(async move {
                    let total = targets.len();
                    let failed = targets
                        .into_iter()
                        .filter(|&(id, pid)| {
                            crate::daemon::client::kill_detached_pane(id, pid).is_err()
                        })
                        .count();
                    (failed, total)
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                if failed > 0 {
                    let msg = if app.language() == crate::i18n::Language::En {
                        format!("Could not terminate {failed} of {total} background sessions.")
                    } else {
                        format!(
                            "No se pudieron terminar {failed} de {total} sesiones en segundo plano."
                        )
                    };
                    app.show_toast(msg, cx);
                }
                app.refresh_detached_sessions(cx);
            });
        })
        .detach();
    }
}
