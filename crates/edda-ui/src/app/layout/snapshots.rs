use super::*;

#[cfg(target_os = "linux")]
fn foreground_label(pid: u32) -> Option<String> {
    let (comm, cmdline) = crate::pty::linux_foreground_child(pid)?;
    Some(
        edda_agents::looks_like_agent_label(&cmdline)
            .map(str::to_owned)
            .unwrap_or(comm),
    )
}

impl EddaApp {
    #[cfg(not(target_os = "linux"))]
    fn foreground_label(
        &self,
        pane: PaneId,
        tree: &crate::platform::ProcessTreeSnapshot,
    ) -> Option<String> {
        self.detect_pane_process(pane, None, tree)
            .filter(|(name, agent)| *agent || !crate::pty::is_shell_helper(name))
            .map(|(name, _)| name)
    }

    /// A silent job can start or stop between activity scans. Refresh just the
    /// requested pane when its tooltip opens, including manually named tabs.
    pub(crate) fn tab_program(
        &self,
        pane: PaneId,
        cx: &mut Context<Self>,
    ) -> gpui::Task<Option<String>> {
        #[cfg(target_os = "linux")]
        {
            let pid = self.panes.get(&pane).and_then(PtySession::shell_pid);
            cx.background_executor()
                .spawn(async move { pid.and_then(foreground_label) })
        }
        #[cfg(not(target_os = "linux"))]
        cx.spawn(async move |this, cx| {
            let tree = cx
                .background_executor()
                .spawn(async move { crate::platform::ProcessTreeSnapshot::capture() })
                .await;
            this.update(cx, |app, _| app.foreground_label(pane, &tree))
                .ok()
                .flatten()
        })
    }

    pub(in crate::app) fn refresh_visible_snapshots(&mut self) {
        let Some(tab) = self.tabs.get(self.active_tab) else {
            return;
        };
        let panes = &self.panes;
        let snapshots = &mut self.snapshots;
        let mut refresh_one = |id: PaneId| {
            if let Some(session) = panes.get(&id)
                && let Some(snap) = session.take_ready_snapshot()
            {
                snapshots.insert(id, std::sync::Arc::new(snap));
            }
        };
        if tab.zoomed {
            refresh_one(tab.focused_pane);
        } else {
            tab.root.for_each_leaf(&mut refresh_one);
        }
    }

    fn scan_process_titles(&mut self, cx: &mut Context<Self>) {
        let indices = select_process_scan_indices(
            &self.tabs,
            self.active_tab,
            &self.tab_groups,
            self.mission_control.is_some(),
            &mut self.proc_scan.cursor,
        );
        #[cfg(target_os = "linux")]
        let targets: Vec<(usize, PaneId, Option<u32>)> = indices
            .into_iter()
            .filter_map(|idx| {
                let tab = self.tabs.get(idx)?;
                (tab.custom_title.is_none()).then(|| {
                    let pid = self
                        .panes
                        .get(&tab.focused_pane)
                        .and_then(|s| s.shell_pid());
                    (idx, tab.focused_pane, pid)
                })
            })
            .collect();
        #[cfg(not(target_os = "linux"))]
        let selected_indices = indices;
        cx.spawn(async move |this, cx| {
            let results = cx
                .background_executor()
                .spawn(async move {
                    #[cfg(target_os = "linux")]
                    {
                        targets
                            .into_iter()
                            .map(|(idx, pane_id, pid_opt)| {
                                let next = pid_opt.and_then(foreground_label);
                                (idx, pane_id, next)
                            })
                            .collect::<Vec<_>>()
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        crate::platform::ProcessTreeSnapshot::capture()
                    }
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                if app.proc_scan.finish() {
                    // Ignore a stale result and refresh once for all intervening changes.
                    let _ = app.wake_tx.try_send(());
                    return;
                }
                let mut changed = false;
                #[cfg(target_os = "linux")]
                for (idx, pane_id, next) in results {
                    if let Some(tab) = app.tabs.get_mut(idx)
                        && tab.custom_title.is_none()
                        && tab.focused_pane == pane_id
                        && tab.active_process != next
                    {
                        tab.active_process = next;
                        changed = true;
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let tree = results;
                    let updates: Vec<(usize, PaneId, Option<String>)> = selected_indices
                        .into_iter()
                        .filter_map(|idx| {
                            let tab = app.tabs.get(idx)?;
                            let next = tab
                                .custom_title
                                .is_none()
                                .then(|| app.foreground_label(tab.focused_pane, &tree))
                                .flatten();
                            Some((idx, tab.focused_pane, next))
                        })
                        .collect();
                    for (idx, pane_id, next) in updates {
                        if let Some(tab) = app.tabs.get_mut(idx)
                            && tab.focused_pane == pane_id
                            && tab.active_process != next
                        {
                            tab.active_process = next;
                            changed = true;
                        }
                    }
                }
                if changed {
                    app.sync_titlebar(cx);
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Timers retry the viewport only. New events and radar transitions refresh
    /// status for the whole window, including hidden tabs.
    fn refresh_tab_activity(&mut self, cx: &mut Context<Self>) -> (bool, bool, bool) {
        let mut published = false;
        let mut titlebar_dirty = false;
        let mut any_working = false;

        if self.process_tmux_events(cx) {
            published = true;
            titlebar_dirty = true;
        }

        if let Some((_, expires)) = &self.toast
            && Instant::now() >= *expires
        {
            self.toast = None;
            published = true;
        }

        let notify_threshold = self.config.terminal.notify_long_command_secs;
        let mut pending_notifications: Vec<(String, u64)> = Vec::new();
        let mut osc52_payload: Option<String> = None;

        let mut input_failed = false;
        let mut working_changed = false;
        let active_tab = self.active_tab;
        for (tab_idx, tab) in self.tabs.iter_mut().enumerate() {
            let mut tab_working = false;
            let mut title_activity = crate::pty::TitleActivity::Idle;
            let was_attention = tab.needs_attention;
            let mut tab_attention = tab.needs_attention;
            let mut tab_progress: Option<ProgressStatus> = None;
            let mut max_work_secs = 0u64;
            let panes = &self.panes;
            tab.root.for_each_leaf(&mut |pane_id| {
                if let Some(session) = panes.get(&pane_id) {
                    input_failed |= session.take_input_failure();
                    let progress = session.progress();
                    tab_progress = merge_progress(tab_progress, progress);
                    let activity = session.activity_state();
                    title_activity = title_activity.max(session.title_activity(
                        tab_idx == active_tab,
                        activity,
                        progress,
                        self.snapshots.get(&pane_id).map(|s| s.as_ref()),
                    ));
                    if let Some(clip) = session.take_osc52_clipboard() {
                        osc52_payload = Some(clip);
                    }
                    if session.take_bell() && tab_idx != active_tab {
                        tab_attention = true;
                    }
                    match activity {
                        PaneActivity::Working => {
                            tab_working = true;
                            any_working = true;
                        }
                        PaneActivity::NeedsAttention => {
                            if tab_idx != active_tab {
                                tab_attention = true;
                                max_work_secs =
                                    max_work_secs.max(session.last_work_duration_secs());
                            } else {
                                session.acknowledge_attention();
                            }
                        }
                        PaneActivity::Idle => {}
                    }
                }
            });
            if tab_idx == active_tab {
                tab_attention = false;
            }
            if !was_attention
                && tab_attention
                && notify_threshold > 0
                && max_work_secs >= notify_threshold
            {
                let label = tab
                    .custom_title
                    .clone()
                    .or_else(|| {
                        self.snapshots
                            .get(&tab.focused_pane)
                            .map(|s| s.title.clone())
                    })
                    .unwrap_or_else(|| "Edda".to_owned());
                pending_notifications.push((label, max_work_secs));
            }
            any_working |=
                tab_idx != active_tab && title_activity == crate::pty::TitleActivity::Working;
            if tab.title_activity != title_activity
                || tab.is_working != tab_working
                || tab.needs_attention != tab_attention
                || tab.progress != tab_progress
            {
                if tab.is_working != tab_working {
                    working_changed = true;
                }
                tab.title_activity = title_activity;
                tab.is_working = tab_working;
                tab.needs_attention = tab_attention;
                tab.progress = tab_progress;
                published = true;
                titlebar_dirty = true;
            }
        }

        if (published || working_changed || self.proc_scan.pending)
            && self.tabs.iter().any(|tab| tab.custom_title.is_none())
            && self.proc_scan.start(Instant::now(), working_changed)
        {
            self.scan_process_titles(cx);
        }

        if input_failed {
            let message = crate::i18n::strings(self.language()).pty_input_failed;
            self.show_toast(message.to_owned(), cx);
        }
        if let Some(clip) = osc52_payload {
            cx.write_to_clipboard(ClipboardItem::new_string(clip));
        }
        if !pending_notifications.is_empty() {
            let s = crate::i18n::strings(self.language());
            for (label, secs) in pending_notifications {
                crate::platform::send_desktop_notification(
                    "Edda",
                    &format!(
                        "{} «{label}» {} ({secs}s)",
                        s.notify_tab_prefix, s.notify_tab_finished
                    ),
                );
            }
        }

        (published, titlebar_dirty, any_working)
    }

    pub(in crate::app) fn publish_ready_snapshots(
        &mut self,
        cx: &mut Context<Self>,
        refresh_activity: bool,
    ) -> (bool, Option<std::time::Duration>, bool) {
        let (mut published, mut titlebar_dirty, any_working) = if refresh_activity {
            self.refresh_tab_activity(cx)
        } else {
            (false, false, false)
        };
        let mut retry = None;
        let mut schedule = |session: &PtySession| {
            let delay = session
                .pending_frame_delay()
                .unwrap_or_else(|| std::time::Duration::from_millis(crate::app::COALESCE_TICK_MS));
            retry = Some(retry.map_or(delay, |prev| delay.min(prev)));
        };
        let active_id = self.active_pane_id();
        let prev_cursor = active_id.and_then(|id| self.snapshots.get(&id)).map(|s| {
            (
                s.cursor_visible,
                s.cursor_shape,
                s.cursor_blinking,
                s.cursor_row,
                s.cursor_col,
            )
        });

        let filter_pane_id = self
            .live_filter
            .as_ref()
            .filter(|f| !f.input.text.trim().is_empty())
            .map(|f| f.pane_id);
        let mut filter_pane_updated = false;
        let active_pane = self.active_pane_id();
        if let Some(mc) = &self.mission_control {
            for &id in &mc.preview_panes {
                let Some(session) = self.panes.get(&id) else {
                    continue;
                };
                if let Some(snap) = session.take_ready_snapshot() {
                    titlebar_dirty |= self.snapshots.get(&id).is_none_or(|old| {
                        old.title != snap.title
                            || old.cwd != snap.cwd
                            || (active_pane == Some(id)
                                && (old.last_exit_code != snap.last_exit_code
                                    || old.exited != snap.exited))
                    });
                    self.snapshots.insert(id, std::sync::Arc::new(snap));
                    published = true;
                } else if session.is_dirty() {
                    schedule(session);
                }
            }
        } else if let Some(tab) = self.tabs.get(self.active_tab) {
            let focused_pane = tab.focused_pane;
            let panes = &self.panes;
            let snapshots = &mut self.snapshots;
            let mut publish_one = |id: PaneId| {
                if let Some(session) = panes.get(&id) {
                    if let Some(snap) = session.take_ready_snapshot() {
                        if id == focused_pane {
                            titlebar_dirty |= snapshots.get(&id).is_none_or(|old| {
                                old.title != snap.title
                                    || old.cwd != snap.cwd
                                    || old.last_exit_code != snap.last_exit_code
                                    || old.exited != snap.exited
                            });
                        }
                        // The live filter replaces the terminal canvas. Repaint only
                        // when its results or visible metadata actually change.
                        if filter_pane_id == Some(id) {
                            filter_pane_updated = true;
                            published |= snapshots.get(&id).is_none_or(|old| {
                                old.title != snap.title
                                    || old.exited != snap.exited
                                    || old.colors != snap.colors
                                    || old.lines.len() != snap.lines.len()
                            });
                        } else {
                            published = true;
                        }
                        if let Some(sel) = self.selection.as_mut().filter(|s| s.pane_id() == id) {
                            if !sel.matches(&snap) {
                                self.selection = None;
                            } else if let Some(old) = snapshots.get(&id) {
                                sel.frame_changed(old, &snap);
                            }
                        }
                        snapshots.insert(id, std::sync::Arc::new(snap));
                    } else if session.is_dirty() {
                        schedule(session);
                    }
                }
            };
            if tab.zoomed {
                publish_one(tab.focused_pane);
            } else {
                tab.root.for_each_leaf(&mut publish_one);
            }
        }

        if filter_pane_updated
            && let Some(filter) = self.live_filter.as_ref()
            && !filter.regex_error
            && !filter.input.text.trim().is_empty()
        {
            let now = std::time::Instant::now();
            let elapsed_ms = self
                .last_live_filter_at
                .map_or(u128::MAX, |prev| now.duration_since(prev).as_millis());
            if elapsed_ms >= 80 {
                self.live_filter_trailing_task = None;
                self.run_live_filter_async(false, cx);
            } else if self.live_filter_trailing_task.is_none() {
                let remaining = std::time::Duration::from_millis((80 - elapsed_ms) as u64);
                self.live_filter_trailing_task = Some(cx.spawn(async move |this, cx| {
                    cx.background_executor().timer(remaining).await;
                    let _ = this.update(cx, |app, cx| {
                        app.live_filter_trailing_task = None;
                        if app
                            .live_filter
                            .as_ref()
                            .is_some_and(|f| !f.regex_error && !f.input.text.trim().is_empty())
                        {
                            app.run_live_filter_async(false, cx);
                        }
                    });
                }));
            }
        }

        if published {
            let next_cursor = active_id.and_then(|id| self.snapshots.get(&id)).map(|s| {
                (
                    s.cursor_visible,
                    s.cursor_shape,
                    s.cursor_blinking,
                    s.cursor_row,
                    s.cursor_col,
                )
            });
            if prev_cursor != next_cursor {
                self.reset_cursor_blink(cx);
            }
        }

        if titlebar_dirty {
            self.sync_titlebar(cx);
        }
        if !refresh_activity && !published && !filter_pane_updated {
            return (false, retry, false);
        }
        self.pump_plugin_telemetry_and_bridge(cx);
        self.observe_participants(cx);

        // A hidden split may change state while its sibling keeps the same
        // aggregate tab indicator. Tieline deduplicates per pane.
        let status_changed = self.publish_pane_status_events();
        if let Some(srv) = &self.control_server {
            if status_changed {
                srv.notify_state_changed();
            } else if published || filter_pane_updated {
                srv.notify_output_changed();
            }
        }
        (published, retry, any_working || self.toast.is_some())
    }

    pub(in crate::app) fn publish_pane_status_events(&self) -> bool {
        let Some(srv) = &self.control_server else {
            return false;
        };
        if self.config.control.allow_read == crate::config::ControlScope::None
            || (self.config.control.allow_read == crate::config::ControlScope::Shared
                && self.pane_grants.is_empty())
        {
            return false;
        }
        let mut changed = false;
        let mut leaf_ids = Vec::new();
        for tab in &self.tabs {
            leaf_ids.clear();
            tab.root.for_each_leaf(&mut |id| leaf_ids.push(id));
            for &pane_id in &leaf_ids {
                if !self.can_read_pane(pane_id) {
                    continue;
                }
                let snap = self.snapshots.get(&pane_id).map(|s| s.as_ref());
                let (status_str, agent_state, turn_id) = self
                    .panes
                    .get(&pane_id)
                    .map_or(("idle", None, 0), |s| s.control_status(snap));
                changed |= srv
                    .publish_pane_state(pane_id.0, status_str, agent_state, turn_id, || {
                        tab.custom_title
                            .clone()
                            .or_else(|| snap.map(|s| s.title.clone()).filter(|s| !s.is_empty()))
                            .unwrap_or_else(|| "shell".to_owned())
                    })
                    .is_some();
            }
        }
        changed
    }
}
