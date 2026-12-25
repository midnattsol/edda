use super::*;

impl EddaApp {
    pub fn open_audit_history(&mut self, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        self.close_overlays(cx);
        self.audit_history = Some(AuditHistoryOverlayState::loading());
        self.refresh_audit_history(cx);
    }

    pub fn close_audit_history(&mut self, cx: &mut Context<Self>) {
        if self.audit_history.take().is_some() {
            self.audit_history_load_gen = self.audit_history_load_gen.wrapping_add(1);
            cx.notify();
        }
    }

    pub fn refresh_audit_history(&mut self, cx: &mut Context<Self>) {
        let Some(state) = self.audit_history.as_mut() else {
            return;
        };
        state.loading = true;
        let query_text = state.query.text.trim().to_owned();
        let mut filter = state.filter.clone();
        filter.text_query = (!query_text.is_empty()).then_some(query_text);
        self.audit_history_load_gen = self.audit_history_load_gen.wrapping_add(1);
        let req_gen = self.audit_history_load_gen;
        let audit_log = self.audit_log.clone();
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    if let Some(log) = audit_log {
                        log.query(&filter).ok()
                    } else {
                        let cfg = edda::audit::AuditConfig::new(
                            edda::plugin_host::HostAppConfig::edda_default().audit_dir(),
                            edda::execution::HostApplicationId::new("edda"),
                        );
                        edda::audit::AuditLog::open(cfg)
                            .ok()
                            .and_then(|l| l.query(&filter).ok())
                    }
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                if app.audit_history_load_gen != req_gen {
                    return;
                }
                if let Some(st) = app.audit_history.as_mut() {
                    if let Some(res) = result {
                        st.set_result(res);
                    } else {
                        st.loading = false;
                    }
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub fn export_audit_history_redacted(
        &mut self,
        cx: &mut Context<Self>,
    ) -> Result<PathBuf, String> {
        let log = self
            .audit_log
            .as_ref()
            .ok_or_else(|| self.ui_strings().audit_unavailable.to_owned())?;
        let mut filter = self
            .audit_history
            .as_ref()
            .map(|s| s.filter.clone())
            .unwrap_or_else(|| edda::audit::AuditFilter {
                newest_first: true,
                ..Default::default()
            });
        if let Some(st) = &self.audit_history {
            let q = st.query.text.trim();
            if !q.is_empty() {
                filter.text_query = Some(q.to_owned());
            }
        }
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let export_dir = crate::platform::home_dir()
            .map(|h| {
                let downloads = h.join("Downloads");
                if downloads.is_dir() {
                    downloads
                } else {
                    let docs = h.join("Documents");
                    if docs.is_dir() { docs } else { h }
                }
            })
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| std::env::temp_dir()));
        let export_path = export_dir.join(format!("edda-audit-export-{ts}.ndjson"));
        let path_str = export_path.to_string_lossy().into_owned();
        let actor = (
            edda::identity::ExecutionIdentity::human_user(),
            edda::execution::ExecutionOrigin::InteractiveUi,
        );
        if self
            .execution_coordinator
            .is_hook_interested(edda::execution::ExecutionHookKind::BeforeFileWrite)
        {
            let _ = log;
            let export_path_cb = export_path.clone();
            let path_str_cb = path_str.clone();
            self.evaluate_execution_hook_async(
                (
                    edda::execution::ExecutionHookKind::BeforeFileWrite,
                    edda::execution::ExecutionAction::FileWrite,
                    None,
                    actor,
                ),
                (path_str.as_bytes().to_vec(), Some(path_str)),
                cx,
                move |app, exec_req, verdict, cx| match verdict.decision {
                    edda::execution::ExecutionDecision::Allow => {
                        if let Err(err) =
                            app.execute_confirmed_audit_export_inner(&filter, &export_path_cb, cx)
                        {
                            app.show_toast(err, cx);
                        }
                    }
                    edda::execution::ExecutionDecision::Confirm => {
                        app.enqueue_pending_operation(
                            exec_req,
                            verdict,
                            (
                                app.ui_strings().audit_export_confirm.to_owned(),
                                app.ui_strings().audit_export_reason.to_owned(),
                                path_str_cb,
                                Vec::new(),
                            ),
                            crate::app::PendingOperationKind::AuditExport {
                                export_path: export_path_cb,
                                filter: Box::new(filter),
                            },
                            cx,
                        );
                    }
                    edda::execution::ExecutionDecision::Deny => {
                        app.show_toast(app.ui_strings().audit_export_denied.to_owned(), cx);
                    }
                },
            );
            return Ok(export_path);
        }
        let (exec_req, verdict) = self.evaluate_execution_hook_full(
            edda::execution::ExecutionHookKind::BeforeFileWrite,
            edda::execution::ExecutionAction::FileWrite,
            None,
            actor,
            path_str.as_bytes(),
            Some(path_str.as_str()),
        );
        match verdict.decision {
            edda::execution::ExecutionDecision::Allow => {}
            edda::execution::ExecutionDecision::Confirm => {
                let _ = log;
                self.enqueue_pending_operation(
                    exec_req,
                    verdict,
                    (
                        self.ui_strings().audit_export_confirm.to_owned(),
                        self.ui_strings().audit_export_reason.to_owned(),
                        path_str,
                        Vec::new(),
                    ),
                    crate::app::PendingOperationKind::AuditExport {
                        export_path: export_path.clone(),
                        filter: Box::new(filter),
                    },
                    cx,
                );
                return Ok(export_path);
            }
            edda::execution::ExecutionDecision::Deny => {
                return Err(self.ui_strings().audit_export_denied.to_owned());
            }
        }
        let _ = log;
        self.execute_confirmed_audit_export_inner(&filter, &export_path, cx)?;
        Ok(export_path)
    }

    pub(crate) fn execute_confirmed_audit_export(
        &mut self,
        export_path: PathBuf,
        filter: edda::audit::AuditFilter,
        cx: &mut Context<Self>,
    ) {
        if let Err(err) = self.execute_confirmed_audit_export_inner(&filter, &export_path, cx) {
            self.show_toast(err, cx);
        }
    }

    fn execute_confirmed_audit_export_inner(
        &mut self,
        filter: &edda::audit::AuditFilter,
        export_path: &std::path::Path,
        cx: &mut Context<Self>,
    ) -> Result<(), String> {
        let log = self
            .audit_log
            .as_ref()
            .ok_or_else(|| self.ui_strings().audit_unavailable.to_owned())?;
        // Export to user-accessible folder outside `host_data_dir` while enforcing HostMandatory
        // protections (.ssh/.aws/host_config_dir/host_data_dir/symlinks) through `FsMediator`.
        let mut export_fs_cfg = self.fs_mediator.config().clone();
        if let Some(parent) = export_path.parent()
            && !export_fs_cfg.allowed_roots.iter().any(|r| r == parent)
        {
            export_fs_cfg.allowed_roots.push(parent.to_path_buf());
        }
        let export_mediator = edda::fs_mediation::FsMediator::new(export_fs_cfg);
        match export_mediator.check_access(export_path, edda::fs_mediation::FsAccessKind::Write) {
            Ok(edda::fs_mediation::FsMediationDecision::Allowed { .. }) => {}
            Ok(edda::fs_mediation::FsMediationDecision::Denied { reason, .. })
            | Ok(edda::fs_mediation::FsMediationDecision::RequiresConfirmation {
                reason, ..
            }) => {
                return Err(format!(
                    "{} · {reason}",
                    self.ui_strings().audit_path_denied
                ));
            }
            Err(err) => {
                return Err(format!("{} · {err}", self.ui_strings().audit_path_denied));
            }
        }
        let count = log
            .export_redacted_to_path(filter, export_path)
            .map_err(|e| e.to_string())?;
        self.emit_after_action(
            edda::execution::ExecutionAction::FileWrite,
            None,
            &format!("exported {count} audit records"),
        );
        self.show_toast(
            format!(
                "{} · {count} · {}",
                self.ui_strings().audit_exported,
                export_path.display()
            ),
            cx,
        );
        Ok(())
    }

    pub fn clear_audit_history(&mut self, cx: &mut Context<Self>) -> Result<(), String> {
        let log = self
            .audit_log
            .as_ref()
            .ok_or_else(|| self.ui_strings().audit_unavailable.to_owned())?;
        let actor = (
            edda::identity::ExecutionIdentity::human_user(),
            edda::execution::ExecutionOrigin::InteractiveUi,
        );
        if self
            .execution_coordinator
            .is_hook_interested(edda::execution::ExecutionHookKind::BeforeFileDelete)
        {
            let _ = log;
            self.evaluate_execution_hook_async(
                (
                    edda::execution::ExecutionHookKind::BeforeFileDelete,
                    edda::execution::ExecutionAction::FileDelete,
                    None,
                    actor,
                ),
                (
                    b"audit-log-clear".to_vec(),
                    Some("clear audit history".to_owned()),
                ),
                cx,
                |app, exec_req, verdict, cx| match verdict.decision {
                    edda::execution::ExecutionDecision::Allow => {
                        if let Err(err) = app.execute_confirmed_audit_clear_inner(cx) {
                            app.show_toast(err, cx);
                        }
                    }
                    edda::execution::ExecutionDecision::Confirm => {
                        app.enqueue_pending_operation(
                            exec_req,
                            verdict,
                            (
                                app.ui_strings().audit_clear_confirm.to_owned(),
                                app.ui_strings().audit_clear_reason.to_owned(),
                                "audit-log-clear".to_owned(),
                                Vec::new(),
                            ),
                            crate::app::PendingOperationKind::AuditClear,
                            cx,
                        );
                    }
                    edda::execution::ExecutionDecision::Deny => {
                        app.show_toast(app.ui_strings().audit_clear_denied.to_owned(), cx);
                    }
                },
            );
            return Ok(());
        }
        let (exec_req, verdict) = self.evaluate_execution_hook_full(
            edda::execution::ExecutionHookKind::BeforeFileDelete,
            edda::execution::ExecutionAction::FileDelete,
            None,
            actor,
            b"audit-log-clear",
            Some("clear audit history"),
        );
        match verdict.decision {
            edda::execution::ExecutionDecision::Allow => {}
            edda::execution::ExecutionDecision::Confirm => {
                let _ = log;
                self.enqueue_pending_operation(
                    exec_req,
                    verdict,
                    (
                        self.ui_strings().audit_clear_confirm.to_owned(),
                        self.ui_strings().audit_clear_reason.to_owned(),
                        "audit-log-clear".to_owned(),
                        Vec::new(),
                    ),
                    crate::app::PendingOperationKind::AuditClear,
                    cx,
                );
                return Ok(());
            }
            edda::execution::ExecutionDecision::Deny => {
                return Err(self.ui_strings().audit_clear_denied.to_owned());
            }
        }
        let _ = log;
        self.execute_confirmed_audit_clear_inner(cx)
    }

    pub(crate) fn execute_confirmed_audit_clear(&mut self, cx: &mut Context<Self>) {
        if let Err(err) = self.execute_confirmed_audit_clear_inner(cx) {
            self.show_toast(err, cx);
        }
    }

    fn execute_confirmed_audit_clear_inner(
        &mut self,
        cx: &mut Context<Self>,
    ) -> Result<(), String> {
        let log = self
            .audit_log
            .as_ref()
            .ok_or_else(|| self.ui_strings().audit_unavailable.to_owned())?;
        let removed = log.clear().map_err(|e| e.to_string())?;
        if let Some(st) = self.audit_history.as_mut() {
            st.records.clear();
            st.selected = 0;
            st.dropped_count = 0;
            st.loading = false;
        }
        self.emit_after_action(
            edda::execution::ExecutionAction::FileDelete,
            None,
            &format!("cleared {removed} audit segments"),
        );
        self.show_toast(
            format!("{} · {removed}", self.ui_strings().audit_cleared),
            cx,
        );
        cx.notify();
        Ok(())
    }

    pub(in crate::app) fn handle_audit_history_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.audit_history.is_none() {
            return false;
        }
        let ks = &event.keystroke;
        if ks.modifiers.control && !ks.modifiers.alt && !ks.modifiers.platform {
            match ks.key.as_str() {
                "p" | "k" => {
                    if let Some(st) = self.audit_history.as_mut()
                        && st.move_selection(-1, true)
                    {
                        cx.notify();
                    }
                    return true;
                }
                "n" | "j" => {
                    if let Some(st) = self.audit_history.as_mut()
                        && st.move_selection(1, true)
                    {
                        cx.notify();
                    }
                    return true;
                }
                "e" => {
                    if let Err(err) = self.export_audit_history_redacted(cx) {
                        self.show_toast(err, cx);
                    }
                    return true;
                }
                "g" => {
                    self.close_audit_history(cx);
                    window.focus(&self.focus, cx);
                    return true;
                }
                _ => {}
            }
        }
        match ks.key.as_str() {
            "escape" => {
                self.close_audit_history(cx);
                window.focus(&self.focus, cx);
                return true;
            }
            "delete" => {
                if let Err(err) = self.clear_audit_history(cx) {
                    self.show_toast(err, cx);
                }
                return true;
            }
            "enter" => {
                if let Some(rec) = self
                    .audit_history
                    .as_ref()
                    .and_then(|st| st.selected_record())
                {
                    let summary = format!(
                        "{:?} {:?} ({})",
                        rec.event_kind,
                        rec.decision,
                        rec.reason
                            .as_deref()
                            .or(rec.target_summary.as_deref())
                            .unwrap_or("audit")
                    );
                    self.show_toast(summary, cx);
                }
                return true;
            }
            "up" => {
                if let Some(st) = self.audit_history.as_mut()
                    && st.move_selection(-1, true)
                {
                    cx.notify();
                }
                return true;
            }
            "down" => {
                if let Some(st) = self.audit_history.as_mut()
                    && st.move_selection(1, true)
                {
                    cx.notify();
                }
                return true;
            }
            "pageup" => {
                if let Some(st) = self.audit_history.as_mut()
                    && st.move_selection(-8, false)
                {
                    cx.notify();
                }
                return true;
            }
            "pagedown" => {
                if let Some(st) = self.audit_history.as_mut()
                    && st.move_selection(8, false)
                {
                    cx.notify();
                }
                return true;
            }
            _ => {}
        }
        if let Some(st) = self.audit_history.as_mut() {
            match st.query.handle_key(event, cx) {
                TextInputOutcome::TextChanged => {
                    self.refresh_audit_history(cx);
                }
                TextInputOutcome::Updated => {
                    cx.notify();
                }
                TextInputOutcome::Ignored => {}
            }
        }
        true
    }
}
