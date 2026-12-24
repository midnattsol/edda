use super::EddaApp;
use super::agent_tools::detect_agent_from_lines;
use crate::pane::PaneId;
use edda_agents::looks_like_agent_label;
use gpui::Context;

impl EddaApp {
    pub(super) fn set_pending_close(
        &mut self,
        target: super::PendingClose,
        cx: &mut Context<Self>,
    ) {
        // Deferred popovers paint above ordinary overlays, including this dialog.
        self.context_menu = None;
        if let Some(settings) = &mut self.settings_overlay {
            settings.open_dropdown = None;
        }
        if let Some(mc) = &mut self.mission_control {
            mc.more_open = false;
            mc.card_menu = None;
        }
        let procs = self.cached_process_names_for_pending(&target);
        let is_detached = matches!(target, super::PendingClose::Detached(_));
        if self.pending_close_revalidation.is_none() {
            let pane_ids = self.pending_close_pane_ids(&target);
            match self.build_host_confirm_eval(
                (
                    edda::execution::ExecutionHookKind::BeforeClose,
                    edda::execution::ExecutionAction::CloseSession,
                ),
                &pane_ids,
                b"",
                Some("PendingClose"),
                "host:close_confirm",
                "Close confirmation required",
            ) {
                Ok((req, verdict)) => {
                    let reval = edda::execution::ConfirmationRevalidationSnapshot::from_request(
                        &req,
                        std::time::Instant::now()
                            + super::state::PendingProtectionConfirm::default_ttl(),
                    );
                    self.pending_close_revalidation = Some((req, verdict, reval));
                }
                Err(err) => {
                    self.show_toast(err, cx);
                    return;
                }
            }
        }
        self.pending_close_opened_at = Some(std::time::Instant::now());
        self.pending_close_protection =
            Some(self.compute_pending_close_protection(&target, !procs.is_empty()));
        self.pending_close = Some((target, procs));
        self.pending_close_gen = self.pending_close_gen.wrapping_add(1);
        if is_detached {
            return;
        }
        let req_gen = self.pending_close_gen;
        cx.spawn(async move |this, cx| {
            let tree = cx
                .background_executor()
                .spawn(async move { crate::platform::ProcessTreeSnapshot::capture() })
                .await;
            let _ = this.update(cx, |app, cx| {
                if app.pending_close_gen != req_gen {
                    return;
                }
                let Some((pending, _)) = app.pending_close.as_ref() else {
                    return;
                };
                let resolved = app.resolve_pending_process_names(pending, &tree);
                if let Some((_, procs)) = app.pending_close.as_mut()
                    && *procs != resolved
                {
                    *procs = resolved;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn compute_pending_close_protection(
        &self,
        pending: &super::PendingClose,
        has_running_processes: bool,
    ) -> super::PendingCloseProtectionInfo {
        let mut protected_tabs = std::collections::HashSet::new();
        let mut primary_origin = edda::protection::ProtectionOrigin::None;
        for pid in self.pending_close_pane_ids(pending) {
            if let Some((idx, tab)) = self
                .tabs
                .iter()
                .enumerate()
                .find(|(_, t)| t.root.contains(pid))
            {
                let eff = self.tab_protection(idx);
                if eff.protected {
                    protected_tabs.insert(tab.id);
                    if primary_origin == edda::protection::ProtectionOrigin::None {
                        primary_origin = eff.origin;
                    }
                }
            }
        }
        super::PendingCloseProtectionInfo {
            any_protected: !protected_tabs.is_empty(),
            protected_tab_count: protected_tabs.len(),
            primary_origin,
            has_running_processes,
        }
    }

    pub(super) fn pending_close_pane_ids(&self, pending: &super::PendingClose) -> Vec<PaneId> {
        let mut pane_ids = Vec::new();
        match pending {
            super::PendingClose::Window(jobs) => pane_ids.extend_from_slice(jobs),
            super::PendingClose::Detached(_) => {}
            super::PendingClose::Pane(id) => pane_ids.push(*id),
            super::PendingClose::Tab(id) => {
                if let Some(tab) = self.tabs.iter().find(|tab| tab.id == *id) {
                    tab.root.for_each_leaf(&mut |id| pane_ids.push(id));
                }
            }
            super::PendingClose::Group(gid) => {
                for tab in self.tabs.iter().filter(|tb| tb.group_id == Some(*gid)) {
                    tab.root.for_each_leaf(&mut |id| pane_ids.push(id));
                }
            }
        }
        pane_ids
    }

    /// Synchronously collects cached process/agent names for a pending close without scanning
    /// the OS process tree on the UI thread.
    pub fn cached_process_names_for_pending(&self, pending: &super::PendingClose) -> Vec<String> {
        let pane_ids = self.pending_close_pane_ids(pending);
        if pane_ids.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for pid in pane_ids {
            let tab = self.tabs.iter().find(|t| t.root.contains(pid));
            let active_proc = tab
                .filter(|t| t.focused_pane == pid)
                .and_then(|t| t.active_process.as_deref());
            let name = self
                .pane_owners
                .get(&pid)
                .map(|(_, owner)| owner.clone())
                .or_else(|| {
                    active_proc
                        .and_then(looks_like_agent_label)
                        .map(str::to_owned)
                })
                .or_else(|| {
                    self.snapshots
                        .get(&pid)
                        .and_then(|s| detect_agent_from_lines(&s.lines))
                        .map(str::to_owned)
                })
                .or_else(|| {
                    tab.and_then(|t| t.custom_title.as_deref())
                        .and_then(looks_like_agent_label)
                        .map(str::to_owned)
                })
                .or_else(|| {
                    self.snapshots
                        .get(&pid)
                        .and_then(|s| looks_like_agent_label(&s.title))
                        .map(str::to_owned)
                })
                .or_else(|| active_proc.map(str::to_owned));
            if let Some(name) = name
                && !out.contains(&name)
            {
                out.push(name);
            }
        }
        out
    }

    /// Resolves deduplicated human-readable names of active processes (preferring detected AI
    /// agent names over generic runtimes like `node`) for a pending close.
    pub fn resolve_pending_process_names(
        &self,
        pending: &super::PendingClose,
        tree: &crate::platform::ProcessTreeSnapshot,
    ) -> Vec<String> {
        let pane_ids = self.pending_close_pane_ids(pending);
        if pane_ids.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        for pid in pane_ids {
            if let Some((name, _)) = self.detect_pane_process(pid, None, tree)
                && !out.contains(&name)
            {
                out.push(name);
            }
        }
        out
    }
}
