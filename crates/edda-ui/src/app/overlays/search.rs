use super::*;
use crate::pane::PaneId;

impl EddaApp {
    pub(crate) fn active_filter(&self, id: PaneId) -> Option<&LiveFilterState> {
        self.live_filter
            .as_ref()
            .filter(|f| f.pane_id == id && !f.input.text.trim().is_empty())
    }

    pub(in crate::app) fn retarget_live_filter(&mut self, cx: &mut Context<Self>) {
        let old = self.live_filter.take();
        self.clear_live_filter();
        if let (Some(old), Some(id)) = (old, self.active_pane_id()) {
            let mut next = LiveFilterState::new(id);
            next.input = old.input;
            next.use_regex = old.use_regex;
            self.live_filter = Some(next);
            self.refresh_live_filter(cx);
        }
    }

    pub fn open_live_filter(&mut self, cx: &mut Context<Self>) {
        let Some(pane_id) = self.active_pane_id() else {
            return;
        };
        self.commit_rename(cx);
        if self
            .live_filter
            .as_ref()
            .is_some_and(|f| f.pane_id == pane_id)
        {
            self.clear_live_filter();
        } else {
            self.close_overlays(cx);
            self.live_filter = Some(LiveFilterState::new(pane_id));
        }
        cx.notify();
    }

    pub fn toggle_live_filter_regex(&mut self, cx: &mut Context<Self>) {
        if let Some(state) = self.live_filter.as_mut() {
            state.use_regex = !state.use_regex;
        }
        self.refresh_live_filter(cx);
    }

    pub fn refresh_live_filter(&mut self, cx: &mut Context<Self>) {
        self.live_filter_trailing_task = None;
        self.run_live_filter_async(true, cx);
    }

    pub(in crate::app) fn run_live_filter_async(
        &mut self,
        reset_scroll: bool,
        cx: &mut Context<Self>,
    ) {
        // A busy terminal can publish faster than one scan. Finish that scan
        // and schedule one refresh, while new queries supersede it immediately.
        if !reset_scroll && self.live_filter_request.is_some() {
            self.live_filter_pending = true;
            return;
        }
        self.live_filter_request = None;
        self.live_filter_pending = false;
        let Some(state) = self.live_filter.as_mut() else {
            return;
        };
        if reset_scroll {
            state.scroll_offset = 0;
            state.recompile_regex();
        }
        let q = state.input.text.trim().to_owned();
        if q.is_empty() || state.regex_error {
            state.matched_lines = Default::default();
            state.total_lines = 0;
            cx.notify();
            return;
        }
        let pane_id = state.pane_id;
        let compiled_re = state.compiled_regex.clone();
        let mut cache = std::mem::take(&mut state.cache);
        if reset_scroll {
            cache = Default::default();
        }
        let Some(session) = self.panes.get(&pane_id) else {
            cx.notify();
            return;
        };
        let request = self.live_filter_request.insert(Arc::new(()));
        let handle = session.term_handle(request);
        let token = Arc::downgrade(request);
        self.last_live_filter_at = Some(std::time::Instant::now());
        if reset_scroll {
            cx.notify();
        }
        cx.spawn(async move |this, cx| {
            let (cache, lines, total) = cx
                .background_executor()
                .spawn(async move {
                    let (lines, total) = handle.update_filter(
                        &mut cache,
                        &q,
                        compiled_re.as_ref(),
                        LIVE_FILTER_MAX_LINES,
                    );
                    (cache, lines, total)
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                if token.strong_count() == 0 {
                    return;
                }
                app.live_filter_request = None;
                if let Some(st) = app.live_filter.as_mut()
                    && st.pane_id == pane_id
                {
                    let changed =
                        reset_scroll || st.total_lines != total || *st.matched_lines != lines;
                    st.cache = cache;
                    if changed {
                        st.matched_lines = lines.into();
                    }
                    st.total_lines = total;
                    if !reset_scroll {
                        let viewport_rows = app
                            .snapshots
                            .get(&pane_id)
                            .map_or(40, |s| s.lines.len().max(1));
                        let max_offset = st.matched_lines.len().saturating_sub(viewport_rows);
                        st.scroll_offset = st.scroll_offset.min(max_offset);
                    }
                    if changed {
                        cx.notify();
                    }
                }
                if app.live_filter_pending {
                    app.run_live_filter_async(false, cx);
                }
            });
        })
        .detach();
    }

    pub(in crate::app) fn handle_live_filter_key(
        &mut self,
        event: &KeyDownEvent,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.live_filter.is_none() {
            return false;
        }
        let ks = &event.keystroke;
        if matches_shortcut(event, "alt+r") {
            self.toggle_live_filter_regex(cx);
            return true;
        }
        match ks.key.as_str() {
            "escape" => {
                self.clear_live_filter();
                cx.notify();
                return true;
            }
            "pageup" | "pagedown" => {
                let delta: isize = if event.keystroke.key == "pageup" {
                    10
                } else {
                    -10
                };
                let pane_id = self.live_filter.as_ref().map(|f| f.pane_id);
                let viewport_rows = pane_id
                    .and_then(|id| self.snapshots.get(&id))
                    .map_or(40, |s| s.lines.len().max(1));
                if let Some(state) = self.live_filter.as_mut()
                    && state.scroll(delta, viewport_rows)
                {
                    cx.notify();
                }
                return true;
            }
            _ => {}
        }
        if let Some(state) = self.live_filter.as_mut() {
            match state.input.handle_key(event, cx) {
                TextInputOutcome::TextChanged => {
                    self.refresh_live_filter(cx);
                    return true;
                }
                TextInputOutcome::Updated => {
                    cx.notify();
                    return true;
                }
                TextInputOutcome::Ignored => {}
            }
        }
        true
    }

    pub fn open_search(&mut self, cx: &mut Context<Self>) {
        self.commit_rename(cx);
        if self.search.is_some() {
            self.search = None;
            self.search_request = None;
        } else {
            self.close_overlays(cx);
            self.search = Some(SearchState::default());
        }
        cx.notify();
    }

    pub fn refresh_search(&mut self, cx: &mut Context<Self>) {
        let Some(pane_id) = self.active_pane_id() else {
            return;
        };
        self.search_request = None;
        let Some(state) = self.search.as_mut() else {
            return;
        };
        let re = state.begin_search();
        if state.regex_error || state.input.text.trim().is_empty() {
            cx.notify();
            return;
        }
        let query = state.input.text.clone();
        let case_sensitive = state.case_sensitive;
        let Some(session) = self.panes.get(&pane_id) else {
            cx.notify();
            return;
        };
        let request = self.search_request.insert(Arc::new(()));
        let handle = session.term_handle(request);
        let token = Arc::downgrade(request);
        cx.notify();
        cx.spawn(async move |this, cx| {
            let matches = cx
                .background_executor()
                .spawn(async move { handle.search_all(&query, case_sensitive, re.as_ref()) })
                .await;
            let _ = this.update(cx, |app, cx| {
                if token.strong_count() == 0 || app.active_pane_id() != Some(pane_id) {
                    return;
                }
                app.search_request = None;
                let mut new_snap = None;
                if let Some(st) = app.search.as_mut() {
                    st.matches = matches;
                    st.current = st.matches.len().saturating_sub(1);
                    if let Some(m) = st.matches.get(st.current).copied()
                        && let Some(session) = app.panes.get(&pane_id)
                    {
                        new_snap = session.scroll_to_abs_row(m.abs_row);
                    }
                }
                if let Some(snap) = new_snap {
                    app.snapshots.insert(pane_id, std::sync::Arc::new(snap));
                }
                cx.notify();
            });
        })
        .detach();
    }

    pub fn search_step(&mut self, forward: bool, cx: &mut Context<Self>) {
        let Some(pane_id) = self.active_pane_id() else {
            return;
        };
        let mut new_snap = None;
        if let Some(session) = self.panes.get(&pane_id)
            && let Some(state) = self.search.as_mut()
            && !state.matches.is_empty()
        {
            let len = state.matches.len();
            state.current = if forward {
                (state.current + 1) % len
            } else {
                (state.current + len - 1) % len
            };
            if let Some(m) = state.matches.get(state.current).copied() {
                new_snap = session.scroll_to_abs_row(m.abs_row);
            }
        }
        if let Some(snap) = new_snap {
            self.snapshots.insert(pane_id, std::sync::Arc::new(snap));
        }
        cx.notify();
    }

    pub(in crate::app) fn handle_search_key(
        &mut self,
        event: &KeyDownEvent,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.search.is_none() {
            return false;
        }
        let ks = &event.keystroke;
        if matches_shortcut(event, "alt+r") {
            if let Some(st) = self.search.as_mut() {
                st.use_regex = !st.use_regex;
            }
            self.refresh_search(cx);
            return true;
        } else if matches_shortcut(event, "alt+c") {
            if let Some(st) = self.search.as_mut() {
                st.case_sensitive = !st.case_sensitive;
            }
            self.refresh_search(cx);
            return true;
        }
        match ks.key.as_str() {
            "escape" => {
                self.search = None;
                self.search_request = None;
                cx.notify();
                return true;
            }
            "enter" => {
                self.search_step(!ks.modifiers.shift, cx);
                return true;
            }
            _ => {}
        }
        let outcome = self
            .search
            .as_mut()
            .map_or(TextInputOutcome::Ignored, |st| {
                st.input.handle_key(event, cx)
            });
        match outcome {
            TextInputOutcome::TextChanged => {
                self.refresh_search(cx);
                true
            }
            TextInputOutcome::Updated => {
                cx.notify();
                true
            }
            TextInputOutcome::Ignored => true,
        }
    }
}
