use super::*;
use crate::platform::ProcessTreeSnapshot;
use edda::process_supervision::ProcessSupervisor;

#[derive(Clone, Debug)]
pub(super) struct Client {
    pub(super) fp: Option<ProcessFingerprint>,
    pub(super) name: String,
    pub(super) source: String,
    pane: Option<PaneId>,
    search: String,
}

impl Client {
    fn new(
        fp: Option<ProcessFingerprint>,
        name: String,
        source: String,
        pane: Option<PaneId>,
    ) -> Self {
        let pid = fp.map(|fp| format!("pid {}", fp.pid)).unwrap_or_default();
        let search = if fp.is_some() {
            format!("{name} {source} {pid}").to_lowercase()
        } else {
            name.to_lowercase()
        };
        Self {
            fp,
            name,
            source,
            pane,
            search,
        }
    }

    fn matches(&self, query: &str) -> bool {
        query.split_whitespace().all(|word| {
            // A tab label can contain its own "#2" suffix. Only the pane
            // that owns this process is a match for a pane ID.
            if let Some(number) = word.strip_prefix('#')
                && number.bytes().all(|b| b.is_ascii_digit())
            {
                self.pane
                    .is_some_and(|id| number.is_empty() || number.parse().ok() == Some(id.0))
            } else {
                self.search.contains(word)
            }
        })
    }
}

impl AccessEditor {
    // Keep the same human-readable distinction in the replacement warning
    // as in the picker. Two clients can even share one source pane.
    pub(super) fn recipient(
        &self,
        fp: Option<ProcessFingerprint>,
        s: &UiStrings,
    ) -> Option<String> {
        let client = self.clients.iter().find(|c| c.fp == fp)?;
        let mut others = self
            .clients
            .iter()
            .filter(|c| c.fp != fp && c.name == client.name);
        if let Some(pane) = client.pane
            && !others.clone().any(|c| c.pane == Some(pane))
        {
            return Some(format!("{} ({} #{})", client.name, s.pane_label, pane.0));
        }
        if let Some(fp) = fp
            && others.next().is_some()
        {
            return Some(format!("{} (PID {})", client.name, fp.pid));
        }
        Some(client.name.clone())
    }

    pub(super) fn refilter(&mut self) {
        let query = self.input.text.trim().to_lowercase();
        self.filtered = self
            .clients
            .iter()
            .enumerate()
            .filter_map(|(i, client)| client.matches(&query).then_some(i))
            .collect();
        // Keep the actual client highlighted. Never promote "all" because a
        // specific client exited, or simply because it hasn't connected yet.
        let current = self.current.and_then(|access| access.agent);
        self.selected = self
            .filtered
            .iter()
            .position(|&i| current.is_some() && self.clients[i].fp == current)
            .or_else(|| {
                self.filtered
                    .iter()
                    .position(|&i| self.clients[i].fp.is_some() || !query.is_empty())
            });
        self.scroll.handle.set_offset(Point::default());
        if let Some(idx) = self.selected {
            self.scroll.handle.scroll_to_item(idx);
        }
    }

    pub(super) fn navigate(&mut self, step: isize) {
        let len = self.filtered.len();
        if len == 0 {
            return;
        }
        let idx = match self.selected {
            Some(i) => i.saturating_add_signed(step).min(len - 1),
            None if step < 0 => len - 1,
            None => 0,
        };
        self.selected = Some(idx);
        self.scroll.handle.scroll_to_item(idx);
    }
}

impl EddaApp {
    pub(super) fn load_access_clients(&mut self, cx: &mut Context<Self>) {
        let Some(editor) = self.editor_mut() else {
            return;
        };
        let id = editor.id;
        let current = editor.current.and_then(|access| access.agent);
        let mut peers = self.control_peers.clone();
        if let Some(fp) = current
            && !peers.iter().any(|(peer, _)| *peer == fp)
        {
            peers.push((fp, self.pane_owner_name(id).unwrap_or_default().to_owned()));
        }
        let locations = crate::ui::titlebar::pane_locations(self);
        let s = strings(self.language());
        let Some(editor) = self.editor_mut() else {
            return;
        };
        editor.target = locations
            .iter()
            .find(|(pane, _)| *pane == id)
            .map(|(_, location)| location.clone())
            .unwrap_or_default();
        editor.clients.clear();
        editor.filtered.clear();
        editor.selected = None;
        // A refresh or a new dialog drops this task. Loading the process tree
        // never blocks the UI thread, including when a user types immediately.
        editor.loading = Some(cx.spawn(async move |this, cx| {
            let (live, tree) = cx
                .background_executor()
                .spawn(async move {
                    peers
                        .retain(|(fp, _)| ProcessSupervisor::read_fingerprint(fp.pid) == Some(*fp));
                    let tree = peers
                        .first()
                        .map_or_else(ProcessTreeSnapshot::empty, |(fp, _)| {
                            ProcessTreeSnapshot::capture_containing(fp.pid)
                        });
                    (peers, tree)
                })
                .await;
            let _ = this.update(cx, |app, cx| {
                let mut clients = Vec::with_capacity(live.len() + 1);
                for (fp, name) in live {
                    let pane = app.resolve_caller_pane(Some(fp.pid), &tree);
                    let source = pane
                        .and_then(|id| locations.iter().find(|(p, _)| *p == id))
                        .map(|(id, location)| format!("{} #{} · {location}", s.access_origin, id.0))
                        .unwrap_or_default();
                    let name = if name.is_empty() {
                        tree.process_name(fp.pid)
                            .unwrap_or(s.access_agent)
                            .to_owned()
                    } else {
                        name
                    };
                    // The launcher gives context for a bridge, never authority.
                    let name = if matches!(name.as_str(), "Edda MCP" | "Tieline")
                        && let Some(parent) = tree
                            .parent_pid(fp.pid)
                            .and_then(|pid| tree.process_name(pid))
                        && let Some(agent) = edda_agents::looks_like_agent_label(parent)
                    {
                        format!("{agent} · {name}")
                    } else {
                        name
                    };
                    clients.push(Client::new(Some(fp), name, source, pane));
                }
                clients.sort_by_key(|client| {
                    (
                        client.fp != current,
                        client.name.to_lowercase(),
                        client.source.to_lowercase(),
                    )
                });
                clients.push(Client::new(
                    None,
                    s.access_all.to_owned(),
                    s.access_all_hint.to_owned(),
                    None,
                ));
                if let Some(editor) = app.editor_mut() {
                    editor.clients = clients;
                    editor.refilter();
                    editor.loading = None;
                    cx.notify();
                }
            });
        }));
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn chooser(current: Option<PaneAccess>) -> AccessEditor {
        let control = ControlConfig {
            enabled: true,
            ..Default::default()
        };
        let mut editor = AccessEditor::new(PaneId(22), current, &control);
        editor.clients = vec![
            Client::new(
                Some(ProcessFingerprint::new(401, 123)),
                "cynamon".into(),
                "edda · Panel #2".into(),
                Some(PaneId(2)),
            ),
            Client::new(
                Some(ProcessFingerprint::new(402, 125)),
                "cynamon".into(),
                "Backend #2 · Panel #27".into(),
                Some(PaneId(27)),
            ),
            Client::new(
                None,
                "Todos los clientes".into(),
                "Conexiones actuales y futuras".into(),
                None,
            ),
        ];
        editor.refilter();
        editor
    }

    #[test]
    fn search_origin_name_pid_and_back_leave_the_grant_untouched() {
        let old = PaneAccess {
            agent: Some(ProcessFingerprint::new(402, 125)),
            ..Default::default()
        };
        let mut editor = chooser(Some(old));
        assert_eq!(editor.selected, Some(1));
        for query in ["#2", "cyna #2", "CYn edDa", "401", "pid 401"] {
            editor.input = TextInput::new(query, false);
            editor.refilter();
            assert_eq!(editor.filtered, vec![0]);
        }
        editor.choose(0);
        assert_eq!(editor.draft.agent, Some(ProcessFingerprint::new(401, 123)));
        editor.draft.ttl = Some(300);
        assert!(editor.back());
        assert_eq!(editor.input.text, "pid 401");
        assert_eq!(editor.selected, Some(0));
        editor.input.clear();
        editor.refilter();
        editor.choose(1);
        assert_eq!(editor.draft.agent, old.agent);
        assert_eq!(editor.draft.ttl, Some(300));
        assert_eq!(editor.current.unwrap().ttl, Some(900));
        assert_eq!(editor.current.unwrap().agent, old.agent);
    }

    #[test]
    fn recipient_names_prefer_panes_and_separate_clients_in_one_pane() {
        let mut editor = chooser(None);
        let fp = editor.clients[0].fp;
        let s = strings(crate::i18n::Language::Es);
        assert_eq!(
            editor.recipient(fp, s).as_deref(),
            Some("cynamon (Panel #2)")
        );
        editor.clients[1].pane = Some(PaneId(2));
        assert_eq!(
            editor.recipient(fp, s).as_deref(),
            Some("cynamon (PID 401)")
        );
    }

    #[test]
    fn a_pane_id_is_distinct_from_a_tab_suffix_or_longer_id() {
        let mut editor = chooser(None);
        for (query, expected) in [
            ("#", vec![0, 1]),
            ("#2", vec![0]),
            ("#27", vec![1]),
            ("#2 backend", vec![]),
            ("#7", vec![]),
        ] {
            editor.input = TextInput::new(query, false);
            editor.refilter();
            assert_eq!(editor.filtered, expected, "{query}");
        }
    }

    #[test]
    fn losing_the_only_client_never_preselects_a_global_grant() {
        let mut editor = chooser(Some(PaneAccess {
            agent: Some(ProcessFingerprint::new(401, 123)),
            ..Default::default()
        }));
        editor.clients.retain(|c| c.fp.is_none());
        editor.refilter();
        assert_eq!(editor.selected, None);
        assert_eq!(editor.filtered.len(), 1);
        assert!(editor.draft.agent.is_some());
        editor.input = TextInput::new("401", false);
        editor.refilter();
        editor.navigate(-1);
        assert!(editor.filtered.is_empty());
        assert!(editor.selected.is_none());
        editor.input = TextInput::new("todos", false);
        editor.refilter();
        assert_eq!(editor.selected, Some(0));
        editor.choose(0);
        assert!(editor.draft.agent.is_none());
        assert!(editor.current.unwrap().agent.is_some());
    }

    #[test]
    fn long_lists_are_navigable_without_cycling() {
        let mut editor = chooser(None);
        editor.clients = (0..100)
            .map(|i| {
                Client::new(
                    Some(ProcessFingerprint::new(1000 + i, 1)),
                    "Edda MCP".to_owned(),
                    format!("repo-{i}"),
                    None,
                )
            })
            .collect();
        editor.refilter();
        editor.navigate(77);
        assert_eq!(editor.selected, Some(77));
        editor.navigate(500);
        assert_eq!(editor.selected, Some(99));
        editor.navigate(-200);
        assert_eq!(editor.selected, Some(0));
        editor.input = TextInput::new("repo-81", false);
        editor.refilter();
        assert_eq!(editor.filtered, vec![81]);
    }
}
