use super::*;
use crate::platform::ProcessTreeSnapshot;
use edda::process_supervision::ProcessSupervisor;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Debug)]
pub(super) struct Client {
    pub(super) fp: Option<ProcessFingerprint>,
    pub(super) name: String,
    pub(super) source: String,
    pub(super) pane: Option<PaneId>,
    pub(super) terminal: bool,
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
            terminal: false,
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
        self.chosen = None;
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
        if self.selected != Some(idx) {
            self.chosen = None;
        }
        self.selected = Some(idx);
        self.scroll.handle.scroll_to_item(idx);
    }
}

struct Terminal {
    pane: PaneId,
    window: u64,
    location: String,
}

impl Terminal {
    fn client(&self, fp: ProcessFingerprint, shell: &str, s: &UiStrings) -> Client {
        let mut client = Client::new(
            Some(fp),
            format!("{} · {}", s.access_terminal, self.location),
            format!(
                "{} · {} {} · {} #{}",
                shell, s.window_label, self.window, s.pane_label, self.pane.0
            ),
            Some(self.pane),
        );
        client.search.push_str(" edda ctl");
        client.terminal = true;
        client
    }
}

fn local_shell(name: &str) -> bool {
    let name = name.trim_start_matches('-').to_ascii_lowercase();
    matches!(
        name.strip_suffix(".exe").unwrap_or(&name),
        "bash"
            | "zsh"
            | "fish"
            | "sh"
            | "dash"
            | "ksh"
            | "tcsh"
            | "csh"
            | "ash"
            | "nu"
            | "pwsh"
            | "powershell"
            | "cmd"
            | "elvish"
            | "xonsh"
    )
}

/// Resolve processes off the UI thread. A terminal is a grant for its exact
/// shell process, the same principal that the server verifies for edda ctl.
/// No permission is inferred from a title, an ancestor or a child process.
fn discover(
    target: PaneId,
    current: Option<ProcessFingerprint>,
    peers: Vec<(ProcessFingerprint, String)>,
    terminals: HashMap<u32, Terminal>,
    s: &UiStrings,
) -> Vec<Client> {
    let mut seen = HashSet::new();
    let mut clients = Vec::new();
    let tree = peers
        .first()
        .map_or_else(ProcessTreeSnapshot::empty, |(fp, _)| {
            ProcessTreeSnapshot::capture_containing(fp.pid)
        });
    for (fp, name) in peers {
        if !seen.insert(fp) || ProcessSupervisor::read_fingerprint(fp.pid) != Some(fp) {
            continue;
        }
        let source = tree
            .ancestor_pids(fp.pid, 64)
            .into_iter()
            .find_map(|pid| terminals.get(&pid));
        let name = if name.is_empty() {
            tree.process_name(fp.pid)
                .unwrap_or(s.access_agent)
                .to_owned()
        } else {
            name
        };
        if let Some(terminal) = terminals.get(&fp.pid)
            && local_shell(&name)
        {
            // Calling "ctl id" on the target should not make its own shell
            // the first suggestion for sharing the pane with someone else.
            if terminal.pane != target || current == Some(fp) {
                clients.push(terminal.client(fp, &name, s));
            }
            continue;
        }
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
        let details = source
            .map(|t| {
                format!(
                    "{} #{} · {} {} · {}",
                    s.access_origin, t.pane.0, s.window_label, t.window, t.location
                )
            })
            .unwrap_or_default();
        clients.push(Client::new(Some(fp), name, details, source.map(|t| t.pane)));
    }
    for (pid, terminal) in terminals {
        if terminal.pane == target {
            continue;
        }
        let Some(fp) = ProcessSupervisor::read_fingerprint(pid) else {
            continue;
        };
        if seen.contains(&fp) {
            continue;
        }
        let Some(name) = crate::platform::process_name(pid).filter(|name| local_shell(name)) else {
            continue;
        };
        clients.push(terminal.client(fp, &name, s));
    }
    clients.sort_by_cached_key(|client| {
        (
            client.fp != current,
            client.terminal,
            client.name.to_lowercase(),
            client.source.to_lowercase(),
            client.fp.map(|fp| fp.pid),
        )
    });
    clients.push(Client::new(
        None,
        s.access_all.to_owned(),
        s.access_all_hint.to_owned(),
        None,
    ));
    clients
}

impl EddaApp {
    pub(super) fn load_access_clients(&mut self, cx: &mut Context<Self>) {
        let Some(editor) = self.editor_mut() else {
            return;
        };
        let id = editor.id;
        let current = editor.current.and_then(|access| access.agent);
        let restore = if editor.clients.is_empty() && editor.loading.is_none() {
            current.map(Some)
        } else {
            editor.chosen().map(|c| c.fp)
        };
        let mut peers = Vec::new();
        let mut terminals = HashMap::new();
        let mut target = String::new();
        for view in
            std::iter::once(&*self).chain(self.other_windows(cx).into_iter().map(|(_, view)| view))
        {
            if view.control_socket_path() != self.control_socket_path() {
                continue;
            }
            peers.extend(view.control_peers.iter().cloned());
            for (pane, location) in crate::ui::titlebar::pane_locations(view) {
                if pane == id {
                    target = location.clone();
                }
                if let Some(pid) = view.panes.get(&pane).and_then(|p| p.shell_pid()) {
                    terminals.insert(
                        pid,
                        Terminal {
                            pane,
                            window: view.window_id,
                            location,
                        },
                    );
                }
            }
        }
        if let Some(fp) = current {
            peers.push((fp, self.pane_owner_name(id).unwrap_or_default().to_owned()));
        }
        let s = strings(self.language());
        let Some(editor) = self.editor_mut() else {
            return;
        };
        editor.target = target;
        editor.clients.clear();
        editor.filtered.clear();
        editor.selected = None;
        editor.chosen = None;
        editor.loading = Some(cx.spawn(async move |this, cx| {
            let clients = cx
                .background_executor()
                .spawn(async move { discover(id, current, peers, terminals, s) })
                .await;
            let _ = this.update(cx, |app, cx| {
                if let Some(editor) = app.editor_mut() {
                    editor.clients = clients;
                    editor.refilter();
                    if let Some(index) = editor
                        .filtered
                        .iter()
                        .copied()
                        .find(|&i| Some(editor.clients[i].fp) == restore)
                    {
                        editor.choose(index);
                    }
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
    fn filtering_or_moving_off_a_choice_requires_a_new_selection() {
        let mut editor = chooser(None);
        assert!(editor.chosen().is_none());
        editor.choose(0);
        let first = editor.chosen().unwrap().fp;
        editor.navigate(-1);
        assert_eq!(editor.chosen().unwrap().fp, first);
        editor.navigate(1);
        assert!(editor.chosen().is_none());
        editor.choose(1);
        editor.input = TextInput::new("todos", false);
        editor.refilter();
        assert_eq!(editor.filtered, [2]);
        assert!(editor.chosen().is_none());
        editor.choose(1); // An old click on an entry no longer in the list.
        assert!(editor.chosen().is_none());
    }

    #[test]
    fn shell_labels_are_distinct_from_apps_in_the_same_directory() {
        let terminal = Terminal {
            pane: PaneId(19),
            window: 4,
            location: "cynamon".into(),
        };
        let s = strings(crate::i18n::Language::Es);
        let fp = ProcessFingerprint::new(1416, 123);
        let client = terminal.client(fp, "zsh", s);
        assert_eq!(client.name, "Terminal · cynamon");
        assert_eq!(client.fp, Some(fp));
        assert!(client.matches("terminal cynamon #19 ventana 4"));
        assert!(client.matches("edda ctl zsh 1416"));
        assert!(!client.matches("#1"));
        assert!(local_shell("-zsh") && local_shell("pwsh.EXE"));
        assert!(!local_shell("ssh") && !local_shell("cynamon"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_new_shell_appears_once_and_disappears_when_its_session_ends() {
        use std::process::{Command, Stdio};
        let mut child = Command::new("/bin/bash")
            .args(["--noprofile", "--norc", "-c", "read -r line"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        let fp = ProcessSupervisor::read_fingerprint(pid).unwrap();
        let s = strings(crate::i18n::Language::En);
        let list = |target, peers| {
            let terminal = Terminal {
                pane: PaneId(7),
                window: 2,
                location: "backend".into(),
            };
            discover(
                PaneId(target),
                None,
                peers,
                HashMap::from([(pid, terminal)]),
                s,
            )
        };
        let fresh = list(1, vec![]);
        assert_eq!(fresh.len(), 2);
        assert!(fresh[0].terminal && fresh[0].matches("backend #7 window 2"));
        assert_eq!(fresh[0].fp, Some(fp));
        assert!(fresh[1].fp.is_none());
        let peer = (fp, "bash".to_owned());
        let registered = list(1, vec![peer.clone(), peer.clone()]);
        assert_eq!(registered.len(), 2);
        assert_eq!(registered[0].fp, Some(fp));
        assert_eq!(list(7, vec![peer.clone()]).len(), 1);
        drop(child.stdin.take());
        child.wait().unwrap();
        assert_eq!(list(1, vec![peer]).len(), 1);
    }

    #[test]
    fn changing_recipients_leaves_the_grant_untouched() {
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
        assert_eq!(editor.chosen().unwrap().fp, editor.draft.agent);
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
