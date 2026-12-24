//! Derive structural events from consecutive bridge snapshots. Never send titles,
//! terminal contents or environment values as part of a layout notification.
use edda::plugin_host::{
    ContextWindowSnapshotV1 as Snapshot, PluginEventKind as Kind, PluginEventPayload as Event,
};
use std::collections::{HashMap, HashSet};

pub(super) fn changes(old: &Snapshot, new: &Snapshot, wants: impl Fn(Kind) -> bool) -> Vec<Event> {
    let mut events = Vec::new();
    let window = || new.external_id.clone();
    if [
        Kind::GroupCreated,
        Kind::GroupRemoved,
        Kind::GroupChanged,
        Kind::ProfileChanged,
    ]
    .into_iter()
    .any(&wants)
    {
        let mut previous: HashMap<_, _> = old.groups.iter().map(|g| (g.group_id, g)).collect();
        for group in &new.groups {
            let prior = previous.remove(&group.group_id);
            let id = || group.external_id.clone();
            if prior.is_none() && wants(Kind::GroupCreated) {
                events.push(Event::GroupCreated {
                    schema_version: 1,
                    window_id: window(),
                    group_id: id(),
                });
            } else if prior.is_some_and(|g| g != group) && wants(Kind::GroupChanged) {
                events.push(Event::GroupChanged {
                    schema_version: 1,
                    window_id: window(),
                    group_id: id(),
                });
            }
            if prior.and_then(|g| g.profile_id.as_ref()) != group.profile_id.as_ref()
                && wants(Kind::ProfileChanged)
            {
                events.push(Event::ProfileChanged {
                    schema_version: 1,
                    window_id: window(),
                    group_id: id(),
                    profile_id: group.profile_id.clone(),
                });
            }
        }
        if wants(Kind::GroupRemoved) {
            for group in old
                .groups
                .iter()
                .filter(|g| previous.contains_key(&g.group_id))
            {
                events.push(Event::GroupRemoved {
                    schema_version: 1,
                    window_id: window(),
                    group_id: group.external_id.clone(),
                });
            }
        }
    }
    if [Kind::TabCreated, Kind::TabMoved, Kind::TabClosed]
        .into_iter()
        .any(&wants)
    {
        let previous: HashMap<_, _> = old.tabs.iter().map(|t| (t.tab_id, t)).collect();
        let current: HashSet<_> = new.tabs.iter().map(|t| t.tab_id).collect();
        // Insertions and removals alone do not move the surviving tabs.
        let mut retained = old.tabs.iter().filter(|t| current.contains(&t.tab_id));
        for (index, tab) in new.tabs.iter().enumerate() {
            if let Some(prior) = previous.get(&tab.tab_id) {
                let reordered = retained.next().is_some_and(|t| t.tab_id != tab.tab_id);
                if (reordered || prior.group_id != tab.group_id) && wants(Kind::TabMoved) {
                    events.push(Event::TabMoved {
                        schema_version: 1,
                        window_id: window(),
                        tab_id: tab.external_id.clone(),
                        old_group_id: prior.group_id.clone(),
                        group_id: tab.group_id.clone(),
                        index,
                    });
                }
            } else if wants(Kind::TabCreated) {
                events.push(Event::TabCreated {
                    schema_version: 1,
                    window_id: window(),
                    tab_id: tab.external_id.clone(),
                    group_id: tab.group_id.clone(),
                });
            }
        }
        if wants(Kind::TabClosed) {
            for tab in old.tabs.iter().filter(|t| !current.contains(&t.tab_id)) {
                events.push(Event::TabClosed {
                    schema_version: 1,
                    window_id: window(),
                    tab_id: tab.external_id.clone(),
                    was_protected: tab.protection.protected,
                });
            }
        }
    }
    if wants(Kind::PaneCreated) || wants(Kind::PaneClosed) {
        let mut previous: HashSet<_> = old
            .tabs
            .iter()
            .flat_map(|t| &t.panes)
            .map(|p| p.pane_id)
            .collect();
        for tab in &new.tabs {
            for pane in &tab.panes {
                if !previous.remove(&pane.pane_id) && wants(Kind::PaneCreated) {
                    events.push(Event::PaneCreated {
                        schema_version: 1,
                        window_id: window(),
                        tab_id: tab.external_id.clone(),
                        pane_id: pane.external_id.clone(),
                    });
                }
            }
        }
        if wants(Kind::PaneClosed) {
            for tab in &old.tabs {
                for pane in tab.panes.iter().filter(|p| previous.contains(&p.pane_id)) {
                    events.push(Event::PaneClosed {
                        schema_version: 1,
                        window_id: window(),
                        tab_id: tab.external_id.clone(),
                        pane_id: pane.external_id.clone(),
                    });
                }
            }
        }
    }
    if wants(Kind::PaneFocused)
        && let Some((tab, pane)) = active(new)
        && active(old) != Some((tab, pane))
    {
        events.push(Event::PaneFocused {
            schema_version: 1,
            window_id: window(),
            tab_id: tab.into(),
            pane_id: pane.into(),
        });
    }
    events
}

fn active(s: &Snapshot) -> Option<(&str, &str)> {
    let tab = s.tabs.iter().find(|t| t.is_active)?;
    Some((&tab.external_id, tab.active_pane_id.as_deref()?))
}

pub(super) fn window_id(id: u64) -> String {
    edda::protection::format_external_id(edda::protection::ExternalEntityId::window(id))
}

impl super::EddaApp {
    pub(super) fn emit_session_event(&self, daemon_pane_id: u64, attached: bool) {
        if attached {
            self.emit_plugin_event_if_subscribed(Kind::SessionReattached, || {
                Event::SessionReattached {
                    schema_version: 1,
                    window_id: window_id(self.window_id),
                    daemon_pane_id,
                }
            });
        } else {
            self.emit_plugin_event_if_subscribed(Kind::SessionDetached, || {
                Event::SessionDetached {
                    schema_version: 1,
                    window_id: window_id(self.window_id),
                    daemon_pane_id,
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use edda::plugin_host::{ContextGroupSnapshotV1, ContextPaneSnapshotV1, ContextTabSnapshotV1};
    use edda::protection::{GroupProtectionSummary, resolve_protection};

    fn tab(id: u64) -> ContextTabSnapshotV1 {
        let protection = resolve_protection(Default::default(), Default::default(), false);
        let pane_id = format!("pane-{id}");
        ContextTabSnapshotV1 {
            external_id: format!("tab-{id}"),
            window_id: 1,
            tab_id: id,
            group_id: None,
            title: "private".into(),
            is_active: true,
            protection,
            active_pane_id: Some(pane_id.clone()),
            panes: vec![ContextPaneSnapshotV1 {
                external_id: pane_id,
                window_id: 1,
                tab_id: id,
                pane_id: id,
                title: "private".into(),
                cwd: Some("private".into()),
                is_active: true,
                is_remote: false,
                shell_capability: Default::default(),
                has_running_process: false,
                protection,
            }],
        }
    }

    #[test]
    fn layout_events_track_stable_ids_and_skip_unsubscribed_changes() {
        let empty = super::super::PluginBridgeWindow::new(1, async_channel::bounded(1).0).snapshot;
        let mut first = empty.clone();
        first.tabs.push(tab(1));
        first.groups.push(ContextGroupSnapshotV1 {
            external_id: "group".into(),
            window_id: 1,
            group_id: 1,
            name: "private".into(),
            profile_id: None,
            default_protected: false,
            protection_summary: GroupProtectionSummary::None,
        });
        let kinds = |a: &Snapshot, b: &Snapshot| {
            changes(a, b, |_| true)
                .into_iter()
                .map(|event| {
                    let json = serde_json::to_string(&event).unwrap();
                    assert!(!json.contains("private"));
                    assert_eq!(
                        serde_json::from_str::<Event>(&json).unwrap().kind(),
                        event.kind()
                    );
                    event.kind()
                })
                .collect::<Vec<_>>()
        };
        assert!(changes(&empty, &first, |_| false).is_empty());
        assert_eq!(
            kinds(&empty, &first),
            [
                Kind::GroupCreated,
                Kind::TabCreated,
                Kind::PaneCreated,
                Kind::PaneFocused
            ]
        );
        assert!(kinds(&first, &first).is_empty());
        let mut second = first.clone();
        second.tabs[0].is_active = false;
        second.tabs.insert(0, tab(2));
        assert_eq!(
            kinds(&first, &second),
            [Kind::TabCreated, Kind::PaneCreated, Kind::PaneFocused]
        );
        let mut moved = second.clone();
        moved.tabs[0].group_id = Some("group".into());
        moved.groups[0].profile_id = Some("dev".into());
        assert_eq!(
            kinds(&second, &moved),
            [Kind::GroupChanged, Kind::ProfileChanged, Kind::TabMoved]
        );
        assert_eq!(
            kinds(&first, &empty),
            [Kind::GroupRemoved, Kind::TabClosed, Kind::PaneClosed]
        );
        moved.tabs.swap(0, 1);
        assert_eq!(changes(&second, &moved, |k| k == Kind::TabMoved).len(), 2);
    }
}
