use super::*;

impl PaletteState {
    pub(crate) fn add_panes(&mut self, app: &EddaApp, cx: &Context<EddaApp>) {
        let panes = std::iter::once(app)
            .chain(app.other_windows(cx).into_iter().map(|(_, view)| view))
            .flat_map(|view| {
                let window = view.window_label();
                crate::ui::titlebar::pane_locations(view)
                    .into_iter()
                    .map(move |(id, name)| (id, format!("{window} · {name}")))
            })
            .collect();
        self.add_pane_entries(
            app.language(),
            app.active_pane_id(),
            app.window_id,
            app.config.control.enabled,
            panes,
        );
    }

    fn add_pane_entries(
        &mut self,
        lang: Language,
        active: Option<PaneId>,
        window_id: u64,
        control: bool,
        panes: Vec<(PaneId, String)>,
    ) {
        let s = strings(lang);
        if let Some(id) = active {
            let mut copy = PaletteEntry::new(
                s.copy_pane_id,
                format!("{} {window_id} · #{}", s.window_label, id.0),
                PaletteAction::CopyPaneId(id),
            );
            copy.search_key.push_str("\0id panel\0panel id\0pane id");
            self.entries.push(copy);
            if control {
                self.entries.push(PaletteEntry::new(
                    s.copy_pane_ref,
                    crate::control::service_id(std::process::id()),
                    PaletteAction::CopyPaneReference(id),
                ));
                let mut access = PaletteEntry::new(
                    s.pal_pane_access,
                    format!("{} #{}", s.pane_label, id.0),
                    PaletteAction::OpenPaneAccess(id),
                );
                access
                    .search_key
                    .push_str("\0permisos\0permissions\0cliente\0client");
                // The coordination command also mentions permissions. Put
                // the direct pane action first when both match.
                let at = self
                    .entries
                    .iter()
                    .position(|e| matches!(e.action, PaletteAction::OpenCoordination))
                    .unwrap_or(self.entries.len());
                self.entries.insert(at, access);
            }
        }
        for (id, location) in panes {
            self.entries.push(PaletteEntry::new(
                format!("{} · {location}", s.pal_go_to_pane),
                format!("#{}", id.0),
                PaletteAction::GoToPane(id),
            ));
        }
        self.refilter();
    }

    /// "id" otherwise finds unrelated words like "dividir" and "seguridad".
    /// A leading # jumps directly to a pane, even if a different tab is active.
    pub(super) fn filter_pane_ids(&mut self, query: &str) -> bool {
        let all = matches!(
            query,
            "id" | "ids" | "id panel" | "panel id" | "id del panel" | "pane id"
        );
        let number = query
            .strip_prefix('#')
            .filter(|q| q.bytes().all(|b| b.is_ascii_digit()));
        if !all && number.is_none() {
            return false;
        }
        let mut panes = Vec::new();
        let mut overview = None;
        let mut reference = None;
        for (i, entry) in self.entries.iter().enumerate() {
            match entry.action {
                PaletteAction::CopyPaneId(_) if all => self.filtered.push(i),
                PaletteAction::CopyPaneReference(_) if all => reference = Some(i),
                PaletteAction::ToggleMissionControl if all => overview = Some(i),
                PaletteAction::GoToPane(id)
                    if number.is_none_or(|n| id.0.to_string().starts_with(n)) =>
                {
                    if entry.hint.as_ref() == query {
                        self.filtered.push(i);
                    } else {
                        panes.push(i);
                    }
                }
                _ => {}
            }
        }
        if self.filtered.is_empty() && panes.is_empty() {
            return false;
        }
        self.filtered.extend(overview);
        self.filtered.extend(reference);
        self.filtered.extend(panes);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn short_queries_show_ids_and_disambiguate_split_panes() {
        for lang in [Language::En, Language::Es] {
            let mut palette = PaletteState::new_for_lang(&KeybindingsConfig::default(), lang);
            palette.add_pane_entries(
                lang,
                Some(PaneId(31)),
                2,
                true,
                vec![
                    (PaneId(31), "edda · left".into()),
                    (PaneId(3), "edda · right".into()),
                ],
            );
            for (query, count) in [
                ("id", 5),
                ("pane id", 5),
                ("id del panel", 5),
                ("EDDA · ri", 1),
                ("#3", 2),
                ("permisos", if lang == Language::Es { 2 } else { 1 }),
                ("permissions", if lang == Language::En { 2 } else { 1 }),
                ("client", 1),
            ] {
                palette.input = TextInput::new(query, false);
                palette.refilter();
                assert_eq!(palette.filtered.len(), count, "{query}");
                match query {
                    "id" | "pane id" | "id del panel" => {
                        assert!(matches!(
                            palette.selected_action(),
                            Some(PaletteAction::CopyPaneId(PaneId(31)))
                        ));
                        assert!(
                            palette.entries[palette.filtered[0]]
                                .hint
                                .ends_with("2 · #31")
                        );
                        assert!(matches!(
                            palette.entries[palette.filtered[2]].action,
                            PaletteAction::CopyPaneReference(PaneId(31))
                        ));
                        assert!(matches!(
                            palette.entries[palette.filtered[1]].action,
                            PaletteAction::ToggleMissionControl
                        ));
                    }
                    "EDDA · ri" | "#3" => assert!(matches!(
                        palette.selected_action(),
                        Some(PaletteAction::GoToPane(PaneId(3)))
                    )),
                    _ => assert!(matches!(
                        palette.selected_action(),
                        Some(PaletteAction::OpenPaneAccess(PaneId(31)))
                    )),
                }
            }
        }
    }

    #[test]
    fn control_disabled_leaves_ids_available() {
        let mut palette = PaletteState::new(&KeybindingsConfig::default());
        palette.add_pane_entries(
            Language::Es,
            Some(PaneId(3)),
            1,
            false,
            vec![(PaneId(3), "edda".into())],
        );
        assert!(
            !palette
                .entries
                .iter()
                .any(|entry| matches!(entry.action, PaletteAction::OpenPaneAccess(_)))
        );
        assert!(
            palette
                .entries
                .iter()
                .any(|entry| matches!(entry.action, PaletteAction::CopyPaneId(PaneId(3))))
        );
    }
}
