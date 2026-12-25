use super::*;

#[derive(Default, Clone, Copy)]
pub struct MissionCounts {
    pub total: usize,
    pub working: usize,
    pub needs_input: usize,
    pub failed: usize,
    pub done: usize,
    pub shared: usize,
    pub proposals: usize,
}

pub struct MissionCard {
    pub participant: Option<String>,
    pub tab_idx: usize,
    pub pane_id: PaneId,
    pub title: String,
    pub cwd: Option<String>,
    pub group_name: Option<String>,
    pub group_color: Option<gpui::Hsla>,
    pub is_tmux: bool,
    pub is_active: bool,
    pub grant_scope: tieline::CapabilityScope,
    pub owner_name: Option<String>,
    pub proposal: Option<PaneProposal>,
    pub has_diff_baseline: bool,
    pub status: PaneLiveStatus,
    pub progress: Option<ProgressStatus>,
    pub preview: Vec<TermLine>,
    pub cursor: Option<(usize, usize)>,
    pub generation: u64,
    pub history_end: Option<i64>,
    pub process_badge: Option<(String, bool)>,
    pub memory_bytes: u64,
    pub is_protected: bool,
    pub protection_origin: edda::protection::ProtectionOrigin,
    pub coverage: edda::execution::ExecutionCoverage,
    pub coverage_tooltip: Option<String>,
}

fn shorten_path_tail(display: &str) -> String {
    let parts: Vec<&str> = display
        .split(['/', '\\'])
        .filter(|p| !p.is_empty())
        .collect();
    if parts.len() <= 3 {
        display.to_owned()
    } else {
        let prefix = if display.starts_with("~/") || display.starts_with("~\\") {
            "~/…/"
        } else {
            "…/"
        };
        format!(
            "{prefix}{}/{}",
            parts[parts.len() - 2],
            parts[parts.len() - 1]
        )
    }
}

pub(in crate::ui::mission_control) fn shorten_cwd_with_home(
    path: &std::path::Path,
    home: Option<&str>,
) -> String {
    let raw = path.to_string_lossy();
    let display = if let Some(h) = home
        && !h.is_empty()
        && let Some(rest) = raw.strip_prefix(h)
    {
        if rest.is_empty() {
            "~".to_owned()
        } else if rest.starts_with('/') || rest.starts_with('\\') {
            format!("~{rest}")
        } else {
            raw.into_owned()
        }
    } else {
        raw.into_owned()
    };

    shorten_path_tail(&display)
}

/// Shortens an absolute directory path for compact display inside a Mission Control card.
#[cfg(test)]
pub fn shorten_cwd(path: &std::path::Path) -> String {
    let home = crate::platform::home_dir().and_then(|p| p.to_str().map(str::to_owned));
    shorten_cwd_with_home(path, home.as_deref())
}

pub(in crate::ui::mission_control) fn shorten_display_cwd_with_home(
    raw: &str,
    home: Option<&str>,
) -> String {
    if let Some((host, path)) = raw.split_once(':')
        && !host.is_empty()
        && !host.contains(['/', '\\'])
        && !(host.len() == 1 && host.as_bytes()[0].is_ascii_alphabetic())
    {
        return format!("{host}:{}", shorten_path_tail(path));
    }
    shorten_cwd_with_home(std::path::Path::new(raw), home)
}

/// Shortens a local path or remote `host:path` string (from `PtySession::display_cwd`)
/// while preserving any remote host prefix.
#[cfg(test)]
pub fn shorten_display_cwd(raw: &str) -> String {
    let home = crate::platform::home_dir().and_then(|p| p.to_str().map(str::to_owned));
    shorten_display_cwd_with_home(raw, home.as_deref())
}

pub(in crate::ui::mission_control) fn resolve_card_progress(
    session: Option<&PtySession>,
    snap: Option<&TermSnapshot>,
) -> Option<ProgressStatus> {
    if snap.is_some_and(|s| s.exited) {
        return None;
    }
    session
        .and_then(PtySession::progress)
        .or_else(|| snap.and_then(|s| s.progress))
}

fn card_matches_status(card: &MissionCard, filter: StatusFilter) -> bool {
    match filter {
        StatusFilter::All => true,
        StatusFilter::Working => matches!(card.status, PaneLiveStatus::Working { .. }),
        StatusFilter::NeedsInput => matches!(card.status, PaneLiveStatus::NeedsInput { .. }),
        StatusFilter::Failed => matches!(card.status, PaneLiveStatus::Failed { .. }),
        StatusFilter::Done => matches!(card.status, PaneLiveStatus::Done),
        StatusFilter::Shared => card.grant_scope != tieline::CapabilityScope::None,
        StatusFilter::Proposals => card.proposal.is_some(),
        StatusFilter::Detached => false,
    }
}

pub(in crate::ui::mission_control) fn format_detached_age(secs: u64, en: bool) -> String {
    if secs < 60 {
        if en {
            format!("{secs}s ago")
        } else {
            format!("hace {secs}s")
        }
    } else if secs < 3600 {
        let m = secs / 60;
        if en {
            format!("{m}m ago")
        } else {
            format!("hace {m}m")
        }
    } else if secs < 86_400 {
        let h = secs / 3600;
        if en {
            format!("{h}h ago")
        } else {
            format!("hace {h}h")
        }
    } else {
        let d = secs / 86_400;
        if en {
            format!("{d}d ago")
        } else {
            format!("hace {d}d")
        }
    }
}

/// Sorts detached daemon sessions deterministically: most recently detached first,
/// breaking ties by `daemon_pane_id`.
#[cfg(any(unix, test))]
pub fn sort_detached_sessions(sessions: &mut [crate::app::DetachedSessionInfo]) {
    sessions.sort_by_key(|d| (d.detached_secs.unwrap_or(u64::MAX), d.daemon_pane_id));
}

/// Filters detached daemon sessions against the Mission Control search query (shared by render and input).
pub fn filter_detached_sessions<'a>(
    sessions: &'a [crate::app::DetachedSessionInfo],
    query: &str,
) -> Vec<&'a crate::app::DetachedSessionInfo> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return sessions.iter().collect();
    }
    sessions
        .iter()
        .filter(|det| {
            if let Some(id) = q.strip_prefix('#') {
                return id.parse::<u64>() == Ok(det.daemon_pane_id);
            }
            det.process_name
                .as_deref()
                .is_some_and(|p| p.to_ascii_lowercase().contains(&q))
                || det
                    .cwd
                    .as_deref()
                    .is_some_and(|c| c.to_ascii_lowercase().contains(&q))
        })
        .collect()
}

fn preview_max_lines(app: &EddaApp, state: &MissionControlState) -> usize {
    let active_pins = state
        .pinned_panes
        .iter()
        .filter(|pid| app.panes.contains_key(pid))
        .count();
    if state.focus_mode && (1..=3).contains(&active_pins) {
        PREVIEW_LINES_FOCUS
    } else {
        state.density.preview_lines()
    }
}

/// Collects all panes matching the Mission Control query, group filter, and status filter,
/// returning both the filtered/sorted cards and the pre-status-filter summary counts.
pub fn collect_mission_cards_with_counts(
    app: &EddaApp,
    state: &MissionControlState,
    t: Theme,
) -> (Vec<MissionCard>, MissionCounts) {
    let s = crate::i18n::strings(app.language());
    let q = state.filter.text.trim().to_ascii_lowercase();
    let match_id = q.strip_prefix('#').and_then(|id| id.parse::<u64>().ok());
    let active_pins = state
        .pinned_panes
        .iter()
        .filter(|pid| app.panes.contains_key(pid))
        .count();
    let effective_focus = state.focus_mode && active_pins > 0;
    let max_lines = preview_max_lines(app, state);
    let home = state.cached_home_dir();
    let mut base_cards = Vec::new();
    let mut counts = MissionCounts::default();

    for (tab_idx, tab) in app.tabs.iter().enumerate() {
        if let Some(gf) = state.group_filter
            && tab.group_id != Some(gf)
        {
            continue;
        }

        let group = tab
            .group_id
            .and_then(|gid| app.tab_groups.iter().find(|g| g.id == gid));
        let group_name = group.map(|g| {
            if g.name.is_empty() {
                s.mc_group_default.to_owned()
            } else {
                g.name.clone()
            }
        });
        let group_color = group.map(|g| app.group_color(g, t));

        let mut leaf_ids = Vec::new();
        tab.root.for_each_leaf(&mut |id| leaf_ids.push(id));

        let leaf_count = leaf_ids.len();
        for (split_idx, pane_id) in leaf_ids.into_iter().enumerate() {
            let snap = app.snapshots.get(&pane_id).map(|s| s.as_ref());
            let session = app.panes.get(&pane_id);
            let base_title = tab
                .custom_title
                .clone()
                .or_else(|| snap.map(|s| s.title.clone()).filter(|s| !s.is_empty()))
                .unwrap_or_else(|| "shell".to_owned());
            let base_title = if let Some(id) = app.profile_of(pane_id) {
                format!("{} · {base_title}", app.profile_label(id))
            } else {
                base_title
            };
            let title = if leaf_count > 1 {
                format!("{base_title} · {} {}", s.mc_pane_sg, split_idx + 1)
            } else {
                base_title
            };

            let status = session.map_or(PaneLiveStatus::Idle, |s| {
                let edit = state
                    .last_edit
                    .filter(|(id, _)| *id == pane_id)
                    .map(|(_, at)| at);
                s.live_status_after_edit(snap, edit)
            });
            let progress = resolve_card_progress(session, snap);
            let is_tmux = session.is_some_and(|s| s.is_virtual());
            let cwd = session
                .and_then(PtySession::display_cwd)
                .map(|raw| shorten_display_cwd_with_home(&raw, home));
            let grant_scope = app.pane_grant_scope(pane_id);
            let owner_name = app.pane_owner_name(pane_id).map(str::to_owned);
            let proposal = app.pending_proposals.get(&pane_id).cloned();
            let has_diff_baseline = app.pane_diff_baselines.contains_key(&pane_id);
            let (preview, cursor) = (Vec::new(), None);

            let (process_badge, memory_bytes) = state
                .pane_telemetry
                .get(&pane_id)
                .cloned()
                .unwrap_or((None, 0));

            if let Some(id) = match_id {
                if id != pane_id.0 {
                    continue;
                }
            } else if !q.is_empty() {
                let title_match = title.to_ascii_lowercase().contains(&q);
                let proc_match = process_badge
                    .as_ref()
                    .is_some_and(|(p, _)| p.to_ascii_lowercase().contains(&q));
                let group_match = group_name
                    .as_deref()
                    .is_some_and(|g| g.to_ascii_lowercase().contains(&q));
                let cwd_match = cwd
                    .as_deref()
                    .is_some_and(|c| c.to_ascii_lowercase().contains(&q));
                let preview_match = if let Some(crate::pty::DirtyTail::Dirty(lines)) =
                    session.map(|s| s.dirty_screen_tail(max_lines))
                {
                    lines
                        .iter()
                        .any(|line| line.to_ascii_lowercase().contains(&q))
                } else {
                    snap.is_some_and(|s| {
                        let last_non_empty = s
                            .lines
                            .iter()
                            .rposition(|l| l.spans.iter().any(|sp| !sp.text.trim().is_empty()));
                        let cursor_row = s
                            .cursor_visible
                            .then_some(s.cursor_row)
                            .filter(|&r| r < s.lines.len());
                        let end_idx = match (last_non_empty, cursor_row) {
                            (Some(a), Some(b)) => a.max(b),
                            (Some(a), None) => a,
                            (None, Some(b)) => b,
                            (None, None) => return false,
                        };
                        let end = end_idx + 1;
                        let start = preview_start(end, max_lines, cursor);
                        let end = end.min(start.saturating_add(max_lines));
                        s.lines[start..end]
                            .iter()
                            .any(|l| l.plain_text().to_ascii_lowercase().contains(&q))
                    })
                };
                if !title_match && !proc_match && !group_match && !cwd_match && !preview_match {
                    continue;
                }
            }

            counts.total += 1;
            match status {
                PaneLiveStatus::Working { .. } => counts.working += 1,
                PaneLiveStatus::NeedsInput { .. } => counts.needs_input += 1,
                PaneLiveStatus::Failed { .. } => counts.failed += 1,
                PaneLiveStatus::Done => counts.done += 1,
                PaneLiveStatus::Idle => {}
            }
            if grant_scope != tieline::CapabilityScope::None {
                counts.shared += 1;
            }
            if proposal.is_some() {
                counts.proposals += 1;
            }

            let prot = app.pane_protection(pane_id);
            let cov = crate::ui::titlebar::pane_coverage_summary(app, Some(pane_id));
            let coverage_tooltip = (prot.protected
                || app.config.security.sandbox.mode != crate::config::SandboxModeConfig::Off)
                .then(|| {
                    crate::ui::titlebar::execution_coverage_tooltip(
                        prot,
                        group_name.as_deref(),
                        &cov,
                        app.language(),
                    )
                });
            let participant = app.participant_for(pane_id);
            base_cards.push(MissionCard {
                participant,
                tab_idx,
                pane_id,
                title,
                cwd,
                group_name: group_name.clone(),
                group_color,
                is_tmux,
                is_active: tab_idx == app.active_tab && pane_id == tab.focused_pane,
                grant_scope,
                owner_name,
                proposal,
                has_diff_baseline,
                status,
                progress,
                preview,
                cursor,
                generation: 0,
                history_end: None,
                process_badge,
                memory_bytes,
                is_protected: prot.protected,
                protection_origin: prot.origin,
                coverage: cov.headline,
                coverage_tooltip,
            });
        }
    }

    let mut cards: Vec<MissionCard> = base_cards
        .into_iter()
        .filter(|c| !effective_focus || state.is_pinned(c.pane_id))
        .filter(|c| card_matches_status(c, state.status_filter))
        .collect();

    if state.sort_mode == SortMode::Urgency {
        cards.sort_by_key(|c| {
            if c.proposal.is_some() {
                0
            } else {
                urgency_rank(&c.status)
            }
        });
    }

    (cards, counts)
}

/// Lazily populates preview lines & relative cursor only for the currently visible Mission Control cards.
pub(in crate::ui::mission_control) fn populate_card_previews(
    cards: &mut [MissionCard],
    app: &EddaApp,
    state: &MissionControlState,
) {
    let max_lines = preview_max_lines(app, state);
    for card in cards {
        if let Some(history) = state.history.get(&card.pane_id) {
            card.preview = history.lines.clone();
            card.cursor = None;
            card.generation = 0;
            card.history_end = Some(history.end);
            continue;
        }
        let snap = app.snapshots.get(&card.pane_id).map(|s| s.as_ref());
        let (preview, cursor) = extract_preview_lines_with_cursor(
            snap.map(|s| s.lines.as_slice()).unwrap_or(&[]),
            snap.filter(|s| s.cursor_visible)
                .map(|s| (s.cursor_row, s.cursor_col)),
            max_lines,
        );
        card.preview = preview;
        card.cursor = cursor;
        card.generation = snap.map_or(0, |s| s.generation);
        card.history_end = None;
    }
}

pub(super) fn preview_end(lines: &[TermLine], cursor: Option<(usize, usize)>) -> usize {
    let last_non_empty = lines
        .iter()
        .rposition(|l| l.spans.iter().any(|s| !s.text.trim().is_empty()));
    let cursor_row = cursor.map(|(r, _)| r).filter(|&r| r < lines.len());
    (match (last_non_empty, cursor_row) {
        (Some(a), Some(b)) => a.max(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => return 0,
    }) + 1
}

pub(in crate::ui::mission_control) fn preview_start(
    end: usize,
    rows: usize,
    cursor: Option<(usize, usize)>,
) -> usize {
    let tail = end.saturating_sub(rows);
    cursor.map_or(tail, |(row, _)| tail.min(row))
}

pub(in crate::ui::mission_control) fn extract_preview_lines_with_cursor(
    lines: &[TermLine],
    cursor: Option<(usize, usize)>,
    max_lines: usize,
) -> (Vec<TermLine>, Option<(usize, usize)>) {
    let end = preview_end(lines, cursor);
    let start = preview_start(end, max_lines, cursor);
    let end = end.min(start.saturating_add(max_lines));
    let rel_cursor = cursor.and_then(|(r, c)| {
        if r >= start && r < end {
            Some((r - start, c))
        } else {
            None
        }
    });
    (lines[start..end].to_vec(), rel_cursor)
}

pub(in crate::ui::mission_control) fn adjust_lightness(mut color: Hsla, delta: f32) -> Hsla {
    color.l = (color.l + delta).clamp(0.0, 1.0);
    color
}
