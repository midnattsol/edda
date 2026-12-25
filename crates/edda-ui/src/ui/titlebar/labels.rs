//! Directory labels for the tab strip. Only add path components when names collide.

use std::collections::HashMap;

use gpui::{AnyView, App, SharedString, WeakEntity, Window};
use smallvec::SmallVec;

use crate::app::EddaApp;
use crate::i18n::Language;
use crate::pane::{PaneId, PaneNode, SplitAxis};
use crate::pty::CwdLocation;
use crate::theme::Theme;
use crate::ui::ds;

#[derive(Clone, PartialEq)]
pub(super) struct TabLabel {
    pub title: SharedString,
    pub instance: Option<usize>,
}

pub(super) struct LabelSource<'a> {
    pub id: u64,
    pub profile: Option<String>,
    pub custom: Option<&'a str>,
    pub cwd: Option<&'a CwdLocation>,
    pub program: &'a str,
}

struct DirectoryTab<'a> {
    index: usize,
    id: u64,
    cwd: &'a CwdLocation,
}

pub(super) fn tab_labels<'a>(sources: impl Iterator<Item = LabelSource<'a>>) -> Vec<TabLabel> {
    let mut directories = HashMap::<SharedString, SmallVec<[DirectoryTab; 1]>>::new();
    let mut labels = Vec::with_capacity(sources.size_hint().0);
    for source in sources {
        let base = match (source.custom, source.cwd) {
            (Some(custom), _) => custom.to_owned(),
            (None, Some(cwd)) => cwd.title(),
            (None, None) => source.program.to_owned(),
        };
        let title = SharedString::from(match source.profile {
            Some(profile) => format!("{profile} · {base}"),
            None => base,
        });
        if let (None, Some(cwd)) = (source.custom, source.cwd) {
            directories
                .entry(title.clone())
                .or_default()
                .push(DirectoryTab {
                    index: labels.len(),
                    id: source.id,
                    cwd,
                });
        }
        labels.push(TabLabel {
            title,
            instance: None,
        });
    }

    for (title, mut tabs) in directories {
        if tabs.len() < 2 {
            continue;
        }
        // In leaf-first order the longest shared suffix is always with a neighbour.
        // Keep identical paths together, ordered by creation rather than strip position.
        tabs.sort_unstable_by(|a, b| {
            a.cwd
                .components_rev()
                .cmp(b.cwd.components_rev())
                .then(a.id.cmp(&b.id))
        });
        let mut paths = tabs
            .chunk_by(|a, b| a.cwd.components_rev().eq(b.cwd.components_rev()))
            .peekable();
        let mut previous = 0;
        while let Some(group) = paths.next() {
            let cwd = group[0].cwd;
            let next = paths.peek().map_or(0, |other| {
                cwd.components_rev()
                    .zip(other[0].cwd.components_rev())
                    .take_while(|(a, b)| a == b)
                    .count()
            });
            let shared = previous.max(next);
            previous = next;
            let expanded = if shared == 0 {
                title.clone()
            } else {
                let mut suffix = cwd.components_rev().take(shared + 1).collect::<Vec<_>>();
                let prefix = title.strip_suffix(suffix[0]).unwrap_or_default();
                suffix.reverse();
                SharedString::from(format!("{prefix}{}", suffix.join("/")))
            };
            for (i, tab) in group.iter().enumerate() {
                labels[tab.index].title = expanded.clone();
                labels[tab.index].instance = (group.len() > 1).then_some(i + 1);
            }
        }
    }
    labels
}

pub(super) fn window_labels(app: &EddaApp) -> Vec<TabLabel> {
    tab_labels(app.tabs.iter().map(|tab| {
        let group_profile = tab
            .group_id
            .and_then(|id| app.tab_group(id))
            .and_then(|g| g.profile.as_deref());
        let profile = match app.profile_of(tab.focused_pane) {
            Some(id) if group_profile != Some(id) => Some(app.profile_label(id)),
            None if group_profile.is_some() => Some(
                crate::i18n::strings(app.language())
                    .ctx_no_profile
                    .to_owned(),
            ),
            _ => None,
        };
        let snap = app.snapshots.get(&tab.focused_pane);
        let program = tab
            .active_process
            .as_deref()
            .or_else(|| snap.map(|s| s.title.as_str()))
            .filter(|s| !s.is_empty())
            .unwrap_or("shell");
        LabelSource {
            id: tab.id,
            profile,
            custom: tab.custom_title.as_deref(),
            cwd: snap.and_then(|s| s.cwd.as_ref()),
            program,
        }
    }))
}

/// Use the same disambiguated projects as the tab strip. Include the whole
/// route to a split, since several nested panels can be "on the right".
pub(crate) fn pane_locations(app: &EddaApp) -> Vec<(PaneId, String)> {
    let mut panes = Vec::with_capacity(app.panes.len());
    for (tab, label) in app.tabs.iter().zip(window_labels(app)) {
        let mut path = label.title.to_string();
        if let Some(instance) = label.instance {
            path.push_str(&format!(" #{instance}"));
        }
        collect_locations(&tab.root, &path, app.language(), &mut panes);
    }
    panes
}

fn collect_locations(
    node: &PaneNode,
    path: &str,
    lang: Language,
    panes: &mut Vec<(PaneId, String)>,
) {
    match node {
        PaneNode::Leaf(id) => panes.push((*id, path.to_owned())),
        PaneNode::Split {
            axis,
            first,
            second,
            ..
        } => {
            let (a, b) = match (axis, lang) {
                (SplitAxis::Horizontal, Language::En) => ("left", "right"),
                (SplitAxis::Vertical, Language::En) => ("top", "bottom"),
                (SplitAxis::Horizontal, Language::Es) => ("izquierda", "derecha"),
                (SplitAxis::Vertical, Language::Es) => ("arriba", "abajo"),
            };
            collect_locations(first, &format!("{path} · {a}"), lang, panes);
            collect_locations(second, &format!("{path} · {b}"), lang, panes);
        }
    }
}

fn tooltip_text(program: &str, cwd: Option<&str>) -> SharedString {
    match cwd {
        Some(path) => format!("{program}\n{path}"),
        None => program.to_owned(),
    }
    .into()
}

pub(super) fn tab_tooltip(
    app: WeakEntity<EddaApp>,
    id: u64,
    t: Theme,
) -> impl Fn(&mut Window, &mut App) -> AnyView {
    move |window, cx| {
        let details = app.update(cx, |app, cx| {
            let tab = app.tabs.iter().find(|tab| tab.id == id)?;
            let pane = tab.focused_pane;
            let launch = app.panes.get(&pane)?.launch_title().to_owned();
            let path = app
                .snapshots
                .get(&pane)
                .and_then(|snap| snap.cwd.as_ref())
                .map(CwdLocation::display_path);
            let text = tooltip_text(
                tab.active_process.as_deref().unwrap_or(&launch),
                path.as_deref(),
            );
            let foreground = app.tab_program(pane, cx);
            Some((text, async move {
                tooltip_text(
                    foreground.await.as_deref().unwrap_or(&launch),
                    path.as_deref(),
                )
            }))
        });
        match details {
            Ok(Some((text, refresh))) => ds::surface::updating_tooltip(text, t, refresh, cx),
            _ => ds::tooltip("shell", t)(window, cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_split_names_retain_the_whole_path_and_the_real_id() {
        use crate::pane::SplitId;
        let mut root = PaneNode::Leaf(PaneId(44));
        root.split(PaneId(44), SplitAxis::Horizontal, SplitId(10), PaneId(60));
        root.split(PaneId(60), SplitAxis::Vertical, SplitId(9), PaneId(32));
        let mut out = Vec::new();
        collect_locations(&root, "edda", Language::Es, &mut out);
        assert_eq!(
            out,
            vec![
                (PaneId(44), "edda · izquierda".into()),
                (PaneId(60), "edda · derecha · arriba".into()),
                (PaneId(32), "edda · derecha · abajo".into()),
            ]
        );
    }

    fn local(path: &str) -> CwdLocation {
        CwdLocation {
            host: None,
            path: path.into(),
            is_remote: false,
        }
    }

    fn source(id: u64, cwd: &CwdLocation) -> LabelSource<'_> {
        LabelSource {
            id,
            profile: None,
            custom: None,
            cwd: Some(cwd),
            program: "codex",
        }
    }

    #[test]
    fn changing_the_program_only_changes_the_tooltip() {
        let cwd = local("/home/dev/edda");
        for program in ["bash", "codex", "nvim"] {
            let labels = tab_labels(std::iter::once(LabelSource {
                program,
                ..source(1, &cwd)
            }));
            assert_eq!(labels[0].title.as_ref(), "edda");
            assert_eq!(
                tooltip_text(program, Some(&cwd.display_path())).as_ref(),
                format!("{program}\n/home/dev/edda")
            );
            assert_eq!(labels[0].instance, None);
        }
    }

    #[test]
    fn repeated_programs_show_the_shortest_distinct_directory_suffix() {
        let dirs = [
            local("/work/edda/client/src"),
            local("/work/edda/server/src"),
            local("/work/portfolio/client/src"),
            local("/work/proyecto ñ"),
        ];
        let labels = tab_labels(
            dirs.iter()
                .enumerate()
                .map(|(i, cwd)| source(i as u64, cwd)),
        );
        let names = labels.iter().map(|l| l.title.as_ref()).collect::<Vec<_>>();
        assert_eq!(
            names,
            [
                "edda/client/src",
                "server/src",
                "portfolio/client/src",
                "proyecto ñ"
            ]
        );
        assert!(labels.iter().all(|l| l.instance.is_none()));
    }

    #[test]
    fn drive_paths_trailing_separators_and_roots_keep_distinct_labels() {
        let dirs = [
            local(r"C:\work\api"),
            local("D:/work/api/"),
            local("/api"),
            local("/"),
            local("/"),
        ];
        let labels = tab_labels(
            dirs.iter()
                .enumerate()
                .map(|(i, cwd)| source(i as u64, cwd)),
        );
        let names = labels.iter().map(|l| l.title.as_ref()).collect::<Vec<_>>();
        assert_eq!(names, ["C:/work/api", "D:/work/api", "api", "/", "/"]);
        assert_eq!(labels[3].instance, Some(1));
        assert_eq!(labels[4].instance, Some(2));
        #[cfg(unix)]
        assert_eq!(local(r"/work/a\b").title(), r"a\b");
    }

    #[test]
    fn identical_paths_keep_their_numbers_after_reordering() {
        let a = local("/work/edda/src");
        let b = local("/work/demo/src");
        let labels = tab_labels([source(8, &a), source(6, &b), source(2, &a)].into_iter());
        assert_eq!(labels[0].title.as_ref(), "edda/src");
        assert_eq!(labels[0].title, labels[2].title);
        assert_eq!(labels[0].instance, Some(2));
        assert_eq!(labels[2].instance, Some(1));
        assert_eq!(labels[1].instance, None);

        let labels = tab_labels([source(2, &a), source(8, &a)].into_iter());
        assert_eq!(labels[0].title.as_ref(), "src");
        assert_eq!(labels[0].instance, Some(1));
        assert_eq!(labels[1].instance, Some(2));
    }

    #[test]
    fn custom_titles_profiles_and_remote_hosts_are_preserved() {
        let local = local("/work/api");
        let remote = CwdLocation {
            host: Some("prod".into()),
            path: "/srv/api".into(),
            is_remote: true,
        };
        let other = CwdLocation {
            path: "/opt/api".into(),
            ..remote.clone()
        };
        let labels = tab_labels(
            [
                source(1, &local),
                LabelSource {
                    custom: Some("Review"),
                    ..source(2, &local)
                },
                LabelSource {
                    profile: Some("QA".into()),
                    ..source(3, &local)
                },
                source(4, &remote),
                source(5, &other),
                LabelSource {
                    cwd: None,
                    ..source(6, &local)
                },
            ]
            .into_iter(),
        );
        let names = labels.iter().map(|l| l.title.as_ref()).collect::<Vec<_>>();
        assert_eq!(
            names,
            [
                "api",
                "Review",
                "QA · api",
                "prod:srv/api",
                "prod:opt/api",
                "codex"
            ]
        );
        assert_eq!(
            tooltip_text("codex", Some(&remote.display_path())).as_ref(),
            "codex\nprod:/srv/api"
        );
        assert!(labels.iter().all(|l| l.instance.is_none()));
    }
}
