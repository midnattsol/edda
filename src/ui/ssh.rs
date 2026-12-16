//! Smart SSH Quick-Connect overlay (`Ctrl+Shift+S` / `edda ssh <host>`).
//!
//! - Reads `~/.ssh/config` aliases and unhashed `~/.ssh/known_hosts` entries automatically,
//!   while allowing any ad-hoc `user@host` (or `user@host -p 2222`) to be typed directly.
//! - Uses standard OpenSSH `ControlMaster=auto` sockets under `~/.cache/edda/ssh/` so
//!   multiple tabs/splits and external `ssh`/`scp`/`rsync` commands reuse the same connection
//!   without re-authenticating.
//! - Optional `tmux -CC` auto-attach toggle (`Alt+T`): uses native `tmux -CC` when `tmux`
//!   exists on the remote host and falls back cleanly to a normal login shell otherwise.

use std::collections::HashSet;
#[cfg(unix)]
use std::path::PathBuf;

use gpui::{
    Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement, ScrollEvent,
    SharedString, Styled, div, px,
};

use crate::app::EddaApp;
use crate::i18n::{Language, strings};
use crate::theme::Theme;
use crate::ui::ds;
use crate::ui::ds::{picker, space, text};
use crate::ui::scroll_delta_steps;
use crate::ui::text_input::TextInput;

const VISIBLE_HOSTS: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshHostEntry {
    pub host: String,
    pub detail: String,
    pub source: &'static str,
}

pub struct SshOverlayState {
    pub input: TextInput,
    pub hosts: Vec<SshHostEntry>,
    pub filtered: Vec<usize>,
    pub selected: usize,
    pub user_selected: bool,
    pub scroll_offset: usize,
    /// When true, auto-attaches `tmux -CC` if installed on the remote server (graceful fallback).
    pub auto_tmux: bool,
}

impl SshOverlayState {
    pub fn load(recent: &[String], lang: Language) -> Self {
        let hosts = discover_ssh_hosts(recent, lang);
        let filtered: Vec<usize> = (0..hosts.len()).collect();
        Self {
            input: TextInput::default(),
            hosts,
            filtered,
            selected: 0,
            user_selected: false,
            scroll_offset: 0,
            auto_tmux: true,
        }
    }

    pub fn refilter(&mut self) {
        let q = self.input.text.trim().to_ascii_lowercase();
        self.filtered.clear();
        for (idx, h) in self.hosts.iter().enumerate() {
            if q.is_empty()
                || h.host.to_ascii_lowercase().contains(&q)
                || h.detail.to_ascii_lowercase().contains(&q)
            {
                self.filtered.push(idx);
            }
        }
        self.selected = 0;
        self.user_selected = false;
        self.scroll_offset = 0;
    }

    pub fn move_selection(&mut self, delta: isize) -> bool {
        let total = self.filtered.len();
        if total == 0 {
            return false;
        }
        let next = if delta < 0 {
            self.selected.saturating_sub(delta.unsigned_abs())
        } else {
            (self.selected + delta as usize).min(total - 1)
        };
        if next == self.selected {
            return false;
        }
        self.selected = next;
        self.user_selected = true;
        if self.selected < self.scroll_offset {
            self.scroll_offset = self.selected;
        } else if self.selected >= self.scroll_offset + VISIBLE_HOSTS {
            self.scroll_offset = self.selected + 1 - VISIBLE_HOSTS;
        }
        true
    }

    /// Resolves the SSH target to connect to: either an explicitly selected host row,
    /// an exact case-insensitive match, or the literal typed input.
    pub fn resolved_target(&self) -> Option<String> {
        let typed = self.input.text.trim();
        let selected_entry = self
            .filtered
            .get(self.selected)
            .and_then(|&idx| self.hosts.get(idx));
        if typed.is_empty() {
            return selected_entry.map(|e| e.host.clone());
        }
        if self.user_selected
            && let Some(entry) = selected_entry
        {
            return Some(entry.host.clone());
        }
        if let Some(exact) = self
            .filtered
            .iter()
            .filter_map(|&idx| self.hosts.get(idx))
            .find(|e| e.host.eq_ignore_ascii_case(typed))
        {
            return Some(exact.host.clone());
        }
        Some(typed.to_owned())
    }
}

pub(crate) fn ssh_overlay_title(lang: Language, is_unix: bool) -> &'static str {
    let s = strings(lang);
    if is_unix {
        s.ssh_title
    } else {
        s.ssh_title_plain
    }
}

pub(crate) fn ssh_typed_hint(typed: &str, lang: Language, is_unix: bool) -> String {
    let s = strings(lang);
    if is_unix {
        format!(
            "{} «{typed}» {}",
            s.ssh_press_enter, s.ssh_controlmaster_active
        )
    } else {
        format!("{} «{typed}»", s.ssh_press_enter)
    }
}

/// Returns the standard OpenSSH `ControlPath` directory (`~/.cache/edda/ssh`), creating it with `0700`.
#[cfg(unix)]
pub fn ssh_control_dir() -> Option<PathBuf> {
    let dir = crate::platform::cache_dir()?.join("ssh");
    let _ = std::fs::create_dir_all(&dir);
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    Some(dir)
}

/// Builds the `ssh` argument vector with standard `ControlMaster` multiplexing (Unix) and optional `tmux -CC`.
pub fn build_ssh_command(target: &str, auto_tmux: bool) -> (String, Vec<String>) {
    let mut args = vec![
        "-o".to_owned(),
        "ServerAliveInterval=15".to_owned(),
        "-o".to_owned(),
        "ServerAliveCountMax=3".to_owned(),
    ];
    #[cfg(unix)]
    {
        args.push("-o".to_owned());
        args.push("ControlMaster=auto".to_owned());
        args.push("-o".to_owned());
        args.push("ControlPersist=10m".to_owned());
        if let Some(dir) = ssh_control_dir() {
            let cp = dir.join("cm-%r@%h:%p");
            args.push("-o".to_owned());
            args.push(format!("ControlPath={}", cp.display()));
        }
    }
    if auto_tmux {
        args.push("-t".to_owned());
    }
    // Support targets like `user@host -p 2222` cleanly.
    for token in target.split_whitespace() {
        args.push(token.to_owned());
    }
    if auto_tmux {
        args.push(
            "if command -v tmux >/dev/null 2>&1; then exec tmux -CC new -A -s edda; else exec ${SHELL:-/bin/sh} -l; fi"
                .to_owned(),
        );
    }
    ("ssh".to_owned(), args)
}

fn discover_ssh_hosts(recent: &[String], lang: Language) -> Vec<SshHostEntry> {
    let s = strings(lang);
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for host in recent.iter().rev() {
        let h = host.trim();
        if !h.is_empty() && seen.insert(h.to_ascii_lowercase()) {
            out.push(SshHostEntry {
                host: h.to_owned(),
                detail: s.ssh_recent_detail.to_owned(),
                source: s.ssh_recent_source,
            });
        }
    }

    if let Some(home) = crate::platform::home_dir() {
        if let Ok(content) = std::fs::read_to_string(home.join(".ssh/config")) {
            for entry in parse_ssh_config(&content) {
                if seen.insert(entry.host.to_ascii_lowercase()) {
                    out.push(entry);
                }
            }
        }
        if let Ok(content) = std::fs::read_to_string(home.join(".ssh/known_hosts")) {
            for host in parse_known_hosts(&content) {
                if seen.insert(host.to_ascii_lowercase()) {
                    out.push(SshHostEntry {
                        host,
                        detail: "known_hosts".to_owned(),
                        source: "known_hosts",
                    });
                }
            }
        }
    }

    out
}

pub fn parse_ssh_config(content: &str) -> Vec<SshHostEntry> {
    let mut entries = Vec::new();
    let mut current_hosts: Vec<String> = Vec::new();
    let mut hostname: Option<String> = None;
    let mut user: Option<String> = None;

    let flush = |entries: &mut Vec<SshHostEntry>,
                 hosts: &mut Vec<String>,
                 hostname: &mut Option<String>,
                 user: &mut Option<String>| {
        for h in hosts.drain(..) {
            let detail = match (user.as_deref(), hostname.as_deref()) {
                (Some(u), Some(hn)) => format!("{u}@{hn}"),
                (None, Some(hn)) => hn.to_owned(),
                (Some(u), None) => format!("{u}@{h}"),
                (None, None) => "~/.ssh/config".to_owned(),
            };
            entries.push(SshHostEntry {
                host: h,
                detail,
                source: "ssh/config",
            });
        }
        *hostname = None;
        *user = None;
    };

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        if key.eq_ignore_ascii_case("host") {
            flush(&mut entries, &mut current_hosts, &mut hostname, &mut user);
            for pat in parts {
                if !pat.contains('*') && !pat.contains('?') && !pat.starts_with('!') {
                    current_hosts.push(pat.to_owned());
                }
            }
        } else if key.eq_ignore_ascii_case("hostname") {
            if let Some(val) = parts.next() {
                hostname = Some(val.to_owned());
            }
        } else if key.eq_ignore_ascii_case("user")
            && let Some(val) = parts.next()
        {
            user = Some(val.to_owned());
        }
    }
    flush(&mut entries, &mut current_hosts, &mut hostname, &mut user);
    entries
}

pub fn parse_known_hosts(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
            continue;
        }
        let Some(first) = line.split_whitespace().next() else {
            continue;
        };
        // Skip hashed known_hosts entries (`|1|...`).
        if first.starts_with('|') {
            continue;
        }
        for raw_host in first.split(',') {
            let h = raw_host.trim();
            if h.is_empty() || h.contains('*') {
                continue;
            }
            // Strip `[host]:port` brackets if present.
            let clean = if let Some(rest) = h.strip_prefix('[')
                && let Some((inner, _)) = rest.split_once(']')
            {
                inner
            } else {
                h
            };
            if !clean.is_empty() {
                out.push(clean.to_owned());
            }
        }
    }
    out
}

pub fn render_ssh_overlay(
    state: &SshOverlayState,
    lang: Language,
    height: f32,
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let s = strings(lang);
    let green = t.success_hsla();

    let tmux_toggle = ds::toolbar::toggle("edda-ssh-tmux-toggle", state.auto_tmux, green, t)
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, _, cx| {
                cx.stop_propagation();
                if let Some(ssh) = this.ssh_overlay.as_mut() {
                    ssh.auto_tmux = !ssh.auto_tmux;
                    cx.notify();
                }
            }),
        )
        .child(if state.auto_tmux {
            s.ssh_auto_tmux
        } else {
            s.ssh_only_ssh
        });

    let input_row = picker::search(t)
        .child(
            div()
                .flex_1()
                .min_w_0()
                .child(state.input.render_scrollable(
                    "ssh-input",
                    Some(s.ssh_placeholder),
                    true,
                    t,
                )),
        )
        .child(tmux_toggle);

    let mut list = picker::list();
    if state.filtered.is_empty() {
        let typed = state.input.text.trim();
        let hint = if typed.is_empty() {
            s.ssh_no_hosts.to_owned()
        } else {
            ssh_typed_hint(typed, lang, cfg!(unix))
        };
        list = list.child(
            div()
                .min_w_0()
                .truncate()
                .px(space::md())
                .py(space::lg())
                .text_size(text::base())
                .text_color(t.muted_hsla())
                .child(SharedString::from(hint)),
        );
    } else {
        let typed = state.input.text.trim();
        let highlight_selected = typed.is_empty()
            || state.user_selected
            || state
                .filtered
                .get(state.selected)
                .and_then(|&idx| state.hosts.get(idx))
                .is_some_and(|e| e.host.eq_ignore_ascii_case(typed));
        let limit = ds::surface::visible_rows(height, 190., 36., VISIBLE_HOSTS);
        let start = state
            .scroll_offset
            .max((state.selected + 1).saturating_sub(limit));
        for (vis_idx, &entry_idx) in state.filtered.iter().skip(start).take(limit).enumerate() {
            let Some(entry) = state.hosts.get(entry_idx) else {
                continue;
            };
            let abs_idx = start + vis_idx;
            let is_selected = highlight_selected && abs_idx == state.selected;
            let host_clone = entry.host.clone();
            let auto_tmux = state.auto_tmux;

            let row = picker::row(("edda-ssh-row", entry_idx))
                .h(px(32.))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |this, _, window, cx| {
                        cx.stop_propagation();
                        this.connect_ssh_target(&host_clone, auto_tmux, window, cx);
                    }),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(text::md())
                        .font_weight(if is_selected {
                            FontWeight::SEMIBOLD
                        } else {
                            FontWeight::NORMAL
                        })
                        .text_color(t.fg_hsla())
                        .child(SharedString::from(entry.host.clone())),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(space::md())
                        .min_w_0()
                        .flex_shrink_1()
                        .child(
                            div()
                                .min_w_0()
                                .truncate()
                                .text_size(text::xs())
                                .text_color(t.muted_hsla())
                                .child(SharedString::from(entry.detail.clone())),
                        )
                        .child(ds::badge::subtle_badge(entry.source, t).flex_shrink_0()),
                );
            list = list.child(picker::selection(
                row,
                ("ssh-selection", entry_idx),
                is_selected,
                t,
            ));
        }
    }

    let dialog = picker::panel("edda-ssh-dialog", px(620.0), t)
        .on_scroll(cx.listener(|this, event: &ScrollEvent, _, cx| {
            cx.stop_propagation();
            let delta = scroll_delta_steps(event.delta);
            if delta != 0
                && let Some(ssh) = this.ssh_overlay.as_mut()
                && ssh.move_selection(delta)
            {
                cx.notify();
            }
        }))
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap(space::md())
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .text_size(text::lg())
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(t.fg_hsla())
                        .child(ssh_overlay_title(lang, cfg!(unix))),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .text_size(text::xs())
                        .text_color(t.muted_hsla())
                        .child(s.ssh_footer_hint),
                ),
        )
        .child(input_row)
        .child(list);

    ds::surface::fade_in(
        "ssh-open",
        picker::backdrop("edda-ssh-backdrop", space::picker_top())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, _, window, cx| {
                    this.ssh_overlay = None;
                    window.focus(&this.focus, cx);
                    cx.notify();
                }),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|this, _, window, cx| {
                    this.ssh_overlay = None;
                    window.focus(&this.focus, cx);
                    cx.notify();
                }),
            )
            .child(dialog),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ssh_config_aliases_and_skips_wildcards() {
        let cfg = "\
Host *
    ServerAliveInterval 60

Host prod-eu prod-backup
    HostName 10.0.0.5
    User deploy

Host staging
    HostName staging.example.com
";
        let entries = parse_ssh_config(cfg);
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].host, "prod-eu");
        assert_eq!(entries[0].detail, "deploy@10.0.0.5");
        assert_eq!(entries[1].host, "prod-backup");
        assert_eq!(entries[2].host, "staging");
        assert_eq!(entries[2].detail, "staging.example.com");
    }

    #[test]
    fn parses_known_hosts_skipping_hashed_entries() {
        let kh = "\
|1|abc123=|def456= ssh-ed25519 AAAA
github.com,140.82.121.4 ssh-ed25519 AAAA
[myserver.local]:2222 ssh-ed25519 AAAA
";
        let hosts = parse_known_hosts(kh);
        assert_eq!(hosts, vec!["github.com", "140.82.121.4", "myserver.local"]);
    }

    #[test]
    fn builds_controlmaster_ssh_command_with_optional_tmux() {
        let (prog, args_tmux) = build_ssh_command("deploy@10.0.0.5 -p 2222", true);
        assert_eq!(prog, "ssh");
        assert!(args_tmux.contains(&"ControlMaster=auto".to_owned()));
        assert!(args_tmux.contains(&"-t".to_owned()));
        assert!(args_tmux.contains(&"deploy@10.0.0.5".to_owned()));
        assert!(args_tmux.contains(&"-p".to_owned()));
        assert!(args_tmux.contains(&"2222".to_owned()));
        assert!(args_tmux.last().unwrap().contains("tmux -CC"));

        let (_, args_plain) = build_ssh_command("deploy@10.0.0.5", false);
        assert!(args_plain.contains(&"ControlMaster=auto".to_owned()));
        assert!(!args_plain.contains(&"-t".to_owned()));
    }

    #[test]
    fn resolved_target_prefers_literal_ip_prefix_unless_user_selected_row() {
        let hosts = vec![
            SshHostEntry {
                host: "10.0.0.50".to_owned(),
                detail: "known_hosts".to_owned(),
                source: "known_hosts",
            },
            SshHostEntry {
                host: "10.0.0.51".to_owned(),
                detail: "known_hosts".to_owned(),
                source: "known_hosts",
            },
            SshHostEntry {
                host: "prod-eu".to_owned(),
                detail: "deploy@10.0.0.5".to_owned(),
                source: "ssh/config",
            },
        ];
        let mut st = SshOverlayState {
            input: TextInput::new("10.0.0.5", false),
            hosts,
            filtered: vec![0, 1],
            selected: 0,
            user_selected: false,
            scroll_offset: 0,
            auto_tmux: true,
        };
        assert_eq!(st.resolved_target().as_deref(), Some("10.0.0.5"));

        // Selecting a row from the list resolves to that entry.
        assert!(st.move_selection(1));
        assert!(st.user_selected);
        assert_eq!(st.resolved_target().as_deref(), Some("10.0.0.51"));

        // Typing resets user_selected and prefers exact match over partial match.
        st.input = TextInput::new("PROD-EU", false);
        st.refilter();
        assert!(!st.user_selected);
        assert_eq!(st.resolved_target().as_deref(), Some("prod-eu"));

        // Empty input picks the selected row.
        st.input = TextInput::default();
        st.refilter();
        assert_eq!(st.resolved_target().as_deref(), Some("10.0.0.50"));
    }

    #[test]
    fn controlmaster_labels_gate_on_unix() {
        for lang in [Language::En, Language::Es] {
            assert!(ssh_overlay_title(lang, true).contains("ControlMaster"));
            assert!(!ssh_overlay_title(lang, false).contains("ControlMaster"));
            assert!(ssh_typed_hint("10.0.0.5", lang, true).contains("ControlMaster"));
            assert!(!ssh_typed_hint("10.0.0.5", lang, false).contains("ControlMaster"));
        }
    }
}
