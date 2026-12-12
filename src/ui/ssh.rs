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
use std::path::PathBuf;

use gpui::{
    BoxShadow, Context, FontWeight, InteractiveElement, IntoElement, MouseButton, ParentElement,
    ScrollEvent, SharedString, Styled, div, hsla, point, px,
};

use crate::app::EddaApp;
use crate::theme::Theme;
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
    pub scroll_offset: usize,
    /// When true, auto-attaches `tmux -CC` if installed on the remote server (graceful fallback).
    pub auto_tmux: bool,
}

impl SshOverlayState {
    pub fn load(recent: &[String]) -> Self {
        let hosts = discover_ssh_hosts(recent);
        let filtered: Vec<usize> = (0..hosts.len()).collect();
        Self {
            input: TextInput::default(),
            hosts,
            filtered,
            selected: 0,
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
        if self.selected < self.scroll_offset {
            self.scroll_offset = self.selected;
        } else if self.selected >= self.scroll_offset + VISIBLE_HOSTS {
            self.scroll_offset = self.selected + 1 - VISIBLE_HOSTS;
        }
        true
    }

    /// Resolves the SSH target to connect to: either the selected host entry or the raw typed input.
    pub fn resolved_target(&self) -> Option<String> {
        let typed = self.input.text.trim();
        if !self.filtered.is_empty()
            && let Some(&idx) = self.filtered.get(self.selected)
            && let Some(entry) = self.hosts.get(idx)
            && (typed.is_empty() || entry.host.eq_ignore_ascii_case(typed) || !typed.contains('@'))
        {
            return Some(entry.host.clone());
        }
        if !typed.is_empty() {
            return Some(typed.to_owned());
        }
        None
    }
}

/// Returns the standard OpenSSH `ControlPath` directory (`~/.cache/edda/ssh`), creating it with `0700`.
pub fn ssh_control_dir() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")))?;
    let dir = base.join("edda").join("ssh");
    let _ = std::fs::create_dir_all(&dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    Some(dir)
}

/// Builds the `ssh` argument vector with standard `ControlMaster` multiplexing and optional `tmux -CC`.
pub fn build_ssh_command(target: &str, auto_tmux: bool) -> (String, Vec<String>) {
    let mut args = vec![
        "-o".to_owned(),
        "ControlMaster=auto".to_owned(),
        "-o".to_owned(),
        "ControlPersist=10m".to_owned(),
        "-o".to_owned(),
        "ServerAliveInterval=15".to_owned(),
        "-o".to_owned(),
        "ServerAliveCountMax=3".to_owned(),
    ];
    if let Some(dir) = ssh_control_dir() {
        let cp = dir.join("cm-%r@%h:%p");
        args.push("-o".to_owned());
        args.push(format!("ControlPath={}", cp.display()));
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

fn discover_ssh_hosts(recent: &[String]) -> Vec<SshHostEntry> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for host in recent.iter().rev() {
        let h = host.trim();
        if !h.is_empty() && seen.insert(h.to_ascii_lowercase()) {
            out.push(SshHostEntry {
                host: h.to_owned(),
                detail: "reciente".to_owned(),
                source: "Reciente",
            });
        }
    }

    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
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
    t: Theme,
    cx: &mut Context<EddaApp>,
) -> impl IntoElement {
    let green: gpui::Hsla = gpui::rgb(t.ansi[2]).into();

    let tmux_toggle = div()
        .id("edda-ssh-tmux-toggle")
        .px(px(8.0))
        .py(px(3.0))
        .rounded(px(5.0))
        .bg(if state.auto_tmux {
            green.opacity(0.22)
        } else {
            t.border_hsla().opacity(0.5)
        })
        .border_1()
        .border_color(if state.auto_tmux {
            green.opacity(0.7)
        } else {
            t.border_hsla()
        })
        .cursor_pointer()
        .text_size(px(11.0))
        .font_weight(FontWeight::MEDIUM)
        .text_color(if state.auto_tmux { green } else { t.muted_hsla() })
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
            "✓ Auto tmux -CC (Alt+T)"
        } else {
            "○ Solo SSH (Alt+T)"
        });

    let input_row = div()
        .h(px(36.0))
        .px(px(10.0))
        .rounded(px(7.0))
        .bg(t.bar_hsla())
        .border_1()
        .border_color(t.accent_hsla().opacity(0.65))
        .flex()
        .items_center()
        .justify_between()
        .gap(px(8.0))
        .text_size(px(13.0))
        .child(
            div()
                .flex_1()
                .overflow_hidden()
                .child(state.input.render_styled(
                    Some("Escribe usuario@host (o elige uno de la lista)..."),
                    false,
                    t,
                )),
        )
        .child(tmux_toggle);

    let mut list = div().flex().flex_col().gap(px(2.0)).overflow_hidden();
    if state.filtered.is_empty() {
        let typed = state.input.text.trim();
        let hint = if typed.is_empty() {
            "No hay hosts en ~/.ssh/config · escribe usuario@servidor y pulsa Enter".to_owned()
        } else {
            format!("Pulsa Enter para conectar a «{typed}» (ControlMaster activo)")
        };
        list = list.child(
            div()
                .px(px(10.0))
                .py(px(12.0))
                .text_size(px(12.0))
                .text_color(t.muted_hsla())
                .child(SharedString::from(hint)),
        );
    } else {
        for (vis_idx, &entry_idx) in state
            .filtered
            .iter()
            .skip(state.scroll_offset)
            .take(VISIBLE_HOSTS)
            .enumerate()
        {
            let Some(entry) = state.hosts.get(entry_idx) else {
                continue;
            };
            let abs_idx = state.scroll_offset + vis_idx;
            let is_selected = abs_idx == state.selected;
            let host_clone = entry.host.clone();
            let auto_tmux = state.auto_tmux;

            list = list.child(
                div()
                    .id(("edda-ssh-row", entry_idx))
                    .h(px(32.0))
                    .px(px(10.0))
                    .rounded(px(6.0))
                    .bg(if is_selected {
                        t.accent_hsla().opacity(0.22)
                    } else {
                        hsla(0.0, 0.0, 0.0, 0.0)
                    })
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.0))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _, window, cx| {
                            cx.stop_propagation();
                            this.connect_ssh_target(&host_clone, auto_tmux, window, cx);
                        }),
                    )
                    .child(
                        div()
                            .text_size(px(12.5))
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
                            .gap(px(8.0))
                            .child(
                                div()
                                    .text_size(px(11.0))
                                    .text_color(t.muted_hsla())
                                    .child(SharedString::from(entry.detail.clone())),
                            )
                            .child(
                                div()
                                    .px(px(5.0))
                                    .py(px(1.0))
                                    .rounded(px(4.0))
                                    .bg(t.border_hsla().opacity(0.6))
                                    .text_size(px(10.0))
                                    .text_color(t.muted_hsla())
                                    .child(entry.source),
                            ),
                    ),
            );
        }
    }

    let dialog = div()
        .id("edda-ssh-dialog")
        .w(px(620.0))
        .p(px(12.0))
        .rounded(px(12.0))
        .bg(t.tab_active_hsla())
        .border_1()
        .border_color(t.border_hsla())
        .shadow(vec![BoxShadow {
            color: hsla(0.0, 0.0, 0.0, 0.55),
            offset: point(px(0.0), px(14.0)),
            blur_radius: px(32.0),
            spread_radius: px(0.0),
            inset: false,
        }])
        .flex()
        .flex_col()
        .gap(px(10.0))
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
        .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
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
                .child(
                    div()
                        .text_size(px(13.0))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(t.fg_hsla())
                        .child("Conectar por SSH (ControlMaster reutilizable)"),
                )
                .child(
                    div()
                        .text_size(px(11.0))
                        .text_color(t.muted_hsla())
                        .child("Enter conectar · Esc cerrar"),
                ),
        )
        .child(input_row)
        .child(list);

    div()
        .id("edda-ssh-backdrop")
        .absolute()
        .inset_0()
        .bg(hsla(0.0, 0.0, 0.0, 0.40))
        .flex()
        .items_start()
        .justify_center()
        .pt(px(64.0))
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(|this, _, window, cx| {
                this.ssh_overlay = None;
                window.focus(&this.focus, cx);
                cx.notify();
            }),
        )
        .child(dialog)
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
}
