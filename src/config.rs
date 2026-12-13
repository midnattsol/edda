//! Sectioned TOML configuration (`~/.config/edda/config.toml`) and keybinding matcher.

use std::path::PathBuf;

use gpui::KeyDownEvent;
use serde::{Deserialize, Serialize};

const MIN_WINDOW_WIDTH: f32 = 480.0;
const MAX_WINDOW_WIDTH: f32 = 4096.0;
const MIN_WINDOW_HEIGHT: f32 = 320.0;
const MAX_WINDOW_HEIGHT: f32 = 2160.0;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EddaConfig {
    /// Theme preset: ghostty, catppuccin-mocha, kanagawa-wave, tokyo-night, nord, rose-pine, vesper.
    pub theme: String,
    pub font: FontConfig,
    pub window: WindowConfig,
    pub terminal: TerminalConfig,
    pub control: ControlConfig,
    pub keybindings: KeybindingsConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ControlScope {
    None,
    Shared,
    All,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ControlConfig {
    /// Enables the local Unix socket (`edda ctl` / `edda mcp`). Disabled by default for security.
    pub enabled: bool,
    /// Allows `edda ctl` / `edda mcp` to open new tabs and splits (automatically shared).
    pub allow_spawn: bool,
    /// Which panes can be read: `"none"`, `"shared"` (default, opt-in per pane), or `"all"`.
    pub allow_read: ControlScope,
    /// Which panes can receive input: `"none"`, `"shared"` (default, opt-in per pane), or `"all"`.
    pub allow_send: ControlScope,
}

impl Default for ControlConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_spawn: true,
            allow_read: ControlScope::Shared,
            allow_send: ControlScope::Shared,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct FontConfig {
    pub family: String,
    pub size: f32,
    pub line_height: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WindowConfig {
    pub width: f32,
    pub height: f32,
    pub padding_x: f32,
    pub padding_y: f32,
    pub confirm_close_running: bool,
    pub restore_session: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TerminalConfig {
    pub scrollback_lines: usize,
    pub shell: Option<String>,
    /// Desktop notification threshold in seconds for background long commands (`0` = disabled).
    pub notify_long_command_secs: u64,
}

/// Ghostty-inspired Linux defaults, plus Alt+Arrow split navigation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct KeybindingsConfig {
    pub new_window: String,
    pub new_tab: String,
    pub close_pane: String,
    pub split_right: String,
    pub split_down: String,
    pub focus_left: String,
    pub focus_right: String,
    pub focus_up: String,
    pub focus_down: String,
    pub next_tab: String,
    pub prev_tab: String,
    pub copy: String,
    pub copy_for_llm: String,
    pub paste: String,
    pub paste_redacted: String,
    pub search: String,
    pub live_filter: String,
    pub toggle_diff: String,
    pub history_search: String,
    pub command_palette: String,
    pub toggle_zoom: String,
    pub toggle_broadcast: String,
    pub jump_attention: String,
    pub mission_control: String,
    pub ssh_connect: String,
    pub rename_tab: String,
    pub reload_config: String,
    pub cycle_theme: String,
}

impl Default for FontConfig {
    fn default() -> Self {
        Self {
            family: "MesloLGS NF".to_owned(),
            size: 14.0,
            line_height: 1.18,
        }
    }
}

impl Default for WindowConfig {
    fn default() -> Self {
        Self {
            width: 1180.0,
            height: 760.0,
            padding_x: 12.0,
            padding_y: 8.0,
            confirm_close_running: true,
            restore_session: true,
        }
    }
}

impl Default for TerminalConfig {
    fn default() -> Self {
        Self {
            scrollback_lines: 5_000,
            shell: None,
            notify_long_command_secs: 0,
        }
    }
}

impl Default for KeybindingsConfig {
    fn default() -> Self {
        #[cfg(target_os = "macos")]
        {
            Self {
                new_window: "cmd+n".to_owned(),
                new_tab: "cmd+t".to_owned(),
                close_pane: "cmd+w".to_owned(),
                split_right: "cmd+d".to_owned(),
                split_down: "cmd+shift+d".to_owned(),
                focus_left: "alt+left".to_owned(),
                focus_right: "alt+right".to_owned(),
                focus_up: "alt+up".to_owned(),
                focus_down: "alt+down".to_owned(),
                next_tab: "ctrl+tab".to_owned(),
                prev_tab: "ctrl+shift+tab".to_owned(),
                copy: "cmd+c".to_owned(),
                copy_for_llm: "cmd+shift+y".to_owned(),
                paste: "cmd+v".to_owned(),
                paste_redacted: "cmd+alt+v".to_owned(),
                search: "cmd+f".to_owned(),
                live_filter: "cmd+shift+g".to_owned(),
                toggle_diff: "cmd+alt+d".to_owned(),
                history_search: "ctrl+r".to_owned(),
                command_palette: "cmd+shift+p".to_owned(),
                toggle_zoom: "cmd+shift+enter".to_owned(),
                toggle_broadcast: "cmd+shift+b".to_owned(),
                jump_attention: "cmd+shift+space".to_owned(),
                mission_control: "cmd+shift+m".to_owned(),
                ssh_connect: "cmd+shift+s".to_owned(),
                rename_tab: "f2".to_owned(),
                reload_config: "cmd+,".to_owned(),
                cycle_theme: "cmd+shift+l".to_owned(),
            }
        }
        #[cfg(not(target_os = "macos"))]
        Self {
            new_window: "ctrl+shift+n".to_owned(),
            new_tab: "ctrl+shift+t".to_owned(),
            close_pane: "ctrl+shift+w".to_owned(),
            split_right: "ctrl+shift+o".to_owned(),
            split_down: "ctrl+shift+e".to_owned(),
            focus_left: "alt+left".to_owned(),
            focus_right: "alt+right".to_owned(),
            focus_up: "alt+up".to_owned(),
            focus_down: "alt+down".to_owned(),
            next_tab: "ctrl+tab".to_owned(),
            prev_tab: "ctrl+shift+tab".to_owned(),
            copy: "ctrl+shift+c".to_owned(),
            copy_for_llm: "ctrl+shift+y".to_owned(),
            paste: "ctrl+shift+v".to_owned(),
            paste_redacted: "ctrl+alt+v".to_owned(),
            search: "ctrl+shift+f".to_owned(),
            live_filter: "ctrl+shift+g".to_owned(),
            toggle_diff: "ctrl+shift+d".to_owned(),
            history_search: "ctrl+r".to_owned(),
            command_palette: "ctrl+shift+p".to_owned(),
            toggle_zoom: "ctrl+shift+z".to_owned(),
            toggle_broadcast: "ctrl+shift+b".to_owned(),
            jump_attention: "ctrl+shift+space".to_owned(),
            mission_control: "ctrl+shift+m".to_owned(),
            ssh_connect: "ctrl+shift+s".to_owned(),
            rename_tab: "f2".to_owned(),
            reload_config: "ctrl+shift+,".to_owned(),
            cycle_theme: "ctrl+shift+l".to_owned(),
        }
    }
}

impl Default for EddaConfig {
    fn default() -> Self {
        Self {
            theme: "catppuccin-mocha".to_owned(),
            font: FontConfig::default(),
            window: WindowConfig::default(),
            terminal: TerminalConfig::default(),
            control: ControlConfig::default(),
            keybindings: KeybindingsConfig::default(),
        }
    }
}

impl EddaConfig {
    pub fn config_path() -> Option<PathBuf> {
        crate::platform::config_dir().map(|d| d.join("config.toml"))
    }

    pub fn load_or_create() -> Self {
        let Some(path) = Self::config_path() else {
            return Self::default();
        };
        if let Ok(raw) = std::fs::read_to_string(&path) {
            match toml::from_str::<Self>(&raw) {
                Ok(mut cfg) => {
                    cfg.clamp();
                    return cfg;
                }
                Err(err) => {
                    eprintln!("edda: invalid config at {}: {err}", path.display());
                    return Self::default();
                }
            }
        }
        let default = Self::default();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(&path, default.to_commented_toml());
        default
    }

    pub fn state_path() -> Option<PathBuf> {
        Self::config_path().map(|p| p.with_file_name("state.toml"))
    }

    pub fn load_window_size(&self) -> (f32, f32) {
        if let Some(st) = Self::load_state() {
            return (
                clamp_finite(st.width, MIN_WINDOW_WIDTH, MAX_WINDOW_WIDTH, self.window.width),
                clamp_finite(st.height, MIN_WINDOW_HEIGHT, MAX_WINDOW_HEIGHT, self.window.height),
            );
        }
        (self.window.width, self.window.height)
    }

    pub fn load_saved_theme(&self) -> String {
        Self::load_state()
            .and_then(|st| st.theme)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.theme.clone())
    }

    pub fn save_window_size(width: f32, height: f32) {
        if !width.is_finite()
            || !height.is_finite()
            || width < MIN_WINDOW_WIDTH
            || height < MIN_WINDOW_HEIGHT
        {
            return;
        }
        let mut st = Self::load_state().unwrap_or_default();
        st.width = width.round();
        st.height = height.round();
        Self::write_state(&st);
    }

    pub fn save_theme(theme_id: &str) {
        let mut st = Self::load_state().unwrap_or_default();
        st.theme = Some(theme_id.to_owned());
        Self::write_state(&st);
    }

    fn load_state() -> Option<WindowState> {
        let path = Self::state_path()?;
        let raw = std::fs::read_to_string(&path).ok()?;
        toml::from_str::<WindowState>(&raw).ok()
    }

    fn write_state(st: &WindowState) {
        let Some(path) = Self::state_path() else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(raw) = toml::to_string_pretty(st) {
            let _ = std::fs::write(&path, raw);
        }
    }

    pub fn to_commented_toml(&self) -> String {
        let body = toml::to_string_pretty(self).unwrap_or_default();
        format!(
            "# Edda terminal configuration (~/.config/edda/config.toml)\n\
             # Reload live with Ctrl+Shift+,\n\
             # Themes: ghostty, catppuccin-mocha, kanagawa-wave, tokyo-night, nord, rose-pine, vesper\n\n\
             {body}"
        )
    }

    fn clamp(&mut self) {
        let def_font = FontConfig::default();
        let def_win = WindowConfig::default();
        self.font.size = clamp_finite(self.font.size, 8.0, 40.0, def_font.size);
        self.font.line_height =
            clamp_finite(self.font.line_height, 0.9, 2.0, def_font.line_height);
        self.terminal.scrollback_lines = self.terminal.scrollback_lines.clamp(100, 100_000);
        self.terminal.notify_long_command_secs = self.terminal.notify_long_command_secs.min(86_400);
        self.window.padding_x = clamp_finite(self.window.padding_x, 0.0, 64.0, def_win.padding_x);
        self.window.padding_y = clamp_finite(self.window.padding_y, 0.0, 64.0, def_win.padding_y);
        self.window.width = clamp_finite(
            self.window.width,
            MIN_WINDOW_WIDTH,
            MAX_WINDOW_WIDTH,
            def_win.width,
        );
        self.window.height = clamp_finite(
            self.window.height,
            MIN_WINDOW_HEIGHT,
            MAX_WINDOW_HEIGHT,
            def_win.height,
        );
    }
}

#[inline]
fn clamp_finite(val: f32, min: f32, max: f32, fallback: f32) -> f32 {
    if val.is_finite() {
        val.clamp(min, max)
    } else {
        fallback
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WindowState {
    width: f32,
    height: f32,
    #[serde(default)]
    theme: Option<String>,
}

impl Default for WindowState {
    fn default() -> Self {
        let defaults = WindowConfig::default();
        Self {
            width: defaults.width,
            height: defaults.height,
            theme: None,
        }
    }
}

/// Checks whether a GPUI [`KeyDownEvent`] matches a shortcut string like `"ctrl+shift+o"` or `"alt+left"`.
pub fn matches_shortcut(event: &KeyDownEvent, spec: &str) -> bool {
    let spec = spec.trim();
    if spec.is_empty() {
        return false;
    }

    let mut want_ctrl = false;
    let mut want_shift = false;
    let mut want_alt = false;
    let mut want_super = false;
    let mut want_key: Option<&str> = None;

    for raw_part in spec.split('+') {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }
        if part.eq_ignore_ascii_case("ctrl") || part.eq_ignore_ascii_case("control") {
            want_ctrl = true;
        } else if part.eq_ignore_ascii_case("shift") {
            want_shift = true;
        } else if part.eq_ignore_ascii_case("alt")
            || part.eq_ignore_ascii_case("opt")
            || part.eq_ignore_ascii_case("option")
        {
            want_alt = true;
        } else if part.eq_ignore_ascii_case("super")
            || part.eq_ignore_ascii_case("cmd")
            || part.eq_ignore_ascii_case("meta")
            || part.eq_ignore_ascii_case("win")
        {
            want_super = true;
        } else {
            want_key = Some(part);
        }
    }

    if want_key.is_none() && spec.ends_with('+') {
        want_key = Some("+");
    }

    let Some(expected_key) = want_key else {
        return false;
    };

    let ks = &event.keystroke;
    if ks.modifiers.control != want_ctrl
        || ks.modifiers.shift != want_shift
        || ks.modifiers.alt != want_alt
        || ks.modifiers.platform != want_super
    {
        return false;
    }

    if ks.key.eq_ignore_ascii_case(expected_key) {
        return true;
    }
    // Handle shifted punctuation aliases like "," vs "<" and "+" vs "plus".
    (expected_key == "," && (ks.key.eq_ignore_ascii_case("comma") || ks.key == "<"))
        || (expected_key == "+" && ks.key.eq_ignore_ascii_case("plus"))
        || (expected_key.eq_ignore_ascii_case("plus") && ks.key == "+")
}

#[cfg(test)]
mod tests {
    use gpui::{Keystroke, Modifiers};

    use super::*;

    fn mk(key: &str, modifiers: Modifiers) -> KeyDownEvent {
        KeyDownEvent {
            keystroke: Keystroke {
                modifiers,
                key: key.to_owned(),
                key_char: None,
            },
            is_held: false,
            prefer_character_input: false,
        }
    }

    #[test]
    fn parses_default_toml_and_matches_shortcuts() {
        let cfg = EddaConfig::default();
        let raw = cfg.to_commented_toml();
        let parsed: EddaConfig = toml::from_str(&raw).expect("valid toml");
        assert_eq!(parsed.font.family, "MesloLGS NF");
        assert_eq!(parsed.keybindings.focus_left, "alt+left");
        assert_eq!(parsed.keybindings.new_window, "ctrl+shift+n");

        let alt_left = mk(
            "left",
            Modifiers {
                alt: true,
                ..Default::default()
            },
        );
        assert!(matches_shortcut(&alt_left, &parsed.keybindings.focus_left));
        assert!(!matches_shortcut(
            &alt_left,
            &parsed.keybindings.focus_right
        ));

        let ctrl_shift_n = mk(
            "n",
            Modifiers {
                control: true,
                shift: true,
                ..Default::default()
            },
        );
        assert!(matches_shortcut(
            &ctrl_shift_n,
            &parsed.keybindings.new_window
        ));
        assert!(matches_shortcut(&ctrl_shift_n, " CTRL + SHIFT + N "));
        assert!(!matches_shortcut(&ctrl_shift_n, ""));

        let shifted_comma = mk(
            "<",
            Modifiers {
                control: true,
                shift: true,
                ..Default::default()
            },
        );
        assert!(matches_shortcut(
            &shifted_comma,
            &parsed.keybindings.reload_config
        ));

        let ctrl_plus = mk(
            "+",
            Modifiers {
                control: true,
                ..Default::default()
            },
        );
        assert!(matches_shortcut(&ctrl_plus, "ctrl++"));
        assert!(matches_shortcut(&ctrl_plus, "ctrl+plus"));

        let mut nan_cfg = EddaConfig::default();
        nan_cfg.font.size = f32::NAN;
        nan_cfg.window.width = f32::INFINITY;
        nan_cfg.terminal.scrollback_lines = 10;
        nan_cfg.terminal.notify_long_command_secs = 999_999;
        nan_cfg.clamp();
        assert_eq!(nan_cfg.font.size, FontConfig::default().size);
        assert_eq!(nan_cfg.window.width, WindowConfig::default().width);
        assert_eq!(nan_cfg.terminal.scrollback_lines, 100);
        assert_eq!(nan_cfg.terminal.notify_long_command_secs, 86_400);

        // Security defaults: control IPC disabled, shared-only scopes, notifications off.
        let def = EddaConfig::default();
        assert!(!def.control.enabled);
        assert!(def.control.allow_spawn);
        assert_eq!(def.control.allow_read, ControlScope::Shared);
        assert_eq!(def.control.allow_send, ControlScope::Shared);
        assert_eq!(def.terminal.notify_long_command_secs, 0);
    }
}
