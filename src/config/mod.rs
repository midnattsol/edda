//! Sectioned TOML configuration (`~/.config/edda/config.toml`) and keybinding matcher.

mod shortcuts;

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize, de};

use crate::i18n::Language;
use crate::workspaces::WorkspaceConfig;

pub use shortcuts::matches_shortcut;

pub const MIN_FONT_SIZE: f32 = 8.0;
pub const MAX_FONT_SIZE: f32 = 40.0;
pub const MIN_LINE_HEIGHT: f32 = 0.9;
pub const MAX_LINE_HEIGHT: f32 = 2.0;
pub(crate) const MIN_WINDOW_WIDTH: f32 = 480.0;
const MAX_WINDOW_WIDTH: f32 = 4096.0;
pub(crate) const MIN_WINDOW_HEIGHT: f32 = 320.0;
const MAX_WINDOW_HEIGHT: f32 = 2160.0;
pub const MIN_WINDOW_OPACITY: f32 = 0.2;
pub const MAX_WINDOW_OPACITY: f32 = 1.0;
const DEFAULT_CURSOR_BLINK_INTERVAL_MS: u64 = 530;
const MIN_CURSOR_BLINK_INTERVAL_MS: u64 = 150;
const MAX_CURSOR_BLINK_INTERVAL_MS: u64 = 2_000;

fn default_opacity() -> f32 {
    1.0
}

fn default_cursor_blink_interval_ms() -> u64 {
    DEFAULT_CURSOR_BLINK_INTERVAL_MS
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CursorBlinkConfig {
    /// Respect terminal DECSCUSR blink bit (`1,3,5` blink; `2,4,6` steady).
    #[default]
    Auto,
    /// Always blink (unless hidden).
    On,
    /// Never blink.
    Off,
}

impl<'de> Deserialize<'de> for CursorBlinkConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> de::Visitor<'de> for V {
            type Value = CursorBlinkConfig;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bool or \"auto\"|\"on\"|\"off\"")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                Ok(if v {
                    CursorBlinkConfig::On
                } else {
                    CursorBlinkConfig::Off
                })
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                match v.trim().to_ascii_lowercase().as_str() {
                    "auto" => Ok(CursorBlinkConfig::Auto),
                    "on" | "true" => Ok(CursorBlinkConfig::On),
                    "off" | "false" => Ok(CursorBlinkConfig::Off),
                    other => Err(de::Error::unknown_variant(other, &["auto", "on", "off"])),
                }
            }
        }
        deserializer.deserialize_any(V)
    }
}

pub fn effective_cursor_blinking(cfg: CursorBlinkConfig, term_blinking: bool) -> bool {
    match cfg {
        CursorBlinkConfig::Auto => term_blinking,
        CursorBlinkConfig::On => true,
        CursorBlinkConfig::Off => false,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EddaConfig {
    /// Theme preset: carbon, ghostty, catppuccin-mocha, kanagawa-wave, tokyo-night, nord, rose-pine, vesper.
    pub theme: String,
    /// UI language: `"es"` (default) or `"en"`.
    pub language: Language,
    pub font: FontConfig,
    pub window: WindowConfig,
    pub terminal: TerminalConfig,
    pub control: ControlConfig,
    pub keybindings: KeybindingsConfig,
    #[serde(default)]
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub profiles: BTreeMap<String, crate::profiles::Profile>,
    #[serde(default)]
    pub workspaces: BTreeMap<String, WorkspaceConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub snippets: Vec<SnippetConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnippetConfig {
    pub name: String,
    pub text: String,
    #[serde(default)]
    pub run: bool,
    /// Optional category derived from the filename inside `~/.config/edda/snippets/<cat>.toml`.
    #[serde(skip)]
    pub category: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum SnippetFile {
    Multi { snippets: Vec<SnippetConfig> },
    Single(SnippetConfig),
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
    pub ligatures: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SessionPersistence {
    Never,
    Selected,
    Always,
}

impl SessionPersistence {
    pub const OPTIONS: [Self; 3] = [Self::Never, Self::Selected, Self::Always];

    pub fn uses_daemon(self) -> bool {
        self != Self::Never
    }

    pub fn keeps(self, marked: bool) -> bool {
        self == Self::Always || (self == Self::Selected && marked)
    }
}

fn deserialize_persistence<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<SessionPersistence, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Setting {
        Mode(SessionPersistence),
        Legacy(bool),
    }
    Ok(match Setting::deserialize(d)? {
        Setting::Mode(mode) => mode,
        Setting::Legacy(true) => SessionPersistence::Always,
        Setting::Legacy(false) => SessionPersistence::Never,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WindowConfig {
    pub width: f32,
    pub height: f32,
    pub padding_x: f32,
    pub padding_y: f32,
    #[serde(default = "default_opacity")]
    pub opacity: f32,
    #[serde(default)]
    pub blur: bool,
    pub confirm_close_running: bool,
    pub close_on_exit: bool,
    pub restore_session: bool,
    /// Which tabs to detach when closing a window. Older configs used a boolean.
    #[serde(deserialize_with = "deserialize_persistence")]
    pub persist_sessions: SessionPersistence,
    /// Auto-reap detached daemon PTYs untouched for this many days (default: 30; 0 disables expiry).
    pub daemon_detached_ttl_days: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TerminalConfig {
    pub scrollback_lines: usize,
    pub shell: Option<String>,
    /// Desktop notification threshold in seconds for background long commands (`0` = disabled).
    pub notify_long_command_secs: u64,
    #[serde(default)]
    pub cursor_blink: CursorBlinkConfig,
    #[serde(default = "default_cursor_blink_interval_ms")]
    pub cursor_blink_interval_ms: u64,
    #[serde(default)]
    pub shell_integration: bool,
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
    pub snippets: String,
    pub toggle_zoom: String,
    pub toggle_broadcast: String,
    pub jump_attention: String,
    pub mission_control: String,
    pub ssh_connect: String,
    pub rename_tab: String,
    pub open_settings: String,
    pub reload_config: String,
    pub cycle_theme: String,
}

impl Default for FontConfig {
    fn default() -> Self {
        Self {
            family: "MesloLGS NF".to_owned(),
            size: 14.0,
            line_height: 1.18,
            ligatures: true,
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
            opacity: 1.0,
            blur: false,
            confirm_close_running: true,
            close_on_exit: true,
            restore_session: false,
            persist_sessions: SessionPersistence::Selected,
            daemon_detached_ttl_days: 30,
        }
    }
}

impl TerminalConfig {
    /// Effective scrollback line limit passed to `rio-vt` (`0` = unlimited -> 1,000,000 lines).
    pub fn effective_scrollback_lines(&self) -> usize {
        if self.scrollback_lines == 0 {
            1_000_000
        } else {
            self.scrollback_lines
        }
    }
}

impl Default for TerminalConfig {
    fn default() -> Self {
        Self {
            scrollback_lines: 5_000,
            shell: None,
            notify_long_command_secs: 0,
            cursor_blink: CursorBlinkConfig::Auto,
            cursor_blink_interval_ms: DEFAULT_CURSOR_BLINK_INTERVAL_MS,
            shell_integration: false,
        }
    }
}

#[cfg(target_os = "macos")]
fn os_key(mac: &str, _other: &str) -> String {
    mac.to_owned()
}
#[cfg(not(target_os = "macos"))]
fn os_key(_mac: &str, other: &str) -> String {
    other.to_owned()
}

impl Default for KeybindingsConfig {
    fn default() -> Self {
        Self {
            new_window: os_key("cmd+n", "ctrl+shift+n"),
            new_tab: os_key("cmd+t", "ctrl+shift+t"),
            close_pane: os_key("cmd+w", "ctrl+shift+w"),
            split_right: os_key("cmd+d", "ctrl+shift+o"),
            split_down: os_key("cmd+shift+d", "ctrl+shift+e"),
            focus_left: "alt+left".to_owned(),
            focus_right: "alt+right".to_owned(),
            focus_up: "alt+up".to_owned(),
            focus_down: "alt+down".to_owned(),
            next_tab: "ctrl+tab".to_owned(),
            prev_tab: "ctrl+shift+tab".to_owned(),
            copy: os_key("cmd+c", "ctrl+shift+c"),
            copy_for_llm: os_key("cmd+shift+y", "ctrl+shift+y"),
            paste: os_key("cmd+v", "ctrl+shift+v"),
            paste_redacted: os_key("cmd+alt+v", "ctrl+alt+v"),
            search: os_key("cmd+f", "ctrl+shift+f"),
            live_filter: os_key("cmd+shift+g", "ctrl+shift+g"),
            toggle_diff: os_key("cmd+alt+d", "ctrl+shift+d"),
            history_search: "ctrl+r".to_owned(),
            command_palette: os_key("cmd+shift+p", "ctrl+shift+p"),
            snippets: os_key("cmd+shift+k", "ctrl+shift+k"),
            toggle_zoom: os_key("cmd+shift+enter", "ctrl+shift+z"),
            toggle_broadcast: os_key("cmd+shift+b", "ctrl+shift+b"),
            jump_attention: os_key("cmd+shift+space", "ctrl+shift+space"),
            mission_control: os_key("cmd+shift+m", "ctrl+shift+m"),
            ssh_connect: os_key("cmd+shift+s", "ctrl+shift+s"),
            rename_tab: "f2".to_owned(),
            open_settings: os_key("cmd+,", "ctrl+,"),
            reload_config: os_key("cmd+shift+,", "ctrl+shift+,"),
            cycle_theme: os_key("cmd+shift+l", "ctrl+shift+l"),
        }
    }
}

impl Default for EddaConfig {
    fn default() -> Self {
        Self {
            theme: crate::theme::DEFAULT_THEME.to_owned(),
            language: Language::default(),
            font: FontConfig::default(),
            window: WindowConfig::default(),
            terminal: TerminalConfig::default(),
            control: ControlConfig::default(),
            keybindings: KeybindingsConfig::default(),
            profiles: BTreeMap::new(),
            workspaces: BTreeMap::new(),
            snippets: Vec::new(),
        }
    }
}

static CONFIG_SAVE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

impl EddaConfig {
    pub fn config_path() -> Option<PathBuf> {
        crate::platform::config_dir().map(|d| d.join("config.toml"))
    }

    pub fn load_or_create() -> Self {
        let Some(path) = Self::config_path() else {
            return Self::default();
        };
        Self::load_or_create_at(&path)
    }

    /// Reads an existing configuration file without creating `config.toml` if missing.
    pub fn load_existing() -> Self {
        let Some(path) = Self::config_path() else {
            return Self::default();
        };
        Self::load_existing_at(&path)
    }

    fn parse_config_str(raw: &str, path: &Path) -> Self {
        match toml::from_str::<Self>(raw) {
            Ok(mut cfg) => {
                cfg.clamp();
                cfg
            }
            Err(err) => {
                eprintln!("edda: invalid config at {}: {err}", path.display());
                Self::default()
            }
        }
    }

    pub(crate) fn load_existing_at(path: &Path) -> Self {
        match std::fs::read_to_string(path) {
            Ok(raw) => Self::parse_config_str(&raw, path),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Self::default(),
            Err(err) => {
                eprintln!("edda: failed to read config at {}: {err}", path.display());
                Self::default()
            }
        }
    }

    pub(crate) fn load_or_create_at(path: &Path) -> Self {
        match std::fs::read_to_string(path) {
            Ok(raw) => Self::parse_config_str(&raw, path),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let default = Self::default();
                let _ = crate::platform::atomic_write(path, default.to_commented_toml().as_bytes());
                default
            }
            Err(err) => {
                eprintln!("edda: failed to read config at {}: {err}", path.display());
                Self::default()
            }
        }
    }

    pub fn save_to(&self, path: &std::path::Path) -> Result<(), String> {
        let _guard = CONFIG_SAVE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut copy = self.clone();
        copy.clamp();
        let rendered =
            toml::to_string_pretty(&copy).map_err(|err| format!("serialize config: {err}"))?;
        crate::platform::atomic_write(path, rendered.as_bytes())
    }

    pub fn save(&self) {
        if let Some(path) = Self::config_path() {
            let _ = self.save_to(&path);
        }
    }

    pub fn state_path() -> Option<PathBuf> {
        Self::config_path().map(|p| p.with_file_name("state.toml"))
    }

    pub fn snippets_dir() -> Option<PathBuf> {
        Self::config_path().map(|p| p.with_file_name("snippets"))
    }

    /// Loads snippets from `~/.config/edda/snippets/*.toml` (both single-snippet and multi-snippet
    /// `[[snippets]]` files) followed by any inline `[[snippets]]` in `config.toml`.
    pub fn load_all_snippets(&self) -> Vec<SnippetConfig> {
        let mut out = Self::snippets_dir()
            .map(|dir| load_snippets_from_dir(&dir))
            .unwrap_or_default();
        out.extend(self.snippets.iter().cloned());
        out
    }

    pub fn load_window_size(&self) -> (f32, f32) {
        if let Some(st) = Self::load_state() {
            return (
                clamp_finite(
                    st.width,
                    MIN_WINDOW_WIDTH,
                    MAX_WINDOW_WIDTH,
                    self.window.width,
                ),
                clamp_finite(
                    st.height,
                    MIN_WINDOW_HEIGHT,
                    MAX_WINDOW_HEIGHT,
                    self.window.height,
                ),
            );
        }
        (self.window.width, self.window.height)
    }

    pub fn save_window_size(width: f32, height: f32) {
        if !width.is_finite()
            || !height.is_finite()
            || width < MIN_WINDOW_WIDTH
            || height < MIN_WINDOW_HEIGHT
        {
            return;
        }
        let st = WindowState {
            width: width.round(),
            height: height.round(),
        };
        Self::write_state(&st);
    }

    fn load_state() -> Option<WindowState> {
        toml::from_str::<WindowState>(&std::fs::read_to_string(Self::state_path()?).ok()?).ok()
    }

    fn write_state(st: &WindowState) {
        let Some(path) = Self::state_path() else {
            return;
        };
        Self::write_state_at(&path, st);
    }

    fn write_state_at(path: &Path, st: &WindowState) {
        if let Ok(raw) = toml::to_string_pretty(st) {
            let _ = crate::platform::atomic_write(path, raw.as_bytes());
        }
    }

    pub fn to_commented_toml(&self) -> String {
        let body = toml::to_string_pretty(self).unwrap_or_default();
        format!(
            "# Edda terminal configuration (~/.config/edda/config.toml)\n\
             # Reload live with Ctrl+Shift+,\n\
             # Themes: carbon, ghostty, catppuccin-mocha, kanagawa-wave, tokyo-night, nord, rose-pine, vesper\n\
             # Language: \"es\" or \"en\"\n\
             # Named workspaces: [workspaces.<name>] with root and [[workspaces.<name>.tabs]]\n\n\
             {body}"
        )
    }

    pub(crate) fn clamp(&mut self) {
        let (df, dw) = (FontConfig::default(), WindowConfig::default());
        self.font.size = clamp_finite(self.font.size, MIN_FONT_SIZE, MAX_FONT_SIZE, df.size);
        self.font.line_height = clamp_finite(
            self.font.line_height,
            MIN_LINE_HEIGHT,
            MAX_LINE_HEIGHT,
            df.line_height,
        );
        if self.terminal.scrollback_lines != 0 {
            self.terminal.scrollback_lines = self.terminal.scrollback_lines.clamp(100, 100_000);
        }
        self.terminal.notify_long_command_secs = self.terminal.notify_long_command_secs.min(86_400);
        self.terminal.cursor_blink_interval_ms = self
            .terminal
            .cursor_blink_interval_ms
            .clamp(MIN_CURSOR_BLINK_INTERVAL_MS, MAX_CURSOR_BLINK_INTERVAL_MS);
        self.window.padding_x = clamp_finite(self.window.padding_x, 0.0, 64.0, dw.padding_x);
        self.window.padding_y = clamp_finite(self.window.padding_y, 0.0, 64.0, dw.padding_y);
        self.window.opacity = clamp_finite(
            self.window.opacity,
            MIN_WINDOW_OPACITY,
            MAX_WINDOW_OPACITY,
            dw.opacity,
        );
        self.window.width = clamp_finite(
            self.window.width,
            MIN_WINDOW_WIDTH,
            MAX_WINDOW_WIDTH,
            dw.width,
        );
        self.window.height = clamp_finite(
            self.window.height,
            MIN_WINDOW_HEIGHT,
            MAX_WINDOW_HEIGHT,
            dw.height,
        );
    }
}

fn load_snippets_from_dir(dir: &std::path::Path) -> Vec<SnippetConfig> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("toml"))
        .collect();
    files.sort();
    let mut out = Vec::new();
    for path in files {
        let category = path
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(parsed) = toml::from_str::<SnippetFile>(&raw) else {
            continue;
        };
        let list = match parsed {
            SnippetFile::Multi { snippets } => snippets,
            SnippetFile::Single(one) => vec![one],
        };
        for mut snip in list {
            if !snip.name.trim().is_empty() && !snip.text.is_empty() {
                snip.category = category.clone();
                out.push(snip);
            }
        }
    }
    out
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistence_modes_and_legacy_settings() {
        use SessionPersistence::*;
        for (value, mode) in [
            ("true", Always),
            ("false", Never),
            ("\"selected\"", Selected),
            ("\"never\"", Never),
            ("\"always\"", Always),
        ] {
            let config: WindowConfig =
                toml::from_str(&format!("persist_sessions = {value}")).unwrap();
            assert_eq!(config.persist_sessions, mode);
        }
        let empty: WindowConfig = toml::from_str("").unwrap();
        assert_eq!(empty.persist_sessions, Selected);
        assert!(!Never.keeps(true) && !Never.keeps(false));
        assert!(Selected.keeps(true) && !Selected.keeps(false));
        assert!(Always.keeps(true) && Always.keeps(false));
    }

    #[test]
    fn parses_default_toml_clamps_values_and_keeps_security_defaults() {
        let parsed: EddaConfig =
            toml::from_str(&EddaConfig::default().to_commented_toml()).expect("valid toml");
        assert_eq!(parsed.theme, "carbon");
        assert_eq!(parsed.font.family, "MesloLGS NF");
        assert!(parsed.font.ligatures);
        assert_eq!(parsed.language, Language::Es);
        assert_eq!(parsed.window.opacity, 1.0);
        assert!(!parsed.window.restore_session);
        assert_eq!(parsed.window.persist_sessions, SessionPersistence::Selected);
        assert_eq!(parsed.window.daemon_detached_ttl_days, 30);
        assert_eq!(parsed.terminal.cursor_blink, CursorBlinkConfig::Auto);
        assert_eq!(parsed.terminal.cursor_blink_interval_ms, 530);
        assert!(!parsed.terminal.shell_integration);
        assert!(!parsed.control.enabled);
        assert!(parsed.control.allow_spawn);
        assert_eq!(parsed.control.allow_read, ControlScope::Shared);
        assert_eq!(parsed.control.allow_send, ControlScope::Shared);

        let mut bad = EddaConfig::default();
        bad.font.size = f32::NAN;
        bad.window.width = f32::INFINITY;
        bad.window.opacity = f32::NAN;
        bad.terminal.scrollback_lines = 10;
        bad.terminal.notify_long_command_secs = 999_999;
        bad.terminal.cursor_blink_interval_ms = 20;
        bad.clamp();
        assert_eq!(bad.font.size, FontConfig::default().size);
        assert_eq!(bad.window.width, WindowConfig::default().width);
        assert_eq!(bad.window.opacity, 1.0);
        assert_eq!(bad.terminal.scrollback_lines, 100);
        assert_eq!(bad.terminal.notify_long_command_secs, 86_400);
        assert_eq!(bad.terminal.cursor_blink_interval_ms, 150);

        bad.window.opacity = 0.05;
        bad.terminal.cursor_blink_interval_ms = 10_000;
        bad.terminal.scrollback_lines = 0;
        bad.clamp();
        assert_eq!(bad.window.opacity, 0.2);
        assert_eq!(bad.terminal.cursor_blink_interval_ms, 2_000);
        assert_eq!(bad.terminal.scrollback_lines, 0);
        assert_eq!(bad.terminal.effective_scrollback_lines(), 1_000_000);
    }

    #[test]
    fn backwards_compatible_with_legacy_config_and_parses_blink_and_lang() {
        let mut cfg: EddaConfig = toml::from_str(
            "theme = \"nord\"\n[window]\nwidth = 1024.0\n[terminal]\nscrollback_lines = 8000\n",
        )
        .unwrap();
        cfg.clamp();
        assert_eq!(
            (cfg.theme.as_str(), cfg.language, cfg.window.opacity),
            ("nord", Language::Es, 1.0)
        );
        assert_eq!(
            (
                cfg.terminal.cursor_blink,
                cfg.terminal.cursor_blink_interval_ms,
                cfg.terminal.shell_integration
            ),
            (CursorBlinkConfig::Auto, 530, false)
        );
        assert!(cfg.workspaces.is_empty());

        let mut custom: EddaConfig = toml::from_str("language = \"en\"\n[window]\nopacity = 0.85\n[terminal]\ncursor_blink = true\nshell_integration = true\n").unwrap();
        custom.clamp();
        assert_eq!(
            (
                custom.language,
                custom.terminal.cursor_blink,
                custom.terminal.shell_integration
            ),
            (Language::En, CursorBlinkConfig::On, true)
        );
        assert!((custom.window.opacity - 0.85).abs() < 1e-6);

        let off_cfg: EddaConfig = toml::from_str("[terminal]\ncursor_blink = false\n").unwrap();
        assert_eq!(off_cfg.terminal.cursor_blink, CursorBlinkConfig::Off);
        assert!(effective_cursor_blinking(CursorBlinkConfig::Auto, true));
        assert!(!effective_cursor_blinking(CursorBlinkConfig::Auto, false));
        assert!(effective_cursor_blinking(CursorBlinkConfig::On, false));
        assert!(!effective_cursor_blinking(CursorBlinkConfig::Off, true));
    }

    #[test]
    fn loads_single_and_multi_snippet_files_and_skips_empty_in_config() {
        let tmp = std::env::temp_dir().join(format!("edda-snippets-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(
            tmp.join("git.toml"),
            "name = \"Status\"\ntext = \"git status -sb\"\nrun = true\n",
        )
        .unwrap();
        std::fs::write(
            tmp.join("ai.toml"),
            "[[snippets]]\nname = \"Audit\"\ntext = \"Audita esto\"\nrun = false\n\
             [[snippets]]\nname = \"Review\"\ntext = \"Revisa PR\"\n",
        )
        .unwrap();
        std::fs::write(tmp.join("ignore.txt"), "not toml").unwrap();

        let loaded = load_snippets_from_dir(&tmp);
        assert_eq!(loaded.len(), 3);
        assert_eq!(loaded[0].category.as_deref(), Some("ai"));
        assert_eq!(loaded[0].name, "Audit");
        assert_eq!(loaded[1].name, "Review");
        assert_eq!(loaded[2].category.as_deref(), Some("git"));
        assert_eq!(loaded[2].name, "Status");
        assert!(loaded[2].run);

        let serialized = toml::to_string_pretty(&EddaConfig::default()).unwrap();
        assert!(!serialized.contains("snippets = []"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn load_or_create_at_only_writes_on_not_found_and_write_state_is_atomic() {
        let root = std::env::temp_dir().join(format!(
            "edda-cfg-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        // 1. NotFound creates defaults atomically.
        let missing_cfg = root.join("nested").join("config.toml");
        let cfg = EddaConfig::load_or_create_at(&missing_cfg);
        assert_eq!(cfg.theme, EddaConfig::default().theme);
        assert!(missing_cfg.is_file());

        // 2. Invalid TOML returns default without overwriting user's file.
        let invalid_cfg = root.join("broken.toml");
        let broken_body = "this is = [not valid toml\n";
        std::fs::write(&invalid_cfg, broken_body).unwrap();
        let cfg2 = EddaConfig::load_or_create_at(&invalid_cfg);
        assert_eq!(cfg2.theme, EddaConfig::default().theme);
        assert_eq!(std::fs::read_to_string(&invalid_cfg).unwrap(), broken_body);

        // 3. IsADirectory (non-NotFound error) does not remove or overwrite directory.
        let dir_as_cfg = root.join("dir_as_config.toml");
        std::fs::create_dir_all(&dir_as_cfg).unwrap();
        let marker = dir_as_cfg.join("keep.txt");
        std::fs::write(&marker, "keep").unwrap();
        let _ = EddaConfig::load_or_create_at(&dir_as_cfg);
        assert!(dir_as_cfg.is_dir());
        assert_eq!(std::fs::read_to_string(&marker).unwrap(), "keep");

        // 4. PermissionDenied (when not running as root) does not overwrite file.
        #[cfg(unix)]
        if unsafe { libc::geteuid() } != 0 {
            use std::os::unix::fs::PermissionsExt;
            let locked_cfg = root.join("locked.toml");
            let original = "theme = \"nord\"\n";
            std::fs::write(&locked_cfg, original).unwrap();
            std::fs::set_permissions(&locked_cfg, std::fs::Permissions::from_mode(0o000)).unwrap();
            let _ = EddaConfig::load_or_create_at(&locked_cfg);
            std::fs::set_permissions(&locked_cfg, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(std::fs::read_to_string(&locked_cfg).unwrap(), original);
        }

        // 5. write_state_at writes atomically with no leftover temp files.
        let state_path = root.join("state_dir").join("state.toml");
        let st = WindowState {
            width: 1280.0,
            height: 800.0,
        };
        EddaConfig::write_state_at(&state_path, &st);
        let parsed: WindowState =
            toml::from_str(&std::fs::read_to_string(&state_path).unwrap()).unwrap();
        assert_eq!((parsed.width, parsed.height), (1280.0, 800.0));
        let leftovers: Vec<_> = std::fs::read_dir(state_path.parent().unwrap())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");

        // 6. load_existing_at reads existing files without creating missing files.
        let uncreated_cfg = root.join("never_created").join("config.toml");
        let cfg_missing = EddaConfig::load_existing_at(&uncreated_cfg);
        assert_eq!(cfg_missing.theme, EddaConfig::default().theme);
        assert!(!uncreated_cfg.exists());
        let existing_cfg = root.join("existing.toml");
        std::fs::write(&existing_cfg, "theme = \"nord\"\n").unwrap();
        let cfg_loaded = EddaConfig::load_existing_at(&existing_cfg);
        assert_eq!(cfg_loaded.theme, "nord");

        // 7. Concurrent save_to calls remain serialized and produce valid TOML.
        let concurrent_cfg = root.join("concurrent.toml");
        std::thread::scope(|s| {
            for idx in 0..8usize {
                let path = &concurrent_cfg;
                s.spawn(move || {
                    let cfg = EddaConfig {
                        theme: if idx.is_multiple_of(2) {
                            "nord"
                        } else {
                            "vesper"
                        }
                        .to_owned(),
                        ..Default::default()
                    };
                    cfg.save_to(path).unwrap();
                });
            }
        });
        let final_cfg = EddaConfig::load_existing_at(&concurrent_cfg);
        assert!(final_cfg.theme == "nord" || final_cfg.theme == "vesper");

        let _ = std::fs::remove_dir_all(&root);
    }
}
