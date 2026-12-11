//! TOML configuration loader for Edda (`~/.config/edda/config.toml`).

use std::path::PathBuf;

use directories::ProjectDirs;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EddaConfig {
    /// Theme preset name: "catppuccin-mocha", "kanagawa-wave", "tokyo-night", "nord", "rose-pine", "vesper".
    pub theme: String,
    /// Monospace font family name.
    pub font_family: String,
    /// Base font size in pixels.
    pub font_size: f32,
    /// Line height multiplier.
    pub line_height: f32,
    /// Maximum scrollback lines per terminal pane (keeps memory strictly bounded).
    pub scrollback_lines: usize,
    /// Horizontal terminal viewport padding in pixels.
    pub padding_x: f32,
    /// Vertical terminal viewport padding in pixels.
    pub padding_y: f32,
    /// Initial window width in pixels.
    pub window_width: f32,
    /// Initial window height in pixels.
    pub window_height: f32,
    /// Optional shell executable override (defaults to `$SHELL`).
    pub shell: Option<String>,
}

impl Default for EddaConfig {
    fn default() -> Self {
        Self {
            theme: "catppuccin-mocha".to_owned(),
            font_family: "MesloLGS NF".to_owned(),
            font_size: 13.5,
            line_height: 1.18,
            scrollback_lines: 5_000,
            padding_x: 12.0,
            padding_y: 8.0,
            window_width: 1180.0,
            window_height: 760.0,
            shell: None,
        }
    }
}

impl EddaConfig {
    pub fn config_path() -> Option<PathBuf> {
        ProjectDirs::from("", "", "edda").map(|dirs| dirs.config_dir().join("config.toml"))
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
        if let Ok(serialized) = toml::to_string_pretty(&default) {
            let header = "# Edda terminal configuration\n\
                          # Themes: catppuccin-mocha, kanagawa-wave, tokyo-night, nord, rose-pine, vesper\n\n";
            let _ = std::fs::write(&path, format!("{header}{serialized}"));
        }
        default
    }

    fn clamp(&mut self) {
        self.font_size = self.font_size.clamp(8.0, 40.0);
        self.line_height = self.line_height.clamp(0.9, 2.0);
        self.scrollback_lines = self.scrollback_lines.clamp(100, 100_000);
        self.padding_x = self.padding_x.clamp(0.0, 64.0);
        self.padding_y = self.padding_y.clamp(0.0, 64.0);
        self.window_width = self.window_width.clamp(480.0, 4096.0);
        self.window_height = self.window_height.clamp(320.0, 2160.0);
    }
}
