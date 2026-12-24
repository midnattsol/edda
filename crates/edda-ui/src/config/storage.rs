use super::*;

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

    pub(super) fn parse_config_str(raw: &str, path: &Path) -> Self {
        match toml::from_str::<Self>(raw) {
            Ok(mut cfg) => {
                cfg.clamp();
                if let Err(err) = cfg.validate_no_plaintext_secrets() {
                    eprintln!("edda: {err} (redacting in memory)");
                    let _ = cfg.redact_plaintext_secrets();
                }
                cfg
            }
            Err(err) => {
                eprintln!("edda: invalid config at {}: {err}", path.display());
                Self::default()
            }
        }
    }

    pub fn load_existing_at(path: &Path) -> Self {
        match Self::default().prepare_hot_reload_from(path) {
            Ok((cfg, _delta)) => cfg,
            Err(err) => match std::fs::read_to_string(path) {
                Ok(raw) => {
                    eprintln!(
                        "edda: hot-reload validation note at {}: {err}",
                        path.display()
                    );
                    Self::parse_config_str(&raw, path)
                }
                Err(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => Self::default(),
                Err(io_err) => {
                    eprintln!(
                        "edda: failed to read config at {}: {io_err}",
                        path.display()
                    );
                    Self::default()
                }
            },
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
        copy.validate_no_plaintext_secrets()?;
        let rendered =
            toml::to_string_pretty(&copy).map_err(|err| format!("serialize config: {err}"))?;
        if redact_secrets(&rendered).1 > 0 {
            return Err(
                "Refused to persist config.toml containing plaintext secret-like values; \
                 store secrets in the OS keyring and reference variable names in [profiles.<id>.secrets]"
                    .to_owned(),
            );
        }
        crate::platform::atomic_write(path, rendered.as_bytes())
    }

    pub fn save(&self) {
        if let Some(path) = Self::config_path()
            && let Err(err) = self.save_to(&path)
        {
            eprintln!("edda: failed to save config: {err}");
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

    pub(super) fn write_state_at(path: &Path, st: &WindowState) {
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
}

pub(super) fn load_snippets_from_dir(dir: &std::path::Path) -> Vec<SnippetConfig> {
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct WindowState {
    pub(super) width: f32,
    pub(super) height: f32,
}
