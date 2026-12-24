use super::*;

impl EddaConfig {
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
        let _ = self.migrate();
    }

    /// Runs versioned, idempotent `config.toml` migrations in place, preserving all
    /// existing user settings, profiles, groups, workspaces, and opt-outs.
    pub fn migrate(&mut self) -> MigrationReport {
        let from_version = self.config_schema_version;
        let mut migrated_profiles = Vec::new();
        let mut normalized_fields = 0usize;
        let mut changed = false;

        // v0 -> v1: legacy `profile.production = true` one-time migration preserving user opt-out.
        for (id, profile) in &self.profiles {
            if profile.production && !self.security.migrated_production_profiles.contains(id) {
                self.security
                    .migrated_production_profiles
                    .insert(id.clone());
                self.security.auto_protect_profile_ids.insert(id.clone());
                migrated_profiles.push(id.clone());
                changed = true;
            }
        }

        if self.config_schema_version < 1 {
            let before_len = self.plugins.search_paths.len();
            self.plugins.search_paths.retain(|p| !p.trim().is_empty());
            for path in &mut self.plugins.search_paths {
                let trimmed = path.trim().to_owned();
                if &trimmed != path {
                    *path = trimmed;
                    normalized_fields += 1;
                    changed = true;
                }
            }
            if self.plugins.search_paths.len() != before_len {
                normalized_fields += before_len - self.plugins.search_paths.len();
                changed = true;
            }
        }

        // v1 -> v2: normalize sandbox host allowlist & audit bounds, bump schema version.
        if self.config_schema_version < CURRENT_CONFIG_SCHEMA_VERSION {
            let mut normalized_hosts = Vec::new();
            let mut seen_hosts = BTreeSet::new();
            for host in &self.security.sandbox.allowed_hosts {
                let clean = host.trim().to_ascii_lowercase();
                if !clean.is_empty() && seen_hosts.insert(clean.clone()) {
                    normalized_hosts.push(clean);
                }
            }
            if normalized_hosts != self.security.sandbox.allowed_hosts {
                self.security.sandbox.allowed_hosts = normalized_hosts;
                normalized_fields += 1;
            }

            let clamped_mb = self.security.audit.max_file_mb.clamp(1, 256);
            if clamped_mb != self.security.audit.max_file_mb {
                self.security.audit.max_file_mb = clamped_mb;
                normalized_fields += 1;
            }
            let clamped_rotated = self.security.audit.max_rotated_files.clamp(1, 64);
            if clamped_rotated != self.security.audit.max_rotated_files {
                self.security.audit.max_rotated_files = clamped_rotated;
                normalized_fields += 1;
            }

            self.config_schema_version = CURRENT_CONFIG_SCHEMA_VERSION;
            changed = true;
        }

        MigrationReport {
            from_version,
            to_version: self.config_schema_version,
            migrated_profiles,
            normalized_fields,
            changed,
        }
    }

    /// Loads and migrates an updated `config.toml` from `path` for live hot-reload
    /// without killing running shells (`requires_shell_restart == false`), refusing
    /// configs containing plaintext secrets.
    pub fn prepare_hot_reload_from(
        &self,
        path: &Path,
    ) -> Result<(Self, ConfigReloadDelta), String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("read config at {}: {e}", path.display()))?;
        let mut next: Self =
            toml::from_str(&raw).map_err(|e| format!("parse config at {}: {e}", path.display()))?;
        let migration = next.migrate();
        next.clamp();
        next.validate_no_plaintext_secrets()?;
        let delta = self.diff_hot_reload(&next, migration);
        Ok((next, delta))
    }

    pub fn diff_hot_reload(&self, next: &Self, migration: MigrationReport) -> ConfigReloadDelta {
        let theme_changed = self.theme != next.theme;
        let language_changed = self.language != next.language;
        let font_changed = self.font.family != next.font.family
            || (self.font.size - next.font.size).abs() > f32::EPSILON
            || (self.font.line_height - next.font.line_height).abs() > f32::EPSILON
            || self.font.ligatures != next.font.ligatures;
        let window_appearance_changed = (self.window.opacity - next.window.opacity).abs()
            > f32::EPSILON
            || self.window.blur != next.window.blur;
        let terminal_scrollback_changed =
            self.terminal.scrollback_lines != next.terminal.scrollback_lines;
        let control_changed = self.control.enabled != next.control.enabled
            || self.control.allow_spawn != next.control.allow_spawn
            || self.control.allow_read != next.control.allow_read
            || self.control.allow_send != next.control.allow_send;
        let security_changed = self.security != next.security;
        let plugins_changed = self.plugins != next.plugins;
        let profiles_changed = self.profiles != next.profiles;
        let groups_changed = self.groups != next.groups;
        let workspaces_changed = self.workspaces != next.workspaces;
        let policy_revision_bump_needed = security_changed
            || plugins_changed
            || profiles_changed
            || groups_changed
            || workspaces_changed;

        ConfigReloadDelta {
            theme_changed,
            language_changed,
            font_changed,
            window_appearance_changed,
            terminal_scrollback_changed,
            control_changed,
            security_changed,
            plugins_changed,
            profiles_changed,
            groups_changed,
            workspaces_changed,
            policy_revision_bump_needed,
            requires_shell_restart: false,
            migration,
        }
    }
}
