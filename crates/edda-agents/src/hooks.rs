use super::*;
use crate::catalog::{Access, HookLayout};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Adapter {
    pub(super) agent: &'static Agent,
    pub key: &'static str,
    pub label: &'static str,
    pub adapter_id: &'static str,
    pub hook_event: &'static str,
    pub access: Access,
    pub(super) config: &'static str,
    pub(super) binary: &'static str,
    pub(super) proxy: Option<&'static str>,
    layout: HookLayout,
    events: &'static [String],
}

impl Adapter {
    pub(super) fn for_agent(agent: &'static Agent) -> Option<Self> {
        let hooks = agent.hooks.as_ref()?;
        let bridge = agent.bridge.as_ref()?;
        Some(Self {
            agent,
            key: &hooks.key,
            label: &hooks.label,
            adapter_id: &hooks.id,
            hook_event: &hooks.event,
            config: &hooks.file,
            binary: &bridge.binary,
            access: bridge.access,
            proxy: hooks.proxy.as_deref(),
            layout: hooks.layout,
            events: &hooks.turn_events,
        })
    }

    pub fn all() -> impl Iterator<Item = Self> {
        agent_catalog::agents().iter().filter_map(Self::for_agent)
    }

    pub fn find(name: &str) -> Option<Self> {
        Self::all().find(|a| a.agent.matches(name.trim()))
    }

    pub fn config_path(self) -> Option<PathBuf> {
        let profile = Profile::resolve(None, Default::default()).ok()?;
        let (base, path) = profile.hook_path(self);
        validate_path_within_base(base, &path).ok()?;
        Some(path)
    }

    pub fn required_guard(id: &str) -> Option<Self> {
        Self::all().find(|a| {
            a.access == Access::ManagedGuard && a.agent.bridge.as_ref().is_some_and(|b| b.id == id)
        })
    }

    pub(super) fn executable(self) -> Option<PathBuf> {
        let exe = std::env::current_exe().ok()?;
        let name = format!("{}{}", self.binary, std::env::consts::EXE_SUFFIX);
        find_executable(&name, exe.parent().into_iter().map(PathBuf::from))
    }

    pub fn hook_entry(self) -> Result<serde_json::Value, InstallError> {
        let path = self.executable().ok_or_else(|| {
            InstallError::Io(format!(
                "Install {} first and make it executable on PATH",
                self.binary
            ))
        })?;
        self.hook_entry_for(&path)
    }

    pub fn hook_entry_for(self, path: &Path) -> Result<serde_json::Value, InstallError> {
        let args = if self.access == Access::ManagedGuard {
            "managed-hook"
        } else {
            "hook"
        };
        let path = path
            .to_str()
            .ok_or_else(|| InstallError::Io("Non-UTF8 hook path".into()))?;
        let mut hook =
            serde_json::json!({"type":"command","command": format!("{} {args}", quote_path(path))});
        if self.access == Access::ManagedGuard {
            hook["onFailure"] = "block".into();
        }
        Ok(serde_json::json!({"matcher":"*", "hooks":[hook]}))
    }

    fn named_group(self, timeout: u32) -> Result<serde_json::Value, InstallError> {
        let path = self
            .executable()
            .ok_or_else(|| InstallError::Io(format!("Missing {}", self.binary)))?;
        let path = path
            .to_str()
            .ok_or_else(|| InstallError::Io("Non-UTF8 hook path".into()))?;
        let cmd = format!("{} turn-hook", quote_path(path));
        let mut group = serde_json::json!({"enabled": true});
        for event in std::iter::once(self.hook_event).chain(self.turn_events()) {
            group[event] =
                serde_json::json!([{ "type": "command", "command": cmd, "timeout": timeout }]);
        }
        Ok(group)
    }

    fn turn_events(self) -> impl Iterator<Item = &'static str> {
        self.events.iter().map(String::as_str)
    }

    fn turn_entry(self) -> Result<serde_json::Value, InstallError> {
        let path = self
            .executable()
            .ok_or_else(|| InstallError::Io(format!("Missing {}", self.binary)))?;
        let path = path
            .to_str()
            .ok_or_else(|| InstallError::Io("Non-UTF8 hook path".into()))?;
        Ok(
            serde_json::json!({"hooks":[{"type":"command","command":format!("{} turn-hook", quote_path(path))}]}),
        )
    }

    // The Plugins panel also writes hooks directly. Recheck all components
    // of the catalog path, including any nested profile directories.
    fn validate_hook_path(self, path: &Path) -> Result<(), InstallError> {
        let relative = Path::new(self.config);
        if path.ends_with(relative)
            && let Some(base) = path.ancestors().nth(relative.components().count())
        {
            return validate_destination(Some(base), path);
        }
        validate_destination(None, path)
    }

    pub fn update_hooks(
        self,
        path: &Path,
        install: bool,
        consent: &InstallConsent,
    ) -> Result<AtomicInstallResult, InstallError> {
        let edit = self.prepare_hooks(path, install, consent)?;
        Ok(edit.commit()?)
    }

    pub(super) fn prepare_hooks(
        self,
        path: &Path,
        install: bool,
        consent: &InstallConsent,
    ) -> Result<FileEdit, InstallError> {
        use edda_adapter_install::formats::{
            prepare_json_hooks, prepare_named_hook_group, prepare_remove_json_hooks,
        };
        if !consent.approved {
            return Err(InstallError::ConsentRequired);
        }
        self.validate_hook_path(path)?;
        if let HookLayout::NamedGroup { timeout } = self.layout {
            return prepare_named_hook_group(
                path,
                self.adapter_id,
                install.then(|| self.named_group(timeout)).transpose()?,
                consent,
            );
        }
        if install {
            let turn = self.turn_entry()?;
            let entries = std::iter::once((self.hook_event, self.hook_entry()?))
                .chain(self.turn_events().map(|event| (event, turn.clone())));
            prepare_json_hooks(path, self.adapter_id, entries, consent)
        } else {
            let events = std::iter::once(self.hook_event).chain(self.turn_events());
            prepare_remove_json_hooks(path, self.adapter_id, events, consent)
        }
    }

    pub fn hook_status(self, path: &Path) -> HookStatus {
        self.check_hooks(path, true)
    }

    // Existing managed guards remain valid before the user upgrades passive hooks.
    pub fn guard_status(self, path: &Path) -> HookStatus {
        self.check_hooks(path, false)
    }

    fn check_hooks(self, path: &Path, include_turn: bool) -> HookStatus {
        if self.validate_hook_path(path).is_err() {
            return HookStatus::Missing;
        }
        let Some(root) = std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        else {
            return HookStatus::Missing;
        };
        if let HookLayout::NamedGroup { timeout } = self.layout {
            return match root.get(self.adapter_id) {
                None => HookStatus::Missing,
                Some(group)
                    if self
                        .named_group(timeout)
                        .is_ok_and(|wanted| wanted == *group) =>
                {
                    HookStatus::Configured
                }
                _ => HookStatus::Stale,
            };
        }
        let mut entries = root["hooks"][self.hook_event]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|entry| entry["edda_adapter_id"] == self.adapter_id);
        let Some(entry) = entries.next() else {
            return HookStatus::Missing;
        };
        if entries.next().is_none()
            && self.hook_entry().is_ok_and(|expected| {
                entry["matcher"] == expected["matcher"] && entry["hooks"] == expected["hooks"]
            })
        {
            if include_turn
                && !self.turn_entry().is_ok_and(|turn| {
                    self.turn_events().all(|event| {
                        let mut entries = root["hooks"][event]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter(|entry| entry["edda_adapter_id"] == self.adapter_id);
                        entries.next().is_some_and(|entry| {
                            entry["hooks"] == turn["hooks"] && entry.get("matcher").is_none()
                        }) && entries.next().is_none()
                    })
                })
            {
                return HookStatus::Stale;
            }
            HookStatus::Configured
        } else {
            HookStatus::Stale
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookStatus {
    Missing,
    Stale,
    Configured,
}

impl HookStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Stale => "stale",
            Self::Configured => "configured",
        }
    }
}

fn quote_path(path: &str) -> String {
    format!("'{}'", path.replace('\'', "'\\''"))
}

#[cfg(test)]
mod tests;
