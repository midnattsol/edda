//! Ownership and lifecycle of a local Edda MCP server and its optional command record.
//! Inspect, update and remove all use the same test for ownership.

mod json;
mod toml_stdio;

use super::*;
use serde::{Deserialize, Serialize};

const FORWARDED_ENV: [&str; 3] = ["EDDA_SOCKET", "EDDA_PANE_ID", "XDG_RUNTIME_DIR"];

#[derive(Debug, PartialEq, Eq)]
enum Entry {
    Absent,
    Foreign,
    Managed { complete: bool },
}

/// The adjacent record is required when the schema forbids a marker
/// or the user has selected an executable override.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandRecord {
    edda_adapter_id: String,
    installed_command: String,
    custom_edda_bin: bool,
}

impl CommandRecord {
    fn read(kind: Harness, file: &FileEdit) -> Result<Option<Self>, InstallError> {
        let Some(bytes) = file.original() else {
            return Ok(None);
        };
        let state = serde_json::from_slice::<Self>(bytes).ok().filter(|state| {
            state.edda_adapter_id == kind.mcp_managed_id()
                && !state.installed_command.trim().is_empty()
                && (state.custom_edda_bin || kind.mcp.format == McpFormat::JsonLocal)
        });
        state.map(Some).ok_or_else(|| {
            InstallError::OverwriteRequiresConsent(format!(
                "unrecognized Edda state file at {}",
                file.path().display()
            ))
        })
    }
}

pub(super) fn record_path(path: &Path) -> Result<PathBuf, InstallError> {
    let name = path.file_name().ok_or_else(|| {
        InstallError::UnsafeTargetPath(format!("expected a config filename at {}", path.display()))
    })?;
    let mut record = std::ffi::OsString::from(".");
    record.push(name);
    record.push(".edda-state.json");
    Ok(path.with_file_name(record))
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Command<'a> {
    /// Settings refreshes and ordinary status checks honor saved overrides.
    Saved,
    Default,
    Explicit(&'a str),
}

struct Server {
    kind: Harness,
    config: FileEdit,
    record: FileEdit,
    saved: Option<CommandRecord>,
    default_command: String,
    document: Document,
    entry: Entry,
}

enum Document {
    Toml(toml_edit::DocumentMut),
    Json(serde_json::Value),
}

impl Server {
    fn read(kind: Harness, path: &Path) -> Result<Self, InstallError> {
        let config = FileEdit::read(path)?;
        let mut record = FileEdit::read(&record_path(path)?)?;
        record.temporary_backup();
        let saved = CommandRecord::read(kind, &record)?;
        let default = resolve_edda_mcp_command();
        let known_command = saved
            .as_ref()
            .map(|s| s.installed_command.as_str())
            .or_else(|| (kind.mcp.format != McpFormat::JsonLocal).then_some(default.as_str()));
        let raw = config.original().unwrap_or_default();
        let (document, entry) = match kind.mcp.format {
            McpFormat::TomlStdio => {
                let (doc, entry) = toml_stdio::read(raw, kind.mcp, known_command)?;
                (Document::Toml(doc), entry)
            }
            McpFormat::JsonStdio | McpFormat::JsonLocal => {
                let (doc, entry) = json::read(raw, kind, known_command)?;
                (Document::Json(doc), entry)
            }
        };
        Ok(Self {
            kind,
            config,
            record,
            saved,
            default_command: default,
            document,
            entry,
        })
    }

    fn desired(&self, command: Command<'_>) -> (String, bool) {
        match command {
            Command::Explicit(value) => (value.to_owned(), true),
            Command::Saved
                if let Some(saved) = &self.saved
                    && saved.custom_edda_bin =>
            {
                (saved.installed_command.clone(), true)
            }
            _ => (self.default_command.clone(), false),
        }
    }

    fn configured(&self, desired: &str) -> bool {
        self.entry == Entry::Managed { complete: true }
            && self.saved.as_ref().map_or_else(
                || desired == self.default_command,
                |record| record.installed_command == desired,
            )
    }

    fn update(&mut self, command: Option<&str>) -> Result<(), InstallError> {
        let bytes = match &mut self.document {
            Document::Toml(doc) => toml_stdio::update(doc, self.kind.mcp, command)?,
            Document::Json(doc) => json::update(doc, self.kind, command)?,
        };
        self.config.replace(bytes);
        Ok(())
    }

    fn install(
        &mut self,
        command: Command<'_>,
        consent: &InstallConsent,
    ) -> Result<(), InstallError> {
        if self.entry == Entry::Foreign {
            return Err(InstallError::OverwriteRequiresConsent(format!(
                "preserving an unrecognized or modified MCP server 'edda' in {}",
                self.config.path().display()
            )));
        }
        let (desired, custom) = self.desired(command);
        if desired.trim().is_empty() {
            return Err(InstallError::ParseError("empty MCP command".into()));
        }
        if !self.configured(&desired) {
            self.update(Some(&desired))?;
        }
        if custom || self.kind.mcp.format == McpFormat::JsonLocal {
            let state = CommandRecord {
                edda_adapter_id: self.kind.mcp_managed_id().to_owned(),
                installed_command: desired,
                custom_edda_bin: custom,
            };
            if self.saved.as_ref() != Some(&state) {
                self.record.replace(json::encode(&state)?);
            }
        } else {
            self.record.remove();
        }
        if !consent.allow_overwrite
            && (self.entry != Entry::Absent || self.saved.is_some())
            && (self.config.modified() || self.record.modified())
        {
            return Err(InstallError::OverwriteRequiresConsent(
                self.config.path().display().to_string(),
            ));
        }
        Ok(())
    }

    fn uninstall(&mut self) -> Result<(), InstallError> {
        match self.entry {
            Entry::Foreign => return Ok(()),
            Entry::Managed { .. } => self.update(None)?,
            Entry::Absent => {}
        }
        self.record.remove();
        Ok(())
    }
}

pub(super) fn status(kind: Harness, path: &Path, command: Command<'_>) -> ConfigStatus {
    let Ok(server) = Server::read(kind, path) else {
        return ConfigStatus::Missing;
    };
    match server.entry {
        Entry::Absent | Entry::Foreign => ConfigStatus::Missing,
        Entry::Managed { .. } if server.configured(&server.desired(command).0) => {
            ConfigStatus::Configured
        }
        Entry::Managed { .. } => ConfigStatus::Stale,
    }
}

pub(super) fn prepare(
    kind: Harness,
    path: &Path,
    install: bool,
    command: Command<'_>,
    consent: &InstallConsent,
) -> Result<[FileEdit; 2], InstallError> {
    if !consent.approved {
        return Err(InstallError::ConsentRequired);
    }
    let mut server = Server::read(kind, path)?;
    if install {
        server.install(command, consent)?;
    } else {
        server.uninstall()?;
    }
    Ok([server.config, server.record])
}
