use super::*;

pub(super) const EDDA_TIELINE_SKILL_DIR: &str = "edda-tieline";
pub(super) const EDDA_TIELINE_SKILL_FILE: &str = "SKILL.md";
pub(super) const EDDA_TIELINE_SKILL_MANAGED_ID: &str = "com.edda.skill.edda-tieline";

const EDDA_TIELINE_SKILL_TEMPLATE: &str = r#"---
name: edda-tieline
description: Discover, observe, wait on turns, and safely interact with Edda terminal panes via Tieline MCP or `edda ctl`.
---
<!-- edda_adapter_id: {{SKILL_MANAGED_ID}}; tieline_version: {{TIELINE_VERSION}}; edda_version: {{EDDA_VERSION}} -->

# Edda + Tieline ({{TIELINE_VERSION}}) Terminal Orchestration

Use Edda's Tieline MCP server (`tieline_read`, `tieline_write`) or `edda ctl` to inspect and coordinate live Edda terminal panes without guessing pane IDs or polling blindly.

## 1. Discover Instances & Identify Your Caller Pane
- List live Edda instances: `tieline_read(service="hub", op="list")` (or `op="refresh"` to rescan).
- Identify the current instance, socket, window, and your own caller `pane_id` (resolved from OS peer PID even if `EDDA_PANE_ID` is unset):
  - MCP: `tieline_read(service="edda", op="whoami")` (or the instance's `service_id`, e.g. `edda@<pid>`)
  - CLI: `edda ctl id` (alias: `edda ctl whoami`)
- Inherited `EDDA_SOCKET` and `EDDA_PANE_ID` identify your own pane when launched inside Edda.

## 2. Observe Panes & Output (Secret-Redacted)
- List panes or check status (`status`, `agent_state`, `turn_id`):
  - MCP: `tieline_read(service="edda", op="list")` / `tieline_read(service="edda", op="status", params={"pane_id": <id>})`
  - CLI: `edda ctl list` / `edda ctl status [<id>]`
- Read terminal output incrementally (Edda's Secret Shield redacts secrets automatically):
  - MCP: `tieline_read(service="edda", op="read", params={"pane_id": <id>, "cursor": <n>, "direction": "forward", "max_bytes": 16384})`
  - CLI: `edda ctl read <id> [--cursor <n> --forward]`

## 3. Turn-Synchronized Waiting (Avoid Blind Sleep/Polling)
- Before submitting work to another agent pane, read `turn_id` from `status`.
- Wait deterministically for the next completed turn using `after_turn`:
  - MCP: `tieline_read(service="edda", op="wait", params={"pane_id": <id>, "until": "agent:completed", "after_turn": <turn_id>, "timeout_secs": 120})`
  - CLI: `edda ctl wait <id> --until agent:completed --after-turn <turn_id>`

## 4. Safe Write & Protected Mode Semantics
- Prefer `propose_send` (queues a 1-click user-approved command) over direct `send`:
  - MCP: `tieline_write(service="edda", op="propose_send", params={"pane_id": <id>, "text": "<cmd>", "reason": "<why>"})`
  - CLI: `edda ctl propose <id> "<cmd>" --reason "<why>"`
- Protected Mode panes block or require explicit confirmation for direct writes; respect policy denials and never bypass Secret Shield redaction.
"#;

/// Renders the single embedded `edda-tieline/SKILL.md` document synchronized with
/// the `tieline` crate version from `Cargo.lock` (`EDDA_TIELINE_VERSION`) and
/// Edda's crate version (`CARGO_PKG_VERSION`).
pub(super) fn render_edda_tieline_skill() -> String {
    EDDA_TIELINE_SKILL_TEMPLATE
        .replace(
            "{{TIELINE_VERSION}}",
            edda_platform::AppBuild::current().tieline_version,
        )
        .replace(
            "{{EDDA_VERSION}}",
            edda_platform::AppBuild::current().version,
        )
        .replace("{{SKILL_MANAGED_ID}}", EDDA_TIELINE_SKILL_MANAGED_ID)
}

fn managed(contents: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(contents) else {
        return false;
    };
    let marker = format!("<!-- {EDDA_MANAGED_MARKER_KEY}: {EDDA_TIELINE_SKILL_MANAGED_ID}; ");
    let mut lines = text.lines();
    let first = lines.next();
    let header = if first == Some("---") {
        let _ = lines.find(|line| *line == "---");
        lines.next()
    } else {
        first
    };
    header.is_some_and(|line| line.starts_with(&marker) && line.ends_with(" -->"))
}

fn classify(existing: Option<&[u8]>) -> ConfigStatus {
    match existing {
        None => ConfigStatus::Missing,
        Some(bytes) if bytes == render_edda_tieline_skill().as_bytes() => ConfigStatus::Configured,
        Some(bytes) if managed(bytes) => ConfigStatus::Stale,
        Some(_) => ConfigStatus::Custom,
    }
}

pub(super) fn status(path: &Path) -> ConfigStatus {
    match FileEdit::read(path) {
        Ok(file) => classify(file.original()),
        Err(_) => ConfigStatus::Missing,
    }
}

pub(super) fn prepare(
    path: &Path,
    install: bool,
    combined: bool,
    consent: &InstallConsent,
) -> Result<(FileEdit, bool), InstallError> {
    if !consent.approved {
        return Err(InstallError::ConsentRequired);
    }
    let mut file = FileEdit::read(path)?;
    let status = classify(file.original());
    if status == ConfigStatus::Custom {
        if install && !combined {
            return Err(InstallError::OverwriteRequiresConsent(format!(
                "preserving personal skill at {}",
                path.display()
            )));
        }
        return Ok((file, true));
    }
    if install {
        if status == ConfigStatus::Stale && !consent.allow_overwrite {
            return Err(InstallError::OverwriteRequiresConsent(
                path.display().to_string(),
            ));
        }
        file.replace(render_edda_tieline_skill().into_bytes());
    } else {
        file.remove();
    }
    Ok((file, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_skill_template_embeds_tieline_and_edda_versions() {
        let rendered = render_edda_tieline_skill();
        assert!(rendered.starts_with("---\nname: edda-tieline\n"));
        assert!(rendered.contains(&format!(
            "<!-- edda_adapter_id: {EDDA_TIELINE_SKILL_MANAGED_ID}; tieline_version: {}; edda_version: {} -->",
            edda_platform::AppBuild::current().tieline_version,
            edda_platform::AppBuild::current().version,
        )));
        assert!(!rendered.contains("{{TIELINE_VERSION}}"));
        assert!(!rendered.contains("{{EDDA_VERSION}}"));
        assert!(!rendered.contains("{{SKILL_MANAGED_ID}}"));
        assert!(managed(rendered.as_bytes()));
        assert!(rendered.contains("hub"));
        assert!(rendered.contains("op=\"refresh\""));
        assert!(!rendered.contains("hub.refresh"));
        assert!(rendered.contains("whoami"));
        assert!(rendered.contains("after_turn"));
        assert!(rendered.contains("propose_send"));
    }
}
