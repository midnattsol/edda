use super::*;
use crate::adapter_config::Profile;

fn harness(key: &str) -> Harness {
    Harness::parse(key).unwrap()
}

fn sample_status(
    kind: Harness,
    detected: bool,
    mcp_status: ConfigStatus,
    skill_status: ConfigStatus,
) -> HarnessStatus {
    HarnessStatus {
        kind,
        paths: Profile {
            home: "/tmp/fake-home".into(),
            roots: Default::default(),
        }
        .paths(kind),
        detected,
        mcp_status,
        skill_status,
        hooks_status: None,
    }
}

#[test]
fn runtime_context_formatting_handles_present_and_absent_values() {
    let sock = Path::new("/run/user/1000/tieline/edda-1234.sock");
    assert_eq!(
        format_runtime_socket(Some(sock), true),
        "/run/user/1000/tieline/edda-1234.sock"
    );
    assert_eq!(
        format_runtime_socket(None, true),
        "Not running (IPC disabled)"
    );
    assert_eq!(
        format_runtime_socket(None, false),
        "No activo (IPC desactivado)"
    );

    assert_eq!(format_active_pane_id(Some(PaneId(42)), true), "42");
    assert_eq!(format_active_pane_id(None, true), "None");
    assert_eq!(format_active_pane_id(None, false), "Ninguno");
}

#[test]
fn harness_action_and_summary_reflect_mcp_and_skill_states() {
    let missing = sample_status(
        harness("claude"),
        true,
        ConfigStatus::Missing,
        ConfigStatus::Missing,
    );
    assert_eq!(harness_primary_action(&missing), HarnessAction::Install);
    assert!(!harness_has_installed_artifacts(&missing));
    assert_eq!(
        format_harness_summary(&missing, true),
        "Detected · MCP: not installed · Skill: not installed"
    );

    let partial = sample_status(
        harness("codex"),
        true,
        ConfigStatus::Configured,
        ConfigStatus::Stale,
    );
    assert_eq!(harness_primary_action(&partial), HarnessAction::Update);
    assert!(harness_has_installed_artifacts(&partial));

    let ready = sample_status(
        harness("opencode"),
        false,
        ConfigStatus::Configured,
        ConfigStatus::Configured,
    );
    assert_eq!(harness_primary_action(&ready), HarnessAction::UpToDate);
    assert!(harness_has_installed_artifacts(&ready));
    assert_eq!(
        format_harness_summary(&ready, true),
        "Not detected · MCP: configured · Skill: configured"
    );
}

#[test]
fn ordered_harnesses_places_detected_before_undetected() {
    let statuses = vec![
        sample_status(
            harness("agy"),
            false,
            ConfigStatus::Missing,
            ConfigStatus::Missing,
        ),
        sample_status(
            harness("claude"),
            true,
            ConfigStatus::Configured,
            ConfigStatus::Configured,
        ),
        sample_status(
            harness("codex"),
            false,
            ConfigStatus::Missing,
            ConfigStatus::Missing,
        ),
        sample_status(
            harness("opencode"),
            true,
            ConfigStatus::Missing,
            ConfigStatus::Missing,
        ),
    ];

    let keys: Vec<&str> = ordered_harnesses(&statuses)
        .into_iter()
        .map(|s| s.kind.key())
        .collect();
    assert_eq!(keys, vec!["claude", "opencode", "agy", "codex"]);
}

#[test]
fn personal_skill_needs_no_updates_or_removal() {
    let kind = harness("codex");
    let mut status = sample_status(kind, true, ConfigStatus::Missing, ConfigStatus::Custom);
    assert_eq!(harness_primary_action(&status), HarnessAction::Install);
    assert!(!harness_has_installed_artifacts(&status));
    status.mcp_status = ConfigStatus::Configured;
    assert_eq!(harness_primary_action(&status), HarnessAction::UpToDate);
    assert!(harness_has_installed_artifacts(&status));
    assert!(format_harness_summary(&status, false).contains("personal"));
    let outcome = HarnessOpOutcome {
        kind,
        mcp: true,
        skill: false,
        hooks: false,
        preserved_skill: true,
    };
    assert!(outcome_message(&[outcome], true, false).contains("Se conservó la skill personal"));
}
