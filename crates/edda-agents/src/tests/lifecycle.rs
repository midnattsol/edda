use super::*;
use serde_json::{Value, json};

#[test]
fn denial_and_install_only_cover_the_entire_batch() {
    let dir = tempfile::tempdir().unwrap();
    let profile = profile(dir.path());
    let all: Vec<_> = Harness::all().collect();
    let mut op = setup(&profile, Command::Explicit("first"));
    op.consent = InstallConsent::denied();
    assert_eq!(op.apply(&all).unwrap_err(), InstallError::ConsentRequired);
    assert_eq!(dir.path().read_dir().unwrap().count(), 0);

    op.consent = InstallConsent::install_only();
    assert!(op.apply(&all).unwrap().iter().all(|o| o.mcp && o.skill));
    assert!(op.apply(&all).unwrap().iter().all(|o| !o.any_modified()));
    op.action = Action::Install(Command::Explicit("second"));
    assert!(matches!(
        op.apply(&all),
        Err(InstallError::OverwriteRequiresConsent(_))
    ));
    assert!(
        profile
            .scan(Command::Explicit("first"), None)
            .iter()
            .all(|s| s.mcp_status == ConfigStatus::Configured)
    );
}

#[test]
fn json_clients_preserve_user_fields_backup_and_remove_only_edda() {
    for kind in [harness("agy"), harness("claude"), harness("opencode")] {
        let dir = tempfile::tempdir().unwrap();
        let profile = profile(dir.path());
        let paths = profile.paths(kind);
        let path = &paths.mcp_path;
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let open = kind == harness("opencode");
        let key = if open { "/mcp/servers" } else { "/mcpServers" };
        let mut original = if open {
            json!({"mcp":{"servers":{}}})
        } else {
            json!({"mcpServers":{}})
        };
        original["custom"] = json!("value");
        original.pointer_mut(key).unwrap()["work"] = json!({"command":"other"});
        let raw = original.to_string();
        fs::write(path, &raw).unwrap();
        let consent = InstallConsent::allow_update();
        let pair = mcp::prepare(kind, path, true, Command::Explicit("/opt/one"), &consent).unwrap();
        assert_eq!(fs::read_to_string(path).unwrap(), raw);
        let mut results = commit_edits(Vec::from(pair)).unwrap();
        let backup = results.remove(0).backup_path.unwrap();
        assert_eq!(fs::read_to_string(&backup).unwrap(), raw);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&backup).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        let read = || serde_json::from_slice::<Value>(&fs::read(path).unwrap()).unwrap();
        let mut doc = read();
        let entry = &mut doc.pointer_mut(key).unwrap()["edda"];
        if open {
            assert_eq!(entry["type"], "local");
            assert_eq!(entry["command"], json!(["/opt/one", "mcp"]));
            assert_eq!(entry.as_object().unwrap().len(), 3);
            assert!(entry.get(EDDA_MANAGED_MARKER_KEY).is_none());
            assert_eq!(entry["environment"]["EDDA_SOCKET"], "{env:EDDA_SOCKET}");
            entry["environment"]
                .as_object_mut()
                .unwrap()
                .remove("EDDA_SOCKET");
        } else {
            assert_eq!(entry[EDDA_MANAGED_MARKER_KEY], kind.mcp_managed_id());
            assert_eq!(entry["args"], json!(["mcp"]));
        }
        let env = if open { "environment" } else { "env" };
        entry[env]["TEAM"] = json!("keep");
        entry["disabled"] = json!(true);
        fs::write(path, doc.to_string()).unwrap();
        if open {
            assert_eq!(
                profile.inspect(kind, Command::Saved, None).mcp_status,
                ConfigStatus::Stale
            );
        }

        let op = setup(&profile, Command::Explicit("/opt/two"));
        let outcome = op.apply(&[kind]).unwrap();
        assert!(outcome[0].skill && outcome[0].mcp);
        let updated = read();
        let entry = &updated.pointer(key).unwrap()["edda"];
        assert_eq!(entry["disabled"], true);
        assert_eq!(entry[env]["TEAM"], "keep");
        assert_eq!(
            profile.inspect(kind, Command::Saved, None).mcp_status,
            ConfigStatus::Configured
        );
        let count = || path.parent().unwrap().read_dir().unwrap().count();
        let before = count();
        assert!(!op.apply(&[kind]).unwrap()[0].any_modified());
        assert_eq!(before, count());
        assert!(remove(&profile).apply(&[kind]).unwrap()[0].mcp);
        assert!(!paths.skill_path.exists());
        assert_eq!(read(), original);
    }
}

#[test]
fn codex_preserves_preamble_multiline_examples_comments_and_quoted_servers() {
    let dir = tempfile::tempdir().unwrap();
    let profile = profile(dir.path());
    let kind = harness("codex");
    let path = profile.paths(kind).mcp_path;
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let preamble = r#"# personal configuration
# [mcp_servers.edda]
instructions = """
[mcp_servers.edda]
# END EDDA MCP
"""
[profile]
tier = "fast"
"#;
    fs::write(&path, preamble).unwrap();
    setup(&profile, Command::Explicit("first"))
        .apply(&[kind])
        .unwrap();
    let extra = r#"
enabled = false
disabled_tools = ["tieline_write"]
tool_timeout_sec = 234

[mcp_servers.edda.env]
TEAM = "keep"

[ "mcp_servers" . "other" ]
# other server
command = "other"

[mcp_servers.other.env]
TEAM = "their value"
"#;
    let config = fs::read_to_string(&path)
        .unwrap()
        .replace("env_vars = [", "env_vars = [\"TEAM\", ")
        + extra;
    fs::write(&path, config).unwrap();
    let op = setup(&profile, Command::Explicit("éabc"));
    op.apply(&[kind]).unwrap();
    let edited = fs::read_to_string(&path).unwrap();
    assert!(edited.contains(preamble));
    // toml_edit normalizes quotes and whitespace in dotted table headers.
    // Compare the complete subtree and verify that the comment survived.
    let original: toml::Table = toml::from_str(extra).unwrap();
    assert!(edited.contains("# other server"));
    let doc: toml::Table = toml::from_str(&edited).unwrap();
    assert_eq!(
        doc["mcp_servers"]["other"],
        original["mcp_servers"]["other"]
    );
    let entry = &doc["mcp_servers"]["edda"];
    assert_eq!(entry["command"].as_str(), Some("éabc"));
    assert_eq!(entry["env_vars"][0].as_str(), Some("TEAM"));
    assert_eq!(entry["env"]["TEAM"].as_str(), Some("keep"));
    assert_eq!(entry["tool_timeout_sec"].as_integer(), Some(234));
    assert!(!op.apply(&[kind]).unwrap()[0].any_modified());
    assert_eq!(fs::read_to_string(&path).unwrap(), edited);
    remove(&profile).apply(&[kind]).unwrap();
    let removed = fs::read_to_string(path).unwrap();
    let remaining: toml::Table = toml::from_str(&removed).unwrap();
    assert!(remaining["mcp_servers"].get("edda").is_none());
    assert_eq!(
        remaining["mcp_servers"]["other"],
        doc["mcp_servers"]["other"]
    );
    assert!(removed.contains("# other server"));
    assert!(removed.contains(preamble));
}

#[test]
fn custom_skills_are_visible_and_never_owned_by_accident() {
    let dir = tempfile::tempdir().unwrap();
    let profile = profile(dir.path());
    let kind = harness("codex");
    let path = profile.paths(kind).skill_path;
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let custom = "User documentation mentions edda_adapter_id: com.edda.skill.edda-tieline
<!-- edda_adapter_id: com.edda.skill.edda-tieline; example -->
";
    fs::write(&path, custom).unwrap();
    let mut op = setup(&profile, Command::Default);
    let outcome = op.apply(&[kind]).unwrap();
    assert!(outcome[0].mcp && !outcome[0].skill && outcome[0].preserved_skill);
    assert_eq!(
        profile.inspect(kind, Command::Saved, None).skill_status,
        ConfigStatus::Custom
    );
    op.options.mcp = false;
    assert!(matches!(
        op.apply(&[kind]),
        Err(InstallError::OverwriteRequiresConsent(_))
    ));
    remove(&profile).apply(&[kind]).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), custom);
    let stale = format!("{}extra text\n", skill::render_edda_tieline_skill());
    fs::write(&path, stale).unwrap();
    assert_eq!(skill::status(&path), ConfigStatus::Stale);
    assert!(op.apply(&[kind]).unwrap()[0].skill);
    assert_eq!(skill::status(&path), ConfigStatus::Configured);
}

#[cfg(unix)]
#[test]
fn environment_profile_root_may_itself_be_a_symlink() {
    for kind in [harness("codex"), harness("opencode")] {
        let dir = tempfile::tempdir().unwrap();
        let mut profile = profile(dir.path());
        let outside = tempfile::tempdir().unwrap();
        let root = dir.path().join("redirect");
        std::os::unix::fs::symlink(outside.path(), &root).unwrap();
        let flag = &kind.agent.root.as_ref().unwrap().flag;
        profile.roots.insert(flag, root);
        let op = setup(&profile, Command::Default);
        assert!(matches!(
            op.apply(&Harness::all().collect::<Vec<_>>()),
            Err(InstallError::UnsafeTargetPath(_))
        ));
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
        assert!(!dir.path().join(".claude.json").exists());
    }
}
