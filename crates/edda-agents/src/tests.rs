use super::mcp::Command;
use super::*;
use std::fs;

mod lifecycle;
mod ownership;

fn harness(key: &str) -> Harness {
    Harness::parse(key).unwrap()
}

fn profile(home: &Path) -> Profile {
    Profile::resolve(Some(home.into()), Default::default()).unwrap()
}

fn setup<'a>(profile: &'a Profile, command: Command<'a>) -> Operation<'a> {
    Operation::new(profile, Action::Install(command), SetupOptions::default())
}

fn remove(profile: &Profile) -> Operation<'_> {
    Operation::new(profile, Action::Uninstall, SetupOptions::default())
}

#[test]
fn a_new_profile_uses_its_own_paths_and_json_keys_without_client_code() {
    static EXAMPLE: std::sync::LazyLock<Agent> = std::sync::LazyLock::new(|| {
        toml::from_str(
            r#"
key = "example"
label = "Example"
root = { env = "EXAMPLE_HOME", flag = "--example-home", default = ".example" }

[mcp]
id = "test.example"
file = "preferences.json"
skills = "instructions"
detect = ["."]
format = "json_stdio"
servers = ["integrations", "local", "tools"]
"#,
        )
        .unwrap()
    });
    let kind = Harness {
        agent: &EXAMPLE,
        mcp: EXAMPLE.mcp.as_ref().unwrap(),
    };
    assert!(kind.adapter().is_none() && kind.agent.bridge.is_none());
    let dir = tempfile::tempdir().unwrap();
    let profile = profile(dir.path());
    let install = setup(&profile, Command::Explicit("test-bin"));
    let first = install.apply(&[kind]).unwrap();
    assert!(first[0].mcp && first[0].skill && !first[0].hooks);
    let status = profile.inspect(kind, Command::Saved, None);
    assert_eq!(status.mcp_status, ConfigStatus::Configured);
    assert_eq!(status.skill_status, ConfigStatus::Configured);
    let file = dir.path().join(".example/preferences.json");
    let read = || serde_json::from_slice::<serde_json::Value>(&fs::read(&file).unwrap()).unwrap();
    assert_eq!(
        read()["integrations"]["local"]["tools"]["edda"]["command"],
        "test-bin"
    );
    assert!(
        dir.path()
            .join(".example/instructions/edda-tieline/SKILL.md")
            .is_file()
    );
    assert!(!install.apply(&[kind]).unwrap()[0].any_modified());
    remove(&profile).apply(&[kind]).unwrap();
    assert!(
        read()["integrations"]["local"]["tools"]
            .get("edda")
            .is_none()
    );
}

#[test]
fn harness_paths_resolve_all_four_harnesses_from_injected_base_paths() {
    let home = Path::new("/tmp/fake-home");
    let agy = profile(home).paths(harness("agy"));
    assert_eq!(
        agy.skill_path,
        home.join(".gemini/config/skills/edda-tieline/SKILL.md")
    );
    assert_eq!(agy.mcp_path, home.join(".gemini/config/mcp_config.json"));

    let claude = profile(home).paths(harness("claude"));
    assert_eq!(
        claude.skill_path,
        home.join(".claude/skills/edda-tieline/SKILL.md")
    );
    assert_eq!(claude.mcp_path, home.join(".claude.json"));

    let codex = profile(home).paths(harness("codex"));
    assert_eq!(
        codex.skill_path,
        home.join(".codex/skills/edda-tieline/SKILL.md")
    );
    assert_eq!(codex.mcp_path, home.join(".codex/config.toml"));

    let opencode_default = profile(home).paths(harness("opencode"));
    assert_eq!(
        opencode_default.skill_path,
        home.join(".config/opencode/skills/edda-tieline/SKILL.md")
    );
    assert_eq!(
        opencode_default.mcp_path,
        home.join(".config/opencode/opencode.json")
    );

    let custom_xdg = Path::new("/tmp/custom-xdg");
    let opencode_xdg = Profile::resolve(
        Some(home.into()),
        [("--xdg-config-home", custom_xdg.into())].into(),
    )
    .unwrap()
    .paths(harness("opencode"));
    assert_eq!(
        opencode_xdg.skill_path,
        custom_xdg.join("opencode/skills/edda-tieline/SKILL.md")
    );
    assert_eq!(
        opencode_xdg.mcp_path,
        custom_xdg.join("opencode/opencode.json")
    );
}

#[test]
fn cli_agents_requires_yes_and_setup_all_installs_all_four_harnesses_in_temp_home() {
    let dir = tempfile::tempdir().unwrap();
    let home_str = dir.path().to_str().unwrap().to_owned();

    // Missing --yes fails with exit code 2.
    assert_eq!(
        run_agents_cli(&[
            "setup".into(),
            "all".into(),
            "--home".into(),
            home_str.clone(),
        ]),
        2
    );
    assert_eq!(
        run_agents_cli(&[
            "uninstall".into(),
            "all".into(),
            "--home".into(),
            home_str.clone(),
        ]),
        2
    );

    // `setup all --yes` configures all 4 harnesses even when undetected initially.
    assert_eq!(
        run_agents_cli(&[
            "setup".into(),
            "all".into(),
            "--home".into(),
            home_str.clone(),
            "--edda-bin".into(),
            "/opt/bin/edda".into(),
            "--yes".into(),
        ]),
        0
    );
    for kind in Harness::all() {
        let paths = profile(dir.path()).paths(kind);
        assert!(paths.skill_path.is_file(), "missing skill for {kind:?}");
        assert!(paths.mcp_path.is_file(), "missing mcp for {kind:?}");
        assert_eq!(
            mcp::status(kind, &paths.mcp_path, Command::Explicit("/opt/bin/edda")),
            ConfigStatus::Configured
        );
        assert_eq!(skill::status(&paths.skill_path), ConfigStatus::Configured);
    }

    // `uninstall all --yes` cleans all 4 harnesses.
    assert_eq!(
        run_agents_cli(&[
            "uninstall".into(),
            "all".into(),
            "--home".into(),
            home_str,
            "--yes".into(),
        ]),
        0
    );
    for kind in Harness::all() {
        let paths = profile(dir.path()).paths(kind);
        assert!(!paths.skill_path.exists());
        assert_eq!(
            mcp::status(kind, &paths.mcp_path, Command::Explicit("/opt/bin/edda")),
            ConfigStatus::Missing
        );
    }
}

#[test]
fn adapters_cli_supports_mcp_skill_and_home_flags_without_breaking_hooks_default() {
    let dir = tempfile::tempdir().unwrap();
    let home_str = dir.path().to_str().unwrap().to_owned();

    // Missing --yes fails with exit code 2.
    assert_eq!(
        run_cli(&[
            "install".into(),
            "opencode".into(),
            "--mcp".into(),
            "--skill".into(),
            "--home".into(),
            home_str.clone(),
        ]),
        2
    );

    // `--mcp --skill --home` installs OpenCode MCP + skill without touching real $HOME.
    assert_eq!(
        run_cli(&[
            "install".into(),
            "opencode".into(),
            "--mcp".into(),
            "--skill".into(),
            "--home".into(),
            home_str.clone(),
            "--edda-bin".into(),
            "/opt/edda/bin/edda".into(),
            "--yes".into(),
        ]),
        0
    );
    let paths = profile(dir.path()).paths(harness("opencode"));
    assert_eq!(
        mcp::status(
            harness("opencode"),
            &paths.mcp_path,
            Command::Explicit("/opt/edda/bin/edda")
        ),
        ConfigStatus::Configured
    );
    assert_eq!(skill::status(&paths.skill_path), ConfigStatus::Configured);
    assert!(detect_harness_within_base(&paths, dir.path(), None));

    assert_eq!(
        run_cli(&[
            "uninstall".into(),
            "opencode".into(),
            "--mcp".into(),
            "--skill".into(),
            "--home".into(),
            home_str,
            "--yes".into(),
        ]),
        0
    );
    assert_eq!(
        mcp::status(
            harness("opencode"),
            &paths.mcp_path,
            Command::Explicit("/opt/edda/bin/edda")
        ),
        ConfigStatus::Missing
    );
    assert!(!paths.skill_path.exists());
}

#[test]
fn explicit_home_is_isolated_and_codex_override_includes_hooks() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let own = profile(home);
    assert_eq!(own.base(harness("opencode")), home);
    assert_eq!(own.base(harness("codex")), home);
    let codex = home.join("profiles/selected");
    let with_override = Profile::resolve(
        Some(home.to_owned()),
        [("--codex-home", codex.clone())].into(),
    )
    .unwrap();
    let paths = with_override.paths(harness("codex"));
    assert_eq!(paths.hooks_path.unwrap(), codex.join("hooks.json"));
    assert_eq!(paths.mcp_path, codex.join("config.toml"));
    assert_eq!(paths.skill_path, codex.join("skills/edda-tieline/SKILL.md"));
    assert_eq!(with_override.base(harness("codex")), codex);
}

#[cfg(unix)]
#[test]
fn unsafe_targets_and_skills_are_ignored_by_status_and_block_all_writes() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let profile = profile(dir.path());
    let kind = harness("claude");
    let paths = profile.paths(kind);
    let file = outside.path().join("real.json");
    fs::write(&file, "{}").unwrap();
    symlink(&file, &paths.mcp_path).unwrap();
    let op = setup(&profile, Command::Default);
    assert!(matches!(
        op.apply(&[kind]),
        Err(InstallError::UnsafeTargetPath(_))
    ));
    assert_eq!(fs::read_to_string(&file).unwrap(), "{}");
    assert!(!profile.inspect(kind, Command::Saved, None).detected);
    fs::remove_file(paths.mcp_path.clone()).unwrap();
    fs::create_dir(dir.path().join(".claude")).unwrap();
    symlink(outside.path(), dir.path().join(".claude/skills")).unwrap();
    let external = outside.path().join("edda-tieline/SKILL.md");
    fs::create_dir(external.parent().unwrap()).unwrap();
    fs::write(&external, skill::render_edda_tieline_skill()).unwrap();
    assert!(matches!(
        op.apply(&[kind]),
        Err(InstallError::UnsafeTargetPath(_))
    ));
    assert_eq!(
        profile.inspect(kind, Command::Saved, None).skill_status,
        ConfigStatus::Missing
    );
    assert!(!paths.mcp_path.exists());
}

#[test]
fn path_override_requires_one_component_and_stays_within_chosen_root() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("a");
    let xdg = dir.path().join("b");
    let custom = xdg.join("opencode/special.json");
    let run = |kind: &str, path: &Path, flags: &[&str]| {
        let mut args = vec![
            "install",
            kind,
            "--yes",
            "--path",
            path.to_str().unwrap(),
            "--home",
            home.to_str().unwrap(),
            "--xdg-config-home",
            xdg.to_str().unwrap(),
        ];
        args.extend_from_slice(flags);
        run_cli(&args.into_iter().map(str::to_owned).collect::<Vec<_>>())
    };
    assert_eq!(run("opencode", &custom, &["--mcp", "--skill"]), 2);
    assert_eq!(run("claude", &custom, &["--mcp"]), 1);
    assert_eq!(
        run("opencode", &xdg.join("../a/escape.json"), &["--mcp"]),
        1
    );
    assert!(!custom.exists());
    assert_eq!(run("opencode", &custom, &["--mcp"]), 0);
    assert!(custom.exists());
    assert!(
        custom
            .with_file_name(".special.json.edda-state.json")
            .is_file()
    );
    assert!(!home.exists());
}
