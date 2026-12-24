use super::*;

struct Profile {
    home: tempfile::TempDir,
    runtime: tempfile::TempDir,
}

impl Profile {
    fn new() -> Self {
        let home = temp_dir("profile");
        let bin = home.path().join("bin");
        fs::create_dir(&bin).unwrap();
        let adapter = bin.join("edda-adapter-codex");
        fs::write(&adapter, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(adapter, fs::Permissions::from_mode(0o755)).unwrap();
        Self {
            home,
            runtime: temp_dir("runtime"),
        }
    }

    fn seed(&self, name: &str, data: &str) -> PathBuf {
        let file = self.home.path().join(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, data).unwrap();
        file
    }

    fn run(&self, args: &[&str]) -> Output {
        edda_cmd(self.home.path(), None, self.runtime.path())
            .env("PATH", self.home.path().join("bin"))
            .args(args)
            .arg("--yes")
            .output()
            .unwrap()
    }

    fn status(&self, kind: &str) -> String {
        let status = read_status_json(self.home.path(), self.runtime.path(), &[]);
        harness_status(&status, kind)["mcp_status"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

#[test]
fn http_server_replacing_a_codex_installation_is_never_converted_or_removed() {
    for headers in [
        "",
        "http_headers_helper = \"/usr/bin/true\"\n",
        "http_headers_helper = \"/usr/bin/true\"\nhttp_headers_helper_env_vars = [\"TEAM\"]\n",
    ] {
        let profile = Profile::new();
        assert!(
            profile
                .run(&["agents", "setup", "codex", "--mcp"])
                .status
                .success()
        );
        let path = profile.home.path().join(".codex/config.toml");
        let original = fs::read_to_string(&path).unwrap();
        let prefix = original.split_once("command =").unwrap().0;
        let switched = format!("{prefix}url = \"http://127.0.0.1:1/mcp\"\n{headers}");
        fs::write(&path, &switched).unwrap();
        assert_ne!(profile.status("codex"), "configured");
        for action in ["setup", "uninstall"] {
            let out = profile.run(&["agents", action, "codex", "--mcp"]);
            assert_eq!(out.status.success(), action == "uninstall");
            assert_eq!(fs::read_to_string(&path).unwrap(), switched);
        }
    }
}

#[test]
fn mixed_transport_repair_preserves_stdio_options_and_other_servers() {
    let profile = Profile::new();
    let setup = ["agents", "setup", "codex", "--mcp"];
    assert!(profile.run(&setup).status.success());
    let path = profile.home.path().join(".codex/config.toml");
    let mut before = fs::read_to_string(&path).unwrap();
    before.push_str(
        r#"
url = "https://mcp.example.com/edda"
bearer_token_env_var = "EDDA_BEARER"
oauth_resource = "https://mcp.example.com"
scopes = ["write"]
http_headers_helper = "/usr/bin/true"
http_headers_helper_env_vars = ["TEAM"]
enabled = false
disabled_tools = ["tieline_write"]
startup_timeout_sec = 10

[mcp_servers.edda.http_headers]
Authorization = "Bearer old"
[mcp_servers.edda.env_http_headers]
X-Env = "MY_ENV"
[mcp_servers.edda.env]
KEEP_ME = "yes"
[mcp_servers.other]
url = "https://other.example.com/mcp"
"#,
    );
    fs::write(&path, before).unwrap();
    assert_eq!(profile.status("codex"), "stale");
    assert!(profile.run(&setup).status.success());
    let repaired = fs::read_to_string(&path).unwrap();
    let parsed: toml::Table = toml::from_str(&repaired).unwrap();
    let table = parsed["mcp_servers"]["edda"].as_table().unwrap();
    for key in [
        "url",
        "bearer_token_env_var",
        "http_headers",
        "env_http_headers",
        "http_headers_helper",
        "http_headers_helper_env_vars",
        "oauth_resource",
        "scopes",
    ] {
        assert!(!table.contains_key(key), "{key} in {repaired}");
    }
    assert_eq!(table["args"][0].as_str(), Some("mcp"));
    assert_eq!(table["enabled"].as_bool(), Some(false));
    assert_eq!(table["disabled_tools"][0].as_str(), Some("tieline_write"));
    assert_eq!(table["startup_timeout_sec"].as_integer(), Some(10));
    assert_eq!(table["env"]["KEEP_ME"].as_str(), Some("yes"));
    assert_eq!(
        parsed["mcp_servers"]["other"]["url"].as_str(),
        Some("https://other.example.com/mcp")
    );
    assert_eq!(profile.status("codex"), "configured");
    let again = profile.run(&setup);
    assert!(again.status.success());
    assert!(String::from_utf8_lossy(&again.stdout).contains("modified=false"));
    assert_eq!(fs::read_to_string(path).unwrap(), repaired);
}

#[test]
fn no_profiles_are_published_if_a_later_profile_is_unsafe() {
    let profile = Profile::new();
    let home = profile.home.path();
    symlink(profile.runtime.path(), home.join(".codex")).unwrap();
    let out = profile.run(&["agents", "setup", "all"]);
    assert!(!out.status.success());
    for name in [".claude.json", ".claude", ".gemini", ".config"] {
        assert!(!home.join(name).exists(), "partial write to {name}");
    }
}

#[test]
fn a_profile_cannot_turn_another_clients_config_file_into_a_directory() {
    let profile = Profile::new();
    let home = profile.home.path();
    let claude = home.join(".claude.json");
    let out = profile.run(&[
        "agents",
        "setup",
        "all",
        "--codex-home",
        claude.to_str().unwrap(),
    ]);
    assert!(!out.status.success());
    assert!(!claude.exists());
    assert!(!home.join(".gemini").exists());
    assert!(profile.run(&["agents", "setup", "all"]).status.success());
    assert!(claude.is_file());
}

#[test]
fn both_commands_preflight_conflicting_files_before_install_and_remove() {
    for (cli, sub) in [("agents", "setup"), ("adapters", "install")] {
        let profile = Profile::new();
        let home = profile.home.path();
        let hooks = profile.seed(".codex/hooks.json", "{");
        let mcp = home.join(".codex/config.toml");
        let skill = home.join(".codex/skills/edda-tieline/SKILL.md");
        let run = |sub| profile.run(&[cli, sub, "codex", "--hooks", "--skill", "--mcp"]);
        assert!(!run(sub).status.success());
        assert!(!mcp.exists() && !skill.exists());
        assert_eq!(fs::read_to_string(&hooks).unwrap(), "{");
        fs::remove_file(&hooks).unwrap();
        let foreign = "[mcp_servers.edda]\ncommand = \"manual\"\nargs = [\"mcp\"]\n";
        fs::write(&mcp, foreign).unwrap();
        assert!(!run(sub).status.success());
        assert!(!hooks.exists() && !skill.exists());
        assert_eq!(fs::read_to_string(&mcp).unwrap(), foreign);
        fs::remove_file(&mcp).unwrap();

        assert!(run(sub).status.success());
        fs::write(&hooks, "{").unwrap();
        let original = fs::read(&mcp).unwrap();
        assert!(!run("uninstall").status.success());
        assert_eq!(fs::read(&mcp).unwrap(), original);
        assert!(skill.is_file());
    }
}

#[test]
fn invalid_command_record_blocks_writes_and_retry_is_clean() {
    let profile = Profile::new();
    let config = profile.home.path().join(".config/opencode/opencode.json");
    let record = config.with_file_name(".opencode.json.edda-state.json");
    fs::create_dir_all(&record).unwrap();
    let run = || profile.run(&["agents", "setup", "opencode", "--edda-bin", "/opt/launcher"]);
    assert!(!run().status.success());
    assert!(!config.exists());
    fs::remove_dir(&record).unwrap();
    for data in [
        "{",
        r#"{"owner":"user"}"#,
        r#"{"edda_adapter_id":"com.edda.mcp.codex","installed_command":"user","custom_edda_bin":true}"#,
    ] {
        fs::write(&record, data).unwrap();
        assert!(!run().status.success());
        assert_eq!(fs::read_to_string(&record).unwrap(), data);
        assert!(!config.exists());
    }
    fs::remove_file(&record).unwrap();
    assert!(run().status.success());
    assert_eq!(profile.status("opencode"), "configured");
    assert!(
        profile
            .run(&["agents", "uninstall", "opencode"])
            .status
            .success()
    );
    assert!(!record.exists());
}

#[test]
fn unsupported_hooks_are_an_explicit_usage_error() {
    let profile = Profile::new();
    for sub in ["setup", "uninstall"] {
        let out = profile.run(&["agents", sub, "opencode", "--hooks"]);
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains("--hooks"));
    }
    assert!(!profile.home.path().join(".config").exists());
}
