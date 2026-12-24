use super::*;

#[test]
fn tab_titles_ignore_shell_helpers() {
    for name in [
        "-zsh",
        "sh",
        "PowerShell.EXE",
        "pwsh.exe",
        "cmd.exe",
        "conhost.exe",
    ] {
        assert!(is_shell_helper(name));
    }
    assert!(!is_shell_helper("codex.exe"));
}

#[test]
fn detects_shells_and_generates_osc_scripts() {
    assert_eq!(detect_shell_kind("/bin/zsh"), Some(ShellKind::Zsh));
    assert_eq!(detect_shell_kind("/usr/bin/bash"), Some(ShellKind::Bash));
    assert_eq!(
        detect_shell_kind("/opt/homebrew/bin/fish"),
        Some(ShellKind::Fish)
    );
    assert_eq!(detect_shell_kind("pwsh.exe"), Some(ShellKind::Pwsh));
    assert_eq!(detect_shell_kind("powershell.exe"), Some(ShellKind::Pwsh));
    assert_eq!(detect_shell_kind("cmd.exe"), None);

    for kind in [
        ShellKind::Zsh,
        ShellKind::Bash,
        ShellKind::Fish,
        ShellKind::Pwsh,
    ] {
        let script = generate_script(kind);
        assert!(script.contains("EDDA_SHELL_INTEGRATION_LOADED"));
        assert!(!script.contains("export EDDA_SHELL_INTEGRATION_LOADED"));
        assert!(!script.contains("set -gx EDDA_SHELL_INTEGRATION_LOADED"));
        assert!(!script.contains("$env:EDDA_SHELL_INTEGRATION_LOADED"));
        assert!(script.contains("133;A"));
        assert!(script.contains("133;B"));
        assert!(script.contains("133;C"));
        assert!(script.contains("133;D"));
        assert!(script.contains("7;file://"));
    }

    // Regression: zsh must use ANSI-C quoting for ESC/BEL in PS1, not literal \033.
    let zsh = generate_script(ShellKind::Zsh);
    assert!(zsh.contains(r#"$'\033]133;B\007'"#));
    assert!(!zsh.contains(r#"%{\033]133;B\007%}"#));

    // Regression: fish must guard with `if not set -q` and never `exit 0`.
    let fish = generate_script(ShellKind::Fish);
    assert!(fish.contains("if not set -q EDDA_SHELL_INTEGRATION_LOADED"));
    assert!(!fish.contains("exit 0"));

    // Regression: bash must capture exit status before user PROMPT_COMMAND and run __edda_prompt_cmd last.
    let bash = generate_script(ShellKind::Bash);
    assert!(bash.contains("__edda_capture_status"));
    assert!(bash.contains("__edda_orig_prompt_cmd"));
    assert!(
        bash.contains(
            r#"__edda_capture_status; eval "$__edda_orig_prompt_cmd"; __edda_prompt_cmd"#
        )
    );
    assert!(generate_script(ShellKind::Pwsh).contains("EscapeDataString"));
}

#[cfg(unix)]
#[test]
fn bash_and_zsh_scripts_pass_syntax_and_osc7_encoding() {
    let tmp = std::env::temp_dir().join(format!("edda-si-syntax-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let special_dir = tmp.join("a b%#?dir");
    std::fs::create_dir_all(&special_dir).unwrap();

    if std::process::Command::new("bash")
        .arg("--version")
        .output()
        .is_ok()
    {
        let bash_file = tmp.join("edda.bash");
        std::fs::write(&bash_file, generate_script(ShellKind::Bash)).unwrap();
        let syntax = std::process::Command::new("bash")
            .arg("-n")
            .arg(&bash_file)
            .status()
            .unwrap();
        assert!(syntax.success());

        let out = std::process::Command::new("bash")
            .arg("-c")
            .arg(format!(
                "PROMPT_COMMAND='true'; source '{}'; cd '{}'; __edda_osc7; echo \"|ENV=$(printenv EDDA_SHELL_INTEGRATION_LOADED || true)|\"",
                bash_file.display(),
                special_dir.display()
            ))
            .output()
            .unwrap();
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("a%20b%25%23%3Fdir"),
            "bash stdout: {stdout}"
        );
        assert!(
            stdout.contains("|ENV=|"),
            "guard must not be exported: {stdout}"
        );
    }

    if std::process::Command::new("zsh")
        .arg("--version")
        .output()
        .is_ok()
    {
        let zsh_file = tmp.join("edda.zsh");
        std::fs::write(&zsh_file, generate_script(ShellKind::Zsh)).unwrap();
        let syntax = std::process::Command::new("zsh")
            .arg("-n")
            .arg(&zsh_file)
            .status()
            .unwrap();
        assert!(syntax.success());

        let out = std::process::Command::new("zsh")
            .arg("-c")
            .arg(format!(
                "PS1='> '; source '{}'; cd '{}'; __edda_osc7; print -r -- \"|$PS1|ENV=$(printenv EDDA_SHELL_INTEGRATION_LOADED || true)|\"",
                zsh_file.display(),
                special_dir.display()
            ))
            .output()
            .unwrap();
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("a%20b%25%23%3Fdir"), "zsh stdout: {stdout}");
        assert!(
            stdout.contains("\x1b]133;B\x07"),
            "zsh PS1 must contain real ESC/BEL: {stdout}"
        );
        assert!(
            !stdout.contains(r"\033]133;B"),
            "zsh PS1 must not contain literal \\033"
        );
        assert!(
            stdout.contains("|ENV=|"),
            "guard must not be exported: {stdout}"
        );

        // Regression: __edda_precmd must run BEFORE Starship/p10k precmd hooks and preserve $?
        let hook_out = std::process::Command::new("zsh")
            .arg("-c")
            .arg(format!(
                "fake_starship() {{ print -r -- \"|STARSHIP=$?|\"; true; }}; \
                 precmd_functions=(fake_starship); \
                 source '{}'; \
                 __edda_preexec; \
                 (exit 2); \
                 for fn in \"${{precmd_functions[@]}}\"; do \"$fn\"; done",
                zsh_file.display()
            ))
            .output()
            .unwrap();
        assert!(hook_out.status.success());
        let hook_stdout = String::from_utf8_lossy(&hook_out.stdout);
        assert!(
            hook_stdout.contains("\x1b]133;D;2\x07"),
            "edda must capture exit 2 before starship: {hook_stdout}"
        );
        assert!(
            hook_stdout.contains("|STARSHIP=2|"),
            "edda must preserve $? for starship: {hook_stdout}"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn disabled_shell_integration_makes_zero_modifications() {
    let tmp = std::env::temp_dir().join(format!("edda-si-off-{}", std::process::id()));
    let plan = prepare_shell_launch("/bin/zsh", false, Some(&tmp));
    assert_eq!(plan.program, "/bin/zsh");
    assert!(plan.args.is_empty());
    assert!(plan.extra_env.is_empty());
    assert!(!tmp.exists());
}

#[test]
fn enabled_shell_integration_creates_scripts_for_all_shells() {
    let tmp = std::env::temp_dir().join(format!("edda-si-on-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);

    let zsh = prepare_shell_launch("/bin/zsh", true, Some(&tmp));
    assert!(zsh.extra_env.iter().any(|(k, _)| k == "ZDOTDIR"));
    assert!(tmp.join("shell-integration/zsh/.zshrc").is_file());
    assert!(tmp.join("shell-integration/zsh/edda.zsh").is_file());

    let bash = prepare_shell_launch("/bin/bash", true, Some(&tmp));
    assert_eq!(bash.args.first().map(String::as_str), Some("--rcfile"));
    assert!(tmp.join("shell-integration/bash/edda-bashrc").is_file());

    let fish = prepare_shell_launch("fish", true, Some(&tmp));
    assert_eq!(fish.args.first().map(String::as_str), Some("-C"));
    assert!(tmp.join("shell-integration/fish/edda.fish").is_file());

    let pwsh = prepare_shell_launch("pwsh.exe", true, Some(&tmp));
    assert_eq!(pwsh.args.first().map(String::as_str), Some("-NoExit"));
    assert!(tmp.join("shell-integration/pwsh/edda.ps1").is_file());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn profile_shell_generates_plans_for_all_five_shells() {
    let tmp = std::env::temp_dir().join(format!("edda-ps-all-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);

    // 1. Zsh (with and without integration)
    let zsh_plain =
        profile_shell_in("/bin/zsh", false, Some(&tmp), Some("/tmp/orig-zdot"), None).unwrap();
    let zsh_dir = tmp.join("profile-init/plain/zsh");
    assert!(
        zsh_plain
            .extra_env
            .contains(&("ZDOTDIR".into(), zsh_dir.to_string_lossy().into_owned()))
    );
    assert!(
        zsh_plain
            .extra_env
            .contains(&("EDDA_ORIG_ZDOTDIR".into(), "/tmp/orig-zdot".into()))
    );
    let zshenv = std::fs::read_to_string(zsh_dir.join(".zshenv")).unwrap();
    let zshrc = std::fs::read_to_string(zsh_dir.join(".zshrc")).unwrap();
    assert!(zshenv.contains("!= '"));
    assert!(zshrc.contains("unset EDDA_ORIG_ZDOTDIR"));
    assert!(zshrc.contains("unset EDDA_PROFILE_INIT"));
    assert!(!zshrc.contains("EDDA_SHELL_INTEGRATION_LOADED"));

    let zsh_int = profile_shell_in("/bin/zsh", true, Some(&tmp), None, None).unwrap();
    assert!(zsh_int.extra_env.iter().any(|(k, _)| k == "ZDOTDIR"));
    let zshrc_int =
        std::fs::read_to_string(tmp.join("profile-init/integrated/zsh/.zshrc")).unwrap();
    assert!(zshrc_int.contains("EDDA_SHELL_INTEGRATION_LOADED"));

    // 2. Bash (includes /etc/bash.bashrc before ~/.bashrc)
    let bash = profile_shell_in("/bin/bash", true, Some(&tmp), None, None).unwrap();
    assert_eq!(bash.args.first().map(String::as_str), Some("--rcfile"));
    let bashrc = std::fs::read_to_string(tmp.join("profile-init/integrated/bash/bashrc")).unwrap();
    let etc_pos = bashrc.find("/etc/bash.bashrc").unwrap();
    let user_pos = bashrc.find("~/.bashrc").unwrap();
    let init_pos = bashrc.find("EDDA_PROFILE_INIT").unwrap();
    let int_pos = bashrc.find("EDDA_SHELL_INTEGRATION_LOADED").unwrap();
    assert!(etc_pos < user_pos && user_pos < init_pos && init_pos < int_pos);

    // 3. Fish
    let fish = profile_shell_in("fish", true, Some(&tmp), None, None).unwrap();
    assert!(
        fish.args
            .windows(2)
            .any(|w| w[0] == "-C" && w[1].contains("edda.fish"))
    );
    assert!(
        fish.args
            .windows(2)
            .any(|w| w[0] == "-C" && w[1].contains("set -e EDDA_PROFILE_INIT"))
    );

    // 4. Pwsh (hook runs BEFORE edda.ps1 so custom prompt functions stay wrapped)
    let pwsh_plain = profile_shell_in("pwsh.exe", false, Some(&tmp), None, None).unwrap();
    assert_eq!(pwsh_plain.args[0], "-NoExit");
    assert_eq!(pwsh_plain.args[1], "-Command");
    assert!(pwsh_plain.args[2].contains("Remove-Item Env:EDDA_PROFILE_INIT"));
    assert!(!pwsh_plain.args[2].contains("edda.ps1"));

    let pwsh_int = profile_shell_in("pwsh.exe", true, Some(&tmp), None, None).unwrap();
    let cmd = &pwsh_int.args[2];
    let hook_idx = cmd.find("Remove-Item Env:EDDA_PROFILE_INIT").unwrap();
    let ps1_idx = cmd.find("edda.ps1").unwrap();
    assert!(
        hook_idx < ps1_idx,
        "pwsh hook must execute before edda.ps1 OSC 133 wrapper: {cmd}"
    );

    // 5. cmd.exe (multiline startup + fallback clearing EDDA_PROFILE_INIT)
    let cmd_multiline = profile_shell_in(
        r"C:\Windows\System32\cmd.exe",
        false,
        Some(&tmp),
        None,
        Some("echo line1\necho line2"),
    )
    .unwrap();
    assert_eq!(cmd_multiline.args.len(), 3);
    assert_eq!(cmd_multiline.args[0], "/K");
    assert_eq!(cmd_multiline.args[1], "@call");
    let cmd_path = &cmd_multiline.args[2];
    let cmd_body = std::fs::read_to_string(cmd_path).unwrap();
    assert!(cmd_body.contains("@set \"EDDA_PROFILE_INIT=\""));
    assert!(cmd_body.contains("echo line1\r\necho line2"));

    let cmd_fallback = profile_shell_in("cmd.exe", false, Some(&tmp), None, None).unwrap();
    assert_eq!(cmd_fallback.args.len(), 3);
    assert_eq!(cmd_fallback.args[0], "/K");
    assert_eq!(cmd_fallback.args[1], "@call");
    let fallback_path = &cmd_fallback.args[2];
    let fallback_body = std::fs::read_to_string(fallback_path).unwrap();
    assert!(fallback_body.contains("@set \"EDDA_PROFILE_INIT=\""));
    assert!(fallback_body.contains("%__edda_init%"));

    // 6. Unsupported shell returns Err
    assert!(profile_shell_in("tcsh", false, Some(&tmp), None, None).is_err());
    assert!(profile_shell("tcsh", false).is_err());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn profile_shell_zsh_guards_against_self_zdotdir_recursion() {
    let tmp = std::env::temp_dir().join(format!("edda-ps-zdot-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let self_dir = tmp.join("profile-init/plain/zsh");
    let self_dir_str = self_dir.to_string_lossy().into_owned();

    let plan = profile_shell_in("/bin/zsh", false, Some(&tmp), Some(&self_dir_str), None).unwrap();
    // EDDA_ORIG_ZDOTDIR must NOT be set back to `self_dir`.
    assert!(
        plan.extra_env
            .contains(&("EDDA_ORIG_ZDOTDIR".into(), String::new()))
    );
    assert!(
        !plan
            .extra_env
            .iter()
            .any(|(k, v)| k == "EDDA_ORIG_ZDOTDIR" && v == &self_dir_str)
    );

    #[cfg(unix)]
    if std::process::Command::new("zsh")
        .arg("--version")
        .output()
        .is_ok()
    {
        // Syntax check generated files.
        for file in [self_dir.join(".zshenv"), self_dir.join(".zshrc")] {
            let status = std::process::Command::new("zsh")
                .arg("-n")
                .arg(&file)
                .status()
                .unwrap();
            assert!(status.success(), "zsh -n failed for {}", file.display());
        }
        // Even if BOTH ZDOTDIR and EDDA_ORIG_ZDOTDIR point to `self_dir`, zsh must not recurse.
        let out = std::process::Command::new("zsh")
            .env("HOME", &tmp)
            .env("ZDOTDIR", &self_dir)
            .env("EDDA_ORIG_ZDOTDIR", &self_dir)
            .env("EDDA_PROFILE_INIT", "echo OK_NO_RECURSION")
            .args(["-i", "-c", "true"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stderr.contains("recursion limit") && !stderr.contains("job table full"),
            "zsh recursed: stderr={stderr}"
        );
        assert!(out.status.success(), "zsh failed: stderr={stderr}");
        assert!(stdout.contains("OK_NO_RECURSION"), "stdout={stdout}");
    }

    #[cfg(unix)]
    if std::process::Command::new("bash")
        .arg("--version")
        .output()
        .is_ok()
    {
        let _ = profile_shell_in("/bin/bash", true, Some(&tmp), None, None).unwrap();
        let syntax = std::process::Command::new("bash")
            .arg("-n")
            .arg(tmp.join("profile-init/integrated/bash/bashrc"))
            .status()
            .unwrap();
        assert!(syntax.success());
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn shell_capability_matrix_never_claims_preexec_blocking_across_all_transports() {
    let all_transports = [
        ShellTransport::Zsh,
        ShellTransport::Bash,
        ShellTransport::Fish,
        ShellTransport::Pwsh,
        ShellTransport::Cmd,
        ShellTransport::Ssh,
        ShellTransport::Wsl,
        ShellTransport::Tmux,
        ShellTransport::Unknown,
    ];
    for transport in all_transports {
        for si in [false, true] {
            let m = resolve_shell_capability_matrix(transport, si, None);
            assert!(
                !m.can_prevent_command_exec,
                "transport {:?} (si={si}) must honestly report can_prevent_command_exec=false",
                transport
            );
        }
    }
    assert_eq!(
        resolve_shell_capability_matrix(ShellTransport::Zsh, true, None).osc133_preexec,
        TelemetryFidelity::Exact
    );
    assert_eq!(
        resolve_shell_capability_matrix(ShellTransport::Cmd, true, None).osc133_preexec,
        TelemetryFidelity::None
    );
    assert_eq!(
        resolve_shell_capability_matrix(ShellTransport::Ssh, true, None).capability,
        ShellTelemetryCapability::OpaqueRemote
    );
    assert_eq!(
        resolve_shell_capability_matrix(ShellTransport::Tmux, true, None).capability,
        ShellTelemetryCapability::GatewayMultiplexed
    );
    assert_eq!(
        shell_capability_matrix_for_program("/usr/bin/zsh", true, false, false, None).transport,
        ShellTransport::Zsh
    );
}
