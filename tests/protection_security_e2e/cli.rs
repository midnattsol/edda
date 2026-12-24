use super::*;

#[test]
fn edda_cli_binary_e2e_isolated_without_touching_real_user_config() {
    let env = IsolatedCliEnv::new("cli");

    // Snapshot real user config mtime (read-only) if it exists to guarantee zero mutation.
    let real_user_config = std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config/edda"));
    let before_meta: Option<(bool, Option<SystemTime>)> = real_user_config.as_ref().map(|p| {
        let exists = p.exists();
        let mtime = std::fs::metadata(p).and_then(|m| m.modified()).ok();
        (exists, mtime)
    });

    // 1. --help & --version
    let help = env.cmd().arg("--help").output().expect("run edda --help");
    assert!(help.status.success());
    let help_stdout = String::from_utf8_lossy(&help.stdout);
    assert!(help_stdout.contains("edda plugins"));
    assert!(help_stdout.contains("edda bench"));

    let version = env
        .cmd()
        .arg("--version")
        .output()
        .expect("run edda --version");
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8_lossy(&version.stdout).trim(),
        format!("edda {}", env!("CARGO_PKG_VERSION"))
    );

    // 2. plugins list on clean isolated config
    let list = env
        .cmd()
        .args(["plugins", "list"])
        .output()
        .expect("run edda plugins list");
    assert!(list.status.success());
    let list_stdout = String::from_utf8_lossy(&list.stdout);
    assert!(list_stdout.contains("Manifest Plugins (schema_version = 1):"));
    assert!(list_stdout.contains("Legacy Executable Plugins"));

    // 3. plugins validate on valid vs invalid staged manifests
    let valid_dir = env.root.path().join("valid-plugin");
    std::fs::create_dir_all(valid_dir.join("bin")).expect("create valid plugin dir");
    let valid_bin = valid_dir.join(if cfg!(windows) {
        "bin/plugin.exe"
    } else {
        "bin/plugin"
    });
    std::fs::write(&valid_bin, b"#!/bin/sh\nexit 0\n").expect("write dummy bin");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&valid_bin, std::fs::Permissions::from_mode(0o755))
            .expect("chmod valid bin");
    }
    let valid_rel = if cfg!(windows) {
        "bin/plugin.exe"
    } else {
        "bin/plugin"
    };
    let valid_toml = format!(
        r#"
schema_version = 1
id = "com.example.cli-valid"
name = "CLI Valid"
version = "1.0.0"
author = "Tester"
description = "Valid manifest fixture"
min_edda_protocol = "1.0"
max_edda_protocol = "1.0"

[entrypoints]
entrypoint = "{valid_rel}"
"#
    );
    std::fs::write(valid_dir.join("plugin.toml"), valid_toml).expect("write valid plugin.toml");

    let val_ok = env
        .cmd()
        .args(["plugins", "validate"])
        .arg(&valid_dir)
        .output()
        .expect("run edda plugins validate (valid)");
    assert!(
        val_ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&val_ok.stderr)
    );
    assert!(String::from_utf8_lossy(&val_ok.stdout).contains("VALID: com.example.cli-valid"));

    let invalid_dir = env.root.path().join("invalid-plugin");
    std::fs::create_dir_all(&invalid_dir).expect("create invalid plugin dir");
    std::fs::write(
        invalid_dir.join("plugin.toml"),
        r#"
schema_version = 99
id = "com.example.bad"
name = "Bad"
version = "1.0.0"
author = "Tester"
description = "Unsupported schema"
min_edda_protocol = "1.0"
max_edda_protocol = "1.0"

[entrypoints]
entrypoint = "../escape"
"#,
    )
    .expect("write invalid plugin.toml");

    let val_err = env
        .cmd()
        .args(["plugins", "validate"])
        .arg(&invalid_dir)
        .output()
        .expect("run edda plugins validate (invalid)");
    assert!(!val_err.status.success());
    assert!(String::from_utf8_lossy(&val_err.stderr).contains("INVALID"));

    // 4. Display gate & ZED_HEADLESS=1 short launch check (Linux checks Wayland/ZED_HEADLESS).
    #[cfg(target_os = "linux")]
    {
        use std::process::Stdio;

        let no_disp = env.cmd().output().expect("run edda without display");
        assert!(!no_disp.status.success());
        let err_text = String::from_utf8_lossy(&no_disp.stderr);
        assert!(err_text.contains("WAYLAND_DISPLAY") && err_text.contains("ZED_HEADLESS=1"));

        let mut child = env
            .cmd()
            .env("ZED_HEADLESS", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn edda headless");
        thread::sleep(Duration::from_millis(250));
        let exited = child.try_wait().expect("poll headless child");
        assert!(
            exited.is_none(),
            "headless edda exited unexpectedly early: {exited:?}"
        );
        let _ = child.kill();
        let _ = child.wait();
    }

    // Verify real ~/.config/edda was never created or modified.
    if let (Some(path), Some((existed_before, mtime_before))) = (real_user_config, before_meta) {
        assert_eq!(path.exists(), existed_before);
        let mtime_after = std::fs::metadata(&path).and_then(|m| m.modified()).ok();
        assert_eq!(mtime_after, mtime_before);
    }
}

#[test]
fn secret_shield_p0_redacts_env_secrets_and_quoted_passwords() {
    let sample = concat!(
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n",
        "SECRET_KEY=top_secret_app_key_12345\n",
        "JWT_SECRET_KEY=jwt_signing_secret_abcdef\n",
        "DB_PASSWORD=\"my secret phrase\"\n",
        "PUBLIC_LABEL=staging-us-east-1\n",
    );
    let (redacted, count) = redact_secrets(sample);
    assert!(count >= 4, "expected at least 4 redactions, got {count}");
    for raw in [
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        "top_secret_app_key_12345",
        "jwt_signing_secret_abcdef",
        "my secret phrase",
    ] {
        assert!(
            !redacted.contains(raw),
            "Secret Shield failed to redact '{raw}' in:\n{redacted}"
        );
    }
    assert!(redacted.contains("PUBLIC_LABEL=staging-us-east-1"));
}
