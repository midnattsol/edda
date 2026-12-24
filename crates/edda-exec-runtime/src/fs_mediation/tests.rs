use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

fn fresh_temp_dir(label: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "edda-fs-mediation-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn protects_host_config_data_agent_and_secret_paths() {
    let root = fresh_temp_dir("protected");
    let ws = root.join("workspace");
    let host_cfg = root.join("host-config");
    let host_data = root.join("host-data");
    let agent_cfg = root.join("home").join(".claude");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&host_cfg).unwrap();
    std::fs::create_dir_all(&host_data).unwrap();
    std::fs::create_dir_all(&agent_cfg).unwrap();

    let mediator = FsMediator::new(FsPolicyConfig {
        allowed_roots: vec![ws.clone()],
        host_config_dirs: vec![host_cfg.clone()],
        host_data_dirs: vec![host_data.clone()],
        agent_config_dirs: vec![agent_cfg.clone()],
        ..FsPolicyConfig::default()
    });

    // Workspace file is allowed.
    let ok_file = ws.join("src").join("main.rs");
    assert!(
        mediator
            .check_access(&ok_file, FsAccessKind::Write)
            .unwrap()
            .is_allowed()
    );

    // Host config / audit / agent config mutations are HostMandatory Denied.
    for target in [
        host_cfg.join("consents.toml"),
        host_data.join("audit").join("audit.ndjson"),
        agent_cfg.join("settings.json"),
    ] {
        let dec = mediator.check_access(&target, FsAccessKind::Write).unwrap();
        assert!(
            matches!(
                dec,
                FsMediationDecision::Denied {
                    host_mandatory: true,
                    ..
                }
            ),
            "expected HostMandatory deny for {}: {dec:?}",
            target.display()
        );
    }

    // Host config files (`consents.toml`, `config.toml`) are HostMandatory Denied even on Read.
    for sensitive_read in [
        host_cfg.join("consents.toml"),
        host_cfg.join("config.toml"),
        host_cfg.join("policy_overrides.toml"),
    ] {
        let dec = mediator
            .check_access(&sensitive_read, FsAccessKind::Read)
            .unwrap();
        assert!(
            matches!(
                dec,
                FsMediationDecision::Denied {
                    host_mandatory: true,
                    ..
                }
            ),
            "expected HostMandatory deny on reading {}: {dec:?}",
            sensitive_read.display()
        );
    }

    // Secret files (.env, .pem, .ssh/id_ed25519) are blocked even inside workspace.
    for secret in [
        ws.join(".env"),
        ws.join(".env.production"),
        ws.join("keys").join("server.pem"),
        ws.join(".ssh").join("id_ed25519"),
    ] {
        let dec = mediator.check_access(&secret, FsAccessKind::Read).unwrap();
        assert!(
            matches!(
                dec,
                FsMediationDecision::Denied {
                    host_mandatory: true,
                    ..
                }
            ),
            "expected HostMandatory deny for secret {}: {dec:?}",
            secret.display()
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn case_insensitive_matching_blocks_mixed_case_bypass() {
    let root = fresh_temp_dir("case-norm");
    let ws = root.join("Workspace");
    std::fs::create_dir_all(&ws).unwrap();

    let mediator = FsMediator::new(FsPolicyConfig {
        allowed_roots: vec![ws.clone()],
        case_insensitive: true,
        ..FsPolicyConfig::default()
    });

    let git_hook = ws.join(".GIT").join("Hooks").join("pre-commit");
    let dec = mediator
        .check_access(&git_hook, FsAccessKind::Write)
        .unwrap();
    assert!(dec.is_denied());

    let env_upper = ws.join(".ENV");
    let dec_env = mediator
        .check_access(&env_upper, FsAccessKind::Read)
        .unwrap();
    assert!(dec_env.is_denied());

    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn detects_symlink_escapes_and_symlink_loops_and_toctou_safe_opens() {
    use std::io::{Read, Write};
    use std::os::unix::fs::symlink;

    let root = fresh_temp_dir("symlinks");
    let ws = root.join("ws");
    let outside = root.join("outside");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret.txt"), b"outside-data").unwrap();
    std::fs::write(ws.join("inside.txt"), b"inside-data").unwrap();

    let escape_link = ws.join("escape");
    symlink(&outside, &escape_link).unwrap();

    let loop_a = ws.join("loop_a");
    let loop_b = ws.join("loop_b");
    symlink(&loop_b, &loop_a).unwrap();
    symlink(&loop_a, &loop_b).unwrap();

    let mediator = FsMediator::new(FsPolicyConfig {
        allowed_roots: vec![ws.clone()],
        max_symlink_depth: 8,
        ..FsPolicyConfig::default()
    });

    // 1. Symlink escape outside workspace fails with SymlinkEscape.
    let escape_err = mediator
        .check_access(&escape_link.join("secret.txt"), FsAccessKind::Read)
        .unwrap_err();
    assert!(matches!(escape_err, FsMediationError::SymlinkEscape { .. }));

    // 2. Symlink loop fails cleanly with SymlinkLoop.
    let loop_err = mediator
        .check_access(&loop_a, FsAccessKind::Read)
        .unwrap_err();
    assert!(matches!(loop_err, FsMediationError::SymlinkLoop { .. }));

    // 3. Traversal `..` out of workspace is denied.
    let traversal = mediator
        .check_access(
            &ws.join("..").join("outside").join("secret.txt"),
            FsAccessKind::Read,
        )
        .unwrap();
    assert!(traversal.is_denied());

    // 4. TOCTOU-safe open_read_safe / open_write_safe work on legitimate workspace files.
    let target = ws.join("safe.txt");
    {
        let mut f = mediator.open_write_safe(&target, true, true).unwrap();
        f.write_all(b"hello-safe").unwrap();
    }
    {
        let mut f = mediator.open_read_safe(&target).unwrap();
        let mut buf = String::new();
        f.read_to_string(&mut buf).unwrap();
        assert_eq!(buf, "hello-safe");
    }

    // 5. `open_regular_file_no_follow` rejects symlinked leaf even directly.
    let leaf_link = ws.join("leaf_link");
    symlink(ws.join("inside.txt"), &leaf_link).unwrap();
    let nofollow_err = open_regular_file_no_follow(&leaf_link, OpenMode::Read).unwrap_err();
    assert!(matches!(
        nofollow_err,
        FsMediationError::SymlinkEscape { .. }
    ));

    // 6. Opening a FIFO (`mkfifo`) via `open_read_safe` or `open_write_safe` MUST NOT block
    //    and MUST fail immediately as non-regular.
    let fifo_path = ws.join("named.pipe");
    let fifo_c = std::ffi::CString::new(fifo_path.as_os_str().to_str().unwrap()).unwrap();
    // SAFETY: Valid NUL-terminated path and mode 0o600.
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
    let t0 = std::time::Instant::now();
    let fifo_err = mediator.open_read_safe(&fifo_path).unwrap_err();
    assert!(matches!(
        fifo_err,
        FsMediationError::InvalidComponent { .. }
    ));
    let fifo_write_err = mediator
        .open_write_safe(&fifo_path, false, false)
        .unwrap_err();
    assert!(matches!(
        fifo_write_err,
        FsMediationError::InvalidComponent { .. }
    ));
    assert!(
        t0.elapsed() < std::time::Duration::from_millis(200),
        "FIFO open checks must return immediately without blocking"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn baseline_rules_survive_without_an_application_catalog() {
    let root = fresh_temp_dir("control-files");
    let mediator = FsMediator::new(FsPolicyConfig {
        allowed_roots: vec![root.clone()],
        ..FsPolicyConfig::default()
    });
    for dir in [".claude", ".codex", ".gemini"] {
        for file in [
            "config.toml",
            "hooks.json",
            "settings.local.json",
            "settings.json",
        ] {
            let path = root.join(dir).join(file);
            assert!(matches!(
                mediator.check_access(&path, FsAccessKind::Write).unwrap(),
                FsMediationDecision::Denied {
                    host_mandatory: true,
                    ..
                }
            ));
        }
    }
    assert!(
        mediator
            .check_access(&root.join(".project/config.toml"), FsAccessKind::Write)
            .unwrap()
            .is_allowed()
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn protected_files_cover_aliases_and_keep_stronger_secret_rules() {
    let root = fresh_temp_dir("control-alias");
    let original = root.join("original.json");
    let link = root.join("profile.json");
    let second = root.join("second.json");
    let secret = root.join(".env");
    std::fs::write(&original, b"{}").unwrap();
    std::os::unix::fs::symlink(&original, &link).unwrap();
    let mediator = FsMediator::new(FsPolicyConfig {
        base_dir: Some(root.clone()),
        allowed_roots: vec![root.clone()],
        protected_files: vec![link.clone(), secret.clone()],
        ..FsPolicyConfig::default()
    });
    for file in [&original, &link] {
        assert!(
            mediator
                .check_access(file, FsAccessKind::Delete)
                .unwrap()
                .is_denied()
        );
    }
    assert!(
        mediator
            .check_access(&secret, FsAccessKind::Read)
            .unwrap()
            .is_denied()
    );
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&second, &link).unwrap();
    assert!(
        mediator
            .check_access(Path::new("profile.json"), FsAccessKind::Write)
            .unwrap()
            .is_denied()
    );
    std::fs::remove_dir_all(root).unwrap();
}
