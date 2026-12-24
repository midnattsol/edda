use super::*;

#[test]
fn resolves_platform_dirs_and_shell() {
    assert!(!default_shell().is_empty());
    assert_eq!(
        linux_notify_args("--urgency=critical", "-body"),
        [
            "--app-name=Edda",
            "--icon=utilities-terminal",
            "--",
            "--urgency=critical",
            "-body",
        ]
    );
    assert_eq!(
        macos_osascript_args("title \"quoted\"\nline2", "body \\slash"),
        [
            "-e",
            "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run",
            "--",
            "title \"quoted\"\nline2",
            "body \\slash",
        ]
    );
    if home_dir().is_some() {
        assert!(config_dir().is_some());
        assert!(cache_dir().is_some());
    }
    #[cfg(unix)]
    assert!(local_hostname().is_some_and(|h| !h.is_empty()));
}

#[test]
fn build_editor_command_handles_variants_and_flags() {
    let file = Path::new("src/main.rs");

    assert_eq!(
        build_editor_command(Some("nvim"), None, file, 42, Some(10)),
        (
            "nvim".to_owned(),
            vec!["+call cursor(42, 10)".to_owned(), "src/main.rs".to_owned()]
        )
    );
    assert_eq!(
        build_editor_command(None, Some("vim"), file, 7, None),
        (
            "vim".to_owned(),
            vec!["+call cursor(7, 1)".to_owned(), "src/main.rs".to_owned()]
        )
    );
    assert_eq!(
        build_editor_command(Some("code --wait"), None, file, 42, Some(10)),
        (
            "code".to_owned(),
            vec![
                "--wait".to_owned(),
                "--goto".to_owned(),
                "src/main.rs:42:10".to_owned()
            ]
        )
    );
    assert_eq!(
        build_editor_command(Some("zed"), None, file, 15, None),
        (
            "zed".to_owned(),
            vec!["--goto".to_owned(), "src/main.rs:15".to_owned()]
        )
    );
    assert_eq!(
        build_editor_command(Some("hx"), None, file, 42, Some(3)),
        ("hx".to_owned(), vec!["src/main.rs:42:3".to_owned()])
    );
    assert_eq!(
        build_editor_command(Some("nano"), None, file, 12, Some(5)),
        (
            "nano".to_owned(),
            vec!["+12,5".to_owned(), "src/main.rs".to_owned()]
        )
    );
    assert_eq!(
        build_editor_command(Some("myedit"), None, file, 9, Some(2)),
        (
            "myedit".to_owned(),
            vec!["+9".to_owned(), "src/main.rs".to_owned()]
        )
    );
    assert_eq!(
        build_editor_command(Some(r"C:\nvim\nvim.exe"), None, file, 14, Some(3)),
        (
            r"C:\nvim\nvim.exe".to_owned(),
            vec!["+call cursor(14, 3)".to_owned(), "src/main.rs".to_owned()]
        )
    );
    assert_eq!(
        build_editor_command(
            Some(r#""C:\Program Files\Neovim\bin\nvim.exe" --wait"#),
            None,
            file,
            21,
            None
        ),
        (
            r"C:\Program Files\Neovim\bin\nvim.exe".to_owned(),
            vec![
                "--wait".to_owned(),
                "+call cursor(21, 1)".to_owned(),
                "src/main.rs".to_owned()
            ]
        )
    );
}

#[test]
fn is_gui_editor_classifies_gui_vs_terminal_editors() {
    assert!(is_gui_editor("code"));
    assert!(is_gui_editor("/usr/bin/cursor"));
    assert!(is_gui_editor("Zed.exe"));
    assert!(!is_gui_editor("nvim"));
    assert!(!is_gui_editor("hx"));
    assert!(!is_gui_editor("nano"));
}

#[test]
fn concurrent_atomic_write_leaves_valid_content_and_no_temp_files() {
    let dir = std::env::temp_dir().join(format!(
        "edda_atomic_write_stress_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp test dir");
    let target = dir.join("config.toml");

    let threads = 8usize;
    let iters = 30usize;
    let mut expected = std::collections::HashSet::new();
    for t in 0..threads {
        for i in 0..iters {
            expected.insert(format!("thread={t};iter={i};payload={}", "a".repeat(256)));
        }
    }

    std::thread::scope(|s| {
        for t in 0..threads {
            let target = &target;
            s.spawn(move || {
                for i in 0..iters {
                    let body = format!("thread={t};iter={i};payload={}", "a".repeat(256));
                    atomic_write(target, body.as_bytes()).expect("atomic_write succeeds");
                }
            });
        }
    });

    let final_content = std::fs::read_to_string(&target).expect("read final file");
    assert!(
        expected.contains(&final_content),
        "final content must match a complete write, got len={}",
        final_content.len()
    );

    let leftovers: Vec<_> = std::fs::read_dir(&dir)
        .expect("read_dir")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn windows_toast_args_and_script_use_env_vars_and_hidden_window() {
    let args = windows_powershell_toast_args();
    assert!(args.contains(&"-NonInteractive"));
    assert!(args.contains(&"Hidden"));
    assert!(WINDOWS_TOAST_SCRIPT.contains("EDDA_NOTIFY_TITLE"));
    assert!(WINDOWS_TOAST_SCRIPT.contains("EDDA_NOTIFY_BODY"));
    assert!(WINDOWS_TOAST_SCRIPT.contains("SecurityElement]::Escape"));
}
