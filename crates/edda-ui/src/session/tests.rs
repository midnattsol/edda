use super::*;

fn sample_tab(cwd: &str, daemon_pane_id: Option<u64>) -> SavedTab {
    SavedTab {
        keep_alive: daemon_pane_id.is_some(),
        custom_title: None,
        group_id: None,
        zoomed: false,
        protection_override: ProtectionOverride::Inherit,
        protection_origin: None,
        root: SavedPaneNode::Leaf {
            profile: None,
            cwd: PathBuf::from(cwd),
            focused: true,
            daemon_pane_id,
            ssh_target: None,
        },
    }
}

#[test]
fn session_round_trips_nested_splits_and_groups() {
    let dir = std::env::temp_dir().join(format!("edda-session-test-{}", std::process::id()));
    let path = dir.join("session.json");
    let session = SavedSession {
        version: SESSION_SCHEMA_VERSION,
        active_tab: 1,
        tab_groups: vec![SavedTabGroup {
            profile: None,
            id: 10,
            name: "Backend".to_owned(),
            color_idx: 2,
            collapsed: false,
            default_protected: true,
        }],
        tabs: vec![
            SavedTab {
                keep_alive: true,
                custom_title: Some("API".to_owned()),
                group_id: Some(10),
                zoomed: false,
                protection_override: ProtectionOverride::Protected,
                protection_origin: Some(ProtectionOrigin::WorkspaceRule),
                root: SavedPaneNode::Split {
                    axis: SavedSplitAxis::Horizontal,
                    ratio: 0.45,
                    first: Box::new(SavedPaneNode::Leaf {
                        profile: None,
                        cwd: PathBuf::from("/tmp"),
                        focused: false,
                        daemon_pane_id: Some(7),
                        ssh_target: Some(("dev@prod".to_owned(), true)),
                    }),
                    second: Box::new(SavedPaneNode::Leaf {
                        profile: None,
                        cwd: PathBuf::from("/var"),
                        focused: true,
                        daemon_pane_id: None,
                        ssh_target: None,
                    }),
                },
            },
            SavedTab {
                keep_alive: false,
                custom_title: None,
                group_id: None,
                zoomed: true,
                protection_override: ProtectionOverride::Unprotected,
                protection_origin: None,
                root: SavedPaneNode::Leaf {
                    profile: None,
                    cwd: PathBuf::from("/"),
                    focused: true,
                    daemon_pane_id: Some(9),
                    ssh_target: None,
                },
            },
        ],
        windows: Vec::new(),
    };

    save_session_to(&path, &session).expect("save session");
    let loaded = load_session_from(&path).expect("load session");
    assert_eq!(loaded, session);

    let mut newer = loaded.clone();
    newer.tabs[0].custom_title = Some("new workspace".into());
    save_session_to(&path, &newer).unwrap();
    clear_window_at(&path, 0, Some(&loaded.into_windows()[0])).unwrap();
    assert_eq!(load_session_from(&path).as_ref(), Some(&newer));
    clear_window_at(&path, 0, Some(&newer.into_windows()[0])).unwrap();
    assert!(!path.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn loads_v1_json_without_windows_field_and_migrates_effective_windows() {
    let dir = std::env::temp_dir().join(format!("edda-session-v1-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("session.json");
    let v1_json = r#"{
        "version": 1,
        "active_tab": 0,
        "tab_groups": [
            {
                "id": 5,
                "name": "Legacy",
                "color_idx": 1,
                "collapsed": false
            }
        ],
        "tabs": [
            {
                "keep_alive": false,
                "group_id": 5,
                "root": { "type": "leaf", "cwd": "/tmp", "focused": true }
            }
        ]
    }"#;
    std::fs::write(&path, v1_json).unwrap();

    let loaded = load_session_from(&path).expect("v1 session should load");
    assert!(loaded.windows.is_empty());
    let wins = loaded.into_windows();
    assert_eq!(wins.len(), 1);
    assert_eq!(wins[0].tabs.len(), 1);
    assert!(!wins[0].tab_groups[0].default_protected);
    assert_eq!(
        wins[0].tabs[0].protection_override,
        ProtectionOverride::Inherit
    );
    assert_eq!(wins[0].tabs[0].protection_origin, None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multi_window_sequential_close_preserves_siblings_and_resets_consumed_epoch() {
    let dir = std::env::temp_dir().join(format!("edda-session-multi-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("session.json");

    // W1 and W2 open in epoch 100 (W2 started at t=1001, W1 closes at t=1002, W2 closes at t=1005).
    let w1 = SavedWindow {
        window_id: 101,
        epoch: 100,
        closed_at_ms: 1002,
        checkpoint_owner: None,
        active_tab: 0,
        tab_groups: vec![SavedTabGroup {
            profile: None,
            id: 1,
            name: "W1Group".into(),
            color_idx: 1,
            collapsed: false,
            default_protected: false,
        }],
        tabs: vec![sample_tab("/tmp", Some(11))],
    };
    let w2 = SavedWindow {
        window_id: 202,
        epoch: 100,
        closed_at_ms: 1005,
        checkpoint_owner: None,
        active_tab: 0,
        tab_groups: vec![SavedTabGroup {
            profile: None,
            id: 1,
            name: "W2Group".into(),
            color_idx: 2,
            collapsed: false,
            default_protected: false,
        }],
        tabs: vec![sample_tab("/var", Some(22))],
    };

    save_window_session_to(&path, w1.clone(), 1000, None).unwrap();
    save_window_session_to(&path, w2.clone(), 1001, None).unwrap();

    let loaded = load_session_from(&path).expect("multi-window session");
    assert_eq!(loaded.windows.len(), 2);
    assert_eq!(loaded.windows[0].window_id, 101);
    assert_eq!(loaded.windows[1].window_id, 202);
    let partial = dir.join("partial.json");
    save_session_to(&partial, &loaded).unwrap();
    assert_eq!(loaded.into_windows().len(), 2);
    clear_window_at(&partial, 0, Some(&w1)).unwrap();
    assert_eq!(
        load_session_from(&partial).unwrap().windows,
        vec![w2.clone()]
    );

    // Inter-process sibling with a different initial epoch whose closed_at_ms >= started_at_ms is also preserved.
    let w3_other_proc = SavedWindow {
        window_id: 303,
        epoch: 999,
        closed_at_ms: 1010,
        checkpoint_owner: None,
        active_tab: 0,
        tab_groups: vec![],
        tabs: vec![sample_tab("/", Some(33))],
    };
    save_window_session_to(&path, w3_other_proc, 1001, None).unwrap();
    let loaded_3 = load_session_from(&path).unwrap();
    assert_eq!(loaded_3.windows.len(), 3);

    // After relaunch (restored_epoch = Some(100)) at t=2000, closing W4 replaces stale consumed epoch 100.
    let w4 = SavedWindow {
        window_id: 404,
        epoch: 2000,
        closed_at_ms: 2010,
        checkpoint_owner: None,
        active_tab: 0,
        tab_groups: vec![],
        tabs: vec![sample_tab("/home", Some(44))],
    };
    save_window_session_to(&path, w4, 2000, Some(&w1)).unwrap();
    let loaded_new = load_session_from(&path).unwrap();
    assert_eq!(loaded_new.windows.len(), 1);
    assert_eq!(loaded_new.windows[0].window_id, 404);

    let _ = std::fs::remove_dir_all(&dir);
}

fn window(id: u64, owner: Option<ProcessFingerprint>) -> SavedWindow {
    SavedWindow {
        window_id: id,
        epoch: 123,
        closed_at_ms: if owner.is_some() { 0 } else { 500 },
        checkpoint_owner: owner,
        active_tab: 0,
        tab_groups: vec![],
        tabs: vec![sample_tab("/", Some(id))],
    }
}

#[test]
fn live_checkpoints_are_hidden_but_dead_owners_are_restored_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("session.json");
    let valid = AtomicBool::new(true);
    let owner = ProcessSupervisor::read_fingerprint(std::process::id()).unwrap();
    let live = window(1, Some(owner));
    save_checkpoint_to(&path, &live, None, &valid).unwrap();
    assert!(restorable_session_from(&path).is_none());
    let crashed = window(
        2,
        Some(ProcessFingerprint {
            start_time: owner.start_time.wrapping_add(1),
            ..owner
        }),
    );
    save_checkpoint_to(&path, &crashed, None, &valid).unwrap();
    let recovered = restorable_session_from(&path).unwrap();
    assert_eq!(recovered.tabs, crashed.tabs);
    assert_eq!(recovered.windows, vec![crashed.clone()]);
    let replacement = window(3, Some(owner));
    save_checkpoint_to(&path, &replacement, Some(&crashed), &valid).unwrap();
    assert!(restorable_session_from(&path).is_none());
    assert_eq!(
        load_session_from(&path).unwrap().windows,
        vec![live, replacement]
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn delayed_checkpoints_cannot_resurrect_closed_windows_or_replace_clean_saves() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("session.json");
    let owner = ProcessSupervisor::read_fingerprint(std::process::id()).unwrap();
    let first = window(1, Some(owner));
    let second = window(2, Some(owner));
    let valid = AtomicBool::new(true);
    save_checkpoint_to(&path, &first, None, &valid).unwrap();
    save_checkpoint_to(&path, &second, None, &valid).unwrap();
    valid.store(false, Ordering::Release);
    let clean = window(1, None);
    save_window_session_to(&path, clean.clone(), 400, Some(&first)).unwrap();
    save_checkpoint_to(&path, &first, None, &valid).unwrap();
    assert_eq!(
        load_session_from(&path).unwrap().windows,
        vec![second.clone(), clean.clone()]
    );
    clear_window_at(&path, 2, None).unwrap();
    save_checkpoint_to(&path, &second, None, &valid).unwrap();
    assert_eq!(restorable_session_from(&path).unwrap().windows, vec![clean]);
}
