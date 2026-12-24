use super::*;

#[test]
fn parses_ssh_config_aliases_and_skips_wildcards() {
    let cfg = "\
Host *
    ServerAliveInterval 60

Host prod-eu prod-backup
    HostName 10.0.0.5
    User deploy

Host staging
    HostName staging.example.com
";
    let entries = parse_ssh_config(cfg);
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].host, "prod-eu");
    assert_eq!(entries[0].detail, "deploy@10.0.0.5");
    assert_eq!(entries[1].host, "prod-backup");
    assert_eq!(entries[2].host, "staging");
    assert_eq!(entries[2].detail, "staging.example.com");
}

#[test]
fn parses_known_hosts_skipping_hashed_entries() {
    let kh = "\
|1|abc123=|def456= ssh-ed25519 AAAA
github.com,140.82.121.4 ssh-ed25519 AAAA
[myserver.local]:2222 ssh-ed25519 AAAA
";
    let hosts = parse_known_hosts(kh);
    assert_eq!(hosts, vec!["github.com", "140.82.121.4", "myserver.local"]);
}

#[test]
fn builds_controlmaster_ssh_command_with_optional_tmux() {
    let (prog, args_tmux) = build_ssh_command("deploy@10.0.0.5 -p 2222", true);
    assert_eq!(prog, "ssh");
    assert!(args_tmux.contains(&"ControlMaster=auto".to_owned()));
    assert!(args_tmux.contains(&"-t".to_owned()));
    assert!(args_tmux.contains(&"deploy@10.0.0.5".to_owned()));
    assert!(args_tmux.contains(&"-p".to_owned()));
    assert!(args_tmux.contains(&"2222".to_owned()));
    assert!(args_tmux.last().unwrap().contains("tmux -CC"));

    let (_, args_plain) = build_ssh_command("deploy@10.0.0.5", false);
    assert!(args_plain.contains(&"ControlMaster=auto".to_owned()));
    assert!(!args_plain.contains(&"-t".to_owned()));
}

#[test]
fn resolved_target_prefers_literal_ip_prefix_unless_user_selected_row() {
    let hosts = vec![
        SshHostEntry {
            host: "10.0.0.50".to_owned(),
            detail: "known_hosts".to_owned(),
            source: "known_hosts",
        },
        SshHostEntry {
            host: "10.0.0.51".to_owned(),
            detail: "known_hosts".to_owned(),
            source: "known_hosts",
        },
        SshHostEntry {
            host: "prod-eu".to_owned(),
            detail: "deploy@10.0.0.5".to_owned(),
            source: "ssh/config",
        },
    ];
    let mut st = SshOverlayState {
        input: TextInput::new("10.0.0.5", false),
        hosts,
        filtered: vec![0, 1],
        selected: 0,
        user_selected: false,
        scroll_offset: 0,
        auto_tmux: true,
    };
    assert_eq!(st.resolved_target().as_deref(), Some("10.0.0.5"));

    // Selecting a row from the list resolves to that entry.
    assert!(st.move_selection(1));
    assert!(st.user_selected);
    assert_eq!(st.resolved_target().as_deref(), Some("10.0.0.51"));

    // Typing resets user_selected and prefers exact match over partial match.
    st.input = TextInput::new("PROD-EU", false);
    st.refilter();
    assert!(!st.user_selected);
    assert_eq!(st.resolved_target().as_deref(), Some("prod-eu"));

    // Empty input picks the selected row.
    st.input = TextInput::default();
    st.refilter();
    assert_eq!(st.resolved_target().as_deref(), Some("10.0.0.50"));
}

#[test]
fn controlmaster_labels_gate_on_unix() {
    for lang in [Language::En, Language::Es] {
        assert!(ssh_overlay_title(lang, true).contains("ControlMaster"));
        assert!(!ssh_overlay_title(lang, false).contains("ControlMaster"));
        assert!(ssh_typed_hint("10.0.0.5", lang, true).contains("ControlMaster"));
        assert!(!ssh_typed_hint("10.0.0.5", lang, false).contains("ControlMaster"));
    }
}
