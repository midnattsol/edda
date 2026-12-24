use super::*;

#[cfg(unix)]
#[test]
fn process_tree_snapshot_refreshes_exec_updated_cmdline() {
    use std::io::{BufRead, BufReader, Write};
    use std::process::{Command, Stdio};

    let mut child = Command::new("sh")
        .args([
            "-c",
            "echo PRE_EXEC; read go; exec sh -c 'echo POST_EXEC; read stop'",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn sh");

    let pid = child.id();
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));

    let mut line = String::new();
    stdout.read_line(&mut line).expect("read pre-exec marker");
    assert_eq!(line.trim(), "PRE_EXEC");

    let snap_before = ProcessTreeSnapshot::capture_with_ttl(std::time::Duration::ZERO);
    let cmd_before = snap_before
        .commands
        .get(&pid)
        .expect("child present before exec");
    assert!(
        cmd_before.contains("PRE_EXEC"),
        "expected PRE_EXEC in cmdline, got {cmd_before:?}"
    );

    writeln!(stdin, "go").expect("trigger exec");
    stdin.flush().expect("flush go");

    line.clear();
    stdout.read_line(&mut line).expect("read post-exec marker");
    assert_eq!(line.trim(), "POST_EXEC");

    let snap_after = ProcessTreeSnapshot::capture_with_ttl(std::time::Duration::ZERO);
    let cmd_after = snap_after
        .commands
        .get(&pid)
        .expect("child present after exec");
    assert!(
        cmd_after.contains("POST_EXEC") && !cmd_after.contains("PRE_EXEC"),
        "expected refreshed POST_EXEC cmdline, got {cmd_after:?}"
    );

    let _ = writeln!(stdin, "stop");
    drop(stdin);
    let _ = child.wait();
}

#[test]
fn process_tree_snapshot_caches_within_ttl_window() {
    let cache_mutex = std::sync::Mutex::new(None);
    let mut child = std::process::Command::new(if cfg!(windows) { "cmd" } else { "sleep" })
        .args(if cfg!(windows) {
            ["/C", "ping -n 5 127.0.0.1 > nul"].as_slice()
        } else {
            ["5"].as_slice()
        })
        .spawn()
        .expect("spawn child");
    let pid = child.id();
    assert!(matches!(child.try_wait(), Ok(None)));

    let fresh =
        ProcessTreeSnapshot::capture_in(&cache_mutex, std::time::Duration::from_millis(500));
    assert!(fresh.names.contains_key(&pid));

    let _ = child.kill();
    let _ = child.wait();

    let cached =
        ProcessTreeSnapshot::capture_in(&cache_mutex, std::time::Duration::from_millis(500));
    assert!(
        cached.names.contains_key(&pid),
        "capture within 500 ms TTL must return cached snapshot"
    );

    let refreshed = ProcessTreeSnapshot::capture_in(&cache_mutex, std::time::Duration::ZERO);
    assert!(!refreshed.names.contains_key(&pid));
}

#[cfg(target_os = "linux")]
#[test]
fn linux_has_child_process_detects_secondary_thread_children() {
    // 1. Deterministic /proc task-children fallback check.
    let dir = std::env::temp_dir().join(format!("edda-proc-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("100/task/100")).unwrap();
    std::fs::create_dir_all(dir.join("100/task/101")).unwrap();
    std::fs::write(dir.join("100/task/100/children"), "").unwrap();
    assert!(!has_child_process_in(&dir, 100));
    std::fs::write(dir.join("100/task/101/children"), "200\n").unwrap();
    assert!(has_child_process_in(&dir, 100));
    let _ = std::fs::remove_dir_all(&dir);

    // 2. Real Linux kernel check when python3 spawns a child from a secondary thread.
    let py_script = [
        "import threading, subprocess, time",
        "def worker():",
        "    p = subprocess.Popen(['sleep', '5'])",
        "    print('READY', flush=True)",
        "    time.sleep(5)",
        "t = threading.Thread(target=worker, daemon=True)",
        "t.start()",
        "t.join()",
    ]
    .join("\n");
    if let Ok(mut py) = std::process::Command::new("python3")
        .args(["-c", &py_script])
        .stdout(std::process::Stdio::piped())
        .spawn()
    {
        use std::io::{BufRead, BufReader};
        let mut reader = BufReader::new(py.stdout.take().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "READY");
        assert!(
            has_child_process(py.id()),
            "has_child_process must detect child forked from secondary thread"
        );
        let _ = py.kill();
        let _ = py.wait();
    }
}

#[test]
fn process_tree_snapshot_tracks_parent_lineage_cycles_and_depth() {
    let tree = ProcessTreeSnapshot::from_parent_edges(&[
        (500, Some(400)),
        (400, Some(300)),
        (300, Some(1)),
        (900, Some(901)),
        (901, Some(900)),
    ]);

    assert_eq!(tree.parent_pid(500), Some(400));
    assert_eq!(tree.parent_pid(300), Some(1));
    assert_eq!(tree.parent_pid(999), None);

    assert_eq!(tree.ancestor_pids(500, 64), vec![500, 400, 300]);
    assert_eq!(tree.ancestor_pids(500, 2), vec![500, 400]);
    assert_eq!(tree.ancestor_pids(500, 0), Vec::<u32>::new());
    assert_eq!(tree.ancestor_pids(0, 64), Vec::<u32>::new());
    assert_eq!(tree.ancestor_pids(900, 64), vec![900, 901]);
}

#[test]
fn process_tree_snapshot_capture_containing_observes_freshly_spawned_child() {
    let _ = ProcessTreeSnapshot::capture();
    let mut child = std::process::Command::new(if cfg!(windows) { "cmd" } else { "sleep" })
        .args(if cfg!(windows) {
            ["/C", "ping -n 5 127.0.0.1 > nul"].as_slice()
        } else {
            ["5"].as_slice()
        })
        .spawn()
        .expect("spawn child");
    let pid = child.id();

    let snap = ProcessTreeSnapshot::capture_containing(pid);
    assert!(snap.names.contains_key(&pid));
    assert_eq!(snap.parent_pid(pid), Some(std::process::id()));

    let _ = child.kill();
    let _ = child.wait();
}
