//! Exercise the real child process, including unclean restart and idle overhead.
#![cfg(unix)]
use edda_coordination::{Action, Board, Runtime, Update, Workspace, call, request};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use std::{fs, path::Path, thread};

struct Service(Child);
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn start(root: &Path, credentials: &str) -> Service {
    start_service(root, credentials, false)
}
fn start_service(root: &Path, credentials: &str, host: bool) -> Service {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_edda"));
    cmd.args(["coord", if host { "host" } else { "serve" }])
        .arg(root.join("s"));
    if !host {
        cmd.arg("--persist");
    }
    let mut child = Service(
        cmd.arg(root.join("store"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    writeln!(child.0.stdin.as_mut().unwrap(), "{credentials}").unwrap();
    if !host {
        drop(child.0.stdin.take());
    }
    let mut line = String::new();
    BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line.trim(), "ready");
    child
}
fn wait(rx: &async_channel::Receiver<Update>, expect: impl Fn(&Board) -> bool) -> Board {
    let start = Instant::now();
    loop {
        if let Ok(Update::State(state)) = rx.try_recv()
            && expect(&state)
        {
            return *state;
        }
        assert!(
            start.elapsed() < Duration::from_secs(8),
            "no matching snapshot"
        );
        thread::sleep(Duration::from_millis(5));
    }
}
fn fixture(tag: &str) -> (std::path::PathBuf, String) {
    let root = std::env::temp_dir().join(format!("edda-board-{tag}-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let credentials = json!([{"agent":"a","session_id":"project","token":"a".repeat(32)},{"agent":"b","session_id":"project","token":"b".repeat(32)}]);
    let path = root.join("profile");
    fs::write(
        &path,
        json!({"credentials":credentials,"socket":root.join("s")}).to_string(),
    )
    .unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    (root, credentials.to_string())
}

#[test]
fn closing_the_host_pipe_releases_live_sessions_and_preserves_a_guarded_reply() {
    let (root, credentials) = fixture("host");
    let socket = root.join("s");
    let cli = |actor: &str, args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_edda"))
            .arg("coord")
            .args(args)
            .env("TIELINE_SOCKET", &socket)
            .env("TIELINE_TOKEN", actor.repeat(32))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["data"].take()
    };
    let mut host = start_service(&root, &credentials, true);
    cli("a", &["question", "b", "q", "Ready?"]);
    let question = cli("b", &["get", "q"]);
    let generation = question["message"]["generation"].as_str().unwrap();
    cli("b", &["answer", "a", "r", "q", generation, "Yes"]);
    let snapshot = cli("a", &["snapshot"]);
    let mut subscription = tieline::Client::new(&socket).connect_session().unwrap();
    let topic = tieline::agents::Identity {
        session_id: "project".into(),
        agent: "a".into(),
    }
    .inbox();
    subscription
        .subscribe_from(
            &[&topic],
            snapshot["cursor"].as_u64().unwrap(),
            snapshot["epoch"].as_str(),
            Some(&"a".repeat(32)),
        )
        .unwrap();
    drop(host.0.stdin.take());
    let deadline = Instant::now() + Duration::from_secs(6);
    while host.0.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "coordinator did not stop on EOF");
        thread::sleep(Duration::from_millis(5));
    }
    assert!(host.0.wait().unwrap().success());
    assert!(!socket.exists());
    let restarted = start(&root, &credentials);
    assert_eq!(cli("a", &["snapshot"]), snapshot);
    let stats = cli("a", &["metrics", "--sizes", "--timings"]);
    assert_eq!(stats["capacity"]["messages"], 2);
    assert_eq!(stats["capacity"]["answers_reserved"], 0);
    let answer = cli("a", &["get", "r"]);
    assert_eq!(answer["message"]["text"], "Yes");
    cli(
        "a",
        &[
            "ack",
            "r",
            answer["message"]["generation"].as_str().unwrap(),
        ],
    );
    assert_eq!(cli("a", &["pending"])["ids"], json!([]));
    drop(restarted);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn reconnect_and_resume_without_replaying_writes() {
    let (root, credentials) = fixture("resume");
    let server = start(&root, &credentials);
    let (client, rx) = Runtime::start(Workspace::Profile(root.join("profile")));
    let first = wait(&rx, |b| b.pending == [0, 0]);
    assert!(client.submit(&first.epoch, "a", Action::Ping("b".into())));
    wait(&rx, |b| b.pending == [0, 1]);
    drop(server);
    let server = start(&root, &credentials);
    call(
        &root.join("s"),
        &"a".repeat(32),
        request(&["ping", "b", "after"]).unwrap(),
    )
    .unwrap();
    let new = wait(&rx, |b| b.pending == [0, 2]);
    assert_eq!(first.epoch, new.epoch);
    assert!(client.submit(&first.epoch, "a", Action::Select("b".into())));
    let b = wait(&rx, |b| b.actor == "b");
    assert_eq!(b.messages.len(), 2);
    drop(client);
    drop(server);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn replacing_store_invalidates_queued_commands() {
    let (root, credentials) = fixture("replace");
    let server = start(&root, &credentials);
    let (client, rx) = Runtime::start(Workspace::Profile(root.join("profile")));
    let old = wait(&rx, |_| true);
    drop(server);
    fs::rename(root.join("store"), root.join("previous")).unwrap();
    // A replacement store cannot claim an orphan recorded by another writer.
    let rejected = edda_coordination::bind(
        &root.join("s"),
        Some(&root.join("store")),
        credentials.as_bytes(),
    );
    assert!(rejected.is_err());
    assert!(!root.join("store").exists());
    // The test writer was killed and reaped. Preserve its socket beside its old store.
    fs::rename(root.join("s"), root.join("previous.sock")).unwrap();
    let server = start(&root, &credentials);
    let new = wait(&rx, |b| b.epoch != old.epoch);
    assert!(client.submit(&old.epoch, "a", Action::Ping("b".into())));
    assert!(client.submit(&new.epoch, "a", Action::Ping("b".into())));
    assert!(client.submit(&new.epoch, "a", Action::Select("b".into())));
    let current = wait(&rx, |b| b.actor == "b");
    assert_eq!(current.pending, [0, 1]);
    assert_eq!(current.messages.len(), 1);
    drop(client);
    drop(server);
    fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "manual Linux CPU and burst measurement"]
fn board_load() {
    fn ticks(pid: u32) -> u64 {
        fs::read_to_string(format!("/proc/{pid}/stat"))
            .unwrap()
            .split_whitespace()
            .skip(13)
            .take(2)
            .map(|x| x.parse::<u64>().unwrap())
            .sum()
    }
    let (root, cred) = fixture("load");
    let service = start(&root, &cred);
    let (client, rx) = Runtime::start(Workspace::Profile(root.join("profile")));
    wait(&rx, |_| true);
    thread::sleep(Duration::from_millis(250));
    let cpu = || ticks(service.0.id()) + ticks(std::process::id());
    let before = cpu();
    let start = Instant::now();
    thread::sleep(Duration::from_secs(12));
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
    let pct = 100. * (cpu() - before) as f64 / hz / start.elapsed().as_secs_f64();
    eprintln!("idle CPU over 12 s (client and service): {pct:.4}% of one core");
    let start = Instant::now();
    let mut sender = tieline::Client::new(root.join("s"))
        .connect_session()
        .unwrap();
    for i in 0..250 {
        let req = tieline::Request::new(
            "agent.ping",
            json!({"session_id":"project","to":"a","id":format!("msg{i}")}),
        )
        .with_token("b".repeat(32));
        assert!(sender.call(&req).unwrap().ok);
    }
    let latest = wait(&rx, |b| b.cursor >= 250);
    assert_eq!(latest.pending, [250, 0]);
    assert!(latest.more);
    assert_eq!(latest.messages.len(), 24);
    eprintln!(
        "250 durable notifications and reconciliation: {:?}",
        start.elapsed()
    );
    drop(client);
    drop(service);
    fs::remove_dir_all(root).unwrap();
}
