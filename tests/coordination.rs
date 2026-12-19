//! Exercise the real child process, including unclean restart and idle overhead.
#![cfg(unix)]
use edda_coordination::{Action, Board, Runtime, Update, Workspace, call, request};
use serde_json::json;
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
    let mut child = Service(
        Command::new(env!("CARGO_BIN_EXE_edda"))
            .args(["coord", "serve"])
            .arg(root.join("s"))
            .arg("--persist")
            .arg(root.join("store"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    child
        .0
        .stdin
        .take()
        .unwrap()
        .write_all(credentials.as_bytes())
        .unwrap();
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
