//! Exercise the board against an external Tieline coordinator with tight limits.
#![cfg(unix)]
use edda_coordination::{
    Action, Board, CoordinatorError, Runtime, Update, Workspace, call, now_ms, request,
};
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tieline::{Client, ErrorCode, Request, Server, ServerConfig, agents};

struct Fixture {
    dir: PathBuf,
    socket: PathBuf,
    server: Option<Server>,
}

fn token(agent: &str) -> String {
    agent.repeat(32)
}

impl Fixture {
    fn new(frame: usize, limit: usize, roles: &[&str]) -> Self {
        let dir = std::env::temp_dir().join(format!("edda-board-{:x}", getrandom::u64().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let socket = dir.join("s");
        let profile = dir.join("profile");
        let credentials: Vec<_> = roles
            .iter()
            .map(|name| {
                json!({
                    "agent":name,"session_id":"project","token":token(name)
                })
            })
            .collect();
        fs::write(
            &profile,
            json!({"socket":socket,"credentials":credentials}).to_string(),
        )
        .unwrap();
        fs::set_permissions(profile, fs::Permissions::from_mode(0o600)).unwrap();
        let mut cfg = ServerConfig::new(&socket);
        cfg.max_line_bytes = frame;
        let server = agents::bind_authorized(
            cfg,
            512,
            limit,
            move |key: Option<&str>, _: tieline::PeerCred| {
                let key = key?;
                let entry = credentials.iter().find(|c| c["token"] == key)?;
                Some(agents::Identity {
                    session_id: "project".into(),
                    agent: entry["agent"].as_str()?.into(),
                })
            },
        )
        .unwrap();
        Self {
            dir,
            socket,
            server: Some(server),
        }
    }
    fn start(&self) -> (Runtime, async_channel::Receiver<Update>) {
        Runtime::start(Workspace::Profile(self.dir.join("profile")))
    }
    fn send(&self, name: &str, req: Request) -> Value {
        call(&self.socket, &token(name), req).unwrap().data.unwrap()
    }
    fn cli(&self, name: &str, args: &[&str]) -> Value {
        self.send(name, request(args).unwrap())
    }
    fn reject(&self, name: &str, args: &[&str]) -> CoordinatorError {
        *call(&self.socket, &token(name), request(args).unwrap())
            .unwrap_err()
            .downcast::<CoordinatorError>()
            .unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        drop(self.server.take());
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn wait(rx: &async_channel::Receiver<Update>, ready: impl Fn(&Board) -> bool) -> Board {
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        match rx.try_recv() {
            Ok(Update::State(b)) if ready(&b) => return *b,
            Ok(Update::Rejected { error, .. }) => panic!("{error}"),
            Ok(Update::Error(s)) if s != "offline" => panic!("{s}"),
            _ => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    panic!("no matching board state")
}

#[test]
fn short_pages_preserve_all_lists_and_pending_counts() {
    let f = Fixture::new(4096, 4096, &["b", "a"]);
    let mut sender = Client::new(&f.socket).connect_session().unwrap();
    let mut submit = |args: &[&str]| {
        let mut req = request(args).unwrap().with_token(token("a"));
        req.params["session_id"] = json!("project");
        let reply = sender.call(&req).unwrap();
        assert!(reply.ok, "{reply:?}");
    };
    for n in 0..35 {
        let id = format!("m{n:0127}");
        let job = format!("j{n:0127}");
        let ctx = format!("t{n:0127}");
        submit(&["ping", "b", &id]);
        submit(&["task", "enqueue", &job, "work"]);
        submit(&["context", &ctx, "0", "context"]);
        submit(&["handoff", "offer", &id, &ctx, "1", "b", "objective"]);
        submit(&["access", "request", &id, "b", "file", "read", "60000"]);
    }
    let initial = f.cli("b", &["snapshot"]);
    assert_eq!(initial["more"]["messages"], true);
    for args in [
        &["task", "list", "j0"],
        &["handoff", "pending", "m0"],
        &["access", "list", "m0"],
    ] {
        let page = f.cli("b", args);
        assert!(page["ids"].as_array().unwrap().len() < 24 && page["more"] == true);
    }
    let (rt, rx) = f.start();
    let first = wait(&rx, |_| true);
    assert_eq!(first.pending, [70, 0]);
    assert!(first.more);
    assert_eq!(first.cursor, initial["cursor"]);
    assert!(rt.submit(&first.epoch, "b", Action::Page(1)));
    let last = wait(&rx, |b| b.page == 1);
    assert!(!last.more);
    for (a, b) in [
        (&first.messages, &last.messages),
        (&first.offers, &last.offers),
        (&first.contexts, &last.contexts),
        (&first.jobs, &last.jobs),
        (&first.grants, &last.grants),
    ] {
        assert_eq!((a.len(), b.len()), (24, 11));
    }
    assert_eq!(last.messages[0]["message"]["id"], format!("m{:0127}", 24));
}

#[test]
fn rejected_profile_credentials_are_identifiable_without_printing_tokens() {
    let f = Fixture::new(262144, 16, &["a", "b"]);
    let path = f.dir.join("profile");
    let bad = token("z");
    let profile = fs::read_to_string(&path)
        .unwrap()
        .replace(&token("b"), &bad);
    fs::write(&path, profile).unwrap();
    let (_rt, rx) = f.start();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        match rx.try_recv() {
            Ok(Update::Error(s)) if s != "offline" => {
                assert!(s.starts_with("b · Denied"), "{s}");
                assert!(!s.contains(&bad));
                return;
            }
            Ok(Update::State(_)) => panic!("accepted invalid credentials"),
            _ => std::thread::sleep(Duration::from_millis(5)),
        }
    }
    panic!("missing profile credential rejection");
}

#[test]
fn profile_claim_keeps_external_registration_and_leaves_connection_headroom() {
    let f = Fixture::new(262144, 4096, &["a", "b", "c", "d", "e", "f", "g", "h"]);
    let registration = f.send(
        "a",
        Request::new(
            "agent.register",
            json!({
                "capabilities":["role_a","rust"],"status":"busy","ttl_ms":60000
            }),
        ),
    );
    f.send(
        "b",
        Request::new(
            "task.enqueue",
            json!({
                "id":"job","objective":"check","capabilities":["role_a","rust"]
            }),
        ),
    );
    let (rt, rx) = f.start();
    let board = wait(&rx, |b| !b.jobs.is_empty());
    assert_eq!(board.roles.len(), 8);
    assert_eq!(board.capabilities, ["role_a", "rust"]);
    assert_eq!(f.cli("b", &["whoami"])["agent"], "b");
    assert!(rt.submit(&board.epoch, "a", Action::Claim("job".into())));
    wait(&rx, |b| b.jobs.iter().any(|j| j["worker"] == "a"));
    assert_eq!(
        f.send("b", Request::new("agent.info", json!({"name":"a"}))),
        registration
    );
}

#[test]
fn generations_prevent_late_decisions_and_offers_do_not_inherit_notes() {
    let f = Fixture::new(262144, 4096, &["a", "b"]);
    f.cli("a", &["ping", "b", "same"]);
    let first = f.cli("b", &["get", "same"]);
    let generation = first["message"]["generation"].as_str().unwrap();
    f.cli("b", &["ack", "same", generation]);
    f.cli("a", &["context", "one", "0", "task"]);
    f.send("a", Request::new("context.set",json!({
        "task":"one","revision":1,"notes":{"completed":["done"],"decisions":["design"],"pending":["next"],"history":["private"]}
    })));
    let offer = f.cli(
        "a",
        &["handoff", "offer", "offer", "one", "2", "b", "review"],
    );
    for key in ["completed", "decisions", "pending", "refs"] {
        assert_eq!(offer["proposal"][key], json!([]));
    }
    let old = offer["generation"].as_str().unwrap();
    f.cli("b", &["handoff", "decline", "offer", old]);
    f.send(
        "a",
        Request::new(
            "maintenance.prune",
            json!({"before_ms":now_ms(),"closed_handoffs":true}),
        ),
    );
    f.cli("a", &["ping", "b", "same"]);
    f.cli("a", &["context", "two", "0", "other"]);
    f.cli(
        "a",
        &["handoff", "offer", "offer", "two", "1", "b", "other"],
    );
    assert_eq!(
        f.reject("b", &["ack", "same", generation]).code,
        ErrorCode::NotFound
    );
    assert_eq!(f.cli("b", &["pending"])["ids"], json!(["same"]));
    for (actor, op) in [
        ("b", "get"),
        ("b", "accept"),
        ("b", "decline"),
        ("a", "cancel"),
    ] {
        assert_eq!(
            f.reject(actor, &["handoff", op, "offer", old]).code,
            ErrorCode::NotFound
        );
    }
    assert_eq!(
        f.cli("b", &["handoff", "get", "offer"])["status"],
        "pending"
    );
    assert_eq!(f.cli("b", &["context", "two"])["owner"], "a");
}

#[test]
fn a_reply_uses_the_question_generation_and_consumes_its_reservation() {
    let f = Fixture::new(262144, 16, &["b", "a"]);
    let (rt, rx) = f.start();
    let first = wait(&rx, |_| true);
    assert!(rt.submit(
        &first.epoch,
        "a",
        Action::Question {
            to: "b".into(),
            text: "Ready?".into(),
        }
    ));
    let inbox = wait(&rx, |b| !b.messages.is_empty());
    assert_eq!(inbox.capacity["answers_reserved"], 1);
    let question = &inbox.messages[0]["message"];
    assert_eq!(question["kind"], "question");
    let id = question["id"].as_str().unwrap();
    let generation = question["generation"].as_str().unwrap();
    assert!(!generation.is_empty());
    f.cli("b", &["ack", id, generation]);
    assert_eq!(f.cli("b", &["pending"])["ids"], json!([id]));
    assert_eq!(
        f.reject("b", &["answer", "a", "reply", id, "", "yes"]).code,
        ErrorCode::NotFound
    );
    assert!(rt.submit(
        &inbox.epoch,
        "b",
        Action::Answer {
            to: "a".into(),
            question: id.into(),
            generation: generation.into(),
            text: "Yes".into(),
        }
    ));
    let answered = wait(&rx, |b| b.pending == [0, 1]);
    assert_eq!(answered.capacity["answers_reserved"], 0);
    assert!(rt.submit(&inbox.epoch, "b", Action::Select("a".into())));
    let received = wait(&rx, |b| b.actor == "a");
    let reply = &received.messages[0]["message"];
    assert_eq!(reply["kind"], "answer");
    assert_eq!(reply["text"], "Yes");
    assert_eq!(reply["reply_to"], id);
}

#[test]
fn quota_and_session_capacity_remain_distinct_in_the_board_and_cli() {
    let f = Fixture::new(262144, 16, &["a", "b"]);
    for i in 0..8 {
        let id = format!("p{i}");
        f.cli("a", &["ping", "b", &id]);
        let m = f.cli("b", &["get", &id]);
        f.cli(
            "b",
            &["ack", &id, m["message"]["generation"].as_str().unwrap()],
        );
    }
    let stats = f.cli("a", &["metrics", "--sizes", "--timings"]);
    assert!(stats["session_json_bytes"].as_u64().unwrap() > 0);
    assert!(stats["commits"].is_object());
    let (rt, rx) = f.start();
    let first = wait(&rx, |_| true);
    assert_eq!(first.pending, [0, 0]);
    assert_eq!(first.capacity, stats["capacity"]);
    assert_eq!(first.capacity["sender_messages"], 8);
    assert_eq!(first.capacity["sender_limit"], 8);
    for reason in ["sender_quota", "session_capacity"] {
        if reason == "session_capacity" {
            for i in 0..8 {
                f.cli("b", &["ping", "a", &format!("b{i}")]);
            }
            wait(&rx, |b| b.capacity["messages"] == 16);
        }
        let error = f.reject("a", &["ping", "b", "blocked"]);
        assert_eq!(error.code, ErrorCode::Busy);
        assert_eq!(error.reason.as_deref(), Some(reason));
        assert!(error.to_string().contains(reason));
        assert!(rt.submit(&first.epoch, "a", Action::Ping("b".into())));
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            match rx.try_recv() {
                Ok(Update::Rejected { actor, error }) => {
                    assert_eq!(actor, "a");
                    assert_eq!(error.code, ErrorCode::Busy);
                    assert_eq!(error.reason.as_deref(), Some(reason));
                    break;
                }
                Ok(Update::Error(s)) => panic!("{s}"),
                _ => std::thread::sleep(Duration::from_millis(5)),
            }
            assert!(Instant::now() < deadline, "missing {reason}");
        }
    }
}
