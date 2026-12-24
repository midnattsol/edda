use super::*;
use std::fs;

#[test]
fn reasonless_legacy_replay_rejection_requires_a_fresh_snapshot() {
    use io::ErrorKind::*;
    let reset = |kind| replay_rejected(&tieline::TransportError::Io(io::Error::from(kind)));
    assert!(reset(InvalidInput));
    for kind in [PermissionDenied, WouldBlock, TimedOut, ConnectionRefused] {
        assert!(!reset(kind));
    }
}

#[test]
fn board_decisions_require_a_generation_even_when_it_is_empty() {
    for args in [
        vec!["ack", "id"],
        vec!["handoff", "accept", "id"],
        vec!["handoff", "decline", "id"],
        vec!["handoff", "cancel", "id"],
    ] {
        let mut op: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        assert!(board_operation(&op).is_err());
        op.push(String::new());
        assert_eq!(board_operation(&op).unwrap().params["generation"], "");
    }
}
fn recv(rx: &async_channel::Receiver<Update>, test: impl Fn(&Board) -> bool) -> Board {
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        match rx.try_recv() {
            Ok(Update::State(b)) if test(&b) => return *b,
            Ok(Update::Error(s)) if s != "offline" => panic!("{s}"),
            Ok(Update::Rejected { error, .. }) => panic!("{error}"),
            _ => thread::sleep(Duration::from_millis(5)),
        }
    }
    panic!("no matching snapshot")
}
#[test]
fn board_dependencies_turn_independence_transfer_and_reconnect() {
    use std::os::unix::fs::PermissionsExt;
    let root = std::env::temp_dir().join(format!("coord-{}", &nonce().unwrap()[..10]));
    let sock = root.join("s");
    let creds = json!([{"agent":"builder","session_id":"project","token":nonce().unwrap()},{"agent":"reviewer","session_id":"project","token":nonce().unwrap()}]);
    let start = || bind(&sock, None, creds.to_string().as_bytes()).unwrap();
    let server = start();
    let profile = root.join("config.json");
    fs::write(
        &profile,
        json!({"credentials":creds,"socket":sock,"recipients":["tester","reviewer"]}).to_string(),
    )
    .unwrap();
    fs::set_permissions(&profile, fs::Permissions::from_mode(0o600)).unwrap();
    let (client, rx) = Runtime::start(Workspace::Profile(profile));
    let initial = recv(&rx, |b| b.roles.len() == 2);
    assert_eq!(initial.recipients, ["builder", "reviewer", "tester"]);
    assert!(!initial.roles.iter().any(|r| r == "tester"));
    let send = |role, act| assert!(client.submit(&initial.epoch, role, act));
    let a = "builder";
    let b = "reviewer";
    let enqueue = |to: &str, depends| Action::Enqueue {
        to: to.into(),
        objective: "Compile".into(),
        depends,
    };
    send(a, enqueue(a, vec![]));
    let state = recv(&rx, |s| s.jobs.len() == 1);
    let first = state.jobs[0]["spec"]["id"].as_str().unwrap();
    send(a, enqueue(b, vec![first.to_owned()]));
    let state = recv(&rx, |s| s.jobs.len() == 2);
    let second = state
        .jobs
        .iter()
        .find(|j| j["spec"]["id"] != first)
        .unwrap()["spec"]["id"]
        .as_str()
        .unwrap();
    let token = creds[1]["token"].as_str().unwrap();
    call(&sock, token, request(&["register", "reviewer"]).unwrap()).unwrap();
    assert!(
        call(
            &sock,
            token,
            request(&["task", "claim", second, "blocked"]).unwrap()
        )
        .is_err()
    );
    // This is a shared profile. Its owners manage the registrations.
    call(
        &sock,
        creds[0]["token"].as_str().unwrap(),
        request(&["register", a]).unwrap(),
    )
    .unwrap();
    send(a, Action::Claim(first.into()));
    let state = recv(&rx, |s| s.jobs.iter().any(|j| j["state"] == "running"));
    let fence = state.jobs.iter().find(|j| j["state"] == "running").unwrap()["fence"].to_string();
    send(a, Action::op(&["task", "complete", first, &fence]));
    recv(&rx, |s| s.jobs.iter().any(|j| j["state"] == "done"));
    send(b, Action::Claim(second.into()));
    recv(&rx, |s| s.jobs.iter().any(|j| j["worker"] == b));
    send(a, Action::Context("Result".into()));
    let state = recv(&rx, |s| !s.contexts.is_empty());
    send(
        a,
        Action::Offer {
            task: state.contexts[0]["task"]["id"].as_str().unwrap().into(),
            revision: 1,
            to: b.into(),
            objective: "Review".into(),
            refs: vec![],
        },
    );
    send(a, Action::Select(b.into()));
    let state = recv(&rx, |s| !s.offers.is_empty());
    send(
        b,
        Action::op(&[
            "handoff",
            "accept",
            state.offers[0]["proposal"]["id"].as_str().unwrap(),
            state.offers[0]["generation"].as_str().unwrap(),
        ]),
    );
    recv(&rx, |s| s.contexts[0]["owner"] == b);
    send(
        b,
        Action::Share {
            to: a.into(),
            text: "Result".into(),
            ttl_ms: 1000,
        },
    );
    recv(&rx, |s| s.grants.iter().any(|g| g["status"] == "active"));
    // Expiration must update the view without a user refresh or another write.
    recv(&rx, |s| s.grants.iter().any(|g| g["status"] == "expired"));
    drop(server);
    // Existing connections live until the peer closes. Exercise a fresh
    // subscription after a new service epoch.
    drop(client);
    let server = start();
    let (client, rx) = Runtime::start(Workspace::Profile(root.join("config.json")));
    let reset = recv(&rx, |s| s.epoch != initial.epoch);
    assert!(reset.jobs.is_empty());
    assert!(client.submit(&initial.epoch, a, Action::Ping(b.into())));
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        assert!(Instant::now() < deadline, "no stale action response");
        match rx.try_recv() {
            Ok(Update::Error(e)) => {
                assert_eq!(e, "stale coordinator action");
                break;
            }
            Ok(Update::State(s)) => assert_eq!(s.pending, [0, 0]),
            Ok(Update::Result { .. }) => panic!("stale action succeeded"),
            Ok(Update::Rejected { .. }) => panic!("stale action reached the coordinator"),
            Err(_) => thread::sleep(Duration::from_millis(5)),
        }
    }
    let state = recv(&rx, |s| s.epoch == reset.epoch);
    assert_eq!(state.pending, [0, 0]);
    for _ in 0..16 {
        assert!(client.submit(&state.epoch, a, Action::Refresh));
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while !rx.is_full() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(rx.is_full());
    drop(client);
    assert!(rx.is_closed());
    drop(server);
    fs::remove_dir_all(root).unwrap();
}
