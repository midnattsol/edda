//! One command worker per open board. A subscription per credential signals
//! invalidations. Only the first subscribes to shared task changes.
use super::{
    workspace::{Project, nonce},
    *,
};
use serde_json::Value;
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::Instant,
};

#[derive(Clone, Debug)]
pub enum Action {
    Select(String),
    Page(usize),
    Refresh,
    Ping(String),
    Enqueue {
        objective: String,
        to: String,
        depends: Vec<String>,
    },
    Claim(String),
    Share {
        to: String,
        text: String,
        ttl_ms: u64,
    },
    Context(String),
    Offer {
        task: String,
        revision: u64,
        to: String,
        objective: String,
        refs: Vec<String>,
    },
    // Only the shared CLI allowlist is accepted. No arbitrary wire operations.
    Operation(Vec<String>),
}
impl Action {
    pub fn op(args: &[&str]) -> Self {
        Self::Operation(args.iter().map(|s| s.to_string()).collect())
    }
}

#[derive(Default, Debug)]
pub struct Board {
    pub project: String,
    pub actor: String,
    pub roles: Vec<String>,
    pub recipients: Vec<String>,
    pub jobs: Vec<Value>,
    pub contexts: Vec<Value>,
    pub grants: Vec<Value>,
    pub offers: Vec<Value>,
    pub messages: Vec<Value>,
    pub pending: Vec<usize>,
    pub page: usize,
    pub more: bool,
    pub epoch: String,
    pub cursor: u64,
}

pub enum Update {
    State(Box<Board>),
    Error(String),
    Result {
        actor: String,
        op: String,
        data: Value,
    },
}

struct Agent {
    cred: Credential,
    socket: PathBuf,
    connection: Option<tieline::Session>,
    last_call: Instant,
    epoch: String,
}
impl Agent {
    fn connect(&self) -> Result<tieline::Session> {
        let mut session = Client::new(&self.socket)
            .with_timeout(Duration::from_secs(3))
            .connect_session()?;
        let who = checked(
            session
                .call(&Request::new("agent.identity", json!({})).with_token(&self.cred.token))?,
        )?
        .data
        .ok_or("empty identity")?;
        if who["session_id"] != self.cred.session_id || who["agent"] != self.cred.agent {
            return Err("unexpected coordinator identity".into());
        }
        Ok(session)
    }
    fn checkpoint(&self, session: &mut tieline::Session) -> Result<Value> {
        let req = Request::new("agent.snapshot", json!({"session_id":self.cred.session_id}))
            .with_token(&self.cred.token);
        checked(session.call(&req)?)?
            .data
            .ok_or_else(|| "missing snapshot".into())
    }
    fn send(&mut self, mut req: Request) -> Result<Value> {
        // The default server reaps idle command sockets after 35 seconds.
        // Reconnect before writing, never repeat an ambiguous mutation.
        if self.connection.is_none() || self.last_call.elapsed() >= Duration::from_secs(25) {
            let mut session = self.connect()?;
            // Check the new socket before sending any command based on prior state.
            let state = self.checkpoint(&mut session)?;
            if !self.epoch.is_empty() && state["epoch"] != self.epoch {
                return Err("coordinator changed, refresh required".into());
            }
            self.connection = Some(session);
        }
        self.last_call = Instant::now();
        req.params["session_id"] = json!(self.cred.session_id);
        let reply = self
            .connection
            .as_mut()
            .unwrap()
            .call(&req.with_token(&self.cred.token));
        if reply.is_err() {
            self.connection = None;
        }
        Ok(checked(reply?)?.data.unwrap_or_default())
    }
    fn get(&mut self, op: &str, id: &str) -> Result<Value> {
        self.send(Request::new(op, json!({"id":id})))
    }
    fn ids(&mut self, op: &str) -> Result<Vec<String>> {
        let mut ids = Vec::new();
        loop {
            let after = ids.last().cloned().unwrap_or_default();
            let page = self.send(Request::new(op, json!({"after":after})))?;
            let next: Vec<String> = serde_json::from_value(page["ids"].clone())?;
            if next.first().is_some_and(|id| id <= &after) || ids.len() + next.len() > 4096 {
                return Err("invalid coordination page".into());
            }
            let done = next.len() < 100;
            ids.extend(next);
            if done {
                return Ok(ids);
            }
        }
    }
    fn perform(&mut self, action: Action) -> Result<(String, Value)> {
        let req = match action {
            Action::Claim(task) => self.claim(&task)?,
            Action::Share { to, text, ttl_ms } => self.share(&to, &text, ttl_ms)?,
            Action::Operation(args) => board_operation(&args)?,
            other => other.message(&new_id()?)?,
        };
        let op = req.op.clone();
        let data = self.send(req)?;
        Ok((op, data))
    }

    fn claim(&mut self, task: &str) -> Result<Request> {
        self.send(request(&["register", &self.cred.agent])?)?;
        request(&["task", "claim", task, &new_id()?])
    }
    fn share(&mut self, to: &str, text: &str, ttl_ms: u64) -> Result<Request> {
        let info = self.send(put(&new_id()?, text.as_bytes())?)?;
        request(&[
            "access",
            "create",
            &new_id()?,
            to,
            info["ref"].as_str().ok_or("missing report reference")?,
            "read",
            &ttl_ms.to_string(),
        ])
    }
}
fn new_id() -> Result<String> {
    Ok(format!("e{}", &nonce()?[..16]))
}
fn board_operation(args: &[String]) -> Result<Request> {
    if matches!(args.first().map(String::as_str), Some("put" | "wake")) {
        return Err("interactive operation unavailable".into());
    }
    request(&args.iter().map(String::as_str).collect::<Vec<_>>())
}
impl Action {
    fn message(self, id: &str) -> Result<Request> {
        match self {
            Self::Ping(to) => request(&["ping", &to, id]),
            Self::Context(text) => request(&["context", id, "0", &text]),
            Self::Enqueue {
                objective,
                to,
                depends,
            } => Ok(Request::new(
                "task.enqueue",
                json!({"id":id,"objective":clean(&objective),"capabilities":[role_capability(&to)?],"depends":depends}),
            )),
            Self::Offer {
                task,
                revision,
                to,
                objective,
                refs,
            } => Ok(Request::new(
                "handoff",
                json!({"id":id,"task":task,"revision":revision,"to":to,"objective":clean(&objective),"refs":refs}),
            )),
            _ => Err("expected a participant action".into()),
        }
    }
}

fn pending_count(agent: &mut Agent, state: &Value, field: &str, op: &str) -> Result<usize> {
    let ids = state[field].as_array().ok_or("missing pending items")?;
    // The protocol caps each snapshot list at 100.
    if ids.len() == 100 {
        return Ok(agent.ids(op)?.len());
    }
    Ok(ids.len())
}

impl Board {
    fn participant(&mut self, agent: &mut Agent) -> Result<()> {
        self.roles.push(agent.cred.agent.clone());
        let state = agent.send(Request::new("agent.snapshot", json!({})))?;
        let epoch = state["epoch"].as_str().ok_or("missing replay epoch")?;
        if !self.epoch.is_empty() && epoch != self.epoch {
            return Err("inconsistent coordinator epoch".into());
        }
        self.epoch = epoch.into();
        agent.epoch = epoch.into();
        self.pending.push(
            pending_count(agent, &state, "messages", "agent.pending")?
                + pending_count(agent, &state, "handoffs", "handoff.pending")?,
        );
        if agent.cred.agent == self.actor {
            self.cursor = state["cursor"].as_u64().ok_or("missing cursor")?;
        }
        Ok(())
    }
}

const PAGE: usize = 24;
fn snapshot(agents: &mut [Agent], actor: usize, page: usize) -> Result<Board> {
    let mut board = Board {
        project: agents[actor].cred.session_id.clone(),
        actor: agents[actor].cred.agent.clone(),
        page,
        ..Default::default()
    };
    for agent in agents.iter_mut() {
        board.participant(agent)?;
    }
    let a = &mut agents[actor];
    let jobs = a.ids("task.queue")?;
    let tasks = a.ids("task.list")?;
    let contexts: Vec<_> = tasks
        .into_iter()
        .filter(|id| jobs.binary_search(id).is_err())
        .collect();
    for (ids, op, out) in [
        (jobs, "task.inspect", &mut board.jobs),
        (contexts, "task.get", &mut board.contexts),
        (a.ids("grant.list")?, "grant.get", &mut board.grants),
        (a.ids("agent.pending")?, "agent.get", &mut board.messages),
        (a.ids("handoff.pending")?, "handoff.get", &mut board.offers),
    ] {
        board.more |= ids.len() > (page + 1) * PAGE;
        let items = ids.iter().skip(page * PAGE).take(PAGE);
        out.extend(items.map(|id| a.get(op, id)).collect::<Result<Vec<_>>>()?);
    }
    Ok(board)
}

enum Input {
    Change,
    Act(String, String, Action),
    Stop,
}
struct Signal {
    stop: AtomicBool,
    dirty: AtomicBool,
    offline: AtomicUsize,
    tx: mpsc::SyncSender<Input>,
}
impl Signal {
    fn wake(&self) {
        if !self.dirty.swap(true, Ordering::AcqRel) {
            let _ = self.tx.try_send(Input::Change);
        }
    }
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }
}

fn checkpoint(state: &Value) -> Result<(String, u64)> {
    Ok((
        state["epoch"].as_str().ok_or("missing epoch")?.to_owned(),
        state["cursor"].as_u64().ok_or("missing cursor")?,
    ))
}
fn follow(session: &mut tieline::Session, point: &mut (String, u64), signal: &Signal) {
    while !signal.stopped() {
        match session.read_event_timeout(Duration::from_secs(5)) {
            Ok(Some(event)) => {
                if let Some(seq) = event.seq {
                    point.1 = seq;
                }
                signal.wake();
            }
            Err(tieline::TransportError::Io(e))
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            _ => break,
        }
    }
}
fn watch(agent: Agent, index: usize, signal: Arc<Signal>) {
    let who = agents::Identity {
        session_id: agent.cred.session_id.clone(),
        agent: agent.cred.agent.clone(),
    };
    let inbox = who.inbox();
    let changes = who.changes();
    let mut topics = vec![inbox.as_str()];
    if index == 0 {
        topics.push(&changes);
    }
    let mut point: Option<(String, u64)> = None;
    let mut retry = Duration::from_millis(100);
    while !signal.stopped() {
        let stream = || -> Result<_> {
            let mut session = agent.connect()?;
            let (epoch, cursor) = match point.clone() {
                Some(p) => p,
                None => checkpoint(&agent.checkpoint(&mut session)?)?,
            };
            session.subscribe_from(&topics, cursor, Some(&epoch), Some(&agent.cred.token))?;
            Ok((session, epoch, cursor))
        };
        if let Ok((mut session, epoch, cursor)) = stream() {
            let mut current = (epoch, cursor);
            signal.offline.fetch_and(!(1 << index), Ordering::AcqRel);
            signal.wake();
            retry = Duration::from_millis(100);
            follow(&mut session, &mut current, &signal);
            point = Some(current);
        } else {
            // Gap, epoch change or failed transport. Reconcile from a fresh snapshot.
            point = None;
        }
        signal.offline.fetch_or(1 << index, Ordering::AcqRel);
        signal.wake();
        thread::sleep(retry);
        retry = (retry * 2).min(Duration::from_secs(5));
    }
}

pub struct Runtime(Arc<Signal>, async_channel::WeakSender<Update>);
impl Drop for Runtime {
    fn drop(&mut self) {
        self.0.stop.store(true, Ordering::Release);
        let _ = self.0.tx.try_send(Input::Stop);
        // Release a producer blocked by a full queue even if the UI still holds its receiver.
        if let Some(tx) = self.1.upgrade() {
            tx.close();
        }
    }
}
impl Runtime {
    pub fn start(workspace: Workspace) -> (Self, async_channel::Receiver<Update>) {
        let (tx, rx) = mpsc::sync_channel(32);
        let (updates, output) = async_channel::bounded(8);
        let signal = Arc::new(Signal {
            stop: AtomicBool::new(false),
            dirty: AtomicBool::new(false),
            offline: AtomicUsize::new(0),
            tx,
        });
        let weak = updates.downgrade();
        let worker = signal.clone();
        thread::spawn(move || {
            if let Err(e) = workspace.open().and_then(|p| run(p, &worker, rx, &updates)) {
                let _ = updates.send_blocking(Update::Error(e.to_string()));
            }
            worker.stop.store(true, Ordering::Release);
        });
        (Self(signal, weak), output)
    }
    pub fn submit(&self, epoch: &str, actor: &str, action: Action) -> bool {
        !self.0.stopped()
            && self
                .0
                .tx
                .try_send(Input::Act(epoch.to_owned(), actor.to_owned(), action))
                .is_ok()
    }
}

fn run(
    project: Project,
    signal: &Arc<Signal>,
    rx: mpsc::Receiver<Input>,
    updates: &async_channel::Sender<Update>,
) -> Result<()> {
    let make = |c: &Credential| Agent {
        cred: c.clone(),
        socket: project.socket.clone(),
        connection: None,
        last_call: Instant::now(),
        epoch: String::new(),
    };
    let agents: Vec<_> = project.credentials.iter().map(make).collect();
    signal
        .offline
        .store((1 << agents.len()) - 1, Ordering::Release);
    for (i, c) in project.credentials.iter().enumerate() {
        let a = make(c);
        let flag = signal.clone();
        thread::spawn(move || watch(a, i, flag));
    }
    let mut worker = Worker {
        agents,
        selected: 0,
        page: 0,
        claims: Default::default(),
        next_beat: Instant::now() + BEAT,
        expiry: None,
        offline: false,
        epoch: String::new(),
        updates,
        signal,
    };
    while !signal.stopped() {
        let input = rx.recv_timeout(worker.wait());
        if signal.stopped() {
            break;
        }
        match input {
            Ok(Input::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Ok(Input::Act(epoch, actor, action)) => worker.act(&epoch, actor, action)?,
            Ok(Input::Change) => thread::sleep(Duration::from_millis(30)),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        signal.dirty.store(false, Ordering::Release);
        worker.renew()?;
        worker.refresh(&project)?;
    }
    Ok(())
}

const BEAT: Duration = Duration::from_secs(20);
struct Worker<'a> {
    agents: Vec<Agent>,
    selected: usize,
    page: usize,
    claims: std::collections::HashMap<(usize, String), u64>,
    next_beat: Instant,
    expiry: Option<u64>,
    offline: bool,
    epoch: String,
    updates: &'a async_channel::Sender<Update>,
    signal: &'a Signal,
}
impl Worker<'_> {
    fn wait(&self) -> Duration {
        let mut wait = Duration::from_secs(3600);
        if !self.offline && !self.claims.is_empty() {
            wait = wait.min(self.next_beat.saturating_duration_since(Instant::now()));
        }
        if let Some(at) = self.expiry {
            wait = wait.min(Duration::from_millis(at.saturating_sub(now_ms())));
        }
        wait
    }

    fn renew(&mut self) -> Result<()> {
        if self.offline
            || self.signal.offline.load(Ordering::Acquire) != 0
            || self.claims.is_empty()
            || Instant::now() < self.next_beat
        {
            return Ok(());
        }
        self.next_beat = Instant::now() + BEAT;
        let before = self.claims.len();
        self.claims.retain(|(index, id), fence| {
            self.agents[*index]
                .send(Request::new(
                    "task.heartbeat",
                    json!({"id":id,"fence":fence,"ttl_ms":60000}),
                ))
                .is_ok()
        });
        if before != self.claims.len() {
            self.updates.send_blocking(Update::Error(
                "Claim renewal failed, check the queue".into(),
            ))?;
        }
        Ok(())
    }

    fn act(&mut self, epoch: &str, actor: String, action: Action) -> Result<()> {
        let update = match self.apply(epoch, &actor, action) {
            Ok(None) => return Ok(()),
            Ok(Some((op, data))) => Update::Result { actor, op, data },
            Err(e) => Update::Error(e.to_string()),
        };
        self.updates.send_blocking(update)?;
        Ok(())
    }
    fn apply(
        &mut self,
        epoch: &str,
        actor: &str,
        action: Action,
    ) -> Result<Option<(String, Value)>> {
        let i = self.index(actor)?;
        if self.offline || self.signal.offline.load(Ordering::Acquire) != 0 {
            return Err("offline".into());
        }
        if epoch.is_empty() || self.agents[i].epoch != epoch {
            return Err("stale coordinator action".into());
        }
        match action {
            Action::Select(name) => {
                self.selected = self.index(&name)?;
                self.page = 0;
            }
            Action::Page(n) => self.page = n.min(4095 / PAGE),
            Action::Refresh => {}
            other => return self.perform(i, other).map(Some),
        }
        Ok(None)
    }
    fn index(&self, actor: &str) -> Result<usize> {
        self.agents
            .iter()
            .position(|a| a.cred.agent == actor)
            .ok_or_else(|| "unknown participant".into())
    }
    fn perform(&mut self, i: usize, action: Action) -> Result<(String, Value)> {
        let (op, data) = self.agents[i].perform(action)?;
        if let Some(id) = data["spec"]["id"].as_str() {
            let key = (i, id.to_owned());
            match op.as_str() {
                "task.claim" => {
                    self.claims
                        .insert(key, data["fence"].as_u64().ok_or("missing fence")?);
                }
                "task.fail" | "task.complete" | "task.abandon" => {
                    self.claims.remove(&key);
                }
                _ => {}
            }
        }
        Ok((op, data))
    }
    fn ready(&mut self) -> Result<bool> {
        self.expiry = None;
        if self.signal.offline.load(Ordering::Acquire) != 0 {
            if !self.offline {
                self.updates
                    .send_blocking(Update::Error("offline".into()))?;
            }
            self.offline = true;
            return Ok(false);
        }
        if self.offline {
            for agent in &mut self.agents {
                agent.connection = None;
                agent.epoch.clear();
            }
        }
        Ok(true)
    }
    fn refresh(&mut self, project: &Project) -> Result<()> {
        if !self.ready()? {
            return Ok(());
        }
        match snapshot(&mut self.agents, self.selected, self.page) {
            Ok(mut state) => {
                if self.epoch != state.epoch {
                    self.claims.clear();
                    self.epoch.clone_from(&state.epoch);
                }
                self.offline = false;
                state.recipients.clone_from(&project.recipients);
                self.expiry = state.next_expiry();
                self.updates.send_blocking(Update::State(Box::new(state)))?;
            }
            Err(e) => {
                self.offline = true;
                for a in &mut self.agents {
                    a.connection = None;
                }
                self.updates
                    .send_blocking(Update::Error("offline".into()))?;
                self.updates.send_blocking(Update::Error(e.to_string()))?;
                self.expiry = Some(now_ms() + 2000);
            }
        }
        Ok(())
    }
}

impl Board {
    fn next_expiry(&self) -> Option<u64> {
        let now = now_ms();
        self.grants
            .iter()
            .filter(|g| matches!(g["status"].as_str(), Some("active" | "pending" | "policy")))
            .filter_map(|g| g["expires_ms"].as_u64())
            .map(|at| at.max(now + 1))
            .min()
    }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    fn recv(rx: &async_channel::Receiver<Update>, test: impl Fn(&Board) -> bool) -> Board {
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            match rx.try_recv() {
                Ok(Update::State(b)) if test(&b) => return *b,
                Ok(Update::Error(s)) if s != "offline" => panic!("{s}"),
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
            json!({"credentials":creds,"socket":sock,"recipients":["tester","reviewer"]})
                .to_string(),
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
        send(a, Action::Claim(first.into()));
        let state = recv(&rx, |s| s.jobs.iter().any(|j| j["state"] == "running"));
        let fence =
            state.jobs.iter().find(|j| j["state"] == "running").unwrap()["fence"].to_string();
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
}
