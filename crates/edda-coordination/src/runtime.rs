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
    Question {
        to: String,
        text: String,
    },
    Answer {
        to: String,
        question: String,
        generation: String,
        text: String,
    },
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
    pub capacity: Value,
    pub capabilities: Vec<String>,
    pub page: usize,
    pub more: bool,
    pub epoch: String,
    pub cursor: u64,
}

pub enum Update {
    State(Box<Board>),
    Error(String),
    Rejected {
        actor: String,
        error: CoordinatorError,
    },
    Result {
        actor: String,
        op: String,
        data: Value,
    },
}

struct Agent {
    cred: Credential,
    socket: PathBuf,
    managed: bool,
    connection: Option<tieline::Session>,
    last_call: Instant,
    epoch: String,
}
impl Agent {
    fn connect(&self) -> Result<tieline::Session> {
        let mut session = Client::new(&self.socket)
            .with_timeout(Duration::from_secs(3))
            .connect_session()?;
        if !self.managed {
            // Negotiate before presenting a profile credential to this endpoint.
            let hello = Request::new(
                "hello",
                json!({
                    "versions":["tieline/1"], "require":["grants","queue","handoff","replay"]
                }),
            );
            let info = checked(session.call(&hello)?)?
                .data
                .ok_or("missing hello")?;
            if info["protocol"] != "tieline/1" {
                return Err("unsupported coordination protocol".into());
            }
        }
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
            self.connection = None;
            let mut session = self.connect()?;
            // Check the new socket before sending any command based on prior state.
            let state = self.checkpoint(&mut session)?;
            if !self.epoch.is_empty() && state["epoch"] != self.epoch {
                return Err("coordinator changed, refresh required".into());
            }
            self.connection = Some(session);
            if req.op == "agent.snapshot" {
                self.last_call = Instant::now();
                return Ok(state);
            }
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
    fn release_inactive(&mut self) {
        // An external service may allow only 16 clients. Keep the inbox
        // subscription, but release this unselected command connection.
        if !self.managed {
            self.connection = None;
        }
    }
    fn ids(&mut self, op: &str, first: Option<(&Value, &str)>) -> Result<Vec<String>> {
        let mut ids = Vec::new();
        let mut first = first;
        loop {
            let after = ids.last().map(String::as_str).unwrap_or_default();
            let page;
            let (items, more) = if let Some((state, field)) = first.take() {
                (&state[field], state["more"][field] == true)
            } else {
                page = self.send(Request::new(op, json!({"after":after})))?;
                (&page["ids"], page["more"] == true)
            };
            let next = items.as_array().ok_or("missing coordination page")?;
            if (next.is_empty() && more) || ids.len() + next.len() > 4096 {
                return Err("invalid coordination page".into());
            }
            for item in next {
                let id = item.as_str().ok_or("invalid coordination record ID")?;
                if id.is_empty() || ids.last().is_some_and(|prev| id <= prev.as_str()) {
                    return Err("coordination page failed to advance".into());
                }
                ids.push(id.to_owned());
            }
            // A small frame can truncate any list before the 100-ID limit.
            if !more && next.len() < 100 {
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

    fn capabilities(&mut self) -> Result<Vec<String>> {
        if self.managed {
            return Ok(vec![role_capability(&self.cred.agent)?]);
        }
        let req = Request::new("agent.info", json!({"name":self.cred.agent}));
        match self.send(req) {
            Ok(info) => Ok(serde_json::from_value(info["capabilities"].clone())?),
            Err(error)
                if error
                    .downcast_ref::<CoordinatorError>()
                    .is_some_and(|e| e.code == tieline::ErrorCode::NotFound) =>
            {
                Ok(Vec::new())
            }
            Err(error) => Err(error),
        }
    }

    fn claim(&mut self, task: &str) -> Result<Request> {
        if self.managed {
            self.send(request(&["register", &self.cred.agent])?)?;
        }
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
    let req = request(&args.iter().map(String::as_str).collect::<Vec<_>>())?;
    if matches!(
        req.op.as_str(),
        "agent.ack" | "handoff.accept" | "handoff.decline" | "handoff.cancel"
    ) && !req.params["generation"].is_string()
    {
        return Err("missing record generation".into());
    }
    Ok(req)
}
impl Action {
    fn message(self, id: &str) -> Result<Request> {
        match self {
            Self::Ping(to) => request(&["ping", &to, id]),
            Self::Question { to, text } => request(&["question", &to, id, &text]),
            Self::Answer {
                to,
                question,
                generation,
                text,
            } => request(&["answer", &to, id, &question, &generation, &text]),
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
            } => Ok(offer(id, &task, revision, &to, &objective, &refs)),
            _ => Err("expected a participant action".into()),
        }
    }
}

const PAGE: usize = 24;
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
        let messages = agent.ids("agent.pending", Some((&state, "messages")))?;
        let offers = agent.ids("handoff.pending", Some((&state, "handoffs")))?;
        self.pending.push(messages.len() + offers.len());
        if agent.cred.agent != self.actor {
            agent.release_inactive();
            return Ok(());
        }

        // Preserve the original replay watermark as we finish the snapshot pages.
        self.cursor = state["cursor"].as_u64().ok_or("missing cursor")?;
        let jobs = agent.ids("task.queue", None)?;
        let contexts: Vec<_> = agent
            .ids("task.list", Some((&state, "tasks")))?
            .into_iter()
            .filter(|id| jobs.binary_search(id).is_err())
            .collect();
        let grants = agent.ids("grant.list", None)?;
        self.capacity = agent.send(request(&["metrics"])?)?["capacity"].take();
        self.capabilities = agent.capabilities()?;
        for (ids, op, out) in [
            (jobs, "task.inspect", &mut self.jobs),
            (contexts, "task.get", &mut self.contexts),
            (grants, "grant.get", &mut self.grants),
            (messages, "agent.get", &mut self.messages),
            (offers, "handoff.get", &mut self.offers),
        ] {
            self.more |= ids.len() > (self.page + 1) * PAGE;
            for id in ids.iter().skip(self.page * PAGE).take(PAGE) {
                out.push(agent.get(op, id)?);
            }
        }
        Ok(())
    }
}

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
    Ok(board)
}

enum Input {
    Change,
    SubscriptionError(usize, String),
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
fn replay_rejected(error: &tieline::TransportError) -> bool {
    match error.error_reason() {
        Some("cursor_expired" | "cursor_future" | "stream_reset") => true,
        // A 0.4.1 coordinator rejects an old epoch or cursor without a reason.
        // Request a new checkpoint once, without interpreting a text message.
        None => {
            matches!(error, tieline::TransportError::Io(e) if e.kind() == io::ErrorKind::InvalidInput)
        }
        _ => false,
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
    let mut reported = false;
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
        match stream() {
            Ok((mut session, epoch, cursor)) => {
                let mut current = (epoch, cursor);
                signal.offline.fetch_and(!(1 << index), Ordering::AcqRel);
                signal.wake();
                reported = false;
                retry = Duration::from_millis(100);
                follow(&mut session, &mut current, &signal);
                point = Some(current);
            }
            Err(error) => {
                // A failed connection does not invalidate the last processed event.
                // Reconcile from a fresh snapshot only when replay is impossible.
                let transport = error.downcast_ref::<tieline::TransportError>();
                if point.is_some() && transport.is_some_and(replay_rejected) {
                    point = None;
                } else if !reported
                    && !matches!(
                        transport,
                        Some(tieline::TransportError::Io(e))
                            if !matches!(e.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidInput)
                    )
                {
                    reported = signal
                        .tx
                        .try_send(Input::SubscriptionError(index, clean(&error.to_string())))
                        .is_ok();
                }
            }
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
mod tests;

mod worker;
use worker::run;
