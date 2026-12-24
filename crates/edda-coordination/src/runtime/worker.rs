use super::*;

pub(super) fn run(
    project: Project,
    signal: &Arc<Signal>,
    rx: mpsc::Receiver<Input>,
    updates: &async_channel::Sender<Update>,
) -> Result<()> {
    let make = |c: &Credential| Agent {
        cred: c.clone(),
        socket: project.socket.clone(),
        managed: project.is_local(),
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
            Ok(Input::SubscriptionError(i, message)) => {
                if signal.offline.load(Ordering::Acquire) & (1 << i) != 0 {
                    worker.ready()?;
                    let name = &worker.agents[i].cred.agent;
                    updates.send_blocking(Update::Error(format!("{name} · {message}")))?;
                }
            }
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
            let agent = &mut self.agents[*index];
            let renewed = agent
                .send(Request::new(
                    "task.heartbeat",
                    json!({"id":id,"fence":fence,"ttl_ms":60000}),
                ))
                .is_ok();
            if *index != self.selected {
                agent.release_inactive();
            }
            renewed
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
            Err(e) => match e.downcast::<CoordinatorError>() {
                Ok(error) => Update::Rejected {
                    actor,
                    error: *error,
                },
                Err(e) => Update::Error(e.to_string()),
            },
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
