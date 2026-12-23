//! Optional, separately authenticated Tieline coordinator. No PTY or pane grants here.

use serde::{Deserialize, Serialize};
mod runtime;
mod workspace;
pub use runtime::*;
use serde_json::json;
use std::io::{self, Read};
use std::path::Path;
use std::time::Duration;
use tieline::{Client, Grant, Request, Response, Server, ServerConfig, agents};
pub use workspace::{Workspace, host};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const MAX_PARTICIPANTS: usize = 8;

/// Keep machine-readable rejections distinct from transport errors. A failed
/// transport can leave the outcome of a mutation unknown.
#[derive(Debug)]
pub struct CoordinatorError {
    pub code: tieline::ErrorCode,
    pub reason: Option<String>,
    pub message: String,
}

impl std::fmt::Display for CoordinatorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.code)?;
        if let Some(reason) = &self.reason {
            write!(f, " [{reason}]")?;
        }
        write!(f, ": {}", self.message)
    }
}
impl std::error::Error for CoordinatorError {}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    session_id: String,
    agent: String,
    token: String,
}

fn credentials(input: impl Read) -> Result<Vec<(Grant, agents::Identity)>> {
    let entries: Vec<Credential> = serde_json::from_reader(input.take(1 << 20))
        .map_err(|_| "invalid credential list on stdin")?;
    if !(1..=256).contains(&entries.len()) {
        return Err("expected 1 to 256 identities".into());
    }
    let mut identities: Vec<(Grant, agents::Identity)> = Vec::new();
    for Credential {
        session_id,
        agent,
        token,
    } in entries
    {
        let who = agents::Identity { session_id, agent };
        if !who.is_valid()
            || !(32..=256).contains(&token.len())
            || identities
                .iter()
                .any(|(g, id)| id == &who || g.matches_token(Some(&token)))
        {
            return Err("invalid or duplicate identity or credential".into());
        }
        identities.push((
            Grant::permanent(tieline::CapabilityScope::ReadWrite).with_token(token),
            who,
        ));
    }
    Ok(identities)
}
fn create_parents(dir: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(dir)
}

#[cfg(unix)]
fn private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = dir.symlink_metadata()?;
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o777 != 0o700 {
        return Err("coordinator directories must be private (0700) and owned by this user".into());
    }
    Ok(())
}

pub fn bind(socket: &Path, directory: Option<&Path>, input: impl Read) -> Result<Server> {
    let identities = credentials(input)?;
    let mut config = ServerConfig::new(socket);
    // Allow a full board to subscribe, issue commands and still admit CLI clients.
    config.max_concurrent_clients = config
        .max_concurrent_clients
        .max(2 * identities.len().min(MAX_PARTICIPANTS) + 4);
    let auth = move |token: Option<&str>, _: tieline::PeerCred| {
        identities
            .iter()
            .find(|(grant, _)| grant.matches_token(token))
            .map(|(_, who)| who.clone())
    };
    #[cfg(unix)]
    {
        let parent = socket
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or("use a dedicated private socket directory")?;
        create_parents(parent)?;
        private_dir(parent)?;
    }
    // Let Tieline recover an orphan under the writer lock and create a
    // new store only after binding succeeds.
    if let Some(dir) = directory {
        if let Some(parent) = dir.parent() {
            create_parents(parent)?;
        }
        #[cfg(unix)]
        if dir.try_exists()? {
            private_dir(dir)?;
        }
    }
    Ok(match directory {
        Some(dir) => agents::bind_persistent_authorized(config, 512, 4096, dir, auth)?,
        None => agents::bind_authorized(config, 512, 4096, auth)?,
    })
}

fn checked(reply: Response) -> Result<Response> {
    if let Some(err) = &reply.error {
        return Err(CoordinatorError {
            code: err.code,
            reason: reply.error_reason().map(str::to_owned),
            message: err.message.clone(),
        }
        .into());
    }
    Ok(reply)
}

pub fn call(socket: &Path, token: &str, mut req: Request) -> Result<Response> {
    let mut session = Client::new(socket)
        .with_timeout(Duration::from_secs(35))
        .connect_session()?;
    let identity =
        checked(session.call(&Request::new("agent.identity", json!({})).with_token(token))?)?;
    if req.op == "agent.identity" {
        return Ok(identity);
    }
    req.params["session_id"] = identity.data.ok_or("missing identity")?["session_id"].clone();
    checked(session.call(&req.with_token(token))?)
}

pub fn put(id: &str, input: impl Read) -> Result<Request> {
    let mut text = String::new();
    input.take(8193).read_to_string(&mut text)?;
    if text.len() > 8192 {
        return Err("report exceeds 8192 UTF-8 bytes".into());
    }
    let (text, _) = edda_security_core::redact::redact_secrets(&text);
    Ok(Request::new("resource.put", json!({"id":id,"text":text})))
}

pub fn clean(text: &str) -> String {
    edda_security_core::redact::redact_secrets(text).0
}

pub fn request(args: &[&str]) -> Result<Request> {
    match args.first().copied() {
        Some("task") => task_request(args),
        Some("handoff" | "context") => context_request(args),
        Some("access") => access_request(args),
        Some("read" | "put" | "register") => resource_request(args),
        Some("wake") => wake_request(args),
        Some("metrics") => {
            let mut params = json!({});
            for flag in &args[1..] {
                match *flag {
                    "--timings" => params["timings"] = json!(true),
                    "--sizes" => params["sizes"] = json!(true),
                    _ => return Err(INVALID.into()),
                }
            }
            Ok(Request::new("metrics", params))
        }
        _ => inbox_request(args),
    }
}
const INVALID: &str = "unknown coordination operation or invalid arguments";
fn role_capability(role: &str) -> Result<String> {
    // Tieline allows 128 bytes per capability, including the routing prefix.
    if role.is_empty() || role.len() > 123 {
        return Err("task roles require 1 to 123 bytes".into());
    }
    Ok(format!("role_{role}"))
}
fn resource_request(args: &[&str]) -> Result<Request> {
    let (op, params) = match args {
        ["put", id] => return put(id, io::stdin().lock()),
        ["read", key] | ["read", key, _] => {
            let cursor = args
                .get(2)
                .map(|s| s.parse::<u64>())
                .transpose()?
                .unwrap_or(0);
            return Ok(Request::new("resource.read", json!({"ref":key}))
                .with_cursor(cursor)
                .with_max_bytes(4096));
        }
        ["register", role] => (
            "agent.register",
            json!({"capabilities":[role_capability(role)?],"status":"available","ttl_ms":60000}),
        ),
        _ => return Err(INVALID.into()),
    };
    Ok(Request::new(op, params))
}
fn task_request(args: &[&str]) -> Result<Request> {
    let (op, params) = match args {
        ["task", "list"] => ("task.queue", json!({})),
        ["task", "list", after] => ("task.queue", json!({"after":after})),
        ["task", "inspect", id] => ("task.inspect", json!({"id":id})),
        ["task", "enqueue", id, objective, deps @ ..] => (
            "task.enqueue",
            json!({"id":id,"objective":clean(objective),"depends":deps}),
        ),
        ["task", "claim", id, key] => ("task.claim", json!({"id":id,"key":key,"ttl_ms":60000})),
        [
            "task",
            op @ ("heartbeat" | "complete" | "fail" | "abandon"),
            id,
            fence,
        ] => {
            return Ok(Request::new(
                format!("task.{op}"),
                json!({"id":id,"fence":fence.parse::<u64>()?,"ttl_ms":60000}),
            ));
        }
        ["task", "retry", id] => ("task.retry", json!({"id":id})),
        _ => return Err(INVALID.into()),
    };
    Ok(Request::new(op, params))
}
fn offer(
    id: &str,
    task: &str,
    revision: u64,
    to: &str,
    objective: &str,
    refs: &[impl Serialize],
) -> Request {
    // Tieline inherits the owner's notes when these lists are omitted.
    Request::new(
        "handoff",
        json!({
            "id":id, "task":task, "revision":revision, "to":to, "objective":clean(objective),
            "refs":refs, "completed":[], "decisions":[], "pending":[],
        }),
    )
}

fn context_request(args: &[&str]) -> Result<Request> {
    let (op, params) = match args {
        ["context", id, revision, objective] => (
            "task.update",
            json!({"id":id,"revision":revision.parse::<u64>()?,"files":[],"progress":clean(objective),"pending_tests":[]}),
        ),
        ["context", id] => ("task.get", json!({"id":id})),
        [
            "handoff",
            "offer",
            id,
            task,
            revision,
            to,
            objective,
            refs @ ..,
        ] => return Ok(offer(id, task, revision.parse()?, to, objective, refs)),
        [
            "handoff",
            op @ ("accept" | "decline" | "cancel" | "get"),
            id,
            rest @ ..,
        ] if rest.len() <= 1 => {
            let mut params = json!({"id":id});
            if let [generation] = rest {
                params["generation"] = json!(generation);
            }
            return Ok(Request::new(format!("handoff.{op}"), params));
        }
        ["handoff", "pending"] => ("handoff.pending", json!({})),
        ["handoff", "pending", after] => ("handoff.pending", json!({"after":after})),
        _ => return Err(INVALID.into()),
    };
    Ok(Request::new(op, params))
}
fn inbox_request(args: &[&str]) -> Result<Request> {
    let (op, params) = match args {
        ["whoami"] => ("agent.identity", json!({})),
        ["snapshot"] => ("agent.snapshot", json!({})),
        ["pending"] => ("agent.pending", json!({})),
        ["pending", after] => ("agent.pending", json!({"after":after})),
        ["get", id] => ("agent.get", json!({"id":id})),
        ["ack", id] => ("agent.ack", json!({"id":id})),
        ["ack", id, generation] => ("agent.ack", json!({"id":id,"generation":generation})),
        ["ping", to, id] => ("agent.ping", json!({"to":to,"id":id})),
        ["question", to, id, text] => (
            "agent.question",
            json!({"to":to,"id":id,"text":clean(text)}),
        ),
        ["answer", to, id, question, generation, text] => (
            "agent.answer",
            json!({
                "to":to,"id":id,"text":clean(text),"reply_to":question,"reply_generation":generation
            }),
        ),
        _ => return Err(INVALID.into()),
    };
    Ok(Request::new(op, params))
}
fn wake_request(args: &[&str]) -> Result<Request> {
    let ["wake", epoch, cursor, tail @ ..] = args else {
        return Err(INVALID.into());
    };
    if tail.len() > 1 {
        return Err(INVALID.into());
    }
    let mut params = json!({"epoch":epoch});
    if !tail.is_empty() {
        params["from"] = json!(tail);
    }
    Ok(Request::new("agent.wake", params)
        .with_cursor(cursor.parse()?)
        .with_timeout_ms(30000))
}
fn grant_request(args: &[&str]) -> Result<Request> {
    match args {
        [
            "access",
            verb @ ("request" | "create" | "policy"),
            id,
            participant,
            resource,
            action,
            ttl,
        ] => {
            let mut params =
                json!({"id":id,"resource":resource,"action":action,"ttl_ms":ttl.parse::<u64>()?});
            params[if *verb == "request" {
                "owner"
            } else {
                "subject"
            }] = json!(participant);
            Ok(Request::new(format!("grant.{verb}"), params))
        }
        _ => Err(INVALID.into()),
    }
}
fn access_request(args: &[&str]) -> Result<Request> {
    let (op, params) = match args {
        ["access", "list"] => ("grant.list", json!({})),
        ["access", "list", after] => ("grant.list", json!({"after":after})),
        ["access", "get", id] => ("grant.get", json!({"id":id})),
        ["access", "check", subject, resource, action] => (
            "grant.check",
            json!({"subject":subject,"resource":resource,"action":action}),
        ),
        [
            "access",
            verb @ ("approve" | "deny" | "revoke"),
            id,
            revision,
        ] => {
            return Ok(Request::new(
                format!("grant.{verb}"),
                json!({"id":id,"revision":revision}),
            ));
        }
        _ => return grant_request(args),
    };
    Ok(Request::new(op, params))
}
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn private_inbox_replay_and_revision_bound_access() {
        let root = std::env::temp_dir().join(format!("edda-coord-{}", std::process::id()));
        let socket = root.join("agents.sock");
        let store = root.join("state");
        let a = "a".repeat(32);
        let b = "b".repeat(32);
        let credentials = json!([
            {"session_id":"project","agent":"builder","token":a},
            {"session_id":"project","agent":"reviewer","token":b}
        ])
        .to_string();
        let start = || bind(&socket, Some(&store), credentials.as_bytes()).unwrap();
        let service = start();
        assert!(bind(&socket, None, credentials.as_bytes()).is_err());
        let send = |token: &str, args: &[&str]| call(&socket, token, request(args).unwrap());
        let data = |token: &str, args: &[&str]| send(token, args).unwrap().data.unwrap();
        assert!(send("wrong", &["whoami"]).is_err());
        let snap = data(&b, &["snapshot"]);
        for _ in 0..2 {
            assert_eq!(
                data(&a, &["ping", "reviewer", "job1"])["status"],
                "accepted"
            );
        }
        let wake = data(
            &b,
            &["wake", snap["epoch"].as_str().unwrap(), "0", "builder"],
        );
        assert_eq!(wake["cursor"], 1);
        assert_eq!(data(&a, &["pending"])["ids"], json!([]));
        assert!(service.shutdown(Duration::from_secs(2)));
        let service = start();
        assert_eq!(data(&b, &["pending"])["ids"], json!(["job1"]));
        data(&b, &["ack", "job1"]);
        assert_eq!(data(&b, &["pending"])["ids"], json!([]));
        let report = put("logs", "sk-abcdefghijklmnopqrstuvwxyz".as_bytes()).unwrap();
        let info = call(&socket, &a, report).unwrap().data.unwrap();
        let key = info["ref"].as_str().unwrap();
        assert!(send(&b, &["read", key]).is_err());
        let grant = data(
            &b,
            &["access", "request", "r", "builder", key, "read", "60000"],
        );
        let revision = grant["revision"].as_str().unwrap();
        assert!(send(&a, &["access", "approve", "r", "old"]).is_err());
        data(&a, &["access", "approve", "r", revision]);
        let check = ["access", "check", "reviewer", key, "read"];
        assert_eq!(data(&a, &check)["allowed"], true);
        assert_eq!(data(&b, &["read", key])["text"], "[REDACTED_API_KEY]");
        data(&a, &["access", "revoke", "r", revision]);
        assert_eq!(data(&a, &check)["allowed"], false);
        assert!(send(&b, &["read", key, "1"]).is_err());
        drop(service);
        std::fs::remove_dir_all(root).unwrap();
    }
}
