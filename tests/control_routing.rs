//! Exercise the real CLI and stdio bridge against isolated, read-only listeners.
#![cfg(unix)]
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use tieline::{Manifest, OpEffect, OpSpec, Response, Server, ServerConfig};

struct Runtime(PathBuf);
impl Runtime {
    fn new() -> Self {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "edda-routing-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root.join("tieline"))
            .unwrap();
        Self(root)
    }
    fn socket(&self, pad: usize) -> PathBuf {
        self.0.join(format!(
            "tieline/edda-{}{}.sock",
            "0".repeat(pad),
            std::process::id()
        ))
    }
    fn alias(&self) -> PathBuf {
        self.0.join("edda.sock")
    }
    fn command(&self, subcommand: &str) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_edda"));
        cmd.env_remove("EDDA_SOCKET")
            .env("XDG_RUNTIME_DIR", &self.0)
            .env("HOME", &self.0)
            .arg(subcommand);
        cmd
    }
}
impl Drop for Runtime {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn server(sock: &Path, label: &'static str) -> Server {
    serve(sock, label, || {})
}

fn read_op(name: &str) -> OpSpec {
    OpSpec {
        op: name.into(),
        usage: name.into(),
        summary: "Test read".into(),
        effect: OpEffect::ReadOnly,
        requires_write: false,
        idempotent: true,
        params_schema: None,
    }
}

fn serve(sock: &Path, label: &'static str, on_list: impl Fn() + Send + Sync + 'static) -> Server {
    let manifest = Manifest::new("edda", "1", vec![read_op("list")]).with_workspace(label);
    Server::bind(ServerConfig::new(sock), move |req| match req.op.as_str() {
        "describe" => Response::ok(json!(manifest)),
        "list" => {
            on_list();
            Response::ok(json!({"via":label}))
        }
        _ => Response::err(tieline::ErrorCode::NotFound, "unknown"),
    })
    .unwrap()
}

struct Bridge(Child, BufReader<ChildStdout>, u64);
impl Bridge {
    fn start(cmd: &mut Command) -> Self {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let reader = BufReader::new(child.stdout.take().unwrap());
        Self(child, reader, 0)
    }
    fn write(&mut self, msg: Value) {
        writeln!(self.0.stdin.as_mut().unwrap(), "{msg}").unwrap();
    }
    fn read(&mut self) -> Value {
        let mut line = String::new();
        self.1.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    }
    fn call(&mut self, name: &str, arguments: Value) -> Value {
        self.2 += 1;
        self.write(json!({"jsonrpc":"2.0","id":self.2,"method":"tools/call",
            "params":{"name":name,"arguments":arguments}}));
        let reply = self.read();
        assert_eq!(reply["id"], self.2);
        serde_json::from_str(reply["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    }
    fn list(&mut self) -> Value {
        self.call("edda.list", json!({}))
    }
    fn refresh(&mut self) -> Value {
        self.call("tieline_read", json!({"service":"hub","op":"refresh"}))["services"].take()
    }
}
impl Drop for Bridge {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn running_calls_keep_metadata_progress_redaction_and_cancellation() {
    use std::time::{Duration, Instant};
    use tieline::{ErrorCode, Event};
    let dir = Runtime::new();
    let manifest = Manifest::new("edda", "1", vec![read_op("wait"), read_op("read")]);
    let _server = Server::bind_streaming(
        ServerConfig::new(dir.socket(0)),
        move |req, _, events| match req.op.as_str() {
            "describe" => Response::ok(json!(manifest)),
            "wait" => {
                let meta = &req.params["_edda_exec"];
                events
                    .send(&Event::progress("wait", "working", 1, 2))
                    .unwrap();
                let deadline = Instant::now() + Duration::from_secs(5);
                while Instant::now() < deadline {
                    if events.is_cancelled() {
                        let mut reply = Response::err(ErrorCode::Cancelled, "cancelled at server");
                        reply.data = Some(meta.clone());
                        return reply;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Response::err(ErrorCode::Timeout, "missing cancellation")
            }
            _ => Response::ok(json!({"unexpected":true})),
        },
    )
    .unwrap();
    let mut bridge = Bridge::start(dir.command("mcp").arg("--socket").arg(dir.socket(0)));
    bridge.write(json!({"jsonrpc":"2.0","id":"waiter","method":"tools/call",
        "params":{"name":"edda.wait","_meta":{"progressToken":"step"}}}));
    let progress = bridge.read();
    assert_eq!(progress["method"], "notifications/progress");
    assert_eq!(progress["params"]["progressToken"], "step");
    for _ in 0..2 {
        bridge.write(json!({"jsonrpc":"2.0","method":"notifications/cancelled",
            "params":{"requestId":"waiter"}}));
    }
    let result = bridge.read();
    assert_eq!(result["id"], "waiter");
    let response: Value =
        serde_json::from_str(result["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(response["error"]["code"], "cancelled");
    assert_eq!(response["data"]["origin"], "mcp");
    assert_eq!(response["data"]["tool_name"], "edda.wait");
    let raw = bridge.call("edda.read", json!({"redact":false}));
    assert_eq!(raw["error"]["code"], "denied");
}

#[test]
fn duplicate_ids_are_rejected_and_queued_cancellation_survives_backpressure() {
    use std::sync::{Mutex, mpsc};
    use std::time::Duration;
    let dir = Runtime::new();
    let (release, wait) = mpsc::channel();
    let wait = Mutex::new(wait);
    let (started, calls) = mpsc::channel();
    let _server = serve(&dir.socket(0), "test", move || {
        started.send(()).unwrap();
        wait.lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
    });
    let mut bridge = Bridge::start(dir.command("mcp").arg("--socket").arg(dir.socket(0)));
    let call =
        |id| json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":"edda.list"}});
    bridge.write(call(1));
    calls.recv_timeout(Duration::from_secs(5)).unwrap();
    bridge.write(call(1));
    for id in 2..=10 {
        bridge.write(call(id));
    }
    for id in 2..=9 {
        for _ in 0..2 {
            bridge.write(json!({"method":"notifications/cancelled","params":{"requestId":id}}));
        }
    }
    bridge.write(json!({"id":11,"method":"ping","jsonrpc":"2.0"}));
    let duplicate = bridge.read();
    assert!(duplicate["id"].is_null());
    assert_eq!(duplicate["error"]["code"], -32600);
    let decode = |msg: Value| -> Value {
        serde_json::from_str(msg["result"]["content"][0]["text"].as_str().unwrap()).unwrap()
    };
    let overflow = bridge.read();
    assert_eq!(overflow["id"], 10);
    assert_eq!(decode(overflow)["error"]["code"], "busy");
    assert_eq!(bridge.read()["id"], 11);
    release.send(()).unwrap();
    assert_eq!(decode(bridge.read())["data"]["via"], "test");
    for id in 2..=9 {
        let reply = bridge.read();
        assert_eq!(reply["id"], id);
        assert_eq!(decode(reply)["error"]["code"], "cancelled");
    }
    assert!(calls.try_recv().is_err());
}

#[test]
fn cli_only_recovers_a_unique_default_socket() {
    let dir = Runtime::new();
    let _a = server(&dir.socket(0), "a");
    let list = |cmd: &mut Command| cmd.arg("list").output().unwrap();
    let result = list(&mut dir.command("ctl"));
    assert!(result.status.success());
    assert_eq!(
        serde_json::from_slice::<Value>(&result.stdout).unwrap()["via"],
        "a"
    );
    assert!(
        !list(dir.command("ctl").arg("--socket").arg(dir.alias()))
            .status
            .success()
    );
    assert!(
        !list(dir.command("ctl").env("EDDA_SOCKET", dir.alias()))
            .status
            .success()
    );
    let _b = server(&dir.socket(1), "b");
    let result = list(&mut dir.command("ctl"));
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("--socket"));
    let result = list(
        dir.command("ctl")
            .env("EDDA_SOCKET", dir.socket(0))
            .arg("--socket")
            .arg(dir.socket(1)),
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&result.stdout).unwrap()["via"],
        "b"
    );
}

fn scoped_bridge(inherit: bool) {
    let dir = Runtime::new();
    let _other = server(&dir.socket(0), "other");
    let target = dir.socket(1);
    let mut cmd = dir.command("mcp");
    if inherit {
        cmd.env("EDDA_SOCKET", &target);
    } else {
        cmd.env("EDDA_SOCKET", dir.socket(0))
            .arg("--socket")
            .arg(&target);
    }
    let mut bridge = Bridge::start(&mut cmd);
    assert_eq!(bridge.list()["error"]["code"], "not_found");
    let selected = server(&target, "selected");
    assert_eq!(bridge.list()["data"]["via"], "selected");
    drop(selected);
    assert_eq!(bridge.refresh(), json!([]));
    assert_eq!(bridge.list()["error"]["code"], "not_found");
}

#[test]
fn mcp_respects_socket_argument_before_and_after_refresh() {
    scoped_bridge(false);
}

#[test]
fn mcp_respects_window_environment_before_and_after_refresh() {
    scoped_bridge(true);
}

#[test]
fn explicit_alias_stays_on_original_instance() {
    let dir = Runtime::new();
    let _a = server(&dir.socket(0), "a");
    let _b = server(&dir.socket(1), "b");
    symlink(dir.socket(0), dir.alias()).unwrap();
    let mut bridge = Bridge::start(dir.command("mcp").arg("--socket").arg(dir.alias()));
    assert_eq!(bridge.list()["data"]["via"], "a");
    symlink(dir.socket(1), dir.0.join("next")).unwrap();
    fs::rename(dir.0.join("next"), dir.alias()).unwrap();
    assert_eq!(bridge.refresh().as_array().unwrap().len(), 1);
    assert_eq!(bridge.list()["data"]["via"], "a");
}

#[test]
fn unscoped_bridge_routes_both_sockets_of_one_process() {
    let dir = Runtime::new();
    let a = server(&dir.socket(0), "a");
    let _b = server(&dir.socket(1), "b");
    symlink(dir.socket(0), dir.alias()).unwrap();
    let mut bridge = Bridge::start(&mut dir.command("mcp"));
    let services = bridge.refresh();
    assert_eq!(services.as_array().unwrap().len(), 2);
    assert_ne!(services[0]["id"], services[1]["id"]);
    assert_eq!(bridge.list()["error"]["code"], "invalid_request");
    for row in services.as_array().unwrap() {
        assert_eq!(row["pid"], std::process::id());
        for tool in ["edda.list", "tieline_read"] {
            let args = json!({"service":row["id"],"op":"list"});
            assert_eq!(bridge.call(tool, args)["data"]["via"], row["workspace"]);
        }
    }
    drop(a);
    assert_eq!(bridge.refresh().as_array().unwrap().len(), 1);
    assert_eq!(bridge.list()["data"]["via"], "b");
}
