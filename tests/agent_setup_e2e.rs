//! Black-box E2E acceptance tests for Edda + Tieline 3-layer auto-identification,
//! embedded `edda-tieline/SKILL.md`, `edda agents` CLI installer, and `$HOME` isolation.
#![cfg(unix)]

mod support;
use support::temp_dir;

use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use tieline::{Manifest, OpEffect, OpSpec, Response, Server, ServerConfig};

fn edda_cmd(home: &Path, xdg_config_home: Option<&Path>, runtime_dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_edda"));
    cmd.env("HOME", home)
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .env_remove("EDDA_SOCKET")
        .env_remove("EDDA_PANE_ID")
        .env_remove("CODEX_HOME");
    match xdg_config_home {
        Some(xdg) => {
            cmd.env("XDG_CONFIG_HOME", xdg);
        }
        None => {
            cmd.env_remove("XDG_CONFIG_HOME");
        }
    }
    cmd
}

struct McpBridgeChild {
    child: Child,
    reader: BufReader<ChildStdout>,
}

impl McpBridgeChild {
    fn spawn(mut cmd: Command) -> Self {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn edda mcp");
        let reader = BufReader::new(child.stdout.take().expect("mcp stdout"));
        Self { child, reader }
    }

    fn request(&mut self, msg: Value) -> Value {
        let stdin = self.child.stdin.as_mut().expect("mcp stdin");
        writeln!(stdin, "{msg}").expect("write json-rpc request");
        stdin.flush().expect("flush json-rpc request");
        let mut line = String::new();
        let bytes = self
            .reader
            .read_line(&mut line)
            .expect("read json-rpc reply");
        assert!(bytes > 0, "unexpected EOF from edda mcp");
        serde_json::from_str(&line).expect("parse json-rpc reply")
    }
}

impl Drop for McpBridgeChild {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn read_op(name: &str) -> OpSpec {
    OpSpec {
        op: name.into(),
        usage: name.into(),
        summary: "Test read operation".into(),
        effect: OpEffect::ReadOnly,
        requires_write: false,
        idempotent: true,
        params_schema: None,
    }
}

fn backup_files_in(dir: &Path) -> BTreeSet<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return BTreeSet::new();
    };
    entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.contains(".edda-bak."))
        })
        .collect()
}

fn run_edda_agents(
    home_env: &Path,
    xdg_env: Option<&Path>,
    runtime_dir: &Path,
    args: &[&str],
) -> Output {
    let mut cmd = edda_cmd(home_env, xdg_env, runtime_dir);
    cmd.arg("agents").args(args);
    cmd.output().expect("run edda agents")
}

fn run_edda_adapters(
    home_env: &Path,
    xdg_env: Option<&Path>,
    runtime_dir: &Path,
    args: &[&str],
) -> Output {
    let mut cmd = edda_cmd(home_env, xdg_env, runtime_dir);
    cmd.arg("adapters").args(args);
    cmd.output().expect("run edda adapters")
}

fn harness_status<'a>(status_json: &'a Value, harness: &str) -> &'a Value {
    status_json["harnesses"]
        .as_array()
        .expect("harnesses array")
        .iter()
        .find(|h| h["harness"].as_str() == Some(harness))
        .unwrap_or_else(|| panic!("missing harness '{harness}' in {status_json}"))
}

fn read_status_json(home_env: &Path, runtime_dir: &Path, extra_args: &[&str]) -> Value {
    let mut args = vec!["status"];
    args.extend_from_slice(extra_args);
    args.push("--json");
    let out = run_edda_agents(home_env, None, runtime_dir, &args);
    assert!(
        out.status.success(),
        "edda agents status failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse edda agents status --json")
}

#[path = "agent_setup/routing.rs"]
mod routing;

#[path = "agent_setup/lifecycle.rs"]
mod lifecycle;

#[path = "agent_setup/paths.rs"]
mod paths;

#[path = "agent_setup/profiles.rs"]
mod profiles;

#[path = "agent_setup/clients.rs"]
mod clients;

#[path = "agent_setup/ownership.rs"]
mod ownership;

#[path = "agent_setup/codex.rs"]
mod codex;

#[path = "agent_setup/transactions.rs"]
mod transactions;
