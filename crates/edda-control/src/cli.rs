//! `edda ctl` subcommand CLI parser and runner.

use std::path::PathBuf;

use serde_json::Value;

use super::inherited_socket;
use super::protocol::{ControlRequest, ControlResponse};
#[cfg(test)]
use super::server::send_request;

pub fn run_ctl_cli(args: &[String]) -> i32 {
    let mut socket = inherited_socket();
    let mut key = None;
    let mut idx = 0usize;
    while idx < args.len() {
        if args[idx] == "--idempotency-key" {
            let Some(value) = args.get(idx + 1) else {
                eprintln!("edda ctl: --idempotency-key requires a value");
                return 2;
            };
            key = Some(value.clone());
            idx += 2;
        } else if args[idx] == "--socket" {
            let Some(path) = args.get(idx + 1) else {
                eprintln!("edda ctl: --socket requires a path");
                return 2;
            };
            if path.is_empty() {
                eprintln!("edda ctl: --socket requires a path");
                return 2;
            }
            socket = Some(PathBuf::from(path));
            idx += 2;
        } else {
            break;
        }
    }

    let sub = args.get(idx).map(String::as_str).unwrap_or("help");
    let rest = args.get(idx + 1..).unwrap_or(&[]);

    if matches!(sub, "help" | "-h" | "--help") {
        print_ctl_help();
        return 0;
    }

    let req = match parse_ctl_request(sub, rest) {
        Ok(r) => r,
        Err(msg) => {
            eprintln!("edda ctl: {msg}");
            return 2;
        }
    };

    let resp = super::server::send_keyed_request(socket.as_deref(), &req, key);
    match resp {
        Ok(ControlResponse::Ok { data, .. }) => {
            if let Some(text) = data.get("text").and_then(Value::as_str)
                && matches!(req, ControlRequest::Read { forward: false, .. })
            {
                println!("{text}");
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&data).unwrap_or_else(|_| data.to_string())
                );
            }
            0
        }
        Ok(ref err_resp @ ControlResponse::Error { ref error, .. }) => {
            if let Some(code) = err_resp.error_code_str() {
                eprintln!("edda ctl error [{code}]: {error}");
            } else {
                eprintln!("edda ctl error: {error}");
            }
            1
        }
        Err(err) => {
            eprintln!("edda ctl error: {err}");
            1
        }
    }
}

fn env_pane_id() -> Option<u64> {
    std::env::var("EDDA_PANE_ID").ok()?.parse::<u64>().ok()
}

fn unescape_ctl_send(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn wait_arg<'a>(args: &mut std::slice::Iter<'a, String>, message: &str) -> Result<&'a str, String> {
    args.next()
        .map(String::as_str)
        .ok_or_else(|| message.to_owned())
}
fn wait_request(args: &[String]) -> Result<ControlRequest, String> {
    let mut args = args.iter();
    let mut pane_id = env_pane_id();
    let mut until = "idle";
    let mut timeout_secs = 30u64;
    let mut after_turn = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--until" => until = wait_arg(&mut args, "--until requires a condition")?,
            "--timeout" => {
                timeout_secs = wait_number(
                    &mut args,
                    "--timeout requires seconds",
                    "invalid --timeout seconds",
                )?
            }
            "--after-turn" => {
                after_turn = Some(wait_number(
                    &mut args,
                    "--after-turn requires a turn ID",
                    "invalid turn ID",
                )?)
            }
            other => pane_id = Some(wait_pane(other)?),
        }
    }
    checked_wait(pane_id, until, after_turn, timeout_secs)
}
fn wait_number(
    args: &mut std::slice::Iter<'_, String>,
    missing: &str,
    invalid: &str,
) -> Result<u64, String> {
    wait_arg(args, missing)?.parse().map_err(|_| invalid.into())
}
fn wait_pane(s: &str) -> Result<u64, String> {
    if s.starts_with('-') {
        return Err(format!("unknown flag: {s}"));
    }
    s.parse().map_err(|_| "invalid pane_id".into())
}
fn checked_wait(
    pane_id: Option<u64>,
    until: &str,
    after_turn: Option<u64>,
    timeout_secs: u64,
) -> Result<ControlRequest, String> {
    if after_turn.is_some() && (!until.starts_with("agent:") || pane_id.is_none()) {
        return Err("--after-turn requires a pane and --until agent:<state>".into());
    }
    Ok(ControlRequest::Wait {
        after_turn,
        pane_id,
        until: until.into(),
        timeout_secs: timeout_secs.clamp(1, 300),
    })
}

pub(super) fn parse_ctl_request(sub: &str, args: &[String]) -> Result<ControlRequest, String> {
    match sub {
        "describe" => {
            if let Some(extra) = args.first() {
                return Err(format!("unexpected argument for describe: {extra}"));
            }
            Ok(ControlRequest::Describe)
        }
        "id" | "whoami" => {
            if let Some(extra) = args.first() {
                return Err(format!("unexpected argument for {sub}: {extra}"));
            }
            Ok(ControlRequest::Whoami)
        }
        "list" => {
            if let Some(extra) = args.first() {
                return Err(format!("unexpected argument for list: {extra}"));
            }
            Ok(ControlRequest::List)
        }
        "status" => {
            let pane_id = match args {
                [] => env_pane_id(),
                [id] => Some(id.parse().map_err(|_| "invalid pane_id")?),
                _ => return Err("status accepts at most one pane_id".into()),
            };
            Ok(ControlRequest::Status { pane_id })
        }
        "read" => {
            let mut pane_id = env_pane_id();
            let mut lines = 120usize;
            let mut redact = true;
            let mut forward = false;
            let mut cursor = None;
            let mut max_bytes = None;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--lines" | "-n" => {
                        let val = args.get(i + 1).ok_or("--lines requires a number")?;
                        lines = val.parse().map_err(|_| "invalid --lines number")?;
                        i += 2;
                    }
                    "--cursor" => {
                        let val = args.get(i + 1).ok_or("--cursor requires a number")?;
                        cursor = Some(val.parse().map_err(|_| "invalid --cursor number")?);
                        i += 2;
                    }
                    "--max-bytes" => {
                        let val = args.get(i + 1).ok_or("--max-bytes requires a number")?;
                        max_bytes = Some(val.parse().map_err(|_| "invalid --max-bytes number")?);
                        i += 2;
                    }
                    "--forward" => {
                        forward = true;
                        i += 1;
                    }
                    "--raw" => {
                        redact = false;
                        i += 1;
                    }
                    other if other.starts_with('-') => {
                        return Err(format!("unknown flag: {other}"));
                    }
                    other => {
                        pane_id = Some(other.parse().map_err(|_| "invalid pane_id")?);
                        i += 1;
                    }
                }
            }
            Ok(ControlRequest::Read {
                pane_id,
                lines,
                redact,
                cursor,
                max_bytes,
                forward,
            })
        }
        "wait" => wait_request(args),
        "send" => {
            if args.len() < 2 {
                return Err("usage: edda ctl send <pane_id> <text>".to_owned());
            }
            let pane_id = args[0].parse::<u64>().map_err(|_| "invalid pane_id")?;
            let text = unescape_ctl_send(&args[1..].join(" "));
            Ok(ControlRequest::Send { pane_id, text })
        }
        "propose" => {
            if args.len() < 2 {
                return Err(
                    "usage: edda ctl propose <pane_id> <text> [--reason <reason>]".to_owned(),
                );
            }
            let pane_id = args[0].parse::<u64>().map_err(|_| "invalid pane_id")?;
            let mut reason = None;
            let mut parts = Vec::new();
            let mut i = 1;
            while i < args.len() {
                if args[i] == "--reason" {
                    reason = Some(args.get(i + 1).ok_or("--reason requires a value")?.clone());
                    i += 2;
                } else {
                    parts.push(args[i].as_str());
                    i += 1;
                }
            }
            if parts.is_empty() {
                return Err("propose requires a command text".to_owned());
            }
            Ok(ControlRequest::ProposeSend {
                pane_id,
                text: unescape_ctl_send(&parts.join(" ")),
                reason,
            })
        }
        "tab" => {
            let mut group = None;
            let mut color = None;
            let mut cwd = None;
            let mut cmd = None;
            let mut share = true;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "--group" => {
                        group = Some(args.get(i + 1).ok_or("--group requires a name")?.clone());
                        i += 2;
                    }
                    "--color" => {
                        let val = args.get(i + 1).ok_or("--color requires 0..5")?;
                        let parsed = val.parse::<u8>().map_err(|_| "invalid --color (0..5)")?;
                        if parsed > 5 {
                            return Err("invalid --color (must be 0..5)".to_owned());
                        }
                        color = Some(parsed);
                        i += 2;
                    }
                    "--cwd" => {
                        cwd = Some(args.get(i + 1).ok_or("--cwd requires a path")?.clone());
                        i += 2;
                    }
                    "--cmd" => {
                        cmd = Some(args.get(i + 1).ok_or("--cmd requires a command")?.clone());
                        i += 2;
                    }
                    "--private" => {
                        share = false;
                        i += 1;
                    }
                    other => return Err(format!("unknown flag for tab: {other}")),
                }
            }
            Ok(ControlRequest::SpawnTab {
                group,
                color,
                cwd,
                cmd,
                share,
            })
        }
        "split" => {
            let mut axis = "right".to_owned();
            let mut pane_id = env_pane_id();
            let mut cwd = None;
            let mut cmd = None;
            let mut share = true;
            let mut i = 0;
            while i < args.len() {
                match args[i].as_str() {
                    "right" | "down" => {
                        axis = args[i].clone();
                        i += 1;
                    }
                    "--pane" => {
                        let val = args.get(i + 1).ok_or("--pane requires a pane_id")?;
                        pane_id = Some(val.parse().map_err(|_| "invalid --pane id")?);
                        i += 2;
                    }
                    "--cwd" => {
                        cwd = Some(args.get(i + 1).ok_or("--cwd requires a path")?.clone());
                        i += 2;
                    }
                    "--cmd" => {
                        cmd = Some(args.get(i + 1).ok_or("--cmd requires a command")?.clone());
                        i += 2;
                    }
                    "--private" => {
                        share = false;
                        i += 1;
                    }
                    other => return Err(format!("unknown argument for split: {other}")),
                }
            }
            Ok(ControlRequest::SpawnSplit {
                axis,
                pane_id,
                cwd,
                cmd,
                share,
            })
        }
        "notify" => {
            let mut pane_id = env_pane_id();
            let mut parts = Vec::new();
            let mut i = 0;
            while i < args.len() {
                if args[i] == "--pane" {
                    let val = args.get(i + 1).ok_or("--pane requires a pane_id")?;
                    pane_id = Some(val.parse().map_err(|_| "invalid --pane id")?);
                    i += 2;
                } else {
                    parts.push(args[i].as_str());
                    i += 1;
                }
            }
            if parts.is_empty() {
                return Err("usage: edda ctl notify [--pane <id>] <message>".to_owned());
            }
            Ok(ControlRequest::Notify {
                pane_id,
                message: parts.join(" "),
            })
        }
        other => Err(format!(
            "unknown subcommand '{other}' (run 'edda ctl help')"
        )),
    }
}

fn print_ctl_help() {
    println!(
        "edda ctl — local tieline/1 IPC control for Edda\n\
         \n\
         Usage:\n\
         \x20 edda ctl [--socket <path>] describe\n\
         \x20 edda ctl [--socket <path>] id | whoami\n\
         \x20 edda ctl [--socket <path>] list\n\
         \x20 edda ctl [--socket <path>] status [pane_id]\n\
         \x20 edda ctl [--socket <path>] read [pane_id] [--lines N] [--cursor C] [--max-bytes B] [--forward] [--raw]\n\
         \x20 edda ctl [--socket <path>] wait [pane_id] [--until idle|needs_input|agent:<state>|match:<pat>] [--after-turn N] [--timeout S]\n\
         \x20 edda ctl [--socket <path>] [--idempotency-key KEY] send <pane_id> <text>\n\
         \x20 edda ctl [--socket <path>] [--idempotency-key KEY] propose <pane_id> <text> [--reason <reason>]\n\
         \x20 edda ctl [--socket <path>] [--idempotency-key KEY] tab [--group <name>] [--color 0..5] [--cwd <dir>] [--cmd <cmd>] [--private]\n\
         \x20 edda ctl [--socket <path>] [--idempotency-key KEY] split [right|down] [--pane <id>] [--cwd <dir>] [--cmd <cmd>] [--private]\n\
         \x20 edda ctl [--socket <path>] notify [--pane <id>] <message>"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turn_checkpoint_requires_an_agent_condition() {
        let args = ["7", "--until", "agent:completed", "--after-turn", "41"].map(String::from);
        assert!(matches!(
            parse_ctl_request("wait", &args),
            Ok(ControlRequest::Wait {
                after_turn: Some(41),
                ..
            })
        ));
        let args = ["7", "--after-turn", "41"].map(String::from);
        assert!(parse_ctl_request("wait", &args).is_err());
    }

    #[test]
    fn id_and_whoami_parse_without_positional_args() {
        assert!(matches!(
            parse_ctl_request("id", &[]),
            Ok(ControlRequest::Whoami)
        ));
        assert!(matches!(
            parse_ctl_request("whoami", &[]),
            Ok(ControlRequest::Whoami)
        ));
        assert!(parse_ctl_request("id", &["extra".into()]).is_err());
        assert!(parse_ctl_request("whoami", &["extra".into()]).is_err());
    }

    #[test]
    fn status_accepts_one_optional_pane() {
        assert!(matches!(
            parse_ctl_request("status", &["7".into()]),
            Ok(ControlRequest::Status { pane_id: Some(7) })
        ));
        assert!(parse_ctl_request("status", &[]).is_ok());
        assert!(parse_ctl_request("status", &["x".into()]).is_err());
        assert!(parse_ctl_request("status", &["7".into(), "8".into()]).is_err());
    }

    #[test]
    fn oversized_request_over_64kib_fails_with_clear_limit_error() {
        let huge = "x".repeat(70 * 1024);
        let req = parse_ctl_request("send", &["1".to_owned(), huge]).unwrap();
        let dummy_sock = std::env::temp_dir().join("edda-nonexistent-oversized.sock");
        let err = send_request(&dummy_sock, &req).unwrap_err();
        assert!(
            err.contains("request exceeds 64 KiB limit"),
            "expected clear 64 KiB limit error, got: {err}"
        );
    }
}
