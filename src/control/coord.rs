//! Optional, separately authenticated Tieline coordinator. No PTY or pane grants here.
use super::{ControlRequest, ControlResponse, inherited_socket, server};
use edda_coordination::{Result, bind, call, request};
use std::{
    io::{self, Write},
    path::Path,
};

fn wait_for_completion(pane: &str, turn: &str) -> Result<()> {
    let request = ControlRequest::Wait {
        pane_id: Some(pane.parse()?),
        until: "agent:completed".into(),
        after_turn: Some(turn.parse()?),
        timeout_secs: 300,
    };
    match server::send_keyed_request(inherited_socket().as_deref(), &request, None)? {
        ControlResponse::Ok { data, .. } if data["matched"] == true => Ok(()),
        ControlResponse::Error { error, .. } => Err(error.into()),
        _ => Err("turn did not complete, no ping sent".into()),
    }
}

const HELP: &str = "edda coord serve SOCKET [--persist DIR] < credentials.json
edda coord whoami | snapshot | pending [AFTER] | get ID | ack ID [GENERATION]
edda coord metrics [--sizes] [--timings]
edda coord ping TO ID [--after-turn PANE TURN]
edda coord question TO ID TEXT
edda coord answer TO ID QUESTION_ID QUESTION_GENERATION TEXT
edda coord wake EPOCH CURSOR [FROM]
edda coord register ROLE
edda coord task list [AFTER] | inspect ID | enqueue ID OBJECTIVE [DEPENDENCY ...] | claim ID KEY
edda coord task heartbeat|complete|fail|abandon ID FENCE | retry ID
edda coord context ID [REVISION OBJECTIVE]
edda coord handoff offer ID TASK REVISION TO OBJECTIVE [REF ...]
edda coord handoff pending [AFTER] | get|accept|decline|cancel ID [GENERATION]
edda coord put ID < report.txt | read REF [CURSOR]
edda coord access list [AFTER] | get ID | approve|deny|revoke ID REVISION
edda coord access request|create|policy ID PARTICIPANT RESOURCE ACTION TTL_MS
edda coord access check SUBJECT RESOURCE ACTION
Clients use TIELINE_SOCKET and TIELINE_TOKEN.
Use the generation returned by get when acknowledging or deciding on a record.";

fn run(args: &[&str]) -> Result<()> {
    match args {
        ["host", socket] | ["host", socket, _] => {
            return edda_coordination::host(Path::new(socket), args.get(2).map(Path::new));
        }
        [] | ["help" | "--help" | "-h"] => {
            println!("{HELP}");
            return Ok(());
        }
        ["serve", socket] | ["serve", socket, "--persist", _] => {
            let _server = bind(
                Path::new(socket),
                args.get(3).map(Path::new),
                io::stdin().lock(),
            )?;
            println!("ready");
            io::stdout().flush()?;
            loop {
                std::thread::park();
            }
        }
        _ => {}
    }
    client(args)
}
fn client(args: &[&str]) -> Result<()> {
    let socket = std::env::var_os("TIELINE_SOCKET").ok_or("missing TIELINE_SOCKET")?;
    let token = std::env::var("TIELINE_TOKEN").map_err(|_| "missing TIELINE_TOKEN")?;
    let req = if let ["ping", to, id, "--after-turn", pane, turn] = args {
        wait_for_completion(pane, turn)?;
        request(&["ping", to, id])?
    } else {
        request(args)?
    };
    println!(
        "{}",
        serde_json::to_string(&call(Path::new(&socket), &token, req)?)?
    );
    Ok(())
}

pub fn run_coord_cli(args: &[String]) -> i32 {
    if let Err(err) = run(&args.iter().map(String::as_str).collect::<Vec<_>>()) {
        eprintln!("edda coord: {err}");
        if matches!(args.first().map(String::as_str), Some("serve" | "host"))
            && let Some(tieline::TransportError::Io(e)) = err.downcast_ref()
            && e.kind() == io::ErrorKind::AddrInUse
        {
            eprintln!(
                "Check for a running coordinator. For an orphan from another store or an older version, choose a fresh socket path and update clients."
            );
        }
        return 1;
    }
    0
}
