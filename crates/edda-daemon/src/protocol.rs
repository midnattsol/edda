//! Binary-framed IPC protocol between Edda UI clients and `edda daemon`.
//!
//! Wire format: `[payload_len: u32 LE][tag: u8][payload: payload_len bytes]`
//! - `TAG_JSON (1)`: JSON-encoded control request/response (`ClientReq` / `DaemonResp`).
//! - `TAG_DATA (2)`: Raw PTY bytes (zero JSON/base64 overhead for 60 FPS VT & Kitty Graphics).
//! - `TAG_RESIZE (3)`: 8-byte binary resize `[cols, rows, width_px, height_px]` (`u16 LE` each).

use std::io::{self, Read, Write};
use std::path::PathBuf;

use edda_exec_runtime::process_supervision::ProcessRegistration;
use edda_exec_runtime::sandbox::{LaunchTarget, SandboxAppliedReport, SandboxPolicy};
use edda_security_core::execution::{ExecutionSessionId, SessionCoverageSnapshot};
use edda_security_core::protection::{ProtectionOrigin, ProtectionOverride};
use serde::{Deserialize, Serialize};

// Only bump for incompatible wire changes. Additive features are negotiated by name.
pub const KILL_PANES: &str = "kill_panes";
pub const KILL_DETACHED: &str = "kill_detached";
pub const RETIRE_WHEN_IDLE: &str = "retire_when_idle";
pub const CAP_PROTECTION_METADATA: &str = "protection_metadata";
pub const CAP_COVERAGE_TRACKING: &str = "coverage_tracking";
pub const CAP_CONFIRM_DEDUP: &str = "confirm_dedup";
pub const CAP_SANDBOX_ENFORCEMENT: &str = "sandbox_enforcement";
pub const CAP_PROCESS_SUPERVISION: &str = "process_supervision";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonInfo {
    pub app_version: String,
    pub build_id: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

impl DaemonInfo {
    pub fn current() -> Self {
        Self {
            app_version: edda_platform::AppBuild::current().version.into(),
            build_id: edda_platform::AppBuild::current().build_id.into(),
            capabilities: vec![
                KILL_DETACHED.into(),
                KILL_PANES.into(),
                RETIRE_WHEN_IDLE.into(),
                CAP_PROTECTION_METADATA.into(),
                CAP_COVERAGE_TRACKING.into(),
                CAP_CONFIRM_DEDUP.into(),
                CAP_SANDBOX_ENFORCEMENT.into(),
                CAP_PROCESS_SUPERVISION.into(),
            ],
        }
    }

    pub fn supports(&self, feature: &str) -> bool {
        self.capabilities.iter().any(|name| name == feature)
    }

    pub fn older_than(&self, other: &Self) -> bool {
        if self.app_version != other.app_version {
            return edda_platform::is_newer_version(&self.app_version, &other.app_version);
        }
        matches!((self.build_id.parse::<u64>(), other.build_id.parse::<u64>()),
            (Ok(ours), Ok(theirs)) if ours < theirs)
    }
}

pub const PROTOCOL_VERSION: u32 = 1;
pub const MAX_FRAME_LEN: usize = 4 * 1024 * 1024;

pub const TAG_JSON: u8 = 1;
pub const TAG_DATA: u8 = 2;
pub const TAG_RESIZE: u8 = 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ClientReq {
    Ping,
    RetireWhenIdle {
        replacement: DaemonInfo,
    },
    List,
    Spawn {
        cwd: PathBuf,
        cols: u16,
        rows: u16,
        width_px: u16,
        height_px: u16,
        #[serde(default)]
        direct_command: bool,
        program: String,
        args: Vec<String>,
        env: Vec<(String, String)>,
        #[serde(default)]
        protection_override: ProtectionOverride,
        #[serde(default)]
        protection_origin: ProtectionOrigin,
        #[serde(default)]
        effective_protected: bool,
        #[serde(default)]
        coverage: Option<SessionCoverageSnapshot>,
        #[serde(default)]
        session_id: Option<ExecutionSessionId>,
        #[serde(default)]
        sandbox_policy: Option<Box<SandboxPolicy>>,
        #[serde(default)]
        launch_target: Option<LaunchTarget>,
    },
    SetProtection {
        id: u64,
        #[serde(default)]
        protection_override: ProtectionOverride,
        #[serde(default)]
        protection_origin: ProtectionOrigin,
        #[serde(default)]
        effective_protected: bool,
    },
    SetCoverage {
        id: u64,
        coverage: SessionCoverageSnapshot,
    },
    ClaimConfirmPrompt {
        prompt_key: String,
        window_id: u64,
        pane_id: u64,
    },
    ReleaseConfirmPrompt {
        prompt_key: String,
    },
    DeviceReply {
        text: String,
    },
    Attach {
        #[serde(default)]
        shared: bool,
        id: u64,
        cols: u16,
        rows: u16,
        width_px: u16,
        height_px: u16,
    },
    Detach {
        id: u64,
    },
    KillDetached {
        id: u64,
        shell_pid: Option<u32>,
    },
    Kill {
        id: u64,
    },
    /// One window close, listing only non-kept panes and their original shell PIDs.
    KillPanes {
        targets: Vec<(u64, Option<u32>)>,
    },
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonPaneInfo {
    pub id: u64,
    pub shell_pid: Option<u32>,
    pub alive: bool,
    #[serde(default)]
    pub attached_clients: Option<usize>,
    #[serde(default)]
    pub detached_secs: Option<u64>,
    #[serde(default)]
    pub protection_override: ProtectionOverride,
    #[serde(default)]
    pub protection_origin: ProtectionOrigin,
    #[serde(default)]
    pub effective_protected: bool,
    #[serde(default)]
    pub coverage: Option<SessionCoverageSnapshot>,
    #[serde(default)]
    pub session_id: Option<ExecutionSessionId>,
    #[serde(default)]
    pub sandbox_applied: Option<SandboxAppliedReport>,
    #[serde(default)]
    pub process_registration: Option<ProcessRegistration>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DaemonResp {
    Pong {
        version: u32,
        pid: u32,
        #[serde(default)]
        info: Option<DaemonInfo>,
        #[serde(default)]
        retiring: bool,
    },
    RetirementPending,
    PaneList {
        panes: Vec<DaemonPaneInfo>,
    },
    Attached {
        #[serde(default)]
        profile: Option<String>,
        id: u64,
        shell_pid: Option<u32>,
        alive: bool,
        #[serde(default)]
        direct_command: bool,
        #[serde(default)]
        device_replies: bool,
        replay_len: usize,
        /// Absolute PTY byte offset at the snapshot/live boundary (absent on older daemons).
        #[serde(default)]
        replay_end: Option<u64>,
        #[serde(default)]
        protection_override: ProtectionOverride,
        #[serde(default)]
        protection_origin: ProtectionOrigin,
        #[serde(default)]
        effective_protected: bool,
        #[serde(default)]
        coverage: Option<SessionCoverageSnapshot>,
        #[serde(default)]
        session_id: Option<ExecutionSessionId>,
        #[serde(default)]
        sandbox_applied: Option<Box<SandboxAppliedReport>>,
        #[serde(default)]
        process_registration: Option<Box<ProcessRegistration>>,
    },
    ConfirmClaim {
        accepted: bool,
        owner_window_id: u64,
    },
    Exited {
        id: u64,
    },
    Ok,
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Json(Vec<u8>),
    Data(Vec<u8>),
    Resize {
        cols: u16,
        rows: u16,
        width_px: u16,
        height_px: u16,
    },
}

pub(crate) fn frame_header(tag: u8, size: usize) -> io::Result<[u8; 5]> {
    let len = u32::try_from(size)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    let mut hdr = [0u8; 5];
    hdr[..4].copy_from_slice(&len.to_le_bytes());
    hdr[4] = tag;
    Ok(hdr)
}

pub fn write_frame<W: Write>(w: &mut W, tag: u8, payload: &[u8]) -> io::Result<()> {
    let hdr = frame_header(tag, payload.len())?;
    if payload.is_empty() {
        return w.write_all(&hdr);
    }
    let mut slices = [io::IoSlice::new(&hdr), io::IoSlice::new(payload)];
    let mut active = &mut slices[..];
    while !active.is_empty() {
        match w.write_vectored(active) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write frame",
                ));
            }
            Ok(n) => {
                io::IoSlice::advance_slices(&mut active, n);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn write_json<W: Write, T: Serialize>(w: &mut W, value: &T) -> io::Result<()> {
    let bytes =
        serde_json::to_vec(value).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_frame(w, TAG_JSON, &bytes)
}

pub fn write_data<W: Write>(w: &mut W, data: &[u8]) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    write_frame(w, TAG_DATA, data)
}

pub fn write_resize<W: Write>(
    w: &mut W,
    cols: u16,
    rows: u16,
    width_px: u16,
    height_px: u16,
) -> io::Result<()> {
    let mut buf = [0u8; 8];
    buf[0..2].copy_from_slice(&cols.to_le_bytes());
    buf[2..4].copy_from_slice(&rows.to_le_bytes());
    buf[4..6].copy_from_slice(&width_px.to_le_bytes());
    buf[6..8].copy_from_slice(&height_px.to_le_bytes());
    write_frame(w, TAG_RESIZE, &buf)
}

pub enum FrameTag {
    Json,
    Data,
    Resize,
}

/// Reads the next framed message into a caller-owned reusable buffer (avoiding per-frame heap allocs).
pub fn read_frame_into<R: Read>(r: &mut R, buf: &mut Vec<u8>) -> io::Result<FrameTag> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr)?;
    let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    let tag = hdr[4];
    if len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame length {len} exceeds limit"),
        ));
    }
    buf.resize(len, 0);
    if len > 0 {
        r.read_exact(buf)?;
    }
    match tag {
        TAG_JSON => Ok(FrameTag::Json),
        TAG_DATA => Ok(FrameTag::Data),
        TAG_RESIZE if buf.len() == 8 => Ok(FrameTag::Resize),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown frame tag {tag}"),
        )),
    }
}

pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Frame> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr)?;
    let len = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    let tag = hdr[4];
    if len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame length {len} exceeds limit"),
        ));
    }
    let mut buf = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut buf)?;
    }
    match tag {
        TAG_JSON => Ok(Frame::Json(buf)),
        TAG_DATA => Ok(Frame::Data(buf)),
        TAG_RESIZE if buf.len() == 8 => Ok(Frame::Resize {
            cols: u16::from_le_bytes([buf[0], buf[1]]),
            rows: u16::from_le_bytes([buf[2], buf[3]]),
            width_px: u16::from_le_bytes([buf[4], buf[5]]),
            height_px: u16::from_le_bytes([buf[6], buf[7]]),
        }),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown frame tag {tag}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip_json_data_and_resize() {
        let mut wire = Vec::new();
        write_json(&mut wire, &ClientReq::Ping).unwrap();
        write_data(&mut wire, b"\x1b[32mhello\x1b[0m").unwrap();
        write_resize(&mut wire, 120, 40, 960, 640).unwrap();

        let mut cursor = io::Cursor::new(wire);
        let Frame::Json(j) = read_frame(&mut cursor).unwrap() else {
            panic!("expected json");
        };
        let req: ClientReq = serde_json::from_slice(&j).unwrap();
        assert!(matches!(req, ClientReq::Ping));

        assert_eq!(
            read_frame(&mut cursor).unwrap(),
            Frame::Data(b"\x1b[32mhello\x1b[0m".to_vec())
        );
        assert_eq!(
            read_frame(&mut cursor).unwrap(),
            Frame::Resize {
                cols: 120,
                rows: 40,
                width_px: 960,
                height_px: 640,
            }
        );
    }

    #[test]
    fn build_id_is_numeric_u64_and_orders_builds() {
        let mut current = DaemonInfo::current();
        // These values sort in the opposite order as strings.
        current.build_id = "9".to_owned();
        let mut newer = current.clone();
        newer.build_id = "10".to_owned();
        assert!(current.older_than(&newer));
        assert!(!newer.older_than(&current));
    }
}
