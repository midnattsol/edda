use super::*;

#[derive(Clone, Copy)]
struct CachedGrantOwner {
    starttime: u64,
    owner: u32,
    cached_at: Instant,
}

#[derive(Default)]
struct GrantOwnerCache {
    entries: HashMap<u32, CachedGrantOwner>,
}

impl GrantOwnerCache {
    fn get_if_fresh(&self, pid: u32, starttime: u64, now: Instant) -> Option<u32> {
        let entry = self.entries.get(&pid)?;
        if entry.starttime == starttime
            && now.saturating_duration_since(entry.cached_at) < GRANT_OWNER_CACHE_TTL
        {
            Some(entry.owner)
        } else {
            None
        }
    }

    fn insert(&mut self, pid: u32, starttime: u64, owner: u32, now: Instant) {
        if self.entries.len() >= GRANT_OWNER_CACHE_CAP && !self.entries.contains_key(&pid) {
            self.entries
                .retain(|_, v| now.saturating_duration_since(v.cached_at) < GRANT_OWNER_CACHE_TTL);
            if self.entries.len() >= GRANT_OWNER_CACHE_CAP {
                self.entries.clear();
            }
        }
        self.entries.insert(
            pid,
            CachedGrantOwner {
                starttime,
                owner,
                cached_at: now,
            },
        );
    }
}

#[cfg(target_os = "linux")]
fn parse_proc_stat(raw: &str) -> Option<(u32, u64)> {
    let rparen = raw.rfind(')')?;
    let rest = raw.get(rparen + 1..)?.trim_start();
    let mut fields = rest.split_ascii_whitespace();
    let _state = fields.next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    // Fields after `)`: 0=state, 1=ppid, ..., 19=starttime.
    let starttime = fields.nth(17)?.parse::<u64>().ok()?;
    Some((ppid, starttime))
}

#[cfg(target_os = "linux")]
fn parse_proc_cmdline_arg1_is_ctl(bytes: &[u8]) -> bool {
    bytes.split(|&b| b == 0).nth(1) == Some(b"ctl")
}

#[cfg(target_os = "linux")]
fn parse_proc_cmdline_arg1_is_mcp(bytes: &[u8]) -> bool {
    bytes.split(|&b| b == 0).nth(1) == Some(b"mcp")
}

fn is_mcp_peer_pid(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        if std::fs::read(format!("/proc/{pid}/cmdline"))
            .is_ok_and(|bytes| parse_proc_cmdline_arg1_is_mcp(&bytes))
            && std::env::current_exe().is_ok_and(|own| {
                std::fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|exe| exe == own)
            })
        {
            return true;
        }
    }
    let _ = pid;
    false
}

pub(super) fn resolve_control_peer(
    raw_pid: Option<u32>,
) -> (
    Option<u32>,
    Option<edda_security_core::identity::ExecutionIdentity>,
    edda_security_core::execution::ExecutionOrigin,
) {
    let Some(pid) = raw_pid else {
        return (
            None,
            None,
            edda_security_core::execution::ExecutionOrigin::ControlSocket,
        );
    };
    let is_mcp = is_mcp_peer_pid(pid);
    let owner_pid = if is_mcp { pid } else { grant_owner(pid) };
    let fp = edda_exec_runtime::process_supervision::ProcessSupervisor::read_fingerprint(owner_pid);
    let name = crate::protocol::resolve_peer_name(owner_pid);
    let origin = if is_mcp {
        edda_security_core::execution::ExecutionOrigin::McpStdio
    } else {
        edda_security_core::execution::ExecutionOrigin::ControlSocket
    };
    let (actor_kind, prefix) = if is_mcp {
        (
            edda_security_core::identity::ExecutionActorKind::McpClient,
            "mcp",
        )
    } else {
        (
            edda_security_core::identity::ExecutionActorKind::ControlClient,
            "ctl",
        )
    };
    let actor_label = name.clone().unwrap_or_else(|| format!("pid-{owner_pid}"));
    let identity = edda_security_core::identity::ExecutionIdentity {
        actor_id: edda_security_core::identity::ActorId::new(format!(
            "{prefix}:{actor_label}:{owner_pid}"
        )),
        actor_kind,
        trust: edda_security_core::identity::IdentityTrust::VerifiedOs,
        os_pid: Some(owner_pid),
        process_start_time: fp.map(|f| f.start_time),
        parent_pid: None,
        executable_path: name,
        channel_id: Some("tieline".to_owned()),
        adapter_id: None,
    };
    (Some(owner_pid), Some(identity), origin)
}

// ctl is short lived. Bind its grants to the invoking process, while MCP and
// other persistent clients keep their own identity. Never trust a PID in JSON.
#[cfg(target_os = "linux")]
pub(super) fn grant_owner(pid: u32) -> u32 {
    static CACHE: OnceLock<Mutex<GrantOwnerCache>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(GrantOwnerCache::default()));
    grant_owner_linux_with_cache(pid, cache, Instant::now())
}

#[cfg(target_os = "linux")]
fn grant_owner_linux_with_cache(pid: u32, cache: &Mutex<GrantOwnerCache>, now: Instant) -> u32 {
    let Ok(stat_raw) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return pid;
    };
    let Some((ppid, starttime)) = parse_proc_stat(&stat_raw) else {
        return pid;
    };
    if let Some(cached) = cache
        .lock()
        .ok()
        .and_then(|g| g.get_if_fresh(pid, starttime, now))
    {
        return cached;
    }

    let owner = if ppid > 1
        && std::fs::read(format!("/proc/{pid}/cmdline"))
            .is_ok_and(|bytes| parse_proc_cmdline_arg1_is_ctl(&bytes))
        && std::env::current_exe().is_ok_and(|own| {
            std::fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|exe| exe == own)
        }) {
        ppid
    } else {
        pid
    };

    if let Ok(mut g) = cache.lock() {
        g.insert(pid, starttime, owner, now);
    }
    owner
}

#[cfg(not(target_os = "linux"))]
pub(super) fn grant_owner(pid: u32) -> u32 {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

    struct SysGrantCache {
        system: System,
        owners: GrantOwnerCache,
    }
    static CACHE: OnceLock<Mutex<SysGrantCache>> = OnceLock::new();

    let cache = CACHE.get_or_init(|| {
        Mutex::new(SysGrantCache {
            system: System::new(),
            owners: GrantOwnerCache::default(),
        })
    });
    let Ok(mut guard) = cache.lock() else {
        return pid;
    };
    let now = Instant::now();
    let peer = Pid::from_u32(pid);
    guard.system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[peer]),
        true,
        ProcessRefreshKind::nothing()
            .with_cmd(UpdateKind::Always)
            .with_exe(UpdateKind::Always),
    );
    let Some(process) = guard.system.process(peer) else {
        return pid;
    };
    let starttime = process.start_time();
    if let Some(cached) = guard.owners.get_if_fresh(pid, starttime, now) {
        return cached;
    }
    let owner = if process.cmd().get(1).is_some_and(|arg| arg == "ctl")
        && let Some(exe) = process.exe()
        && std::env::current_exe().is_ok_and(|own| own == exe)
        && let Some(parent) = process.parent()
        && parent.as_u32() > 1
    {
        parent.as_u32()
    } else {
        pid
    };
    guard.owners.insert(pid, starttime, owner, now);
    owner
}

#[cfg(test)]
#[cfg(target_os = "linux")]
#[test]
fn grant_owner_linux_proc_stat_cmdline_and_cache() {
    let sample =
        "12345 (my (proc) name) S 999 123 123 0 -1 4194304 10 0 0 0 0 0 0 0 20 0 1 0 555666 100 10";
    assert_eq!(parse_proc_stat(sample), Some((999, 555666)));
    assert_eq!(parse_proc_stat("malformed"), None);

    assert!(parse_proc_cmdline_arg1_is_ctl(
        b"/usr/bin/edda\0ctl\0list\0"
    ));
    assert!(!parse_proc_cmdline_arg1_is_ctl(b"/usr/bin/edda\0mcp\0"));
    assert!(!parse_proc_cmdline_arg1_is_ctl(b"/usr/bin/edda\0"));

    let mut cache = GrantOwnerCache::default();
    let t0 = Instant::now();
    cache.insert(42, 1000, 999, t0);
    assert_eq!(
        cache.get_if_fresh(42, 1000, t0 + Duration::from_millis(500)),
        Some(999)
    );
    // PID reuse (different starttime) invalidates cache.
    assert_eq!(
        cache.get_if_fresh(42, 2000, t0 + Duration::from_millis(500)),
        None
    );
    // Expired TTL invalidates cache.
    assert_eq!(
        cache.get_if_fresh(
            42,
            1000,
            t0 + GRANT_OWNER_CACHE_TTL + Duration::from_millis(1)
        ),
        None
    );

    // Nonexistent PID resolves cleanly without panicking or allocating System.
    let mtx = Mutex::new(GrantOwnerCache::default());
    assert_eq!(grant_owner_linux_with_cache(u32::MAX, &mtx, t0), u32::MAX);
}
