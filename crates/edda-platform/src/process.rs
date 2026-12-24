use std::path::{Path, PathBuf};

/// Resolves a human-readable process name for a PID with a short-TTL cache (5s) and O(1) Linux
/// `/proc/{pid}/comm` fast path so repeated IPC `resolve_peer_name` lookups avoid `sysinfo` churn.
pub fn process_name(pid: u32) -> Option<String> {
    type PeerCache = std::collections::HashMap<u32, (std::time::Instant, Option<String>)>;
    static CACHE: std::sync::Mutex<Option<PeerCache>> = std::sync::Mutex::new(None);
    let now = std::time::Instant::now();
    if let Ok(guard) = CACHE.lock()
        && let Some(map) = guard.as_ref()
        && let Some((at, cached)) = map.get(&pid)
        && now.duration_since(*at).as_secs() < 5
    {
        return cached.clone();
    }

    #[cfg(target_os = "linux")]
    let resolved = std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    #[cfg(not(target_os = "linux"))]
    let resolved = {
        let mut sys = sysinfo::System::new();
        let target = sysinfo::Pid::from_u32(pid);
        sys.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::Some(&[target]),
            true,
            sysinfo::ProcessRefreshKind::nothing(),
        );
        sys.process(target)
            .map(|p| p.name().to_string_lossy().trim().to_owned())
            .filter(|name| !name.is_empty())
    };

    if let Ok(mut guard) = CACHE.lock() {
        let map = guard.get_or_insert_with(std::collections::HashMap::new);
        if map.len() >= 128 {
            map.retain(|_, (at, _)| now.duration_since(*at).as_secs() < 5);
            if map.len() >= 128 {
                map.clear();
            }
        }
        map.insert(pid, (now, resolved.clone()));
    }
    resolved
}

/// Returns the live current working directory of process `pid` (Linux fast path, macOS/Windows via `sysinfo`).
pub fn process_cwd(pid: u32) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link(format!("/proc/{pid}/cwd")).ok()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut sys = sysinfo::System::new();
        let target = sysinfo::Pid::from_u32(pid);
        sys.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::Some(&[target]),
            true,
            sysinfo::ProcessRefreshKind::nothing().with_cwd(sysinfo::UpdateKind::Always),
        );
        sys.process(target)?.cwd().map(Path::to_path_buf)
    }
}

#[cfg(not(target_os = "linux"))]
fn parent_pids() -> std::collections::HashSet<u32> {
    let mut sys = sysinfo::System::new();
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        sysinfo::ProcessRefreshKind::nothing(),
    );
    sys.processes()
        .values()
        .filter_map(|p| p.parent().map(sysinfo::Pid::as_u32))
        .collect()
}

/// Close decisions must see jobs started since the last cached activity check.
/// Share one fresh process list across all panes involved in this close.
pub fn close_child_check() -> impl FnMut(u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        has_child_process
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut parents = None;
        move |pid| parents.get_or_insert_with(parent_pids).contains(&pid)
    }
}

#[cfg(target_os = "linux")]
fn has_child_process_in(proc_root: &Path, pid: u32) -> bool {
    let pid_dir = proc_root.join(pid.to_string());
    let task_dir = pid_dir.join("task");
    let pid_str = pid.to_string();
    let mut saw_children_file = false;
    if let Ok(children) = std::fs::read_to_string(task_dir.join(&pid_str).join("children")) {
        saw_children_file = true;
        if !children.trim().is_empty() {
            return true;
        }
    }
    if let Ok(tasks) = std::fs::read_dir(&task_dir) {
        for entry in tasks.flatten() {
            if entry.file_name().to_string_lossy() == pid_str {
                continue;
            }
            if let Ok(children) = std::fs::read_to_string(entry.path().join("children")) {
                saw_children_file = true;
                if !children.trim().is_empty() {
                    return true;
                }
            }
        }
    }
    if saw_children_file {
        return false;
    }
    if pid_dir.exists()
        && let Ok(entries) = std::fs::read_dir(proc_root)
    {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if !name.to_string_lossy().bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            if let Ok(stat) = std::fs::read_to_string(entry.path().join("stat"))
                && let Some(ppid) = stat
                    .rsplit_once(')')
                    .and_then(|(_, rest)| rest.split_whitespace().nth(1))
                    .and_then(|s| s.parse::<u32>().ok())
                && ppid == pid
            {
                return true;
            }
        }
    }
    false
}

/// Returns `true` if process `pid` currently has at least one direct child process.
pub fn has_child_process(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        has_child_process_in(Path::new("/proc"), pid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        static CACHE: std::sync::Mutex<
            Option<(std::time::Instant, std::collections::HashSet<u32>)>,
        > = std::sync::Mutex::new(None);
        let now = std::time::Instant::now();
        if let Ok(mut guard) = CACHE.lock() {
            let stale = guard
                .as_ref()
                .is_none_or(|(at, _)| now.duration_since(*at).as_millis() >= 500);
            if stale {
                *guard = Some((now, parent_pids()));
            }
            return guard
                .as_ref()
                .is_some_and(|(_, parents)| parents.contains(&pid));
        }
        false
    }
}

/// One-shot cross-platform snapshot of the OS process tree (built via `sysinfo`) for walking
/// descendant processes, active child names, and subtree memory of multiple panes in one pass.
#[derive(Clone)]
pub struct ProcessTreeSnapshot {
    children: std::collections::HashMap<u32, Vec<u32>>,
    parents: std::collections::HashMap<u32, u32>,
    names: std::collections::HashMap<u32, String>,
    commands: std::collections::HashMap<u32, String>,
    memory_bytes: std::collections::HashMap<u32, u64>,
}

struct CachedProcessTree {
    sys: sysinfo::System,
    snapshot: Option<(std::time::Instant, ProcessTreeSnapshot)>,
}

impl ProcessTreeSnapshot {
    pub fn empty() -> Self {
        Self {
            children: std::collections::HashMap::new(),
            parents: std::collections::HashMap::new(),
            names: std::collections::HashMap::new(),
            commands: std::collections::HashMap::new(),
            memory_bytes: std::collections::HashMap::new(),
        }
    }

    pub fn capture() -> Self {
        Self::capture_with_ttl(std::time::Duration::from_millis(500))
    }

    /// Captures a snapshot guaranteed to observe `pid` if alive, bypassing the 500ms cache when
    /// `pid` is missing from the cached snapshot.
    pub fn capture_containing(pid: u32) -> Self {
        let snap = Self::capture();
        if pid > 0 && !snap.names.contains_key(&pid) && !snap.parents.contains_key(&pid) {
            return Self::capture_with_ttl(std::time::Duration::ZERO);
        }
        snap
    }

    fn capture_with_ttl(ttl: std::time::Duration) -> Self {
        // Reuse a persistent `sysinfo::System` across captures, caching results for a short TTL
        // to avoid global mutex contention across simultaneous readers.
        static SYS: std::sync::Mutex<Option<CachedProcessTree>> = std::sync::Mutex::new(None);
        Self::capture_in(&SYS, ttl)
    }

    fn capture_in(
        cache_mutex: &std::sync::Mutex<Option<CachedProcessTree>>,
        ttl: std::time::Duration,
    ) -> Self {
        let now = std::time::Instant::now();
        let mut guard = cache_mutex
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let cache = guard.get_or_insert_with(|| CachedProcessTree {
            sys: sysinfo::System::new(),
            snapshot: None,
        });
        if !ttl.is_zero()
            && let Some((at, ref snap)) = cache.snapshot
            && now.saturating_duration_since(at) < ttl
        {
            return snap.clone();
        }
        let snap = Self::build_from_sys(&mut cache.sys);
        cache.snapshot = Some((now, snap.clone()));
        snap
    }

    fn build_from_sys(sys: &mut sysinfo::System) -> Self {
        sys.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::All,
            true,
            sysinfo::ProcessRefreshKind::nothing()
                .without_tasks()
                .with_cmd(sysinfo::UpdateKind::Always)
                .with_memory(),
        );
        let proc_count = sys.processes().len();
        let mut children: std::collections::HashMap<u32, Vec<u32>> =
            std::collections::HashMap::with_capacity(proc_count / 4);
        let mut parents: std::collections::HashMap<u32, u32> =
            std::collections::HashMap::with_capacity(proc_count);
        let mut names: std::collections::HashMap<u32, String> =
            std::collections::HashMap::with_capacity(proc_count);
        let mut commands: std::collections::HashMap<u32, String> =
            std::collections::HashMap::with_capacity(proc_count);
        let mut memory_bytes: std::collections::HashMap<u32, u64> =
            std::collections::HashMap::with_capacity(proc_count);
        for (&pid, proc_) in sys.processes() {
            let pid_u32 = pid.as_u32();
            if let Some(parent) = proc_.parent() {
                let parent_u32 = parent.as_u32();
                parents.insert(pid_u32, parent_u32);
                children.entry(parent_u32).or_default().push(pid_u32);
            }
            let name = proc_.name().to_string_lossy().into_owned();
            let mut label = name.clone();
            for arg in proc_.cmd() {
                if label.len() >= 256 {
                    break;
                }
                label.push(' ');
                label.push_str(&arg.to_string_lossy());
            }
            names.insert(pid_u32, name);
            commands.insert(pid_u32, label);
            memory_bytes.insert(pid_u32, proc_.memory());
        }
        Self {
            children,
            parents,
            names,
            commands,
            memory_bytes,
        }
    }

    /// Returns the direct parent PID recorded for `pid`, if any.
    pub fn parent_pid(&self, pid: u32) -> Option<u32> {
        self.parents.get(&pid).copied()
    }

    /// Returns `[start_pid, p1, p2, ...]` walking up the parent chain up to `max_depth` entries,
    /// stopping on missing parents, PID `<= 1`, or cycles.
    pub fn ancestor_pids(&self, start_pid: u32, max_depth: usize) -> Vec<u32> {
        let mut out = Vec::new();
        if start_pid <= 1 || max_depth == 0 {
            if start_pid == 1 && max_depth > 0 {
                out.push(1);
            }
            return out;
        }
        let mut seen = std::collections::HashSet::new();
        let mut cur = start_pid;
        while out.len() < max_depth && seen.insert(cur) {
            out.push(cur);
            match self.parent_pid(cur) {
                Some(parent) if parent > 1 => cur = parent,
                _ => break,
            }
        }
        out
    }

    pub fn from_parent_edges(edges: &[(u32, Option<u32>)]) -> Self {
        let mut children: std::collections::HashMap<u32, Vec<u32>> =
            std::collections::HashMap::new();
        let mut parents = std::collections::HashMap::with_capacity(edges.len());
        let mut names = std::collections::HashMap::with_capacity(edges.len());
        for &(pid, parent) in edges {
            names.entry(pid).or_insert_with(|| format!("pid-{pid}"));
            if let Some(ppid) = parent {
                parents.insert(pid, ppid);
                children.entry(ppid).or_default().push(pid);
                names.entry(ppid).or_insert_with(|| format!("pid-{ppid}"));
            }
        }
        Self {
            children,
            parents,
            names,
            commands: std::collections::HashMap::new(),
            memory_bytes: std::collections::HashMap::new(),
        }
    }

    fn descendant_pids(&self, root_pid: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut queue = std::collections::VecDeque::from([(root_pid, 0u8)]);
        while let Some((pid, depth)) = queue.pop_front() {
            if depth >= 6 || out.len() >= 64 {
                break;
            }
            if let Some(kids) = self.children.get(&pid) {
                for &kid in kids {
                    out.push(kid);
                    queue.push_back((kid, depth + 1));
                    if out.len() >= 64 {
                        break;
                    }
                }
            }
        }
        out
    }

    /// Returns `"<name> <cmdline>"` for all descendant processes of `root_pid` (BFS, depth <= 6).
    pub fn descendant_commands(&self, root_pid: u32) -> Vec<&str> {
        self.descendant_pids(root_pid)
            .into_iter()
            .filter_map(|p| self.commands.get(&p).map(String::as_str))
            .collect()
    }

    #[cfg(unix)]
    pub fn process_name(&self, pid: u32) -> Option<&str> {
        self.names
            .get(&pid)
            .map(String::as_str)
            .filter(|name| !name.is_empty())
    }

    /// Returns deduplicated executable names of direct child processes of `root_pid`.
    pub fn direct_child_names(&self, root_pid: u32) -> Vec<&str> {
        let mut out = Vec::new();
        for &kid in self.children.get(&root_pid).into_iter().flatten() {
            if let Some(name) = self.names.get(&kid)
                && !name.is_empty()
                && !out.contains(&name.as_str())
            {
                out.push(name.as_str());
            }
        }
        out
    }

    /// Sums RSS memory (bytes) of `root_pid` and all its descendants (bounded BFS).
    pub fn subtree_memory_bytes(&self, root_pid: u32) -> u64 {
        let root_mem = self.memory_bytes.get(&root_pid).copied().unwrap_or(0);
        self.descendant_pids(root_pid)
            .into_iter()
            .fold(root_mem, |acc, p| {
                acc.saturating_add(self.memory_bytes.get(&p).copied().unwrap_or(0))
            })
    }
}

#[cfg(test)]
mod tests;
