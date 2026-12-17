use super::*;
use std::path::Path;

#[derive(Debug, Clone)]
struct ProcStatFields {
    state: char,
    ppid: u32,
    pgid: u32,
    start_time: u64,
    comm: String,
}

fn parse_proc_stat(pid: u32) -> Option<ProcStatFields> {
    let raw = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let lparen = raw.find('(')?;
    let rparen = raw.rfind(')')?;
    if rparen <= lparen {
        return None;
    }
    let comm = raw[lparen + 1..rparen].to_owned();
    let rest = raw.get(rparen + 1..)?.trim_start();
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    let pgid = fields.next()?.parse::<u32>().ok()?;
    // Field 22 (starttime) is index 19 after `)` (we consumed 0=state, 1=ppid, 2=pgid).
    let start_time = fields.nth(16)?.parse::<u64>().ok()?;
    Some(ProcStatFields {
        state,
        ppid,
        pgid,
        start_time,
        comm,
    })
}

pub(in crate::process_supervision) fn read_fingerprint(pid: u32) -> Option<ProcessFingerprint> {
    let st = parse_proc_stat(pid)?;
    if st.start_time == 0 {
        return None;
    }
    Some(ProcessFingerprint::new(pid, st.start_time))
}

pub(in crate::process_supervision) fn is_process_alive(fp: ProcessFingerprint) -> bool {
    let Some(st) = parse_proc_stat(fp.pid) else {
        return false;
    };
    if matches!(st.state, 'Z' | 'X' | 'x') {
        return false;
    }
    fp.verify_against(Some(ProcessFingerprint::new(fp.pid, st.start_time)))
        .is_verified()
}

pub(in crate::process_supervision) fn read_pgid(pid: u32) -> Option<u32> {
    parse_proc_stat(pid).map(|st| st.pgid)
}

fn read_direct_children(proc_root: &Path, pid: u32) -> Vec<u32> {
    let mut children = BTreeSet::new();
    let task_dir = proc_root.join(pid.to_string()).join("task");
    let mut saw_children_file = false;
    if let Ok(tasks) = std::fs::read_dir(&task_dir) {
        for entry in tasks.flatten() {
            if let Ok(raw) = std::fs::read_to_string(entry.path().join("children")) {
                saw_children_file = true;
                for tok in raw.split_whitespace() {
                    if let Ok(child_pid) = tok.parse::<u32>() {
                        children.insert(child_pid);
                    }
                }
            }
        }
    }
    if !saw_children_file && let Ok(entries) = std::fs::read_dir(proc_root) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Ok(candidate) = name.to_string_lossy().parse::<u32>() else {
                continue;
            };
            if let Some(st) = parse_proc_stat(candidate)
                && st.ppid == pid
            {
                children.insert(candidate);
            }
        }
    }
    children.into_iter().collect()
}

pub(in crate::process_supervision) fn snapshot_tree(root_pid: u32) -> Option<ProcessTreeNode> {
    let mut visited = BTreeSet::new();
    let mut node_count = 0usize;
    build_tree_node(
        Path::new("/proc"),
        root_pid,
        0,
        &mut visited,
        &mut node_count,
    )
}

fn build_tree_node(
    proc_root: &Path,
    pid: u32,
    depth: usize,
    visited: &mut BTreeSet<u32>,
    node_count: &mut usize,
) -> Option<ProcessTreeNode> {
    if depth > MAX_TREE_DEPTH || *node_count >= MAX_TREE_NODES || !visited.insert(pid) {
        return None;
    }
    let st = parse_proc_stat(pid)?;
    if st.start_time == 0 {
        return None;
    }
    *node_count += 1;
    let child_pids = if depth < MAX_TREE_DEPTH {
        read_direct_children(proc_root, pid)
    } else {
        Vec::new()
    };
    let mut children = Vec::new();
    for cpid in child_pids {
        if let Some(child_node) = build_tree_node(proc_root, cpid, depth + 1, visited, node_count) {
            children.push(child_node);
        }
    }
    Some(ProcessTreeNode {
        fingerprint: ProcessFingerprint::new(pid, st.start_time),
        parent_pid: (st.ppid > 0).then_some(st.ppid),
        pgid: (st.pgid > 0).then_some(st.pgid),
        program: st.comm,
        children,
    })
}
