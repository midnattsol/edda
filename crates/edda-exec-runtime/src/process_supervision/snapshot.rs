use super::*;

pub(super) fn snapshot_tree_via_sysinfo(root_pid: u32) -> Option<ProcessTreeNode> {
    let mut sys = sysinfo::System::new();
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        sysinfo::ProcessRefreshKind::nothing().without_tasks(),
    );
    let mut children_map: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    let mut info_map: BTreeMap<u32, (Option<u32>, u64, String)> = BTreeMap::new();
    for (&pid, proc_) in sys.processes() {
        let pid_u32 = pid.as_u32();
        let parent = proc_.parent().map(sysinfo::Pid::as_u32);
        if let Some(p) = parent {
            children_map.entry(p).or_default().push(pid_u32);
        }
        info_map.insert(
            pid_u32,
            (
                parent,
                proc_.start_time(),
                proc_.name().to_string_lossy().into_owned(),
            ),
        );
    }

    fn build_node(
        pid: u32,
        depth: usize,
        visited: &mut BTreeSet<u32>,
        node_count: &mut usize,
        children_map: &BTreeMap<u32, Vec<u32>>,
        info_map: &BTreeMap<u32, (Option<u32>, u64, String)>,
    ) -> Option<ProcessTreeNode> {
        if depth > MAX_TREE_DEPTH || *node_count >= MAX_TREE_NODES || !visited.insert(pid) {
            return None;
        }
        let (parent_pid, start_time, program) = info_map.get(&pid)?.clone();
        if start_time == 0 {
            return None;
        }
        *node_count += 1;
        let mut children = Vec::new();
        if depth < MAX_TREE_DEPTH
            && let Some(kids) = children_map.get(&pid)
        {
            for &kid in kids {
                if let Some(node) =
                    build_node(kid, depth + 1, visited, node_count, children_map, info_map)
                {
                    children.push(node);
                }
            }
        }
        Some(ProcessTreeNode {
            fingerprint: ProcessFingerprint::new(pid, start_time),
            parent_pid,
            pgid: None,
            program,
            children,
        })
    }

    let mut visited = BTreeSet::new();
    let mut node_count = 0usize;
    build_node(
        root_pid,
        0,
        &mut visited,
        &mut node_count,
        &children_map,
        &info_map,
    )
}
