use super::*;
use portable_pty::{Child, ChildKiller, ExitStatus};
use std::io;

#[derive(Debug)]
struct MockChild {
    killed: Arc<AtomicBool>,
    waited: Arc<AtomicBool>,
}

impl ChildKiller for MockChild {
    fn kill(&mut self) -> io::Result<()> {
        self.killed.store(true, Ordering::Release);
        Ok(())
    }

    fn clone_killer(&self) -> Box<dyn ChildKiller + Send + Sync> {
        Box::new(Self {
            killed: Arc::clone(&self.killed),
            waited: Arc::clone(&self.waited),
        })
    }
}

impl Child for MockChild {
    #[cfg(windows)]
    fn as_raw_handle(&self) -> Option<std::os::windows::io::RawHandle> {
        None
    }
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.waited.load(Ordering::Acquire) {
            Ok(Some(ExitStatus::with_exit_code(1)))
        } else {
            Ok(None)
        }
    }

    fn wait(&mut self) -> io::Result<ExitStatus> {
        self.waited.store(true, Ordering::Release);
        Ok(ExitStatus::with_exit_code(1))
    }

    fn process_id(&self) -> Option<u32> {
        None
    }
}

#[test]
fn post_spawn_failure_kills_and_reaps_child_via_raii_guard() {
    let killed = Arc::new(AtomicBool::new(false));
    let waited = Arc::new(AtomicBool::new(false));
    let child: Arc<Mutex<Box<dyn Child + Send + Sync>>> =
        Arc::new(Mutex::new(Box::new(MockChild {
            killed: Arc::clone(&killed),
            waited: Arc::clone(&waited),
        })));

    let err = post_spawn_with_guard(Arc::clone(&child), || -> Result<(), String> {
        Err("simulated reader spawn failure".to_owned())
    })
    .unwrap_err();
    assert_eq!(err, "simulated reader spawn failure");
    assert!(killed.load(Ordering::Acquire));
    assert!(waited.load(Ordering::Acquire));

    let killed2 = Arc::new(AtomicBool::new(false));
    let waited2 = Arc::new(AtomicBool::new(false));
    let child2: Arc<Mutex<Box<dyn Child + Send + Sync>>> =
        Arc::new(Mutex::new(Box::new(MockChild {
            killed: Arc::clone(&killed2),
            waited: Arc::clone(&waited2),
        })));
    let ok = post_spawn_with_guard(child2, || Ok(42)).unwrap();
    assert_eq!(ok, 42);
    assert!(!killed2.load(Ordering::Acquire));
    assert!(!waited2.load(Ordering::Acquire));
}

#[test]
fn late_wsl_reevaluation_refuses_strict_and_degrades_restricted_honestly() {
    use edda_exec_runtime::sandbox::{ExecutionSandbox, LaunchTarget, SandboxLevel, SandboxPolicy};
    use edda_security_core::execution::{CoverageDomain, ExecutionCoverage, ExecutionSessionId};

    let sb = ExecutionSandbox::new("edda");
    let caps = sb.probe_capabilities();
    let sid = ExecutionSessionId::new("ses-wsl-late");

    if caps.landlock.is_supported() && caps.seccomp_bpf.is_supported() {
        let strict_policy = SandboxPolicy::strict_offline_workspace(std::env::temp_dir());
        let mut strict_plan = sb
            .prepare_launch_plan(sid.clone(), LaunchTarget::UserShell, strict_policy)
            .expect("host strict offline plan");
        assert!(strict_plan.can_launch());
        let err = apply_late_wsl_reevaluation(&mut strict_plan, true).unwrap_err();
        assert!(err.contains("strict sandbox launch refused"), "err={err}");
    }

    let restricted_policy = SandboxPolicy {
        level: SandboxLevel::Restricted,
        writable_paths: vec![std::env::temp_dir()],
        ..SandboxPolicy::default()
    };
    let mut restricted_plan = sb
        .prepare_launch_plan(sid, LaunchTarget::UserShell, restricted_policy)
        .expect("restricted plan");
    apply_late_wsl_reevaluation(&mut restricted_plan, true).unwrap();
    assert!(restricted_plan.policy.target_is_wsl_guest);
    assert_eq!(
        restricted_plan
            .plan
            .projected_coverage
            .get(CoverageDomain::FileSystem),
        ExecutionCoverage::Unsupported
    );
}
