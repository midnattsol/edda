use super::*;

enum Error {
    Usage(String),
    Install(InstallError),
}

impl From<InstallError> for Error {
    fn from(error: InstallError) -> Self {
        Self::Install(error)
    }
}

fn exit_code(operation: &str, result: Result<(), Error>) -> i32 {
    match result {
        Ok(()) => 0,
        Err(Error::Usage(reason)) => {
            eprintln!("{operation}: {reason}");
            2
        }
        Err(Error::Install(err)) => {
            eprintln!("{operation} failed: {err}");
            1
        }
    }
}

#[derive(Default)]
struct Flags<'a> {
    home: Option<PathBuf>,
    roots: paths::Roots,
    edda_bin: Option<&'a str>,
    path: Option<&'a Path>,
    json: bool,
    mcp: bool,
    skill: bool,
    hooks: bool,
    yes: bool,
}

impl<'a> Flags<'a> {
    fn parse(args: &'a [String], sub: &str, adapters: bool) -> Result<Self, Error> {
        let mut flags = Self::default();
        let mut args = args.iter().map(String::as_str);
        let write = !matches!(sub, "status" | "list");
        while let Some(flag) = args.next() {
            let mut value = || {
                args.next()
                    .filter(|s| !s.trim().is_empty() && !s.starts_with("--"))
                    .ok_or_else(|| Error::Usage(format!("{flag} requires a non-empty path")))
            };
            match flag {
                "--home" => flags.home = Some(value()?.into()),
                "--edda-bin" if !matches!(sub, "uninstall" | "list") => {
                    flags.edda_bin = Some(value()?)
                }
                "--path" if adapters && write => flags.path = Some(Path::new(value()?)),
                "--json" if !write => flags.json = true,
                "--mcp" if write => flags.mcp = true,
                "--skill" if write => flags.skill = true,
                "--hooks" if write => flags.hooks = true,
                "--yes" if write => flags.yes = true,
                _ => {
                    let Some(spec) = agent_catalog::roots().find(|r| r.flag == flag) else {
                        return Err(Error::Usage(format!("unknown flag '{flag}'")));
                    };
                    flags.roots.insert(&spec.flag, value()?.into());
                }
            }
        }
        if write && !flags.yes {
            return Err(Error::Usage(
                "pass --yes to modify the agent configuration".into(),
            ));
        }
        if write && !flags.mcp && !flags.skill && !flags.hooks {
            flags.mcp = !adapters;
            flags.skill = !adapters;
            flags.hooks = adapters;
        }
        if flags.path.is_some()
            && [flags.mcp, flags.skill, flags.hooks]
                .into_iter()
                .filter(|v| *v)
                .count()
                != 1
        {
            return Err(Error::Usage(
                "--path requires exactly one of --mcp, --skill or --hooks".into(),
            ));
        }
        if write && flags.edda_bin.is_some() && !flags.mcp {
            return Err(Error::Usage("--edda-bin requires MCP installation".into()));
        }
        Ok(flags)
    }

    fn profile(&self) -> Result<Profile, InstallError> {
        Profile::resolve(self.home.clone(), self.roots.clone())
    }
}

fn status(args: &[String]) -> Result<(), Error> {
    let flags = Flags::parse(args, "status", false)?;
    let command = flags
        .edda_bin
        .map_or(mcp::Command::Saved, mcp::Command::Explicit);
    let path = flags
        .home
        .is_none()
        .then(|| std::env::var_os("PATH"))
        .flatten();
    let statuses = flags.profile()?.scan(command, path.as_deref());
    if flags.json {
        let items: Vec<serde_json::Value> = statuses
            .iter()
            .map(|s| {
                serde_json::json!({
                    "harness": s.kind.key(),
                    "label": s.kind.label(),
                    "detected": s.detected,
                    "mcp_status": s.mcp_status.as_str(),
                    "mcp_path": s.paths.mcp_path,
                    "skill_status": s.skill_status.as_str(),
                    "skill_path": s.paths.skill_path,
                    "hooks_status": s.hooks_status.map(ConfigStatus::as_str),
                    "hooks_path": s.paths.hooks_path,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "tieline_version": edda_platform::AppBuild::current().tieline_version,
                "edda_version": edda_platform::AppBuild::current().version,
                "harnesses": items,
            }))
            .unwrap_or_default()
        );
    } else {
        for s in &statuses {
            println!(
                "{:<9} detected={:<5} mcp={:<10} skill={:<10} hooks={:<10} mcp_path={}",
                s.kind.key(),
                s.detected,
                s.mcp_status.as_str(),
                s.skill_status.as_str(),
                s.hooks_status.map(ConfigStatus::as_str).unwrap_or("n/a"),
                s.paths.mcp_path.display(),
            );
        }
    }

    Ok(())
}

fn change(args: &[String], sub: &str, adapters: bool) -> Result<(), Error> {
    let Some((target, args)) = args.split_first() else {
        return Err(Error::Usage("specify an agent to configure".into()));
    };
    let flags = Flags::parse(args, sub, adapters)?;
    let profile = flags.profile()?;
    let action = if sub == "uninstall" {
        Action::Uninstall
    } else {
        Action::Install(
            flags
                .edda_bin
                .map_or(mcp::Command::Default, mcp::Command::Explicit),
        )
    };
    let options = SetupOptions {
        mcp: flags.mcp,
        skill: flags.skill,
        hooks: flags.hooks,
    };
    let mut op = Operation::new(&profile, action, options);
    op.path = flags.path;
    op.explicit_root = flags.home.is_some() || !flags.roots.is_empty();
    let verb = if action.installing() {
        "Configured"
    } else {
        "Uninstalled"
    };
    let targets = if !adapters && target == "all" {
        // With --hooks, select only clients that implement that component.
        Harness::all()
            .filter(|kind| options.mcp || options.skill || kind.adapter().is_some())
            .collect()
    } else if let Some(kind) = Harness::parse(target) {
        if flags.hooks && kind.adapter().is_none() {
            return Err(Error::Usage(format!(
                "{} does not support --hooks",
                kind.label()
            )));
        }
        vec![kind]
    } else if adapters && let Some(adapter) = Adapter::find(target) {
        // Some clients provide hooks only.
        if options.skill || options.mcp {
            return Err(Error::Usage(format!("{target} only supports --hooks")));
        }
        let (base, default_path) = profile.hook_path(adapter);
        let path = op.destination(&default_path, base)?;
        let result = adapter.update_hooks(path, action.installing(), &op.consent)?;
        println!(
            "{verb} {} at {} (modified={})",
            adapter.adapter_id,
            path.display(),
            result.modified
        );
        return Ok(());
    } else {
        return Err(Error::Usage(format!("unknown agent '{target}'")));
    };

    for result in op.apply(&targets)? {
        let name = result.kind.key();
        let location = op
            .path
            .map(|p| format!(" at {}", p.display()))
            .unwrap_or_default();
        let preserved = if result.preserved_skill {
            " (personal skill preserved)"
        } else {
            ""
        };
        println!(
            "{verb} {name}{location} (modified={}, mcp={}, skill={}, hooks={}){preserved}",
            result.any_modified(),
            result.mcp,
            result.skill,
            result.hooks
        );
    }
    Ok(())
}

fn print_usage(adapters: bool) {
    let roots = agent_catalog::roots()
        .map(|r| format!(" [{} <dir>]", r.flag))
        .collect::<String>();
    let mut targets = agent_catalog::agents()
        .iter()
        .filter(|a| a.mcp.is_some() || (adapters && a.hooks.is_some()))
        .map(|a| a.key.as_str())
        .collect::<Vec<_>>();
    let (cli, read, install, path, status_flags) = if adapters {
        ("adapters", "list", "install", " [--path <file>]", "")
    } else {
        targets.push("all");
        ("agents", "status", "setup", "", " [--edda-bin <path>]")
    };
    let targets = targets.join("|");
    let profile = format!("[--home <dir>]{roots}");
    let options = format!("<{targets}>{path} [--mcp] [--skill] [--hooks] {profile}");
    println!("Usage:");
    println!("  edda {cli} {read} {profile}{status_flags} [--json]");
    println!("  edda {cli} {install} {options} [--edda-bin <path>] --yes");
    println!("  edda {cli} uninstall {options} --yes");
}

pub fn run_agents_cli(args: &[String]) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    let rest = args.get(1..).unwrap_or(&[]);
    if matches!(sub, "help" | "-h" | "--help") {
        print_usage(false);
        return 0;
    }

    match sub {
        "status" => exit_code("edda agents status", status(rest)),
        "setup" | "uninstall" => exit_code(&format!("edda agents {sub}"), change(rest, sub, false)),
        _ => {
            eprintln!("edda agents: unknown subcommand '{sub}' (try 'edda agents --help')");
            2
        }
    }
}

fn list_adapters(args: &[String]) -> Result<(), Error> {
    let flags = Flags::parse(args, "list", true)?;
    let profile = flags.profile()?;
    let mut entries = Vec::new();
    for adapter in Adapter::all() {
        let (base, path) = profile.hook_path(adapter);
        let allowed = validate_path_within_base(base, &path).is_ok();
        let exists = allowed && path.is_file();
        let status = if exists {
            adapter.hook_status(&path)
        } else {
            HookStatus::Missing
        };
        if flags.json {
            entries.push(serde_json::json!({
                "agent": adapter.key,
                "executable": adapter.executable(),
                "adapter_id": adapter.adapter_id,
                "hook_event": adapter.hook_event,
                "config_path": path,
                "config_exists": exists,
                "hook_status": status.as_str(),
            }));
        } else {
            println!(
                "{:<8} id={:<22} event={:<12} exists={} hook={} path={}",
                adapter.key,
                adapter.adapter_id,
                adapter.hook_event,
                exists,
                status.as_str(),
                path.display()
            );
        }
    }
    if flags.json {
        println!("{:#}", serde_json::json!({"adapters": entries}));
    }
    Ok(())
}

pub fn run_cli(args: &[String]) -> i32 {
    let sub = args.first().map(String::as_str).unwrap_or("list");
    let rest = args.get(1..).unwrap_or(&[]);
    if matches!(sub, "help" | "-h" | "--help") {
        print_usage(true);
        return 0;
    }

    if let Some(adapter) = Adapter::all().find(|a| a.proxy == Some(sub)) {
        return run_managed_proxy(adapter, rest);
    }
    match sub {
        "list" => exit_code("edda adapters list", list_adapters(rest)),
        "install" | "uninstall" => {
            exit_code(&format!("edda adapters {sub}"), change(rest, sub, true))
        }
        _ => {
            eprintln!("edda adapters: unknown subcommand '{sub}' (try 'edda adapters --help')");
            2
        }
    }
}

// A pre-existing global hook may still delegate through Edda. Only invoke a
// bundled sibling and only in managed sessions. Never search the project PATH.
fn run_managed_proxy(adapter: Adapter, args: &[String]) -> i32 {
    let scoped = edda_exec_runtime::sandbox::ADAPTER_BRIDGE_ENV_SCRUB_KEYS
        .into_iter()
        .chain(["EDDA_ADAPTER_ENDPOINT", "EDDA_ADAPTER_SOCKET"])
        .any(|key| std::env::var_os(key).is_some());
    if !scoped && !std::env::var("EDDA_PROTECTED_SCOPE").is_ok_and(|v| v == "1" || v == "true") {
        return 0;
    }
    let Ok(exe) = std::env::current_exe() else {
        return 2;
    };
    let path = exe.with_file_name(format!(
        "{}{}",
        adapter.binary,
        std::env::consts::EXE_SUFFIX
    ));
    match std::process::Command::new(path)
        .arg("managed-hook")
        .args(args)
        .status()
    {
        Ok(status) => status.code().unwrap_or(2),
        Err(err) => {
            eprintln!(
                "Edda: install {} and repair the hook in Settings → Plugins ({err})",
                adapter.binary
            );
            2
        }
    }
}
