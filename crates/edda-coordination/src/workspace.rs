//! A local coordinator belongs to the project, never to a PTY. Its keys travel over
//! a private pipe. Closing the pipe also stops the child if the GUI crashes.
use super::*;
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

pub enum Workspace {
    Local {
        name: String,
        runtime: PathBuf,
        store: Option<PathBuf>,
    },
    Profile(PathBuf),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    socket: PathBuf,
    credentials: Vec<Credential>,
    #[serde(default)]
    recipients: Vec<String>,
}

pub(super) struct Project {
    pub socket: PathBuf,
    pub credentials: Vec<Credential>,
    pub recipients: Vec<String>,
    child: Option<Child>,
}

impl Project {
    pub fn is_local(&self) -> bool {
        self.child.is_some()
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            drop(child.stdin.take());
            let _ = child.wait();
        }
    }
}

pub fn host(socket: &Path, store: Option<&Path>) -> Result<()> {
    let mut pipe = io::stdin().lock();
    let mut line = String::new();
    (&mut pipe).take(65536).read_line(&mut line)?;
    let server = bind(socket, store, line.as_bytes())?;
    println!("ready");
    io::stdout().flush()?;
    pipe.read_line(&mut String::new())?;
    if !server.shutdown(Duration::from_secs(3)) {
        return Err("coordinator shutdown timed out".into());
    }
    Ok(())
}

pub(super) fn nonce() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| "randomness unavailable")?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

impl Workspace {
    pub(super) fn open(self) -> Result<Project> {
        match self {
            Self::Profile(path) => Profile::read(&path)?.project(),
            Self::Local {
                name,
                runtime,
                store,
            } => local(name, runtime, store),
        }
    }
}

impl Profile {
    fn read(path: &Path) -> Result<Self> {
        let mut opts = std::fs::File::options();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = opts.open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.len() > 65536 {
            return Err("invalid coordination profile".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
                return Err("use a private 0600 coordination profile".into());
            }
        }
        serde_json::from_reader(file.take(65537)).map_err(|_| "invalid coordination profile".into())
    }
    fn validate(&self) -> Result<()> {
        if !(1..=MAX_PARTICIPANTS).contains(&self.credentials.len()) || !self.socket.is_absolute() {
            return Err("expected an absolute socket and 1 to 8 participants".into());
        }
        let session = &self.credentials[0].session_id;
        for (i, c) in self.credentials.iter().enumerate() {
            let identity = agents::Identity {
                session_id: c.session_id.clone(),
                agent: c.agent.clone(),
            };
            if c.session_id != *session
                || !identity.is_valid()
                || !(32..=256).contains(&c.token.len())
            {
                return Err("invalid participant or credential".into());
            }
            if self.credentials[..i]
                .iter()
                .any(|other| other.agent == c.agent || other.token == c.token)
            {
                return Err("duplicate participant or credential".into());
            }
        }
        Ok(())
    }
    fn project(self) -> Result<Project> {
        self.validate()?;
        let Self {
            socket,
            credentials,
            recipients,
        } = self;
        let mut destinations: Vec<_> = credentials.iter().map(|c| c.agent.clone()).collect();
        if recipients.len() > 32 {
            return Err("too many recipients".into());
        }
        for agent in recipients {
            if !(agents::Identity {
                session_id: credentials[0].session_id.clone(),
                agent: agent.clone(),
            })
            .is_valid()
            {
                return Err("invalid recipient".into());
            }
            if !destinations.contains(&agent) {
                destinations.push(agent);
            }
        }
        Ok(Project {
            recipients: destinations,
            socket,
            credentials,
            child: None,
        })
    }
}
fn local_keys(name: &str) -> Result<Vec<Credential>> {
    let mut credentials = Vec::new();
    for role in ["lead", "builder", "reviewer", "tester"] {
        if !(agents::Identity {
            session_id: name.into(),
            agent: role.into(),
        })
        .is_valid()
        {
            return Err("use 1–128 ASCII letters, numbers, - or _ for the project".into());
        }
        credentials.push(Credential {
            agent: role.into(),
            session_id: name.into(),
            token: nonce()?,
        });
    }
    Ok(credentials)
}
fn local(name: String, runtime: PathBuf, store: Option<PathBuf>) -> Result<Project> {
    let credentials = local_keys(&name)?;
    let suffix = &nonce()?[..16];
    #[cfg(unix)]
    let socket = runtime.join("edda-coord").join(format!("{suffix}.sock"));
    #[cfg(windows)]
    let socket = {
        let _ = runtime;
        PathBuf::from(format!(r"\\.\pipe\edda-coord-{suffix}"))
    };
    #[cfg(not(any(unix, windows)))]
    let socket = runtime.join(format!("edda-coord-{suffix}.sock"));
    // Keep using this build even if a package update replaced its path.
    #[cfg(target_os = "linux")]
    let mut cmd = Command::new("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.args(["coord", "host"]).arg(&socket);
    if let Some(dir) = store {
        cmd.arg(dir.join(&name));
    }
    let child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    let mut project = Project {
        recipients: credentials.iter().map(|c| c.agent.clone()).collect(),
        socket,
        credentials,
        child: Some(child),
    };
    let child = project.child.as_mut().unwrap();
    writeln!(
        child.stdin.as_mut().unwrap(),
        "{}",
        serde_json::to_string(&project.credentials)?
    )?;
    let mut ready = String::new();
    io::BufReader::new(child.stdout.take().unwrap()).read_line(&mut ready)?;
    if ready.trim() != "ready" {
        return Err("coordinator unavailable or project already open".into());
    }
    Ok(project)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };

    #[test]
    fn reject_shared_profiles_aliases_and_duplicate_keys() {
        let dir = std::env::temp_dir().join(nonce().unwrap());
        fs::create_dir(&dir).unwrap();
        let file = dir.join("profile");
        let alias = dir.join("link");
        let mut keys = local_keys("project").unwrap();
        let write = |entries: &[Credential]| {
            fs::write(
                &file,
                json!({"credentials":entries,"socket":dir.join("socket")}).to_string(),
            )
            .unwrap()
        };
        write(&keys);
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Profile::read(&file).is_err());
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&file, &alias).unwrap();
        assert!(Profile::read(&alias).is_err());
        assert!(Profile::read(&file).unwrap().project().is_ok());
        keys[1].token = keys[0].token.clone();
        write(&keys);
        assert!(Profile::read(&file).unwrap().project().is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
