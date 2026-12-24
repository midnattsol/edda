use super::*;

struct SharedWorkspaceState {
    app_id: HostApplicationId,
    host_capabilities: Vec<String>,
    workspace: Workspace,
    notifications: Vec<PluginNotification>,
    proposed_inputs: Vec<(ScopeRef, String)>,
    sent_inputs: Vec<(ScopeRef, String)>,
}

/// Host-agnostic [`HostContextProvider`] exposing `Workspace`, `Agent`, `Session`, and `Process`
/// scopes without any Edda window, tab, group, or PTY concepts.
pub struct HeadlessContextProvider {
    state: Arc<Mutex<SharedWorkspaceState>>,
}

impl HeadlessContextProvider {
    fn new(state: Arc<Mutex<SharedWorkspaceState>>) -> Self {
        Self { state }
    }
}

impl HostContextProvider for HeadlessContextProvider {
    fn host_snapshot(&self) -> HostContextSnapshot {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ws = &guard.workspace;
        let ws_scope = ws.workspace_scope();

        let mut snap = HostContextSnapshot::new(
            guard.app_id.clone(),
            guard.host_capabilities.clone(),
            ws.policy_epoch,
        );
        snap.active_scope = ws
            .active_agent_id
            .as_ref()
            .map(ScopeRef::agent)
            .or_else(|| Some(ws_scope.clone()));

        snap.scopes.push(HostScopeNode {
            scope: ws_scope.clone(),
            parent: None,
            label: ws.name.clone(),
            is_active: true,
            protection: ws.protection,
            metadata: BTreeMap::from([("root_dir".to_owned(), ws.root_dir.display().to_string())]),
        });

        for agent in ws.agents.values() {
            snap.scopes.push(HostScopeNode {
                scope: ScopeRef::agent(&agent.agent_id),
                parent: Some(ws_scope.clone()),
                label: agent.display_name.clone(),
                is_active: ws.active_agent_id.as_deref() == Some(agent.agent_id.as_str()),
                protection: agent.protection,
                metadata: BTreeMap::new(),
            });
        }

        for session in ws.sessions.values() {
            snap.scopes.push(HostScopeNode {
                scope: ScopeRef::session(session.session_id.as_str()),
                parent: Some(ScopeRef::agent(&session.agent_id)),
                label: session.session_id.as_str().to_owned(),
                is_active: true,
                protection: session.protection,
                metadata: BTreeMap::from([(
                    "coverage".to_owned(),
                    session.coverage.minimum_coverage().as_str().to_owned(),
                )]),
            });
        }

        for proc_rec in ws.processes.values() {
            snap.scopes.push(HostScopeNode {
                scope: ScopeRef::process(proc_rec.pid),
                parent: Some(ScopeRef::session(proc_rec.session_id.as_str())),
                label: proc_rec.program.clone(),
                is_active: true,
                protection: proc_rec.protection,
                metadata: BTreeMap::new(),
            });
        }

        snap
    }

    fn read_scope_buffer(
        &self,
        scope: &ScopeRef,
        max_lines: usize,
    ) -> Result<String, HostActionError> {
        let guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let agent = guard
            .workspace
            .agents
            .get(&scope.id)
            .ok_or_else(|| HostActionError::NotFound(format!("unknown scope '{scope}'")))?;
        let lines: Vec<&str> = agent.output_buffer.lines().collect();
        let start = lines.len().saturating_sub(max_lines);
        Ok(lines[start..].join("\n"))
    }

    fn send_scope_input(
        &self,
        _plugin_id: &str,
        scope: &ScopeRef,
        text: &str,
        propose_only: bool,
    ) -> Result<TerminalWriteOutcome, HostActionError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let agent = guard
            .workspace
            .agents
            .get(&scope.id)
            .ok_or_else(|| HostActionError::NotFound(format!("unknown scope '{scope}'")))?;
        if agent.protection.protected && !propose_only {
            return Err(HostActionError::ProtectedDenied(format!(
                "scope '{scope}' is protected against direct plugin input"
            )));
        }
        if propose_only {
            guard.proposed_inputs.push((scope.clone(), text.to_owned()));
            Ok(TerminalWriteOutcome::ProposalQueued)
        } else {
            guard.sent_inputs.push((scope.clone(), text.to_owned()));
            Ok(TerminalWriteOutcome::Sent)
        }
    }

    fn notify_ui(&self, notification: PluginNotification) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.notifications.push(notification);
    }
}

/// Minimal, Edda-independent host application wiring `ExecutionCoordinator`,
/// `CoverageRegistry`, `AuditLog`, `FsMediator`, `CredentialBroker`, and `PluginHost`.
pub struct HeadlessWorkspaceHost {
    app_config: HostAppConfig,
    state: Arc<Mutex<SharedWorkspaceState>>,
    context_provider: Arc<HeadlessContextProvider>,
    coordinator: Arc<ExecutionCoordinator>,
    audit_log: Arc<AuditLog>,
    fs_mediator: FsMediator,
    secret_store: Arc<InMemorySecretStore>,
    credential_broker: CredentialBroker,
    plugin_host: PluginHost,
    policies: Mutex<Vec<ExecutionPolicy>>,
    scoped_rules: Mutex<Vec<ScopedPolicyRule>>,
}

impl HeadlessWorkspaceHost {
    pub fn default_capabilities() -> Vec<String> {
        vec![
            HostCapability::WORKSPACE.to_owned(),
            HostCapability::AGENT.to_owned(),
            HostCapability::PROCESS.to_owned(),
            "execution".to_owned(),
        ]
    }

    /// Creates a completely self-contained headless workspace host inside `host_root`,
    /// isolated from Edda's `~/.config/edda` and any other host application stores.
    pub fn new(
        host_root: &Path,
        workspace_id: impl Into<String>,
        workspace_name: impl Into<String>,
        workspace_dir: PathBuf,
    ) -> Result<Self, HeadlessHostError> {
        let app_config = HostAppConfig::isolated_in(
            host_root,
            DEFAULT_HEADLESS_APP_ID,
            "Headless Workspace Host",
            Self::default_capabilities(),
        );
        Self::with_app_config(app_config, workspace_id, workspace_name, workspace_dir)
    }

    pub fn with_app_config(
        app_config: HostAppConfig,
        workspace_id: impl Into<String>,
        workspace_name: impl Into<String>,
        workspace_dir: PathBuf,
    ) -> Result<Self, HeadlessHostError> {
        app_config
            .ensure_dirs()
            .map_err(|e| HeadlessHostError::Storage(format!("create host dirs: {e}")))?;

        let audit_cfg = AuditConfig::new(app_config.audit_dir(), app_config.app_id.clone());
        let audit_log = Arc::new(AuditLog::open(audit_cfg)?);

        let coordinator = Arc::new(ExecutionCoordinator::new());
        let secret_store = Arc::new(InMemorySecretStore::new());
        let credential_broker = CredentialBroker::new(
            app_config.app_id.clone(),
            Arc::clone(&secret_store)
                as Arc<dyn edda_exec_runtime::credential_broker::SecretStoreBackend>,
            Arc::clone(&coordinator),
        )
        .with_audit_log(Arc::clone(&audit_log));

        let fs_mediator = FsMediator::new(FsPolicyConfig {
            allowed_roots: vec![workspace_dir.clone()],
            host_config_dirs: vec![app_config.config_dir.clone()],
            host_data_dirs: vec![app_config.data_root.clone(), app_config.runtime_dir.clone()],
            base_dir: Some(workspace_dir.clone()),
            allow_workspace_writes: true,
            ..FsPolicyConfig::default()
        });

        let workspace = Workspace::new(workspace_id, workspace_name, workspace_dir);
        let state = Arc::new(Mutex::new(SharedWorkspaceState {
            app_id: app_config.app_id.clone(),
            host_capabilities: app_config.host_capabilities.clone(),
            workspace,
            notifications: Vec::new(),
            proposed_inputs: Vec::new(),
            sent_inputs: Vec::new(),
        }));
        let context_provider = Arc::new(HeadlessContextProvider::new(Arc::clone(&state)));

        let plugin_host = PluginHost::with_app_config(app_config.clone());
        plugin_host.set_host_context_provider(
            Arc::clone(&context_provider) as Arc<dyn HostContextProvider>
        );
        plugin_host.set_execution_coordinator(Arc::clone(&coordinator));

        Ok(Self {
            app_config,
            state,
            context_provider,
            coordinator,
            audit_log,
            fs_mediator,
            secret_store,
            credential_broker,
            plugin_host,
            policies: Mutex::new(Vec::new()),
            scoped_rules: Mutex::new(Vec::new()),
        })
    }

    pub fn app_config(&self) -> &HostAppConfig {
        &self.app_config
    }

    pub fn plugin_host(&self) -> &PluginHost {
        &self.plugin_host
    }

    pub fn coordinator(&self) -> &Arc<ExecutionCoordinator> {
        &self.coordinator
    }

    pub fn audit_log(&self) -> &Arc<AuditLog> {
        &self.audit_log
    }

    pub fn fs_mediator(&self) -> &FsMediator {
        &self.fs_mediator
    }

    pub fn secret_store(&self) -> &Arc<InMemorySecretStore> {
        &self.secret_store
    }

    pub fn credential_broker(&self) -> &CredentialBroker {
        &self.credential_broker
    }

    pub fn host_snapshot(&self) -> HostContextSnapshot {
        self.context_provider.host_snapshot()
    }

    pub fn set_policies(&self, policies: Vec<ExecutionPolicy>) {
        let mut guard = self
            .policies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = policies;
    }

    pub fn set_scoped_rules(&self, rules: Vec<ScopedPolicyRule>) {
        let mut guard = self
            .scoped_rules
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = rules;
    }

    pub fn register_agent(
        &self,
        agent_id: impl Into<String>,
        display_name: impl Into<String>,
        protected: bool,
    ) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = agent_id.into();
        let prot = resolve_protection(
            if protected {
                ProtectionOverride::Protected
            } else {
                ProtectionOverride::Unprotected
            },
            ProtectionOrigin::WorkspaceRule,
            false,
        );
        guard.workspace.agents.insert(
            id.clone(),
            HeadlessAgent {
                agent_id: id.clone(),
                display_name: display_name.into(),
                protection: prot,
                mode: AgentExecutionMode::Interactive,
                active_session_id: None,
                output_buffer: String::new(),
            },
        );
        if guard.workspace.active_agent_id.is_none() {
            guard.workspace.active_agent_id = Some(id);
        }
        guard.workspace.policy_epoch = guard.workspace.policy_epoch.saturating_add(1);
    }

    pub fn start_session(
        &self,
        session_id: impl Into<ExecutionSessionId>,
        agent_id: impl Into<String>,
        coverage: SessionCoverageSnapshot,
    ) -> Result<(), HeadlessHostError> {
        let sid = session_id.into();
        let aid = agent_id.into();
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let agent = guard
            .workspace
            .agents
            .get_mut(&aid)
            .ok_or_else(|| HeadlessHostError::NotFound(format!("agent '{aid}'")))?;
        let protection = agent.protection;
        agent.active_session_id = Some(sid.clone());
        guard.workspace.sessions.insert(
            sid.clone(),
            HeadlessSession {
                session_id: sid.clone(),
                agent_id: aid.clone(),
                protection,
                coverage: coverage.clone(),
                identity: ExecutionIdentity::declared(
                    format!("agent:{aid}"),
                    ExecutionActorKind::AgentAdapter,
                ),
            },
        );
        guard.workspace.policy_epoch = guard.workspace.policy_epoch.saturating_add(1);
        self.coordinator
            .coverage_registry()
            .set_session_snapshot(sid, coverage);
        Ok(())
    }

    pub fn register_process(
        &self,
        pid: u32,
        program: impl Into<String>,
        args: Vec<String>,
        session_id: impl Into<ExecutionSessionId>,
    ) -> Result<(), HeadlessHostError> {
        let sid = session_id.into();
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ses = guard
            .workspace
            .sessions
            .get(&sid)
            .ok_or_else(|| HeadlessHostError::NotFound(format!("session '{sid}'")))?;
        let protection = ses.protection;
        guard.workspace.processes.insert(
            pid,
            HeadlessProcess {
                pid,
                program: program.into(),
                args,
                session_id: sid,
                protection,
            },
        );
        guard.workspace.policy_epoch = guard.workspace.policy_epoch.saturating_add(1);
        Ok(())
    }

    pub fn update_coverage(
        &self,
        session_id: &ExecutionSessionId,
        domain: CoverageDomain,
        coverage: ExecutionCoverage,
        reason: &str,
    ) {
        if let Some(ev) = self
            .coordinator
            .coverage_registry()
            .update_domain(session_id, domain, coverage, reason)
            && ev.transition.is_downgrade
        {
            let mut rec = AuditRecord::new(
                self.app_config.app_id.clone(),
                AuditEventKind::CoverageDegraded,
            );
            rec.session_id = Some(session_id.clone());
            rec.coverage = Some(coverage);
            rec.reason = Some(reason.to_owned());
            self.audit_log.record(rec);
        }
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(ses) = guard.workspace.sessions.get_mut(session_id) {
            ses.coverage.update(domain, coverage, reason);
        }
    }

    pub fn set_workspace_protection(&self, protected: bool) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.workspace.protection = resolve_protection(
            if protected {
                ProtectionOverride::Protected
            } else {
                ProtectionOverride::Unprotected
            },
            ProtectionOrigin::WorkspaceRule,
            false,
        );
        guard.workspace.policy_epoch = guard.workspace.policy_epoch.saturating_add(1);
    }

    /// Loads persisted consents/settings/overrides from this host's isolated `config_dir`
    /// and reloads plugins from `search_dirs`.
    pub fn reload_plugins_from_store(
        &self,
        search_dirs: Vec<PathBuf>,
        locale: &str,
    ) -> Result<HostPersistedStore, HeadlessHostError> {
        let store = self
            .app_config
            .load_persisted_store()
            .map_err(HeadlessHostError::Storage)?;
        let enabled_plugins: BTreeSet<String> = store.consented_plugins.keys().cloned().collect();
        let policy_overrides = store
            .policy_overrides
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    edda_plugin_host::PluginPolicyOverride {
                        enabled: v.enabled,
                        enforcement: v.enforcement,
                    },
                )
            })
            .collect();

        self.plugin_host.reload(PluginHostConfig {
            search_dirs,
            data_root: Some(self.app_config.plugin_data_dir()),
            locale: locale.to_owned(),
            enabled_plugins,
            consented_plugins: store.consented_plugins.clone(),
            plugin_settings: store.plugin_settings.clone(),
            policy_overrides,
        });
        Ok(store)
    }

    /// Reloads plugins with explicit settings (useful for tests) while preserving this host's
    /// persisted consents from `consents.toml`.
    pub fn reload_plugins_with_settings(
        &self,
        search_dirs: Vec<PathBuf>,
        locale: &str,
        settings: BTreeMap<String, BTreeMap<String, serde_json::Value>>,
    ) -> Result<(), HeadlessHostError> {
        let mut store = self
            .app_config
            .load_persisted_store()
            .map_err(HeadlessHostError::Storage)?;
        store.plugin_settings = settings;
        self.app_config
            .save_persisted_store(&store)
            .map_err(HeadlessHostError::Storage)?;
        self.reload_plugins_from_store(search_dirs, locale)?;
        Ok(())
    }

    /// Approves consent for `plugin_id` strictly within this headless host's isolated store.
    pub fn approve_plugin_consent(
        &self,
        plugin_id: &str,
    ) -> Result<ConsentRecord, HeadlessHostError> {
        let record = self.plugin_host.approve_consent(plugin_id)?;
        let mut store = self
            .app_config
            .load_persisted_store()
            .map_err(HeadlessHostError::Storage)?;
        store
            .consented_plugins
            .insert(plugin_id.to_owned(), record.clone());
        self.app_config
            .save_persisted_store(&store)
            .map_err(HeadlessHostError::Storage)?;
        Ok(record)
    }

    pub fn plugin_snapshots(&self) -> Vec<PluginRecordSnapshot> {
        self.plugin_host.list_plugins()
    }
}

impl Drop for HeadlessWorkspaceHost {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn drop_lock_and_snapshot(
    provider: &HeadlessContextProvider,
    guard: std::sync::MutexGuard<'_, SharedWorkspaceState>,
) -> HostContextSnapshot {
    drop(guard);
    provider.host_snapshot()
}

mod authorization;
mod execution;
