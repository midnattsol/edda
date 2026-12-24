use super::*;

/// Per-Workspace configuration inside a Cynamon-style [`HeadlessSpaceHost`].
#[derive(Debug, Clone)]
pub struct SpaceWorkspaceSpec {
    pub workspace_id: String,
    pub name: String,
    pub root_dir: PathBuf,
    pub protected: bool,
    pub policies: Vec<ExecutionPolicy>,
    pub scoped_rules: Vec<ScopedPolicyRule>,
}

/// Multi-step workflow step executed within a Cynamon [`HeadlessSpaceHost`].
#[derive(Debug, Clone)]
pub struct SpaceWorkflowStep {
    pub step_id: String,
    pub session_id: ExecutionSessionId,
    pub spec: HeadlessActionSpec,
}

/// Outcome of executing a multi-step workflow across agents/workspaces in a [`HeadlessSpaceHost`].
#[derive(Debug)]
pub struct SpaceWorkflowResult {
    pub completed_steps: Vec<String>,
    pub halted_at_step: Option<String>,
    pub halted_outcome: Option<HeadlessSubmissionOutcome>,
}

/// Synthetic Agent Client Protocol (ACP) envelope routed into a [`HeadlessSpaceHost`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntheticAcpRequest {
    pub request_id: String,
    pub workspace_id: String,
    pub session_id: ExecutionSessionId,
    pub agent_id: String,
    pub method: String,
    pub tool_name: String,
    pub preview: String,
    pub resource_id: Option<String>,
    pub next_state: Option<String>,
}

/// Host-specific human confirmation callback owned by Cynamon's `Space` host (independent
/// of Edda's GPUI modal).
pub type SpaceHumanConfirmHandler =
    Arc<dyn Fn(&ExecutionRequest, &ExecutionEvaluationVerdict) -> bool + Send + Sync + 'static>;

struct SpaceWorkspaceEntry {
    workspace: Workspace,
    fs_mediator: FsMediator,
    policies: Vec<ExecutionPolicy>,
    scoped_rules: Vec<ScopedPolicyRule>,
}

struct SpaceSharedState {
    app_id: HostApplicationId,
    host_capabilities: Vec<String>,
    space_id: String,
    space_name: String,
    policy_epoch: u64,
    active_workspace_id: Option<String>,
    workspaces: BTreeMap<String, SpaceWorkspaceEntry>,
    session_to_workspace: BTreeMap<ExecutionSessionId, String>,
    notifications: Vec<PluginNotification>,
    proposed_inputs: Vec<(ScopeRef, String)>,
    sent_inputs: Vec<(ScopeRef, String)>,
}

/// Host-agnostic [`HostContextProvider`] exposing Cynamon's `Space -> Workspace -> Agent -> Session -> Process`
/// hierarchy without any Edda window, tab, group, or PTY dependencies.
pub struct HeadlessSpaceContextProvider {
    state: Arc<Mutex<SpaceSharedState>>,
}

struct SpaceBridgeBackend {
    app_config: HostAppConfig,
    state: Arc<Mutex<SpaceSharedState>>,
    context_provider: Arc<HeadlessSpaceContextProvider>,
    coordinator: Arc<ExecutionCoordinator>,
    plugin_host: Arc<PluginHost>,
    audit_log: Arc<AuditLog>,
    global_policies: Arc<Mutex<Vec<ExecutionPolicy>>>,
    global_rules: Arc<Mutex<Vec<ScopedPolicyRule>>>,
    consented_adapters: Arc<Mutex<BTreeSet<String>>>,
}

/// Complete Cynamon-compatible multi-workspace `Space` host proving 100% decoupled reuse
/// of `edda-security-core`, `edda-plugin-host`, and `edda-exec-runtime` without GPUI,
/// Edda config, PTYs, or `tokio`.
pub struct HeadlessSpaceHost {
    app_config: HostAppConfig,
    state: Arc<Mutex<SpaceSharedState>>,
    context_provider: Arc<HeadlessSpaceContextProvider>,
    coordinator: Arc<ExecutionCoordinator>,
    audit_log: Arc<AuditLog>,
    secret_store: Arc<InMemorySecretStore>,
    credential_broker: CredentialBroker,
    plugin_host: Arc<PluginHost>,
    process_supervisor: Arc<ProcessSupervisor>,
    global_policies: Arc<Mutex<Vec<ExecutionPolicy>>>,
    global_rules: Arc<Mutex<Vec<ScopedPolicyRule>>>,
    consented_adapters: Arc<Mutex<BTreeSet<String>>>,
    token_registry: Arc<ScopedAdapterTokenRegistry>,
    adapter_bridge: Mutex<Option<AdapterBridge>>,
    confirm_handler: Mutex<Option<SpaceHumanConfirmHandler>>,
}

struct PreparedSpaceExecution {
    req: ExecutionRequest,
    ws_id: String,
    agent_mode: AgentExecutionMode,
    policies: Vec<ExecutionPolicy>,
    rules: Vec<ScopedPolicyRule>,
}

impl HeadlessSpaceHost {
    pub fn default_capabilities() -> Vec<String> {
        vec![
            "space".to_owned(),
            HostCapability::WORKSPACE.to_owned(),
            HostCapability::AGENT.to_owned(),
            HostCapability::PROCESS.to_owned(),
            "workflow".to_owned(),
            "acp".to_owned(),
        ]
    }

    pub fn new(
        host_root: &Path,
        app_id: impl Into<String>,
        space_id: impl Into<String>,
        space_name: impl Into<String>,
    ) -> Result<Self, HeadlessHostError> {
        let app_id_str = app_id.into();
        let app_config = HostAppConfig::isolated_in(
            host_root,
            app_id_str.clone(),
            "Cynamon Space Host",
            Self::default_capabilities(),
        );
        app_config
            .ensure_dirs()
            .map_err(|e| HeadlessHostError::Storage(format!("create space dirs: {e}")))?;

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

        let process_supervisor = ProcessSupervisor::new(app_config.app_id.clone())
            .map_err(|e| HeadlessHostError::InvalidState(format!("process supervisor: {e}")))?;
        process_supervisor.attach_audit_log(Arc::clone(&audit_log));
        process_supervisor.attach_coverage_registry(coordinator.shared_coverage_registry());
        let process_supervisor = Arc::new(process_supervisor);

        let state = Arc::new(Mutex::new(SpaceSharedState {
            app_id: app_config.app_id.clone(),
            host_capabilities: app_config.host_capabilities.clone(),
            space_id: space_id.into(),
            space_name: space_name.into(),
            policy_epoch: 1,
            active_workspace_id: None,
            workspaces: BTreeMap::new(),
            session_to_workspace: BTreeMap::new(),
            notifications: Vec::new(),
            proposed_inputs: Vec::new(),
            sent_inputs: Vec::new(),
        }));
        let context_provider = Arc::new(HeadlessSpaceContextProvider {
            state: Arc::clone(&state),
        });
        let plugin_host = Arc::new(PluginHost::with_app_config(app_config.clone()));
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
            secret_store,
            credential_broker,
            plugin_host,
            process_supervisor,
            global_policies: Arc::new(Mutex::new(Vec::new())),
            global_rules: Arc::new(Mutex::new(Vec::new())),
            consented_adapters: Arc::new(Mutex::new(BTreeSet::new())),
            token_registry: Arc::new(ScopedAdapterTokenRegistry::new()),
            adapter_bridge: Mutex::new(None),
            confirm_handler: Mutex::new(None),
        })
    }

    pub fn app_config(&self) -> &HostAppConfig {
        &self.app_config
    }

    pub fn plugin_host(&self) -> &Arc<PluginHost> {
        &self.plugin_host
    }

    pub fn coordinator(&self) -> &Arc<ExecutionCoordinator> {
        &self.coordinator
    }

    pub fn audit_log(&self) -> &Arc<AuditLog> {
        &self.audit_log
    }

    pub fn secret_store(&self) -> &Arc<InMemorySecretStore> {
        &self.secret_store
    }

    pub fn credential_broker(&self) -> &CredentialBroker {
        &self.credential_broker
    }

    pub fn process_supervisor(&self) -> &Arc<ProcessSupervisor> {
        &self.process_supervisor
    }

    pub fn host_snapshot(&self) -> HostContextSnapshot {
        self.context_provider.host_snapshot()
    }

    pub fn set_global_policies(&self, policies: Vec<ExecutionPolicy>) {
        *self
            .global_policies
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = policies;
    }

    pub fn set_global_rules(&self, rules: Vec<ScopedPolicyRule>) {
        *self
            .global_rules
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = rules;
    }

    pub fn set_human_confirm_handler(&self, handler: Option<SpaceHumanConfirmHandler>) {
        *self
            .confirm_handler
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = handler;
    }

    pub fn add_workspace(&self, spec: SpaceWorkspaceSpec) -> Result<(), HeadlessHostError> {
        std::fs::create_dir_all(&spec.root_dir)
            .map_err(|e| HeadlessHostError::Storage(format!("create workspace dir: {e}")))?;
        let mut ws = Workspace::new(&spec.workspace_id, &spec.name, spec.root_dir.clone());
        ws.protection = resolve_protection(
            if spec.protected {
                ProtectionOverride::Protected
            } else {
                ProtectionOverride::Unprotected
            },
            ProtectionOrigin::WorkspaceRule,
            false,
        );
        let fs_mediator = FsMediator::new(FsPolicyConfig {
            allowed_roots: vec![spec.root_dir],
            host_config_dirs: vec![self.app_config.config_dir.clone()],
            host_data_dirs: vec![
                self.app_config.data_root.clone(),
                self.app_config.runtime_dir.clone(),
            ],
            base_dir: Some(ws.root_dir.clone()),
            allow_workspace_writes: true,
            ..FsPolicyConfig::default()
        });
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.active_workspace_id.is_none() {
            guard.active_workspace_id = Some(spec.workspace_id.clone());
        }
        guard.workspaces.insert(
            spec.workspace_id,
            SpaceWorkspaceEntry {
                workspace: ws,
                fs_mediator,
                policies: spec.policies,
                scoped_rules: spec.scoped_rules,
            },
        );
        guard.policy_epoch = guard.policy_epoch.saturating_add(1);
        Ok(())
    }

    pub fn register_agent_in_workspace(
        &self,
        workspace_id: &str,
        agent_id: impl Into<String>,
        display_name: impl Into<String>,
        protected: bool,
        mode: AgentExecutionMode,
    ) -> Result<(), HeadlessHostError> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard
            .workspaces
            .get_mut(workspace_id)
            .ok_or_else(|| HeadlessHostError::NotFound(format!("workspace '{workspace_id}'")))?;
        let aid = agent_id.into();
        let prot = resolve_protection(
            if protected {
                ProtectionOverride::Protected
            } else {
                ProtectionOverride::Unprotected
            },
            ProtectionOrigin::WorkspaceRule,
            false,
        );
        entry.workspace.agents.insert(
            aid.clone(),
            HeadlessAgent {
                agent_id: aid.clone(),
                display_name: display_name.into(),
                protection: prot,
                mode,
                active_session_id: None,
                output_buffer: String::new(),
            },
        );
        if entry.workspace.active_agent_id.is_none() {
            entry.workspace.active_agent_id = Some(aid);
        }
        entry.workspace.policy_epoch = entry.workspace.policy_epoch.saturating_add(1);
        guard.policy_epoch = guard.policy_epoch.saturating_add(1);
        Ok(())
    }

    pub fn start_session_in_workspace(
        &self,
        workspace_id: &str,
        session_id: impl Into<ExecutionSessionId>,
        agent_id: &str,
        coverage: SessionCoverageSnapshot,
    ) -> Result<(), HeadlessHostError> {
        let sid = session_id.into();
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let entry = guard
            .workspaces
            .get_mut(workspace_id)
            .ok_or_else(|| HeadlessHostError::NotFound(format!("workspace '{workspace_id}'")))?;
        let agent = entry
            .workspace
            .agents
            .get_mut(agent_id)
            .ok_or_else(|| HeadlessHostError::NotFound(format!("agent '{agent_id}'")))?;
        let protection = agent.protection;
        agent.active_session_id = Some(sid.clone());
        entry.workspace.sessions.insert(
            sid.clone(),
            HeadlessSession {
                session_id: sid.clone(),
                agent_id: agent_id.to_owned(),
                protection,
                coverage: coverage.clone(),
                identity: ExecutionIdentity::declared(
                    format!("agent:{agent_id}"),
                    ExecutionActorKind::AgentAdapter,
                ),
            },
        );
        entry.workspace.policy_epoch = entry.workspace.policy_epoch.saturating_add(1);
        guard.policy_epoch = guard.policy_epoch.saturating_add(1);
        guard
            .session_to_workspace
            .insert(sid.clone(), workspace_id.to_owned());
        self.coordinator
            .coverage_registry()
            .set_session_snapshot(sid, coverage);
        Ok(())
    }

    pub fn register_live_process(
        &self,
        session_id: &ExecutionSessionId,
        pid: u32,
        program: &str,
        sandbox_enforced: bool,
    ) -> Result<ProcessRegistration, HeadlessHostError> {
        self.process_supervisor
            .register_process(
                session_id.clone(),
                pid,
                program,
                ProcessTransport::DirectChild,
                sandbox_enforced,
            )
            .map_err(|e| HeadlessHostError::InvalidState(format!("register live process: {e}")))
    }

    pub fn start_adapter_bridge(
        &self,
    ) -> Result<edda_plugin_host::adapters::BridgeEndpoint, HeadlessHostError> {
        let mut guard = self
            .adapter_bridge
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(existing) = guard.as_ref() {
            return Ok(existing.endpoint().clone());
        }
        let backend = SpaceBridgeBackend {
            app_config: self.app_config.clone(),
            state: Arc::clone(&self.state),
            context_provider: Arc::clone(&self.context_provider),
            coordinator: Arc::clone(&self.coordinator),
            plugin_host: Arc::clone(&self.plugin_host),
            audit_log: Arc::clone(&self.audit_log),
            global_policies: Arc::clone(&self.global_policies),
            global_rules: Arc::clone(&self.global_rules),
            consented_adapters: Arc::clone(&self.consented_adapters),
        };
        let handler: Arc<dyn AdapterBridgeHandler> = Arc::new(
            HostAdapterBridgeHandler::with_scoped_tokens(backend, Arc::clone(&self.token_registry)),
        );
        let bridge = AdapterBridge::start_scoped(
            &self.app_config,
            Arc::clone(&self.token_registry),
            handler,
        )
        .map_err(|e| HeadlessHostError::InvalidState(format!("start adapter bridge: {e}")))?;
        let ep = bridge.endpoint().clone();
        *guard = Some(bridge);
        Ok(ep)
    }

    pub fn issue_adapter_token(
        &self,
        adapter_id: &str,
        session_id: &ExecutionSessionId,
    ) -> Result<IssuedAdapterToken, HeadlessHostError> {
        self.consented_adapters
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(adapter_id.to_owned());
        let caps = vec![
            PluginCapability::AgentRegister,
            PluginCapability::AgentSession,
            PluginCapability::AgentObserve,
            PluginCapability::AgentAuthorize,
            PluginCapability::AgentToolCall,
            PluginCapability::ExecutionEvaluate,
            PluginCapability::ExecutionObserve,
            PluginCapability::ExecutionCoverage,
        ];
        self.token_registry
            .issue_token(ScopedTokenSpec::for_session(
                adapter_id,
                session_id.clone(),
                caps,
            ))
            .map_err(|e| HeadlessHostError::InvalidState(format!("issue adapter token: {e}")))
    }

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
            consented_plugins: store.consented_plugins,
            plugin_settings: store.plugin_settings,
            policy_overrides,
        });
        Ok(())
    }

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
}

impl Drop for HeadlessSpaceHost {
    fn drop(&mut self) {
        self.shutdown();
    }
}

mod context;
mod request;
mod workflow;
