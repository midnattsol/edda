use super::*;

impl EddaApp {
    pub(super) fn build_control_execution_request(
        &self,
        req: &ControlRequest,
        exec_ctx: &ControlExecCtx<'_>,
        hook: edda::execution::ExecutionHookKind,
        action: edda::execution::ExecutionAction,
        identity_override: Option<edda::identity::ExecutionIdentity>,
        origin_override: Option<edda::execution::ExecutionOrigin>,
    ) -> edda::execution::ExecutionRequest {
        let meta = exec_ctx.meta;
        let targets = exec_ctx.targets;
        let identity = identity_override.unwrap_or_else(|| exec_ctx.identity.clone());
        let origin = origin_override.unwrap_or(exec_ctx.origin);
        let primary_pane = targets.panes.first().copied();
        let session_id = self.pane_execution_session_id(primary_pane);
        let domain = match hook {
            edda::execution::ExecutionHookKind::BeforeToolCall
            | edda::execution::ExecutionHookKind::BeforeAgentAction
            | edda::execution::ExecutionHookKind::BeforeAdapterActivation => {
                edda::execution::CoverageDomain::ToolCall
            }
            edda::execution::ExecutionHookKind::BeforeProcessSpawn => {
                edda::execution::CoverageDomain::ProcessTree
            }
            _ => edda::execution::CoverageDomain::CommandExec,
        };
        let observed_coverage = self.control_observed_coverage(&session_id, primary_pane, domain);

        let window_scope = edda::execution::ScopeRef::new(
            edda::execution::ScopeKind::Custom("window".to_owned()),
            edda::protection::format_external_id(edda::protection::ExternalEntityId::window(
                self.window_id,
            )),
        );
        let mut scopes = vec![window_scope.clone()];
        let mut digest_pairs: Vec<(
            edda::execution::ScopeRef,
            edda::protection::EffectiveProtection,
        )> = Vec::new();
        let mut exec_targets = Vec::new();
        let mut snapshot_nodes = Vec::new();

        for &pid in &targets.panes {
            let prot = self.pane_protection(pid);
            let tab_id = self
                .tabs
                .iter()
                .find(|t| t.root.contains(pid))
                .map_or(0, |t| t.id);
            let pane_scope = edda::execution::ScopeRef::terminal(format!(
                "win:{}:pane:{}",
                self.window_id, pid.0
            ));
            scopes.push(pane_scope.clone());
            digest_pairs.push((pane_scope.clone(), prot));
            exec_targets.push(edda::execution::ExecutionTarget::Pane {
                window_id: self.window_id,
                tab_id,
                pane_id: pid.0,
                protection: prot,
            });
            snapshot_nodes.push(edda::execution::HostScopeNode {
                scope: pane_scope,
                parent: Some(window_scope.clone()),
                label: format!("pane:{}", pid.0),
                is_active: self.active_pane_id() == Some(pid),
                protection: prot,
                metadata: BTreeMap::new(),
            });
        }

        for &tid in &targets.tab_ids {
            let tab_scope =
                edda::execution::ScopeRef::tab(format!("win:{}:tab:{tid}", self.window_id));
            let prot = self
                .tabs
                .iter()
                .find(|t| t.id == tid)
                .map(|t| self.tab_protection_for(t))
                .unwrap_or_default();
            scopes.push(tab_scope.clone());
            digest_pairs.push((tab_scope.clone(), prot));
            snapshot_nodes.push(edda::execution::HostScopeNode {
                scope: tab_scope,
                parent: Some(window_scope.clone()),
                label: format!("tab:{tid}"),
                is_active: self.tabs.get(self.active_tab).is_some_and(|t| t.id == tid),
                protection: prot,
                metadata: BTreeMap::new(),
            });
        }

        for gname in &targets.group_names {
            let grp_scope = edda::execution::ScopeRef::group(gname.clone());
            let grp_prot_flag = self
                .tab_groups
                .iter()
                .find(|g| g.name == *gname)
                .is_some_and(|g| g.default_protected)
                || self
                    .config
                    .groups
                    .get(gname)
                    .and_then(|g| g.default_protected)
                    .unwrap_or(false);
            let prot = edda::protection::EffectiveProtection {
                protected: grp_prot_flag,
                origin: if grp_prot_flag {
                    edda::protection::ProtectionOrigin::GroupDefault
                } else {
                    edda::protection::ProtectionOrigin::None
                },
                override_mode: edda::protection::ProtectionOverride::Inherit,
            };
            scopes.push(grp_scope.clone());
            digest_pairs.push((grp_scope.clone(), prot));
            exec_targets.push(edda::execution::ExecutionTarget::Scope {
                scope: grp_scope.clone(),
                protection: prot,
            });
            snapshot_nodes.push(edda::execution::HostScopeNode {
                scope: grp_scope,
                parent: Some(window_scope.clone()),
                label: gname.clone(),
                is_active: false,
                protection: prot,
                metadata: BTreeMap::new(),
            });
        }

        for pname in &targets.profile_names {
            let prof_scope = edda::execution::ScopeRef::custom("profile", pname.clone());
            let prot_flag = self
                .config
                .security
                .auto_protect_profile_ids
                .contains(pname);
            let prot = edda::protection::EffectiveProtection {
                protected: prot_flag,
                origin: if prot_flag {
                    edda::protection::ProtectionOrigin::MigratedProfile
                } else {
                    edda::protection::ProtectionOrigin::None
                },
                override_mode: if prot_flag {
                    edda::protection::ProtectionOverride::Protected
                } else {
                    edda::protection::ProtectionOverride::Inherit
                },
            };
            scopes.push(prof_scope.clone());
            digest_pairs.push((prof_scope.clone(), prot));
            exec_targets.push(edda::execution::ExecutionTarget::Scope {
                scope: prof_scope.clone(),
                protection: prot,
            });
            snapshot_nodes.push(edda::execution::HostScopeNode {
                scope: prof_scope,
                parent: Some(window_scope.clone()),
                label: pname.clone(),
                is_active: false,
                protection: prot,
                metadata: BTreeMap::new(),
            });
        }

        if let Some(ref aid) = meta.adapter_id {
            exec_targets.push(edda::execution::ExecutionTarget::Adapter {
                adapter_id: aid.clone(),
            });
        }

        let active_scope = snapshot_nodes
            .first()
            .map(|n| n.scope.clone())
            .unwrap_or_else(|| window_scope.clone());

        if digest_pairs.is_empty() {
            digest_pairs.push((window_scope.clone(), targets.primary_protection));
        }
        let scope_target_digest =
            edda::protection::ScopeTargetDigest::compute(self.protection_epoch, &digest_pairs);

        let mut ctx_metadata = BTreeMap::new();
        ctx_metadata.insert("origin".to_owned(), meta.origin_label.clone());
        ctx_metadata.insert("operation".to_owned(), meta.operation.clone());
        ctx_metadata.insert("correlation_id".to_owned(), meta.correlation_id.clone());
        ctx_metadata.insert("args_truncated".to_owned(), meta.args_truncated.to_string());
        ctx_metadata.insert("risk_hint".to_owned(), meta.risk_hint.clone());
        if let Some(ref tool) = meta.tool_name {
            ctx_metadata.insert("tool_name".to_owned(), tool.clone());
        }
        if let Some(ref prov) = meta.provider {
            ctx_metadata.insert("provider".to_owned(), prov.clone());
        }
        if let Some(ref cid) = meta.client_id {
            ctx_metadata.insert("client_id".to_owned(), cid.clone());
        }
        if let Some(ref vci) = meta.verified_caller_identity {
            ctx_metadata.insert("verified_caller_identity".to_owned(), vci.clone());
        }
        if let Some(ref sha) = meta.payload_sha256 {
            ctx_metadata.insert("payload_sha256".to_owned(), sha.clone());
        }
        if !targets.group_names.is_empty() {
            ctx_metadata.insert("target_groups".to_owned(), targets.group_names.join(","));
        }
        if !targets.profile_names.is_empty() {
            ctx_metadata.insert(
                "target_profile".to_owned(),
                targets.profile_names[0].clone(),
            );
        }
        if let Some(tid) = meta.target_tab.or_else(|| targets.tab_ids.first().copied()) {
            ctx_metadata.insert("target_tab".to_owned(), tid.to_string());
        }

        snapshot_nodes.push(edda::execution::HostScopeNode {
            scope: window_scope,
            parent: None,
            label: format!("win:{}", self.window_id),
            is_active: true,
            protection: targets.primary_protection,
            metadata: ctx_metadata,
        });

        let snapshot = edda::execution::HostContextSnapshot {
            schema_version: edda::execution::HostContextSnapshot::CURRENT_SCHEMA_VERSION,
            host_app_id: edda::execution::HostApplicationId::new("edda"),
            host_capabilities: vec![
                "terminal".to_owned(),
                "tab".to_owned(),
                "group".to_owned(),
                "workspace".to_owned(),
                "process".to_owned(),
                "pty".to_owned(),
            ],
            policy_epoch: self.protection_epoch,
            active_scope: Some(active_scope.clone()),
            scopes: snapshot_nodes,
        };

        let sensitivity = if targets.any_protected {
            edda::execution::SensitivityTier::Protected
        } else {
            edda::execution::SensitivityTier::Internal
        };
        let tool_uri = meta
            .tool_name
            .as_deref()
            .map(|t| format!("mcp://{t}/{}", meta.operation))
            .unwrap_or_else(|| format!("control://{}", meta.operation));
        let mut resources = vec![edda::execution::ExecutionResource::sanitized(
            edda::execution::ResourceKind::Tool,
            &tool_uri,
            active_scope.clone(),
            sensitivity,
        )];

        let raw_text_payload: String = match req {
            ControlRequest::Send { text, .. } => text.clone(),
            ControlRequest::ProposeSend { text, .. } => text.clone(),
            ControlRequest::SpawnTab { cmd, .. } | ControlRequest::SpawnSplit { cmd, .. } => {
                if let Some(c) = cmd.as_deref().filter(|s| !s.trim().is_empty()) {
                    resources.push(edda::execution::ExecutionResource::sanitized(
                        edda::execution::ResourceKind::Process,
                        c,
                        active_scope.clone(),
                        sensitivity,
                    ));
                    c.to_owned()
                } else {
                    req.canonical_payload_string()
                }
            }
            ControlRequest::Notify { message, .. } => message.clone(),
            _ => req.canonical_payload_string(),
        };

        let (payload_hash, payload_bytes) = if let Some(ref sha) = meta.payload_sha256
            && hook == edda::execution::ExecutionHookKind::BeforeToolCall
        {
            (sha.clone(), meta.payload_bytes.max(raw_text_payload.len()))
        } else {
            (
                edda::execution::ExecutionRequest::hash_payload(raw_text_payload.as_bytes()),
                raw_text_payload.len(),
            )
        };

        let (bounded_text, text_truncated) =
            bound_redacted_preview(&raw_text_payload, MAX_CONTROL_PREVIEW_CHARS);
        let effective_truncated = meta.args_truncated || text_truncated;
        let preview_base = meta.args_preview.as_deref().unwrap_or(&bounded_text);
        let (redacted_args, args_trunc_2) =
            bound_redacted_preview(preview_base, MAX_CONTROL_PREVIEW_CHARS);
        let effective_truncated = effective_truncated || args_trunc_2;

        let tool_label = meta.tool_name.as_deref().unwrap_or(&meta.operation);
        let preview = if effective_truncated {
            format!(
                "[{tool_label} op={} truncated] {redacted_args}",
                meta.operation
            )
        } else {
            format!("[{tool_label} op={}] {redacted_args}", meta.operation)
        };

        let required_capability = match req {
            ControlRequest::Describe
            | ControlRequest::Whoami
            | ControlRequest::List
            | ControlRequest::Read { .. }
            | ControlRequest::Status { .. }
            | ControlRequest::Wait { .. } => Some(edda::execution::ExecutionCapability::ReadScope),
            ControlRequest::SpawnTab { .. } | ControlRequest::SpawnSplit { .. } => {
                Some(edda::execution::ExecutionCapability::SpawnProcess)
            }
            ControlRequest::Send { .. }
            | ControlRequest::ProposeSend { .. }
            | ControlRequest::Notify { .. } => {
                if hook == edda::execution::ExecutionHookKind::BeforeToolCall {
                    Some(edda::execution::ExecutionCapability::InvokeTool)
                } else {
                    Some(edda::execution::ExecutionCapability::WriteScope)
                }
            }
        };

        let mut scan = edda::policy::scan_and_format_paste_preview(&raw_text_payload);
        if effective_truncated {
            scan.truncated_preview = true;
        }
        let legacy_source = if origin == edda::execution::ExecutionOrigin::McpStdio {
            edda::policy::WriteSource::Mcp
        } else if matches!(req, ControlRequest::ProposeSend { .. }) {
            edda::policy::WriteSource::AgentProposal
        } else if matches!(
            req,
            ControlRequest::SpawnTab { cmd: Some(_), .. }
                | ControlRequest::SpawnSplit { cmd: Some(_), .. }
        ) {
            edda::policy::WriteSource::SpawnCommand
        } else {
            edda::policy::WriteSource::ControlApi
        };
        let legacy_hook = match hook {
            edda::execution::ExecutionHookKind::BeforeAgentWrite => {
                edda::policy::PolicyHookKind::BeforeAgentWrite
            }
            _ => edda::policy::PolicyHookKind::BeforeExternalWrite,
        };
        let prot_targets: Vec<edda::protection::ProtectionTarget> = if targets.panes.is_empty() {
            vec![edda::protection::ProtectionTarget {
                window_id: self.window_id,
                tab_id: targets.tab_ids.first().copied().unwrap_or(0),
                pane_id: 0,
                protection: targets.primary_protection,
            }]
        } else {
            self.build_protection_targets(&targets.panes)
        };
        let prot_digest =
            edda::protection::ProtectionTargetDigest::compute(self.protection_epoch, &prot_targets);
        let cmd_preview = if effective_truncated {
            None
        } else {
            Some(bound_redacted_preview(&raw_text_payload, MAX_CONTROL_PREVIEW_CHARS).0)
        };
        let legacy_policy_request = Some(edda::policy::PolicyEvaluationRequest {
            hook: legacy_hook,
            source: legacy_source,
            target_digest: prot_digest,
            targets: prot_targets,
            payload_hash: payload_hash.clone(),
            payload_bytes,
            paste_scan: Some(scan),
            has_running_process: false,
            explicit_broadcast_opt_in: false,
            has_protected_grant: primary_pane.is_some_and(|p| self.pane_allows_protected_write(p)),
            protection_change: None,
            command_preview: cmd_preview,
            shell_capable_preexec: false,
            plugin_id_actor: meta.adapter_id.clone(),
        });

        let mut exec_actor =
            edda::identity::ExecutionActor::new(identity.actor_id.clone(), identity.actor_kind);
        if let Some(display) = meta
            .provider
            .as_deref()
            .or(identity.executable_path.as_deref())
        {
            exec_actor = exec_actor.with_display_name(display);
        }

        edda::execution::ExecutionRequest {
            request_id: edda::execution::ExecutionRequestId::next(),
            hook,
            action,
            session_id,
            actor: exec_actor,
            identity,
            context: edda::execution::ExecutionContext {
                host_app_id: edda::execution::HostApplicationId::new("edda"),
                host_capabilities: vec![
                    "terminal".to_owned(),
                    "tab".to_owned(),
                    "group".to_owned(),
                    "workspace".to_owned(),
                    "process".to_owned(),
                    "pty".to_owned(),
                ],
                origin,
                scopes,
                active_scope: Some(active_scope),
                scope_target_digest,
                policy_epoch: self.protection_epoch,
                snapshot: Some(snapshot),
            },
            targets: exec_targets,
            resources,
            required_capability,
            payload_hash,
            payload_bytes,
            preview: Some(preview),
            coverage_domain: domain,
            observed_coverage,
            policy_hash: self.resolved_config_policy_hash(),
            any_protected: targets.any_protected,
            shell_capable_preexec: false,
            is_protection_downgrade: false,
            legacy_policy_request,
        }
    }
}
