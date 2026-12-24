use super::*;

pub(super) struct ClassifiedClaudeTool {
    hook: ExecutionHookKind,
    pub(super) action: ExecutionAction,
    domain: CoverageDomain,
    required_capability: Option<ExecutionCapability>,
    preview: String,
    targets: Vec<ExecutionTarget>,
    resources: Vec<ExecutionResource>,
    scope: ScopeRef,
}

pub(super) fn classify_claude_tool(
    tool_name: &str,
    tool_input: &serde_json::Value,
) -> ClassifiedClaudeTool {
    let scope = ScopeRef::agent(ADAPTER_SHORT_ID);
    let mut targets = Vec::new();
    let mut resources = Vec::new();

    match tool_name {
        "Bash" | "Shell" => {
            let cmd = tool_input
                .get("command")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            let preview = if cmd.is_empty() {
                tool_input.to_string()
            } else {
                cmd
            };
            resources.push(ExecutionResource {
                kind: ResourceKind::Tool,
                uri_or_id: format!("claude://tool/{tool_name}"),
                scope: scope.clone(),
                sensitivity: SensitivityTier::Internal,
            });
            ClassifiedClaudeTool {
                hook: ExecutionHookKind::BeforeCommand,
                action: ExecutionAction::ShellCommand,
                domain: CoverageDomain::CommandExec,
                required_capability: Some(ExecutionCapability::InvokeTool),
                preview,
                targets,
                resources,
                scope,
            }
        }
        "Write" | "Edit" | "MultiEdit" | "NotebookEdit" => {
            let path = tool_input
                .get("file_path")
                .or_else(|| tool_input.get("notebook_path"))
                .or_else(|| tool_input.get("path"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            if !path.is_empty() {
                targets.push(ExecutionTarget::FilePath {
                    path: path.clone(),
                    resolved: None,
                });
                resources.push(ExecutionResource {
                    kind: ResourceKind::File,
                    uri_or_id: path.clone(),
                    scope: scope.clone(),
                    sensitivity: SensitivityTier::Confidential,
                });
            }
            let preview = if path.is_empty() {
                format!("{tool_name}: {}", tool_input)
            } else {
                format!("{tool_name} {path}")
            };
            ClassifiedClaudeTool {
                hook: ExecutionHookKind::BeforeFileWrite,
                action: ExecutionAction::FileWrite,
                domain: CoverageDomain::FileSystem,
                required_capability: Some(ExecutionCapability::AccessFile),
                preview,
                targets,
                resources,
                scope,
            }
        }
        "Read" | "Glob" | "Grep" => {
            let path = tool_input
                .get("file_path")
                .or_else(|| tool_input.get("path"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            if !path.is_empty() {
                targets.push(ExecutionTarget::FilePath {
                    path: path.clone(),
                    resolved: None,
                });
                resources.push(ExecutionResource {
                    kind: ResourceKind::File,
                    uri_or_id: path.clone(),
                    scope: scope.clone(),
                    sensitivity: SensitivityTier::Internal,
                });
            }
            let preview = if path.is_empty() {
                format!("{tool_name}: {}", tool_input)
            } else {
                format!("{tool_name} {path}")
            };
            ClassifiedClaudeTool {
                hook: ExecutionHookKind::BeforeFileRead,
                action: ExecutionAction::FileRead,
                domain: CoverageDomain::FileSystem,
                required_capability: Some(ExecutionCapability::AccessFile),
                preview,
                targets,
                resources,
                scope,
            }
        }
        "Delete" | "Remove" => {
            let path = tool_input
                .get("file_path")
                .or_else(|| tool_input.get("path"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            if !path.is_empty() {
                targets.push(ExecutionTarget::FilePath {
                    path: path.clone(),
                    resolved: None,
                });
                resources.push(ExecutionResource {
                    kind: ResourceKind::File,
                    uri_or_id: path.clone(),
                    scope: scope.clone(),
                    sensitivity: SensitivityTier::Protected,
                });
            }
            let preview = if path.is_empty() {
                format!("{tool_name}: {}", tool_input)
            } else {
                format!("{tool_name} {path}")
            };
            ClassifiedClaudeTool {
                hook: ExecutionHookKind::BeforeFileDelete,
                action: ExecutionAction::FileDelete,
                domain: CoverageDomain::FileSystem,
                required_capability: Some(ExecutionCapability::AccessFile),
                preview,
                targets,
                resources,
                scope,
            }
        }
        "WebFetch" | "WebSearch" => {
            let url = tool_input
                .get("url")
                .or_else(|| tool_input.get("query"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_owned();
            if let Some(host) = extract_url_host(&url) {
                let scheme = if url.starts_with("http://") {
                    "http"
                } else {
                    "https"
                };
                let port = if scheme == "http" { 80 } else { 443 };
                targets.push(ExecutionTarget::NetworkEndpoint {
                    host: host.clone(),
                    port,
                    scheme: scheme.to_owned(),
                });
                resources.push(ExecutionResource {
                    kind: ResourceKind::NetworkEndpoint,
                    uri_or_id: format!("{scheme}://{host}:{port}"),
                    scope: scope.clone(),
                    sensitivity: SensitivityTier::Internal,
                });
            }
            let preview = format!("{tool_name} {url}");
            ClassifiedClaudeTool {
                hook: ExecutionHookKind::BeforeNetworkRequest,
                action: ExecutionAction::NetworkRequest,
                domain: CoverageDomain::Network,
                required_capability: Some(ExecutionCapability::AccessNetwork),
                preview,
                targets,
                resources,
                scope,
            }
        }
        other => {
            let preview = format!("{other} {}", tool_input);
            resources.push(ExecutionResource {
                kind: ResourceKind::Tool,
                uri_or_id: format!("claude://tool/{other}"),
                scope: scope.clone(),
                sensitivity: SensitivityTier::Internal,
            });
            ClassifiedClaudeTool {
                hook: ExecutionHookKind::BeforeToolCall,
                action: ExecutionAction::ToolCall,
                domain: CoverageDomain::ToolCall,
                required_capability: Some(ExecutionCapability::InvokeTool),
                preview,
                targets,
                resources,
                scope,
            }
        }
    }
}

fn extract_url_host(raw: &str) -> Option<String> {
    let rest = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))?;
    let authority = rest.split('/').next()?;
    let host = authority.split(':').next()?.trim();
    if host.is_empty() {
        None
    } else {
        Some(host.to_owned())
    }
}

pub fn build_execution_request(input: &ClaudeHookInput, opts: &HookOptions) -> ExecutionRequest {
    let req_id = ExecutionRequestId(REQUEST_SEQ.fetch_add(1, Ordering::Relaxed));
    let tool_name = input.tool_name.as_deref().unwrap_or("unknown");
    let ClassifiedClaudeTool {
        hook,
        action,
        domain,
        required_capability: required_cap,
        preview,
        mut targets,
        resources,
        scope: agent_scope,
    } = classify_claude_tool(tool_name, &input.tool_input);

    let protection = EffectiveProtection {
        protected: opts.protected_scope,
        origin: if opts.protected_scope {
            ProtectionOrigin::WorkspaceRule
        } else {
            ProtectionOrigin::None
        },
        override_mode: if opts.protected_scope {
            ProtectionOverride::Protected
        } else {
            ProtectionOverride::Inherit
        },
    };
    targets.push(ExecutionTarget::Scope {
        scope: agent_scope.clone(),
        protection,
    });

    let session_id = effective_session_id(input.session_id.as_deref());

    let mut identity = ExecutionIdentity::declared(
        format!("adapter:{ADAPTER_SHORT_ID}"),
        ExecutionActorKind::AgentAdapter,
    );
    identity.os_pid = Some(std::process::id());
    identity.adapter_id = Some(ADAPTER_ID.to_owned());
    identity.channel_id = Some("claude_code_hook".to_owned());

    let scopes = vec![ScopeRef::session(session_id.as_str()), agent_scope.clone()];
    let digest = ScopeTargetDigest::compute(
        1,
        &[
            (ScopeRef::session(session_id.as_str()), protection),
            (agent_scope.clone(), protection),
        ],
    );

    let payload_bytes = preview.len();
    let payload_hash = ExecutionRequest::hash_payload(preview.as_bytes());

    ExecutionRequest {
        request_id: req_id,
        hook,
        action,
        session_id,
        actor: ExecutionActor::new(
            format!("adapter:{ADAPTER_SHORT_ID}"),
            ExecutionActorKind::AgentAdapter,
        )
        .with_display_name(AGENT_NAME),
        identity,
        context: ExecutionContext {
            host_app_id: HostApplicationId::new(opts.host_app_id.as_str()),
            host_capabilities: opts.host_capabilities.clone(),
            origin: ExecutionOrigin::AgentHook,
            scopes,
            active_scope: Some(agent_scope),
            scope_target_digest: digest,
            policy_epoch: 1,
            snapshot: None,
        },
        targets,
        resources,
        required_capability: required_cap,
        payload_hash,
        payload_bytes,
        preview: Some(preview),
        coverage_domain: domain,
        observed_coverage: ExecutionCoverage::Cooperative,
        policy_hash: sha256_hex(b"claude-code-adapter-v1"),
        any_protected: opts.protected_scope,
        shell_capable_preexec: true,
        is_protection_downgrade: false,
        legacy_policy_request: None,
    }
}
