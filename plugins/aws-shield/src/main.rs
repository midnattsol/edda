mod rules;

use std::collections::BTreeMap;

use edda_plugin_sdk::protocol::{
    EffectiveProtection, ExecutionAction, ExecutionContext, ExecutionCoverage, ExecutionHookKind,
    ExecutionOrigin, ExecutionRequest, ExecutionRequestId, ExecutionSessionId, ExecutionTarget,
    HostApplicationId, PasteScanResult, PolicyHookKind, ProtectionOrigin, ProtectionOverride,
    ProtectionTarget, ProtectionTargetDigest, ScopeRef, ScopeTargetDigest, WriteSource,
};
use edda_plugin_sdk::{
    CoverageDomain, DispatchedEvent, ExecutionActor, ExecutionActorKind, ExecutionEvaluateParams,
    ExecutionIdentity, ExecutionPluginHandler, ExecutionVerdictResult, InitializeParamsV11,
    InitializeResult, NegotiatedHostCapabilities, NotificationLevel, PluginClient, PluginContext,
    PolicyEvaluationRequest, PolicyVerdictResult, RPC_PROTOCOL_VERSION, RPC_PROTOCOL_VERSION_1_1,
    RpcErrorObject,
};

use rules::{ShieldSettings, evaluate_execution, evaluate_policy};

struct AwsShieldPlugin {
    settings: ShieldSettings,
    host_caps: NegotiatedHostCapabilities,
    evaluations: u64,
    observations: u64,
}

impl AwsShieldPlugin {
    fn new() -> Self {
        Self {
            settings: ShieldSettings::default(),
            host_caps: NegotiatedHostCapabilities::default(),
            evaluations: 0,
            observations: 0,
        }
    }

    fn active_settings(&self, ctx: &PluginContext) -> ShieldSettings {
        let mut current_map = BTreeMap::new();
        for key in [
            "strict_destructive_block",
            "require_confirm_on_unprotected",
            "monitor_aws_cli",
            "monitor_terraform",
            "monitor_kubectl",
            "monitor_network",
            "monitor_secrets",
            "monitor_filesystem",
            "coverage_strict_mode",
            "custom_deny_keywords",
        ] {
            if let Some(val) = ctx.setting(key) {
                current_map.insert(key.to_owned(), val);
            }
        }
        if current_map.is_empty() {
            self.settings.clone()
        } else {
            ShieldSettings::from_map(&current_map)
        }
    }

    fn run_synthetic_samples(&self, spanish: bool) -> serde_json::Value {
        let prot = EffectiveProtection {
            protected: true,
            origin: ProtectionOrigin::TabOverride,
            override_mode: ProtectionOverride::Protected,
        };
        let target = ProtectionTarget {
            window_id: 1,
            tab_id: 1,
            pane_id: 1,
            protection: prot,
        };
        let digest = ProtectionTargetDigest {
            epoch: 1,
            target_count: 1,
            sha256_hex: "00".repeat(32),
        };

        let make_paste_req = |sample: &str| PolicyEvaluationRequest {
            hook: PolicyHookKind::BeforePaste,
            source: WriteSource::Paste,
            target_digest: digest.clone(),
            targets: vec![target],
            payload_hash: "11".repeat(32),
            payload_bytes: sample.len(),
            paste_scan: Some(PasteScanResult {
                total_bytes: sample.len(),
                scanned_bytes: sample.len(),
                line_count: sample.lines().count().max(1),
                is_multiline: sample.contains('\n'),
                has_dangerous_control: false,
                truncated_scan: false,
                truncated_preview: false,
                preview: sample.to_owned(),
            }),
            has_running_process: false,
            explicit_broadcast_opt_in: false,
            has_protected_grant: false,
            protection_change: None,
            command_preview: None,
            shell_capable_preexec: true,
            plugin_id_actor: None,
        };

        let benign = evaluate_policy(
            &make_paste_req("aws s3 ls\nterraform plan"),
            &self.settings,
            spanish,
        );
        let destructive_aws = evaluate_policy(
            &make_paste_req("aws ec2 terminate-instances --instance-ids i-0123456789abcdef0"),
            &self.settings,
            spanish,
        );
        let destructive_tf = evaluate_policy(
            &make_paste_req("terraform destroy -auto-approve"),
            &self.settings,
            spanish,
        );

        let ws_scope = ScopeRef::workspace("synthetic-ws");
        let exec_req = ExecutionRequest {
            request_id: ExecutionRequestId(1),
            hook: ExecutionHookKind::BeforeToolCall,
            action: ExecutionAction::ToolCall,
            session_id: ExecutionSessionId::new("synthetic-session"),
            actor: ExecutionActor::new("agent:synthetic", ExecutionActorKind::AgentAdapter),
            identity: ExecutionIdentity::declared(
                "agent:synthetic",
                ExecutionActorKind::AgentAdapter,
            ),
            context: ExecutionContext {
                host_app_id: HostApplicationId::new(
                    self.host_caps
                        .host_app_id
                        .as_deref()
                        .unwrap_or("synthetic-host"),
                ),
                host_capabilities: self.host_caps.host_capabilities.clone(),
                origin: ExecutionOrigin::HeadlessHost,
                scopes: vec![ws_scope.clone()],
                active_scope: Some(ws_scope.clone()),
                scope_target_digest: ScopeTargetDigest::compute(1, &[(ws_scope.clone(), prot)]),
                policy_epoch: 1,
                snapshot: None,
            },
            targets: vec![ExecutionTarget::Scope {
                scope: ws_scope,
                protection: prot,
            }],
            resources: Vec::new(),
            required_capability: None,
            payload_hash: "22".repeat(32),
            payload_bytes: 18,
            preview: Some("aws s3 rb s3://demo".to_owned()),
            coverage_domain: CoverageDomain::ToolCall,
            observed_coverage: ExecutionCoverage::Cooperative,
            policy_hash: "33".repeat(32),
            any_protected: true,
            shell_capable_preexec: true,
            is_protection_downgrade: false,
            legacy_policy_request: None,
        };
        let v11_sample = evaluate_execution(&exec_req, &self.host_caps, &self.settings, spanish);

        serde_json::json!({
            "offline_synthetic": true,
            "host_app_id": self.host_caps.host_app_id,
            "host_capabilities": self.host_caps.host_capabilities,
            "samples": [
                { "input": "aws s3 ls / terraform plan", "verdict": benign },
                { "input": "aws ec2 terminate-instances ...", "verdict": destructive_aws },
                { "input": "terraform destroy -auto-approve", "verdict": destructive_tf },
            ],
            "v11_sample": v11_sample,
        })
    }
}

impl ExecutionPluginHandler for AwsShieldPlugin {
    fn on_initialize(
        &mut self,
        ctx: &PluginContext,
        params: &InitializeParamsV11,
    ) -> Result<InitializeResult, RpcErrorObject> {
        self.settings = ShieldSettings::from_map(&params.settings);
        let proto = if params.protocol_version.trim() == RPC_PROTOCOL_VERSION {
            RPC_PROTOCOL_VERSION.to_owned()
        } else {
            RPC_PROTOCOL_VERSION_1_1.to_owned()
        };
        self.host_caps = NegotiatedHostCapabilities::from_raw(
            params.host_app_id.clone(),
            proto.clone(),
            params.host_capabilities.clone(),
        );
        ctx.log_diag(&format!(
            "[aws-shield] initialized v2 offline guardrail (proto={}, host={:?}, host_caps={:?}, strict={}, cov_strict={})",
            proto,
            self.host_caps.host_app_id,
            self.host_caps.host_capabilities,
            self.settings.strict_destructive_block,
            self.settings.coverage_strict_mode,
        ));
        Ok(InitializeResult {
            protocol_version: Some(proto),
            name: Some("AWS Shield".to_owned()),
            version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            capabilities: params.granted_capabilities.clone(),
            policies: vec![
                "before_paste".to_owned(),
                "before_broadcast".to_owned(),
                "before_external_write".to_owned(),
                "before_agent_write".to_owned(),
                "before_command".to_owned(),
                "before_tool_call".to_owned(),
                "before_process_spawn".to_owned(),
                "before_file_write".to_owned(),
                "before_file_delete".to_owned(),
                "before_network_request".to_owned(),
                "before_secret_access".to_owned(),
                "after_action".to_owned(),
            ],
        })
    }

    fn on_command(
        &mut self,
        ctx: &PluginContext,
        command_id: &str,
        _args: serde_json::Value,
    ) -> Result<serde_json::Value, RpcErrorObject> {
        let spanish = ctx.is_spanish();
        match command_id {
            "audit_rules" => {
                let active_cfg = self.active_settings(ctx);
                let msg = if spanish {
                    format!(
                        "AWS Shield v2 activo (sin SDK/red): estricto={}, cov_estricta={}, aws_cli={}, terraform={}, kubectl={}, red={}, secretos={}, archivos={}, evaluaciones={}, observaciones={}",
                        active_cfg.strict_destructive_block,
                        active_cfg.coverage_strict_mode,
                        active_cfg.monitor_aws_cli,
                        active_cfg.monitor_terraform,
                        active_cfg.monitor_kubectl,
                        active_cfg.monitor_network,
                        active_cfg.monitor_secrets,
                        active_cfg.monitor_filesystem,
                        self.evaluations,
                        self.observations
                    )
                } else {
                    format!(
                        "AWS Shield v2 active (offline-only): strict={}, coverage_strict={}, aws_cli={}, terraform={}, kubectl={}, network={}, secrets={}, fs={}, evaluations={}, observations={}",
                        active_cfg.strict_destructive_block,
                        active_cfg.coverage_strict_mode,
                        active_cfg.monitor_aws_cli,
                        active_cfg.monitor_terraform,
                        active_cfg.monitor_kubectl,
                        active_cfg.monitor_network,
                        active_cfg.monitor_secrets,
                        active_cfg.monitor_filesystem,
                        self.evaluations,
                        self.observations
                    )
                };
                if ctx.has_capability("ui.notify") {
                    let _ = ctx.notify(NotificationLevel::Info, "AWS Shield", &msg);
                }

                Ok(serde_json::json!({
                    "offline_only": true,
                    "protocol_version": self.host_caps.protocol_version,
                    "host_app_id": self.host_caps.host_app_id,
                    "host_capabilities": self.host_caps.host_capabilities,
                    "strict_destructive_block": active_cfg.strict_destructive_block,
                    "require_confirm_on_unprotected": active_cfg.require_confirm_on_unprotected,
                    "monitor_aws_cli": active_cfg.monitor_aws_cli,
                    "monitor_terraform": active_cfg.monitor_terraform,
                    "monitor_kubectl": active_cfg.monitor_kubectl,
                    "monitor_network": active_cfg.monitor_network,
                    "monitor_secrets": active_cfg.monitor_secrets,
                    "monitor_filesystem": active_cfg.monitor_filesystem,
                    "coverage_strict_mode": active_cfg.coverage_strict_mode,
                    "custom_deny_keywords": active_cfg.custom_deny_keywords,
                    "evaluations": self.evaluations,
                    "observations": self.observations,
                }))
            }
            "evaluate_sample" => {
                let report = self.run_synthetic_samples(spanish);
                if ctx.has_capability("ui.notify") {
                    let body = if spanish {
                        "Autocomprobación sintética de AWS Shield v2 completada (0 llamadas a AWS)."
                    } else {
                        "AWS Shield v2 synthetic policy self-check completed (0 real AWS calls)."
                    };
                    let _ = ctx.notify(NotificationLevel::Info, "AWS Shield", body);
                }
                Ok(report)
            }
            other => Err(RpcErrorObject::method_not_found(other)),
        }
    }

    fn on_policy_evaluate(
        &mut self,
        ctx: &PluginContext,
        req: &PolicyEvaluationRequest,
    ) -> Result<PolicyVerdictResult, RpcErrorObject> {
        self.evaluations = self.evaluations.saturating_add(1);
        let cfg = self.active_settings(ctx);
        Ok(evaluate_policy(req, &cfg, ctx.is_spanish()))
    }

    fn on_execution_evaluate(
        &mut self,
        ctx: &PluginContext,
        params: &ExecutionEvaluateParams,
    ) -> Result<ExecutionVerdictResult, RpcErrorObject> {
        if params.request.hook.is_post_hoc() {
            self.observations = self.observations.saturating_add(1);
        } else {
            self.evaluations = self.evaluations.saturating_add(1);
        }
        let cfg = self.active_settings(ctx);
        Ok(evaluate_execution(
            &params.request,
            &self.host_caps,
            &cfg,
            ctx.is_spanish(),
        ))
    }

    fn on_event(&mut self, ctx: &PluginContext, event: &DispatchedEvent) {
        ctx.log_diag(&format!(
            "[aws-shield] observed event seq={} topic={}",
            event.seq,
            event.topic.as_topic()
        ));
    }

    fn on_shutdown(&mut self, ctx: &PluginContext) {
        ctx.log_diag("[aws-shield] shutting down cleanly");
    }
}

fn main() {
    let mut plugin = AwsShieldPlugin::new();
    if let Err(err) = PluginClient::run_execution_stdio(&mut plugin) {
        eprintln!("[aws-shield] fatal RPC error: {err}");
        std::process::exit(1);
    }
}
