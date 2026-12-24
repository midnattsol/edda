use std::collections::BTreeMap;

use edda_plugin_sdk::NegotiatedHostCapabilities;
use edda_plugin_sdk::protocol::{
    ExecutionAction, ExecutionCoverage, ExecutionHookKind, ExecutionRequest, ExecutionTarget,
    ExecutionVerdictResult, PolicyEvaluationRequest, PolicyHookKind, PolicyVerdictResult,
    ResourceKind, ScopeKind,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShieldSettings {
    pub strict_destructive_block: bool,
    pub require_confirm_on_unprotected: bool,
    pub monitor_aws_cli: bool,
    pub monitor_terraform: bool,
    pub monitor_kubectl: bool,
    pub monitor_network: bool,
    pub monitor_secrets: bool,
    pub monitor_filesystem: bool,
    pub coverage_strict_mode: bool,
    pub custom_deny_keywords: Vec<String>,
}

impl Default for ShieldSettings {
    fn default() -> Self {
        Self {
            strict_destructive_block: true,
            require_confirm_on_unprotected: false,
            monitor_aws_cli: true,
            monitor_terraform: true,
            monitor_kubectl: false,
            monitor_network: true,
            monitor_secrets: true,
            monitor_filesystem: true,
            coverage_strict_mode: false,
            custom_deny_keywords: Vec::new(),
        }
    }
}

impl ShieldSettings {
    pub fn from_map(map: &BTreeMap<String, serde_json::Value>) -> Self {
        let mut cfg = Self::default();
        if let Some(v) = map
            .get("strict_destructive_block")
            .and_then(|v| v.as_bool())
        {
            cfg.strict_destructive_block = v;
        }
        if let Some(v) = map
            .get("require_confirm_on_unprotected")
            .and_then(|v| v.as_bool())
        {
            cfg.require_confirm_on_unprotected = v;
        }
        if let Some(v) = map.get("monitor_aws_cli").and_then(|v| v.as_bool()) {
            cfg.monitor_aws_cli = v;
        }
        if let Some(v) = map.get("monitor_terraform").and_then(|v| v.as_bool()) {
            cfg.monitor_terraform = v;
        }
        if let Some(v) = map.get("monitor_kubectl").and_then(|v| v.as_bool()) {
            cfg.monitor_kubectl = v;
        }
        if let Some(v) = map.get("monitor_network").and_then(|v| v.as_bool()) {
            cfg.monitor_network = v;
        }
        if let Some(v) = map.get("monitor_secrets").and_then(|v| v.as_bool()) {
            cfg.monitor_secrets = v;
        }
        if let Some(v) = map.get("monitor_filesystem").and_then(|v| v.as_bool()) {
            cfg.monitor_filesystem = v;
        }
        if let Some(v) = map.get("coverage_strict_mode").and_then(|v| v.as_bool()) {
            cfg.coverage_strict_mode = v;
        }
        if let Some(raw) = map.get("custom_deny_keywords").and_then(|v| v.as_str()) {
            cfg.custom_deny_keywords = raw
                .split(',')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
        }
        cfg
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PatternMatch {
    code: &'static str,
    rule_summary_en: String,
    rule_summary_es: String,
}

fn contains_token_pair(haystack: &str, a: &str, b: &str) -> bool {
    haystack.contains(a) && haystack.contains(b)
}

fn inspect_text_rules(text: &str, cfg: &ShieldSettings) -> Option<PatternMatch> {
    let lower = text.to_ascii_lowercase();

    for kw in &cfg.custom_deny_keywords {
        if lower.contains(kw.as_str()) {
            return Some(PatternMatch {
                code: "aws_shield_custom_keyword",
                rule_summary_en: format!("matched custom guarded keyword '{kw}'"),
                rule_summary_es: format!("coincidió con la palabra clave vigilada '{kw}'"),
            });
        }
    }

    if cfg.monitor_aws_cli && lower.contains("aws ") {
        const AWS_DESTRUCTIVE_VERBS: &[(&str, &str)] = &[
            ("ec2 terminate-instances", "EC2 instance termination"),
            ("ec2 delete-vpc", "VPC deletion"),
            ("ec2 delete-security-group", "security group deletion"),
            (
                "cloudformation delete-stack",
                "CloudFormation stack deletion",
            ),
            ("rds delete-db-instance", "RDS database instance deletion"),
            ("rds delete-db-cluster", "RDS database cluster deletion"),
            ("s3 rb", "S3 bucket deletion"),
            ("iam delete-role", "IAM role deletion"),
            ("iam delete-user", "IAM user deletion"),
            ("iam delete-policy", "IAM policy deletion"),
            ("eks delete-cluster", "EKS cluster deletion"),
            ("dynamodb delete-table", "DynamoDB table deletion"),
            ("kms schedule-key-deletion", "KMS key deletion scheduling"),
            ("lambda delete-function", "Lambda function deletion"),
            (
                "secretsmanager delete-secret",
                "Secrets Manager secret deletion",
            ),
        ];

        for (needle, desc) in AWS_DESTRUCTIVE_VERBS {
            if lower.contains(needle) {
                return Some(PatternMatch {
                    code: "aws_shield_destructive_cli",
                    rule_summary_en: format!("destructive AWS CLI operation ({desc}: '{needle}')"),
                    rule_summary_es: format!(
                        "operación destructiva de AWS CLI ({desc}: '{needle}')"
                    ),
                });
            }
        }

        if contains_token_pair(&lower, "s3 rm", "--recursive")
            || contains_token_pair(&lower, "s3 sync", "--delete")
        {
            return Some(PatternMatch {
                code: "aws_shield_s3_bulk_delete",
                rule_summary_en: "recursive or --delete S3 object removal".to_owned(),
                rule_summary_es: "eliminación recursiva o con --delete en S3".to_owned(),
            });
        }
    }

    if cfg.monitor_terraform {
        if lower.contains("terraform destroy")
            || lower.contains("tofu destroy")
            || lower.contains("cdk destroy")
            || lower.contains("pulumi destroy")
        {
            return Some(PatternMatch {
                code: "aws_shield_iac_destroy",
                rule_summary_en: "infrastructure destroy command (terraform/tofu/cdk/pulumi)"
                    .to_owned(),
                rule_summary_es: "comando destroy de infraestructura (terraform/tofu/cdk/pulumi)"
                    .to_owned(),
            });
        }
        if (lower.contains("terraform apply") || lower.contains("tofu apply"))
            && lower.contains("-auto-approve")
        {
            return Some(PatternMatch {
                code: "aws_shield_iac_auto_approve",
                rule_summary_en: "non-interactive IaC apply with -auto-approve".to_owned(),
                rule_summary_es: "apply de IaC no interactivo con -auto-approve".to_owned(),
            });
        }
    }

    if cfg.monitor_kubectl
        && (lower.contains("kubectl delete namespace")
            || lower.contains("kubectl delete ns")
            || contains_token_pair(&lower, "kubectl delete", "--all")
            || lower.contains("helm uninstall"))
    {
        return Some(PatternMatch {
            code: "aws_shield_k8s_destructive",
            rule_summary_en: "destructive Kubernetes/Helm deletion command".to_owned(),
            rule_summary_es: "comando destructivo de eliminación en Kubernetes/Helm".to_owned(),
        });
    }

    None
}

fn contains_inline_secret_pattern(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    text.contains("AKIA")
        || text.contains("ASIA")
        || text.contains("BEGIN RSA PRIVATE KEY")
        || text.contains("BEGIN OPENSSH PRIVATE KEY")
        || lower.contains("aws_secret_access_key=")
        || lower.contains("aws_session_token=")
}

fn is_sensitive_cloud_path(raw_path: &str) -> Option<&'static str> {
    let norm = raw_path.replace('\\', "/").to_ascii_lowercase();
    const SENSITIVE_PATTERNS: &[(&str, &str)] = &[
        (".aws/credentials", "AWS credentials file"),
        (".aws/config", "AWS CLI configuration"),
        (".ssh/", "SSH private key/config directory"),
        (".gnupg/", "GPG keyring directory"),
        ("terraform.tfstate", "Terraform state file"),
        (".tfvars", "Terraform variables file"),
        (".kube/config", "Kubernetes kubeconfig"),
        ("kubeconfig", "Kubernetes kubeconfig"),
        ("id_rsa", "SSH private key"),
        ("id_ed25519", "SSH private key"),
        ("/etc/shadow", "OS shadow password file"),
        ("/etc/passwd", "OS passwd file"),
    ];
    for (pat, label) in SENSITIVE_PATTERNS {
        if norm.contains(pat) {
            return Some(label);
        }
    }
    if norm == ".env" || norm.ends_with("/.env") || norm.contains("/.env.") {
        return Some("environment secrets file");
    }
    None
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    h == "localhost" || h == "127.0.0.1" || h == "::1" || h.ends_with(".local")
}

fn is_cloud_metadata_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    matches!(
        h.as_str(),
        "169.254.169.254" | "169.254.170.2" | "metadata.google.internal" | "100.100.100.200"
    ) || h.contains("fd00:ec2::254")
}

fn extract_candidate_text_legacy(req: &PolicyEvaluationRequest) -> String {
    let mut parts = Vec::new();
    if let Some(scan) = &req.paste_scan
        && !scan.preview.is_empty()
    {
        parts.push(scan.preview.as_str());
    }
    if let Some(cmd) = &req.command_preview
        && !cmd.is_empty()
    {
        parts.push(cmd.as_str());
    }
    parts.join("\n")
}

fn extract_candidate_text_v11(req: &ExecutionRequest) -> String {
    let mut parts = Vec::new();
    if let Some(preview) = &req.preview
        && !preview.is_empty()
    {
        parts.push(preview.clone());
    }
    for target in &req.targets {
        match target {
            ExecutionTarget::Process { program, .. } => parts.push(program.clone()),
            ExecutionTarget::FilePath { path, resolved } => {
                parts.push(path.clone());
                if let Some(r) = resolved {
                    parts.push(r.clone());
                }
            }
            ExecutionTarget::NetworkEndpoint { host, port, scheme } => {
                parts.push(format!("{scheme}://{host}:{port}"));
            }
            ExecutionTarget::SecretRef { ref_id, .. } => parts.push(ref_id.clone()),
            _ => {}
        }
    }
    for res in &req.resources {
        parts.push(res.uri_or_id.clone());
    }
    if let Some(legacy) = &req.legacy_policy_request {
        let legacy_text = extract_candidate_text_legacy(legacy);
        if !legacy_text.is_empty() {
            parts.push(legacy_text);
        }
    }
    parts.join("\n")
}

fn scope_surface_label(
    req: &ExecutionRequest,
    host_caps: &NegotiatedHostCapabilities,
    spanish: bool,
) -> &'static str {
    let has_terminal_surface = host_caps.supports_terminal
        || host_caps.supports_tab
        || req.has_host_capability("terminal")
        || req.has_host_capability("tab")
        || req.has_scope_kind(&ScopeKind::Terminal)
        || req.has_scope_kind(&ScopeKind::Tab);
    if has_terminal_surface {
        return if spanish {
            "terminal protegida"
        } else {
            "protected terminal"
        };
    }

    let has_workspace_surface = host_caps.supports_workspace
        || host_caps.supports_agent
        || req.has_host_capability("workspace")
        || req.has_host_capability("agent")
        || req.has_scope_kind(&ScopeKind::Workspace)
        || req.has_scope_kind(&ScopeKind::Agent);
    if has_workspace_surface {
        return if spanish {
            "espacio de trabajo/agente protegido"
        } else {
            "protected workspace/agent"
        };
    }

    if spanish {
        "ámbito protegido"
    } else {
        "protected scope"
    }
}

fn is_request_protected(req: &ExecutionRequest) -> bool {
    if req.any_protected {
        return true;
    }
    if req.targets.iter().any(|t| match t {
        ExecutionTarget::Scope { protection, .. } | ExecutionTarget::Pane { protection, .. } => {
            protection.protected
        }
        _ => false,
    }) {
        return true;
    }
    if let Some(snap) = &req.context.snapshot
        && let Some(active) = &req.context.active_scope
        && snap
            .find_scope(active)
            .is_some_and(|n| n.protection.protected)
    {
        return true;
    }
    false
}

fn is_mutating_or_privileged_hook(hook: ExecutionHookKind, action: ExecutionAction) -> bool {
    matches!(
        hook,
        ExecutionHookKind::BeforePaste
            | ExecutionHookKind::BeforeBroadcast
            | ExecutionHookKind::BeforeAgentWrite
            | ExecutionHookKind::BeforeExternalWrite
            | ExecutionHookKind::BeforeCommand
            | ExecutionHookKind::BeforeProcessSpawn
            | ExecutionHookKind::BeforeToolCall
            | ExecutionHookKind::BeforeAgentAction
            | ExecutionHookKind::BeforeNetworkRequest
            | ExecutionHookKind::BeforeFileWrite
            | ExecutionHookKind::BeforeFileDelete
            | ExecutionHookKind::BeforeSecretAccess
            | ExecutionHookKind::BeforePrivilegeChange
            | ExecutionHookKind::BeforePolicyChange
    ) || !matches!(
        action,
        ExecutionAction::FileRead | ExecutionAction::CloseSession
    )
}

pub fn evaluate_policy(
    req: &PolicyEvaluationRequest,
    cfg: &ShieldSettings,
    spanish: bool,
) -> PolicyVerdictResult {
    let any_protected = req.any_target_protected();
    let candidate = extract_candidate_text_legacy(req);

    if let Some(matched) = inspect_text_rules(&candidate, cfg) {
        if any_protected {
            if cfg.strict_destructive_block {
                let reason = if spanish {
                    format!(
                        "AWS Shield bloqueó la operación en terminal protegida: {}.",
                        matched.rule_summary_es
                    )
                } else {
                    format!(
                        "AWS Shield blocked operation on protected terminal: {}.",
                        matched.rule_summary_en
                    )
                };
                return PolicyVerdictResult::deny(reason, matched.code);
            }
            let reason = if spanish {
                format!(
                    "AWS Shield solicita confirmación en terminal protegida: {}.",
                    matched.rule_summary_es
                )
            } else {
                format!(
                    "AWS Shield requires confirmation on protected terminal: {}.",
                    matched.rule_summary_en
                )
            };
            return PolicyVerdictResult::confirm(reason, matched.code);
        }

        if cfg.require_confirm_on_unprotected {
            let reason = if spanish {
                format!(
                    "AWS Shield solicita confirmación (regla global): {}.",
                    matched.rule_summary_es
                )
            } else {
                format!(
                    "AWS Shield requires confirmation (global rule): {}.",
                    matched.rule_summary_en
                )
            };
            return PolicyVerdictResult::confirm(reason, matched.code);
        }
    }

    if any_protected
        && (req
            .paste_scan
            .as_ref()
            .is_some_and(|s| s.truncated_scan || s.truncated_preview)
            || req.command_preview.as_deref() == Some("") && req.payload_bytes > 0)
    {
        let reason = if spanish {
            "AWS Shield no pudo revisar todo el contenido. Comprueba el texto antes de enviarlo."
        } else {
            "AWS Shield could not review the full input. Check the text before sending."
        };
        return PolicyVerdictResult::confirm(reason, "aws_shield_incomplete_preview");
    }

    match req.hook {
        PolicyHookKind::BeforeBroadcast if any_protected => {
            if cfg.strict_destructive_block && !req.explicit_broadcast_opt_in {
                let reason = if spanish {
                    "AWS Shield bloquea envíos colectivos sin confirmación explícita hacia terminales protegidas."
                } else {
                    "AWS Shield denies unconfirmed broadcast targeting protected terminals."
                };
                PolicyVerdictResult::deny(reason, "aws_shield_broadcast_protected")
            } else {
                let reason = if spanish {
                    "AWS Shield: el envío colectivo incluye terminales protegidas."
                } else {
                    "AWS Shield: broadcast includes protected terminals."
                };
                PolicyVerdictResult::confirm(reason, "aws_shield_broadcast_confirm")
            }
        }
        PolicyHookKind::BeforeAgentWrite | PolicyHookKind::BeforeExternalWrite if any_protected => {
            let reason = if spanish {
                format!(
                    "AWS Shield: escritura externa/agente ({:?}) hacia {} destino(s) protegido(s).",
                    req.source,
                    req.targets.len()
                )
            } else {
                format!(
                    "AWS Shield: external/agent write ({:?}) targeting {} protected terminal(s).",
                    req.source,
                    req.targets.len()
                )
            };
            PolicyVerdictResult::confirm(reason, "aws_shield_protected_external_write")
        }
        PolicyHookKind::BeforeCommand if any_protected && !req.shell_capable_preexec => {
            let reason = if spanish {
                "AWS Shield: la shell actual no soporta bloqueo pre-ejecución fiable; se solicita confirmación."
            } else {
                "AWS Shield: active shell lacks reliable pre-exec blocking; confirmation required."
            };
            PolicyVerdictResult::confirm(reason, "aws_shield_shell_preexec_limited")
        }
        _ => PolicyVerdictResult::allow(),
    }
}

mod execution;
pub use execution::*;
