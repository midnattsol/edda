use super::*;

/// Cross-host v1.1 Execution API evaluation inspecting `host_capabilities`, `scopes`,
/// `ExecutionCoverage`, and all configured AWS Shield v2 guardrail categories.
pub fn evaluate_execution(
    req: &ExecutionRequest,
    host_caps: &NegotiatedHostCapabilities,
    cfg: &ShieldSettings,
    spanish: bool,
) -> ExecutionVerdictResult {
    if req.hook.is_post_hoc() {
        return ExecutionVerdictResult::allow().with_coverage(req.observed_coverage);
    }

    let any_protected = is_request_protected(req);
    let surface = scope_surface_label(req, host_caps, spanish);

    // 1. Coverage-aware strict mode: fail closed when pre-exec enforcement coverage is missing or degraded.
    if cfg.coverage_strict_mode && !req.observed_coverage.can_block_pre_exec() {
        let mutating = is_mutating_or_privileged_hook(req.hook, req.action);
        let severe_gap = matches!(
            req.observed_coverage,
            ExecutionCoverage::Degraded
                | ExecutionCoverage::Unavailable
                | ExecutionCoverage::Unsupported
                | ExecutionCoverage::Unknown
        );
        if severe_gap || (req.observed_coverage == ExecutionCoverage::Observed && mutating) {
            let code = if severe_gap {
                "aws_shield_coverage_strict_unavailable"
            } else {
                "aws_shield_coverage_strict_observed"
            };
            if cfg.strict_destructive_block && (severe_gap || any_protected || mutating) {
                let reason = if spanish {
                    format!(
                        "AWS Shield (modo estricto de cobertura) bloqueó la operación con cobertura '{}'.",
                        req.observed_coverage
                    )
                } else {
                    format!(
                        "AWS Shield coverage strict mode denied execution with '{}' coverage.",
                        req.observed_coverage
                    )
                };
                return ExecutionVerdictResult::deny(reason, code)
                    .with_coverage(req.observed_coverage);
            }
            let reason = if spanish {
                format!(
                    "AWS Shield solicita confirmación por cobertura '{}'.",
                    req.observed_coverage
                )
            } else {
                format!(
                    "AWS Shield requires confirmation due to '{}' coverage.",
                    req.observed_coverage
                )
            };
            return ExecutionVerdictResult::confirm(reason, code)
                .with_coverage(req.observed_coverage);
        }
    }

    let candidate = extract_candidate_text_v11(req);

    // 2. Inline raw secrets check (`monitor_secrets`) before command/text rules.
    if cfg.monitor_secrets && contains_inline_secret_pattern(&candidate) {
        if cfg.strict_destructive_block {
            let reason = if spanish {
                format!(
                    "AWS Shield bloqueó un posible secreto en línea en {surface}; usa SecretRef."
                )
            } else {
                format!(
                    "AWS Shield blocked inline cloud/key secret literal in {surface}; use SecretRef."
                )
            };
            return ExecutionVerdictResult::deny(reason, "aws_shield_inline_secret_detected")
                .with_coverage(req.observed_coverage);
        }
        let reason = if spanish {
            "AWS Shield detectó un posible secreto en línea; se requiere confirmación."
        } else {
            "AWS Shield detected an inline secret literal; confirmation required."
        };
        return ExecutionVerdictResult::confirm(reason, "aws_shield_inline_secret_detected")
            .with_coverage(req.observed_coverage);
    }

    // 3. Destructive AWS CLI / Terraform / kubectl / custom keyword patterns.
    if let Some(matched) = inspect_text_rules(&candidate, cfg) {
        if any_protected {
            if cfg.strict_destructive_block {
                let reason = if spanish {
                    format!(
                        "AWS Shield bloqueó la operación en {surface}: {}.",
                        matched.rule_summary_es
                    )
                } else {
                    format!(
                        "AWS Shield blocked operation on {surface}: {}.",
                        matched.rule_summary_en
                    )
                };
                return ExecutionVerdictResult::deny(reason, matched.code)
                    .with_coverage(req.observed_coverage);
            }
            let reason = if spanish {
                format!(
                    "AWS Shield solicita confirmación en {surface}: {}.",
                    matched.rule_summary_es
                )
            } else {
                format!(
                    "AWS Shield requires confirmation on {surface}: {}.",
                    matched.rule_summary_en
                )
            };
            return ExecutionVerdictResult::confirm(reason, matched.code)
                .with_coverage(req.observed_coverage);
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
            return ExecutionVerdictResult::confirm(reason, matched.code)
                .with_coverage(req.observed_coverage);
        }
    }

    // 4. Filesystem category (`monitor_filesystem`).
    if cfg.monitor_filesystem {
        let mut candidate_paths: Vec<String> = Vec::new();
        for target in &req.targets {
            if let ExecutionTarget::FilePath { path, resolved } = target {
                candidate_paths.push(path.clone());
                if let Some(r) = resolved {
                    candidate_paths.push(r.clone());
                }
            }
        }
        for res in &req.resources {
            if matches!(res.kind, ResourceKind::File | ResourceKind::Directory) {
                candidate_paths.push(res.uri_or_id.clone());
            }
        }

        let is_fs_mutating = matches!(
            req.hook,
            ExecutionHookKind::BeforeFileWrite | ExecutionHookKind::BeforeFileDelete
        ) || matches!(
            req.action,
            ExecutionAction::FileWrite | ExecutionAction::FileDelete
        );
        let is_fs_read = req.hook == ExecutionHookKind::BeforeFileRead
            || req.action == ExecutionAction::FileRead;

        for path_str in &candidate_paths {
            if let Some(label) = is_sensitive_cloud_path(path_str) {
                if is_fs_mutating || (any_protected && !is_fs_read) {
                    if cfg.strict_destructive_block {
                        let reason = if spanish {
                            format!(
                                "AWS Shield bloqueó modificación de ruta sensible ({label}) en {surface}."
                            )
                        } else {
                            format!(
                                "AWS Shield blocked mutating access to sensitive path ({label}) on {surface}."
                            )
                        };
                        return ExecutionVerdictResult::deny(
                            reason,
                            "aws_shield_sensitive_file_write",
                        )
                        .with_coverage(req.observed_coverage);
                    }
                    let reason = if spanish {
                        format!(
                            "AWS Shield solicita confirmación para modificar ruta sensible ({label})."
                        )
                    } else {
                        format!(
                            "AWS Shield requires confirmation to modify sensitive path ({label})."
                        )
                    };
                    return ExecutionVerdictResult::confirm(
                        reason,
                        "aws_shield_sensitive_file_write",
                    )
                    .with_coverage(req.observed_coverage);
                }
                if is_fs_read && any_protected {
                    let reason = if spanish {
                        format!(
                            "AWS Shield solicita confirmación para leer ruta sensible ({label})."
                        )
                    } else {
                        format!(
                            "AWS Shield requires confirmation to read sensitive path ({label})."
                        )
                    };
                    return ExecutionVerdictResult::confirm(
                        reason,
                        "aws_shield_sensitive_file_read",
                    )
                    .with_coverage(req.observed_coverage);
                }
            }
        }
    }

    // 5. Network category (`monitor_network`).
    if cfg.monitor_network {
        for target in &req.targets {
            if let ExecutionTarget::NetworkEndpoint { host, port, scheme } = target {
                if is_cloud_metadata_host(host) {
                    let reason = if spanish {
                        format!(
                            "AWS Shield bloqueó intento SSRF hacia metadatos cloud ({scheme}://{host}:{port})."
                        )
                    } else {
                        format!(
                            "AWS Shield blocked cloud metadata SSRF endpoint ({scheme}://{host}:{port})."
                        )
                    };
                    return if cfg.strict_destructive_block {
                        ExecutionVerdictResult::deny(reason, "aws_shield_metadata_ssrf")
                    } else {
                        ExecutionVerdictResult::confirm(reason, "aws_shield_metadata_ssrf")
                    }
                    .with_coverage(req.observed_coverage);
                }
                if !is_loopback_host(host)
                    && (any_protected || !scheme.eq_ignore_ascii_case("https"))
                {
                    let reason = if spanish {
                        format!(
                            "AWS Shield requiere confirmación para conexión de red saliente ({scheme}://{host}:{port})."
                        )
                    } else {
                        format!(
                            "AWS Shield requires confirmation for outbound network endpoint ({scheme}://{host}:{port})."
                        )
                    };
                    return ExecutionVerdictResult::confirm(reason, "aws_shield_network_egress")
                        .with_coverage(req.observed_coverage);
                }
            }
        }
        for res in &req.resources {
            if res.kind == ResourceKind::NetworkEndpoint {
                let lower = res.uri_or_id.to_ascii_lowercase();
                if lower.contains("169.254.169.254")
                    || lower.contains("169.254.170.2")
                    || lower.contains("metadata.google.internal")
                {
                    let reason = if spanish {
                        "AWS Shield bloqueó recurso de metadatos cloud."
                    } else {
                        "AWS Shield blocked cloud metadata resource access."
                    };
                    return if cfg.strict_destructive_block {
                        ExecutionVerdictResult::deny(reason, "aws_shield_metadata_ssrf")
                    } else {
                        ExecutionVerdictResult::confirm(reason, "aws_shield_metadata_ssrf")
                    }
                    .with_coverage(req.observed_coverage);
                }
            }
        }
    }

    // 6. Brokered Secret Access (`monitor_secrets`).
    if cfg.monitor_secrets && req.hook == ExecutionHookKind::BeforeSecretAccess {
        let ref_label = req
            .targets
            .iter()
            .find_map(|t| match t {
                ExecutionTarget::SecretRef { ref_id, .. } => Some(ref_id.as_str()),
                _ => None,
            })
            .unwrap_or("secret-ref");
        let reason = if spanish {
            format!(
                "AWS Shield requiere autorización humana de un solo uso para '{ref_label}' en {surface}."
            )
        } else {
            format!(
                "AWS Shield requires single-use human authorization for secret '{ref_label}' in {surface}."
            )
        };
        return ExecutionVerdictResult::confirm(reason, "aws_shield_secret_access_confirm")
            .with_coverage(req.observed_coverage);
    }

    // 7. Incomplete / truncated preview on protected targets.
    if let Some(legacy) = &req.legacy_policy_request
        && any_protected
        && (legacy
            .paste_scan
            .as_ref()
            .is_some_and(|s| s.truncated_scan || s.truncated_preview)
            || legacy.command_preview.as_deref() == Some("") && legacy.payload_bytes > 0)
    {
        let reason = if spanish {
            "AWS Shield no pudo revisar todo el contenido. Comprueba el texto antes de enviarlo."
        } else {
            "AWS Shield could not review the full input. Check the text before sending."
        };
        return ExecutionVerdictResult::confirm(reason, "aws_shield_incomplete_preview")
            .with_coverage(req.observed_coverage);
    }
    if any_protected && req.preview.as_deref() == Some("") && req.payload_bytes > 0 {
        let reason = if spanish {
            "AWS Shield no pudo revisar todo el contenido. Comprueba el texto antes de enviarlo."
        } else {
            "AWS Shield could not review the full input. Check the text before sending."
        };
        return ExecutionVerdictResult::confirm(reason, "aws_shield_incomplete_preview")
            .with_coverage(req.observed_coverage);
    }

    // 8. Hook-specific protected checks (broadcast, external/agent write, preexec limit).
    match req.hook {
        ExecutionHookKind::BeforeBroadcast if any_protected => {
            let opt_in = req
                .legacy_policy_request
                .as_ref()
                .is_some_and(|l| l.explicit_broadcast_opt_in);
            if cfg.strict_destructive_block && !opt_in {
                let reason = if spanish {
                    format!(
                        "AWS Shield bloquea envíos colectivos sin confirmación explícita hacia {surface}."
                    )
                } else {
                    format!("AWS Shield denies unconfirmed broadcast targeting {surface}.")
                };
                ExecutionVerdictResult::deny(reason, "aws_shield_broadcast_protected")
                    .with_coverage(req.observed_coverage)
            } else {
                let reason = if spanish {
                    format!("AWS Shield: el envío colectivo incluye {surface}.")
                } else {
                    format!("AWS Shield: broadcast includes {surface}.")
                };
                ExecutionVerdictResult::confirm(reason, "aws_shield_broadcast_confirm")
                    .with_coverage(req.observed_coverage)
            }
        }
        ExecutionHookKind::BeforeAgentWrite | ExecutionHookKind::BeforeExternalWrite
            if any_protected =>
        {
            let reason = if spanish {
                format!("AWS Shield: escritura externa/agente hacia {surface} requiere revisión.")
            } else {
                format!("AWS Shield: external/agent write targeting {surface} requires review.")
            };
            ExecutionVerdictResult::confirm(reason, "aws_shield_protected_external_write")
                .with_coverage(req.observed_coverage)
        }
        ExecutionHookKind::BeforeCommand if any_protected && !req.shell_capable_preexec => {
            let reason = if spanish {
                "AWS Shield: la shell actual no soporta bloqueo pre-ejecución fiable; se solicita confirmación."
            } else {
                "AWS Shield: active shell lacks reliable pre-exec blocking; confirmation required."
            };
            ExecutionVerdictResult::confirm(reason, "aws_shield_shell_preexec_limited")
                .with_coverage(req.observed_coverage)
        }
        _ => ExecutionVerdictResult::allow().with_coverage(req.observed_coverage),
    }
}
