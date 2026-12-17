# `aws-shield` v2 (Cross-Host Reference Policy Plugin)

Defensive, configurable `execution.evaluate` / `policy.evaluate` reference plugin (`edda-plugin-rpc/1` v1.0 & v1.1, `kind = "policy_plugin"`) that inspects terminal writes, agent tool calls, process spawns, filesystem writes/deletes, outbound network endpoints, and brokered secret access requests across **both Edda and headless/Workspace hosts** without recompilation.

## Strict Decoupling & Zero-External-Dependency Guarantee

- **Zero AWS SDKs**: Depends exclusively on `edda-plugin-sdk`, `serde`, and `serde_json`.
- **Zero `aws` CLI calls**: Never spawns `aws`, `terraform`, `kubectl`, or any external cloud binary.
- **Zero credentials or environment reads**: Never reads `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `~/.aws/`, or keyring secrets (`PluginHost` strips all cloud/API env vars before spawning).
- **Zero network calls**: 100% deterministic, offline local rule evaluation.
- **Cross-host capability negotiation**: Inspects `InitializeParamsV11.host_capabilities` and `ExecutionRequest.context.scopes`, adapting cleanly whether the host advertises `["terminal", "tab", "group"]` (Edda) or `["workspace", "agent", "process"]` (`edda-headless-host` / Workspace hosts).

## Configurable Categories & Strict Coverage Mode

- **AWS CLI destructive operations** (`monitor_aws_cli`): `ec2 terminate-instances`, `ec2 delete-vpc`, `cloudformation delete-stack`, `rds delete-db-*`, `s3 rm --recursive`, `s3 sync --delete`, `s3 rb`, `iam delete-*`, `eks delete-cluster`, `dynamodb delete-table`, `kms schedule-key-deletion`, `secretsmanager delete-secret`.
- **IaC destructive operations** (`monitor_terraform`): `terraform destroy`, `tofu destroy`, `cdk destroy`, `pulumi destroy`, and `apply -auto-approve`.
- **Kubernetes/Helm** (`monitor_kubectl`, opt-in): `kubectl delete namespace|ns`, `kubectl delete --all`, `helm uninstall`.
- **Network guardrails** (`monitor_network`): blocks cloud metadata SSRF (`169.254.169.254`, `169.254.170.2`, `metadata.google.internal`) and gates outbound non-loopback network endpoints.
- **Secret guardrails** (`monitor_secrets`): blocks inline raw cloud/key secret literals and requires explicit single-use `HumanAuthorizationToken` confirmation on `before_secret_access`.
- **Filesystem guardrails** (`monitor_filesystem`): guards writes/deletes to `.aws/credentials`, `.aws/config`, `.ssh/`, `.gnupg/`, `terraform.tfstate`, `.tfvars`, `.env`, and `kubeconfig`.
- **Coverage-aware strict mode** (`coverage_strict_mode`): fails closed (`Deny` or `Confirm`) when `observed_coverage` is `Observed`, `Degraded`, `Unavailable`, `Unsupported`, or `Unknown` instead of `Cooperative`/`Enforced`.
- **Custom keywords** (`custom_deny_keywords`): comma-separated patterns configured by the user.
- **Post-hoc observation** (`after_action`): records telemetry counters without ever blocking or mutating verdicts.

## Honest Limitations

- **Syntactic & metadata inspection only**: Evaluates only bounded previews, targets, and `ExecutionResource` descriptors supplied by the host. Obfuscated scripts or multi-step shell scripts are not statically deobfuscated.
- **Incomplete input** triggers `Confirm` with `aws_shield_incomplete_preview` on protected targets if a stronger rule has not already matched.
- **Interactive shell limitation**: Commands typed directly into an interactive terminal without shell pre-exec blocking (`Observed` coverage) cannot be vetoed post-hoc; enable `coverage_strict_mode` + `Mandatory` host policy to fail closed when pre-exec coverage is unavailable.

## Build & Verify

```sh
cargo fmt --manifest-path plugins/aws-shield/Cargo.toml --check
cargo clippy --manifest-path plugins/aws-shield/Cargo.toml --all-targets --offline --locked -- -D warnings
cargo test --manifest-path plugins/aws-shield/Cargo.toml --offline --locked
```
