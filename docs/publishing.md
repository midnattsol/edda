# Publishing Edda

The registry name is `edda-terminal`. The executable and Rust library remain `edda`.
The GitHub release workflow only handles the terminal's Git tags and installers.
Registry publication is a separate manual operation.

## Verify the first release

Run `cargo test --locked` and `scripts/check-crates.sh` on Linux with the
[build dependencies](platforms.md). The script packages the workspace, SDK and
adapters. It uses extracted archives as local Cargo overrides to install the
terminal and Claude Code adapter in a temporary directory. It checks missing
adapters, legacy commands, hook repair and removal. The temporary workspace
keeps the adapter lockfiles independent. Integration tests run from the checkout.

## Registry order

Use **Actions → Crates** on main. The default `check-all` runs the local
archive check. For a selected crate the workflow defaults to a registry dry run.
Enable **publish** only for the intended version. Configure the GitHub
environment `crates-io` with a scoped `CARGO_REGISTRY_TOKEN` for publication.
Wait for each dependency to appear in the index before publishing dependants.

1. Publish `edda-adapter-install`, `edda-security-core` and `edda-gpui-linux`.
2. Publish `edda-exec-runtime` and `edda-plugin-host`.
3. Publish `edda-terminal` and verify `cargo install --locked edda-terminal`
   in a fresh installation root.
4. Independently publish `edda-plugin-sdk`, then any of
   `edda-adapter-claude-code`, `edda-adapter-codex` and `edda-adapter-gemini-cli`.
   They also depend on `edda-adapter-install`. The sample headless host stays private.

For subsequent releases, bump changed libraries and update dependency versions
and lockfiles before packaging dependants. The Linux backend is a version-pinned
[GPUI fork](../patches/gpui-pre-linux/README.md) because local Cargo patches
do not propagate to consumers. Keep the upstream attribution and license.

## Install after publication

```sh
cargo install --locked edda-terminal
edda --version

# Optional Claude Code integration
cargo install --locked edda-adapter-claude-code
edda adapters install claude --yes
edda adapters list --json
```

Grant access in Settings → Plugins only for adapters you trust.
