# `hello-edda` (Reference Plugin)

Minimal standalone Edda plugin built with `edda-plugin-sdk` demonstrating:

- `context.read` (`context.get_snapshot`) to inspect the active tab and its Protected Mode status/origin.
- `commands.register` (`greet`) exposed in the Command Palette and Tab Context Menu.
- `ui.notify` to surface localized (EN/ES) toast notifications.
- `tab.protection_changed` event subscription with lazy activation and a declarative boolean setting (`notify_on_protection_change`).

## Build & Verify

```sh
cargo fmt --manifest-path plugins/hello-edda/Cargo.toml --check
cargo clippy --manifest-path plugins/hello-edda/Cargo.toml --all-targets --offline --locked -- -D warnings
cargo test --manifest-path plugins/hello-edda/Cargo.toml --offline --locked
```

Validate with Edda after building:

```sh
cargo build --manifest-path plugins/hello-edda/Cargo.toml --offline --locked
edda plugins validate plugins/hello-edda
```
