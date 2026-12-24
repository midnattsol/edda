#!/usr/bin/env bash
# Exercise the published manifests before their dependencies exist on crates.io.
set -euo pipefail
cd "$(dirname "$0")/.."
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
target=$(cargo metadata --format-version 1 --no-deps --locked | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
cargo package --target-dir "$stage" --locked --allow-dirty --workspace --exclude edda-headless-host --no-verify

# Keep the separate SDK and adapter lockfiles untouched in the checkout.
mkdir "$stage/optional"
tar --exclude=target -cf - sdk/edda-plugin-sdk crates/edda-adapter-install \
    adapters/{antigravity,claude-code,codex,gemini-cli} | tar -xf - -C "$stage/optional"
(
    cd "$stage/optional"
    sed -i.bak '/^\[workspace\]$/d' adapters/*/Cargo.toml
    rm adapters/*/Cargo.toml.bak
    printf '%s\n' '[workspace]' 'resolver = "3"' 'members = ["sdk/*","crates/*","adapters/*"]' > Cargo.toml
    CARGO_TARGET_DIR="$PWD/target" cargo package --workspace --allow-dirty --no-verify
)

echo '[patch.crates-io]' > "$stage/patch.toml"
for archive in "$stage"/package/edda-*.crate "$stage"/optional/target/package/edda-*.crate; do
    dir=$(basename "$archive" .crate)
    [[ -d "$stage/$dir" ]] && continue
    tar -xf "$archive" -C "$stage"
    echo "${dir%-*} = { path = \"$stage/$dir\" }" >> "$stage/patch.toml"
done

# Check the archives independently from their contents in the checkout.
terminal=("$stage"/edda-terminal-[0-9]*)
agents=("$stage"/edda-agents-[0-9]*)
test -s "${terminal[0]}/assets/edda.png"
test -s "${terminal[0]}/README.md"
test ! -e "${terminal[0]}/work"
test ! -e "${terminal[0]}/examples"
cmp crates/edda-agents/catalog.toml "${agents[0]}/catalog.toml"

install_package() {
    cargo install --debug --path "$stage/$1"-[0-9]* --root "$stage/home" \
        --target-dir "$target" --config "$stage/patch.toml"
}
install_package edda-terminal
edda="$stage/home/bin/edda"
"$edda" --version
adapters() {
    HOME="$stage/home" PATH=/nonexistent "$edda" adapters "$@"
}
config="$stage/home/.claude/settings.json"
if adapters install claude --yes; then exit 1; fi
test ! -e "$config"
adapters claude-hook </dev/null
rc=0
EDDA_PROTECTED_SCOPE=1 adapters claude-hook </dev/null || rc=$?
test "$rc" = 2
install_package edda-adapter-claude-code
mkdir -p "$(dirname "$config")"
echo '{"hooks":{"PreToolUse":[{"hooks":[{"command":"echo mine"}]},{"edda_adapter_id":"edda-adapter-claude","hooks":[{"command":"edda adapters claude-hook"}]}]}}' > "$config"
adapters install claude --yes
adapters install claude --yes
python3 - "$config" <<'PY'
import json, sys
user, managed = json.load(open(sys.argv[1]))["hooks"]["PreToolUse"]
assert user["hooks"][0]["command"] == "echo mine"
hook, = managed["hooks"]
assert hook["command"].endswith(" managed-hook") and hook["onFailure"] == "block"
PY
"$stage/home/bin/edda-adapter-claude-code" managed-hook </dev/null
rc=0
EDDA_PROTECTED_SCOPE=1 adapters claude-hook </dev/null || rc=$?
test "$rc" = 2
rm "$stage/home/bin/edda-adapter-claude-code"
adapters uninstall claude --yes
grep -q 'echo mine' "$config"
! grep -q 'managed-hook' "$config"
