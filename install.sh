#!/bin/sh
# Installs Edda for the current user in ~/.local (binary, .desktop entry, and icon).
#
# Usage:
#   curl -fsSL https://github.com/midnattsol/edda/releases/latest/download/install.sh | sh
#                            downloads the latest Linux release, verifies SHA256, and installs it
#   ./install.sh             from source: builds release binary and installs it
#   ./install.sh --no-build  installs the already-built or unpacked release binary
#
# Run ./uninstall.sh to remove everything installed by this script.
set -eu

here=$(dirname "$0")

# Remote mode (e.g. piped from curl | sh, or run standalone outside an unpacked archive/repo).
if [ "$(basename "$0")" != install.sh ] || [ ! -f "$here/assets/edda.desktop" ]; then
    release=${EDDA_RELEASE:-https://github.com/midnattsol/edda/releases/latest/download}
    archive=edda-linux-x86_64.tar.gz
    machine=$(uname -m)
    if [ "$machine" != x86_64 ]; then
        echo "Edda prebuilt Linux binaries target x86_64 (detected: $machine). Build from source with cargo build --release." >&2
        exit 1
    fi
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    for file in "$archive" SHA256SUMS; do
        echo "Fetching $file..."
        if command -v curl >/dev/null 2>&1; then
            curl -fsSL "$release/$file" -o "$work/$file"
        elif command -v wget >/dev/null 2>&1; then
            wget -q "$release/$file" -O "$work/$file"
        else
            echo "Neither curl nor wget is installed." >&2
            exit 1
        fi
    done
    if ! (cd "$work" && grep " $archive\$" SHA256SUMS | sha256sum -c --status -); then
        echo "SHA256 verification failed for $archive — aborting installation." >&2
        exit 1
    fi
    tar -xzf "$work/$archive" -C "$work"
    sh "$work/edda-linux-x86_64/install.sh" --no-build
    exit 0
fi

cd "$here"
prefix=${PREFIX:-$HOME/.local}
case $prefix in
    *[[:cntrl:]]*) echo 'Installation path contains a control character.' >&2; exit 1 ;;
    /*) ;;
    *) prefix=$PWD/$prefix ;;
esac
share=$prefix/share

if [ "${1:-}" != --no-build ]; then
    cargo build --release --locked
fi

bin_src=""
if [ -x target/release/edda ]; then
    bin_src="target/release/edda"
elif [ -x ./edda ]; then
    bin_src="./edda"
else
    echo "Edda binary not found. Run 'cargo build --release' first." >&2
    exit 1
fi

install -Dm755 "$bin_src" "$prefix/bin/edda"

mkdir -p "$share/applications"
# Exec has two escaping layers (command quoting, then desktop string
# escapes). TryExec is a literal path. Never interpolate a path into sed code.
executable=$prefix/bin/edda
try_exec=$(printf '%s\n' "$executable" | sed 's/\\/\\\\/g')
quoted_exec=$(printf '%s\n' "$executable" | sed 's/["\\`$]/\\&/g; s/\\/\\\\/g; s/%/%%/g')
# GLib checks the first token before expanding %%, and desktop executables
# cannot contain "=". In those cases pass the path as $0 to a fixed command.
# The path is never part of the shell program.
case $executable in
    *[%=]*) launcher='/bin/sh -c "exec \\"\\$0\\"" ' ;;
    *) launcher='' ;;
esac
while IFS= read -r line; do
    case $line in
        Exec=edda) printf 'TryExec=%s\nExec=%s"%s"\n' "$try_exec" "$launcher" "$quoted_exec" ;;
        *) printf '%s\n' "$line" ;;
    esac
done < assets/edda.desktop > "$share/applications/edda.desktop"
chmod 644 "$share/applications/edda.desktop"

if [ -f assets/edda.png ]; then
    install -Dm644 assets/edda.png "$share/icons/hicolor/512x512/apps/edda.png"
fi

if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -f -t "$share/icons/hicolor" || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q "$share/applications" || true
fi

case ":$PATH:" in
    *":$prefix/bin:"*) ;;
    *) echo "Note: $prefix/bin is not in your PATH. Add it to launch 'edda' from your shell." ;;
esac
echo "Edda installed to $prefix/bin/edda."
