#!/bin/sh
# Removes Edda installed by install.sh from ~/.local (or $PREFIX).
# Does not delete user configuration in ~/.config/edda.
set -eu

prefix=${PREFIX:-$HOME/.local}
share=$prefix/share

rm -f "$prefix/bin/edda"
rm -f "$share/applications/edda.desktop"
rm -f "$share/icons/hicolor/512x512/apps/edda.png"

if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q -f -t "$share/icons/hicolor" || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q "$share/applications" || true
fi

echo "Edda removed from $prefix (config preserved in ~/.config/edda)."
