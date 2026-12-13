#!/bin/sh
# Builds Edda.app and a compressed .dmg with an /Applications drag link on macOS.
#
# Usage:
#   packaging/macos/make-dmg.sh VERSION BINARY_PATH OUTPUT.dmg
set -eu

version=$1
binary=$2
output=$3
id=io.github.midnattsol.Edda

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

app="$work/disk/Edda.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$binary" "$app/Contents/MacOS/edda"
chmod +x "$app/Contents/MacOS/edda"

# Generate multi-resolution Edda.icns directly from assets/edda.png via sips + iconutil.
iconset="$work/Edda.iconset"
mkdir "$iconset"
make_icon() {
    sips -z "$1" "$1" assets/edda.png --out "$iconset/$2.png" >/dev/null
}
make_icon 16 icon_16x16
make_icon 32 icon_16x16@2x
make_icon 32 icon_32x32
make_icon 64 icon_32x32@2x
make_icon 128 icon_128x128
make_icon 256 icon_128x128@2x
make_icon 256 icon_256x256
make_icon 512 icon_256x256@2x
make_icon 512 icon_512x512
iconutil -c icns "$iconset" -o "$app/Contents/Resources/Edda.icns"

cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>Edda</string>
    <key>CFBundleDisplayName</key><string>Edda</string>
    <key>CFBundleIdentifier</key><string>$id</string>
    <key>CFBundleVersion</key><string>$version</string>
    <key>CFBundleShortVersionString</key><string>$version</string>
    <key>CFBundleExecutable</key><string>edda</string>
    <key>CFBundleIconFile</key><string>Edda</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>LSApplicationCategoryType</key><string>public.app-category.developer-tools</string>
    <key>LSMinimumSystemVersion</key><string>12.0</string>
    <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST

codesign --force --deep --sign - "$app"

ln -s /Applications "$work/disk/Applications"
mkdir -p "$(dirname "$output")"
hdiutil create -volname Edda -srcfolder "$work/disk" -ov -format UDZO "$output"
