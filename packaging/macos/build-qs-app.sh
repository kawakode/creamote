#!/bin/sh
# Construit l'application Quick Support pour macOS (zip d'un bundle .app).
#   packaging/macos/build-qs-app.sh <binaire universel du host> <version> <sortie.zip>
# Le serveur renomme le bundle pour chaque organisation (« Creamote Support
# [<hôte>~<code>].app ») : le nom n'entre pas dans la signature. Voir
# docs/adr/0006-packages-generes.md.
# Signature facultative : APPLE_SIGNING_IDENTITY (« Developer ID
# Application: … »), sinon signature ad hoc.
set -eu
bin=$1
version=$2
out=$3
work=$(mktemp -d)
app="$work/Creamote Support.app"
mkdir -p "$app/Contents/MacOS"
cp "$bin" "$app/Contents/MacOS/creamote-qs"
chmod 755 "$app/Contents/MacOS/creamote-qs"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>creamote-qs</string>
  <key>CFBundleIdentifier</key><string>org.creamote.quicksupport</string>
  <key>CFBundleName</key><string>Creamote Support</string>
  <key>CFBundleDisplayName</key><string>Creamote Support</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$version</string>
  <key>CFBundleVersion</key><string>$version</string>
  <key>LSMinimumSystemVersion</key><string>12.3</string>
  <key>LSUIElement</key><true/>
  <key>NSHumanReadableCopyright</key><string>AGPL-3.0</string>
</dict>
</plist>
PLIST
if [ -n "${APPLE_SIGNING_IDENTITY:-}" ]; then
    codesign --force --timestamp --options runtime \
        --identifier org.creamote.quicksupport \
        --sign "$APPLE_SIGNING_IDENTITY" "$app"
else
    codesign --force --identifier org.creamote.quicksupport --sign - "$app"
fi
ditto -c -k --keepParent "$app" "$out"
rm -rf "$work"
echo "Quick Support : $out"
