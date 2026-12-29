#!/bin/sh
# Builds an unsigned "Verqod Sample.app" for this Mac's processor, or for both.
# Usage: make-app.sh <bundle id> <version> <build> <output folder> [universal]
set -eu
[ $# = 4 ] || [ "$#-${5:-}" = 5-universal ] || { sed -n '2,3p' "$0"; exit 2; }
arch=""
[ $# = 4 ] || arch="--arch arm64 --arch x86_64"
here="$(cd "$(dirname "$0")" && pwd)"
app="$4/VerqodSample.app"
[ ! -e "$app" ] || { echo "$app already exists"; exit 1; }
# shellcheck disable=SC2086 # $arch is several words on purpose
swift build -c release $arch --package-path "$here"
mkdir -p "$app/Contents/MacOS"
cp "$(swift build -c release $arch --package-path "$here" --show-bin-path)/SampleApp" "$app/Contents/MacOS/VerqodSample"
cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>$1</string>
<key>CFBundleShortVersionString</key><string>$2</string>
<key>CFBundleVersion</key><string>$3</string>
<key>CFBundleExecutable</key><string>VerqodSample</string>
<key>CFBundleName</key><string>Verqod Sample</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
echo "$app"
