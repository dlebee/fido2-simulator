#!/bin/sh
# Builds "FIDO2 Simulator.app" (SwiftUI) into ./build, signed ad hoc.
# Usage: ./build.sh   then   open "build/FIDO2 Simulator.app" --args /path/to/keys-folder
set -eu
cd "$(dirname "$0")"
out="build/FIDO2 Simulator.app"
rm -rf build
mkdir -p "$out/Contents/MacOS"
swiftc -O -parse-as-library -target arm64-apple-macos13.0 -o "$out/Contents/MacOS/FIDO2Simulator" Sources/*.swift
# The app icon, drawn by icon/make-icon.swift (no image files to keep).
mkdir -p "$out/Contents/Resources" build/icon
swiftc -o build/icon/make-icon icon/make-icon.swift
build/icon/make-icon build/icon/AppIcon.iconset
iconutil -c icns build/icon/AppIcon.iconset -o "$out/Contents/Resources/AppIcon.icns"
cp Info.plist "$out/Contents/Info.plist"
codesign --force --sign - "$out" >/dev/null
echo "built $out"
