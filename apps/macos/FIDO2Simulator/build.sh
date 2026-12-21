#!/bin/sh
# Builds "FIDO2 Simulator.app" (SwiftUI) into ./build, signed ad hoc.
# Usage: ./build.sh   then   open "build/FIDO2 Simulator.app" --args /path/to/keys-folder
set -eu
cd "$(dirname "$0")"
out="build/FIDO2 Simulator.app"
rm -rf build
mkdir -p "$out/Contents/MacOS"
swiftc -O -parse-as-library -target arm64-apple-macos13.0 -o "$out/Contents/MacOS/FIDO2Simulator" Sources/*.swift
cp Info.plist "$out/Contents/Info.plist"
codesign --force --sign - "$out" >/dev/null
echo "built $out"
