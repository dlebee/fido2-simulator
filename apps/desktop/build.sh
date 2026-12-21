#!/bin/sh
# Builds the control window with Wails into build/bin.
# Needs Go and the Wails CLI: go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.4
# Usage: ./build.sh [wails build flags], e.g. ./build.sh -platform windows/amd64
set -eu
cd "$(dirname "$0")"
go run ./icon build/appicon.png
# Current Linux distributions ship WebKitGTK 4.1 only.
tags=""
[ "$(uname -s)" = Linux ] && tags="-tags webkit2_41"
wails build -skipbindings -trimpath $tags "$@"
