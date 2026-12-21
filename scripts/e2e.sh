#!/bin/sh
# End to end: the real libfido2 (through examples/libfido2/demo) against a
# running simulator. Needs libfido2 headers and library (pkg-config, or set
# FIDO2_CFLAGS / FIDO2_LIBS as for examples/libfido2/Makefile).
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d /tmp/f2s-XXXXXX)
pid=
cleanup() { [ -n "$pid" ] && kill "$pid" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT

make -C examples/libfido2 demo token >/dev/null
go build -o "$work/sim" ./cmd/fido2-simulator
sock="$work/s.sock"

start() { "$work/sim" -socket "$sock" "$@" 2>"$work/log" & pid=$!; i=0; while [ ! -S "$sock" ] && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done; }
stop() { kill "$pid"; wait "$pid" 2>/dev/null || true; pid=; }

echo "1. no PIN"
start -presence always
examples/libfido2/demo "$sock" | tail -1
stop

echo "2. PIN: right PIN works"
start -presence always -pin 1234
examples/libfido2/demo "$sock" 1234 | tail -1

echo "3. PIN entered once: a held PIN/UV auth token for makeCredential and getAssertion"
examples/libfido2/token "$sock" 1234 | tail -1

echo "4. PIN: wrong PIN is refused"
if examples/libfido2/demo "$sock" 9999 2>"$work/err"; then echo "FAIL: wrong PIN accepted"; exit 1; fi
grep -q PIN_INVALID "$work/err" && echo "refused (PIN_INVALID)"
stop

echo "5. nobody touches the key"
start -presence never
if examples/libfido2/demo "$sock" 2>"$work/err"; then echo "FAIL: worked untouched"; exit 1; fi
grep -q ACTION_TIMEOUT "$work/err" && echo "refused (USER_ACTION_TIMEOUT)"
stop
echo "e2e: all passed"
