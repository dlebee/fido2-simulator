# fido2-simulator

A software FIDO2 security key for development and tests. It speaks CTAP 2.0
over a **socket** instead of USB, so any program that talks to a security key
can be tested without owning one, without a VM, and without kernel or system
extensions.

> **This is a test tool, not a secure authenticator.** Its root secret lives in
> a plain file (or in memory). Never register it anywhere that matters.

## What it does

- CTAPHID framing (INIT, PING, WINK, CBOR, keep-alive while waiting for presence)
- CTAP2 `getInfo`, `clientPin` (set, retries, key agreement, PIN token),
  `makeCredential`, `getAssertion`
- the **hmac-secret** extension (one or two salts per touch), PIN/UV auth protocol 2
- non-resident credentials: the credential id is the credential wrapped under
  the key's root secret, so credentials survive a restart with `-state`, and a
  factory reset (`-reset`) invalidates them all, like a real key
- user presence is pluggable:
  `always` (CI), `never` (test the timeout path), `ask` (terminal y/N), and
  `touchid` (macOS: the system Touch ID prompt takes the place of the tap)
- canonical CBOR replies, as libfido2 and browsers require

Not covered: CTAP 2.1 features (credential management, enterprise attestation),
resident keys, attestation (replies use format `none`), U2F/CTAP1, NFC/BLE.
The transport is a stream socket, so USB HID itself is not exercised.

## Quick start

```sh
go run ./cmd/fido2-simulator -socket /tmp/key.sock -presence always
```

Options: `-state FILE` (keep credentials and PIN between runs), `-pin 1234`,
`-presence always|never|ask|touchid`, `-no-hmac-secret`, `-reset`,
`-tcp 127.0.0.1:7777` (loopback only unless `-allow-remote`).

Use it from libfido2 with a custom transport (`fido_dev_set_io_functions`);
`examples/libfido2/demo.c` is the whole thing in about 60 lines of transport:

```sh
make -C examples/libfido2     # needs libfido2 (pkg-config)
examples/libfido2/demo /tmp/key.sock          # register + hmac-secret
examples/libfido2/demo /tmp/key.sock 1234     # with a PIN (start the key with -pin 1234)
```

`scripts/e2e.sh` runs it against the simulator for no PIN, a right PIN, a
wrong PIN, and an untouched key.

## Several keys and a control window

```sh
go run ./cmd/fido2-simulator -dir /tmp/keys -app -presence touchid   # macOS: Touch ID confirms
go run ./cmd/fido2-simulator -dir /tmp/keys -app -presence window     # any OS: Confirm button in the window
go run ./cmd/fido2-simulator -dir /tmp/keys -window                   # reopen the window of a running simulator
```

`-dir` runs a bench of simulated keys (two to start: **Key A** plugged in with
PIN 1234 and **Key B** unplugged with PIN 5678). Each plugged-in key is a
`<key>.sock` file in the folder; unplugging removes it and drops its
connections, so a client sees the key leave, as with USB. A client that lists
`*.sock` in the folder sees every plugged-in key. Keys keep their credentials
in the folder between runs.

`-app` opens the control window: one card per key with its name (click to
rename), a plugged-in switch, auto-confirm, its PIN (reveal, change), tries
left, recent requests, reset and remove, and **Add key**. The key being used
lights up live and shows when it waits for you to confirm. Each key chooses
how it confirms: **Touch ID** (macOS only) or **On screen**, where the pending
request shows Approve and Deny on that key's card with what is being asked.
The default is Touch ID on a Mac and on screen elsewhere (`-presence screen`
starts every key on screen). The window is the
control page in an app-style window (Chrome, Edge, Brave or Chromium in
`--app` mode, so no tabs or address bar; the system browser if none is
installed), served on a loopback port. Go code only, so it runs the same on
macOS, Linux and Windows; Touch ID presence is macOS only (build tag), other
systems use the window's buttons or auto-confirm. The same commands are on a
local socket for scripts or another front end ([docs/CONTROL.md](docs/CONTROL.md)).

## TODO

- Simplify confirmation: drop Touch ID presence and use Approve / Deny buttons on
  a key's card on every OS, with a per-key auto-approve switch (`-presence ui|auto`).
- A compact control window: a small utility window (about 420x320) with one row
  per key (name, plugged switch, PIN dots with a reveal eye, tries, status dot),
  a pending request inline with Approve / Deny, and the log, change PIN and reset
  behind an expand chevron.
- A native window (Wails) in place of the app-style browser window.
- A Linux backend: a virtual USB HID device through `/dev/uhid`, and a keyring store.
- Excluding already-registered credentials in `makeCredential` (CTAP excludeList)
  so clients can use the standard flow.

## Using it from your project

Go: import `github.com/dlebee/fido2-simulator/authenticator` and run a
`Device` in-process (`Device.NewSession` takes the 64-byte reports your
transport shim passes along), or start the CLI and connect to its socket.
Any other language: connect to the socket and exchange 64-byte reports. The
protocol is [docs/PROTOCOL.md](docs/PROTOCOL.md); nothing else is needed.

## Layout

```
authenticator/   CTAP2 + CTAPHID, Store and Presence interfaces
transport/       report stream over a Unix socket or loopback TCP
presence/touchid macOS Touch ID presence (cgo, LocalAuthentication)
cmd/fido2-simulator   the CLI
examples/libfido2     a libfido2 client over the socket
docs/PROTOCOL.md      the socket protocol
```

The `Store` and `Presence` interfaces are the extension points. A key store
that wraps the root secret in the Secure Enclave, or a Linux backend (a
virtual USB HID device through `/dev/uhid`, with a keyring-backed store), would
be new packages next to these; the authenticator does not change.

## Status

Tested on macOS with libfido2 1.17 (real library, through the demo) and with
Go tests for framing, credentials, PIN, presence, persistence and the
transport. The Touch ID presence provider compiles but has no automated test
(it needs a person at the sensor). Not tested against browsers or a real
relying party.

## Licence

MIT, see LICENSE.
