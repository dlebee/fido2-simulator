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
examples/libfido2/token /tmp/key.sock 1234    # PIN once, then a held PIN/UV auth token
```

`token` shows libfido2's own held tokens (1.17 or later): `fido_dev_get_puat`
asks for a token with the makeCredential and getAssertion permissions and keeps
it on the device handle, calls with no PIN then use it (hmac-secret included),
and `fido_dev_puat_ptr` / `fido_dev_set_puat` carry it to a new handle.

`scripts/e2e.sh` runs them against the simulator for no PIN, a right PIN, a
held token, a wrong PIN, and an untouched key.

## Several keys and the control app

```sh
go run ./cmd/fido2-simulator -dir /tmp/keys -presence touchid   # macOS: keys may confirm with Touch ID
go run ./cmd/fido2-simulator -dir /tmp/keys -presence screen    # any OS: confirm with Approve / Deny
apps/desktop/build.sh                                           # the control window (Wails; macOS, Linux, Windows)
open "apps/desktop/build/bin/FIDO2 Simulator.app" --args /tmp/keys   # macOS
apps/desktop/build/bin/fido2-simulator-control /tmp/keys        # Linux; fido2-simulator-control.exe on Windows
```

`-dir` runs a bench of simulated keys (two to start: **Key A** plugged in with
PIN 1234 and **Key B** unplugged with PIN 5678). Each plugged-in key is a
`<key>.sock` file in the folder; unplugging removes it and drops its
connections, so a client sees the key leave, as with USB. A client that lists
`*.sock` in the folder sees every plugged-in key. Keys keep their credentials
in the folder between runs.

The control window is a small utility window: one slim row per key, stacked in a
column (status dot, name, PIN dots with a reveal eye, tries left, plugged-in
switch, and a chevron). A request that waits for you shows inline on the row,
"Credential request — approve to use this key", with Approve and Deny. The
chevron opens the details: how the key confirms (**On screen**, **Touch ID** on a
Mac, or **Auto** for headless tests), the PIN token lifetime, change PIN, reset,
remove, and a short log. It is a [Wails](https://wails.io) app, so the same window
runs on macOS, Linux and Windows; Touch ID is offered only where the simulator has
it (macOS). There is no browser page and no network listener: the app talks to the simulator
over `<folder>/control.ctl`, an owner-only Unix socket
([docs/CONTROL.md](docs/CONTROL.md)), so a front end for another platform needs
only that protocol.

Building the window needs Go and the Wails CLI
(`go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.4`); on Linux also
`libgtk-3-dev` and `libwebkit2gtk-4.1-dev`. `build.sh -platform windows/amd64`
cross-builds the Windows `.exe` from a Mac or Linux machine.

PIN/UV auth tokens: the simulator speaks CTAP 2.1's
`getPinUvAuthTokenUsingPinWithPermissions` (and the 2.0 `getPinToken`). A key's
**token lifetime** (30 s, 1 min, 5 min, 10 min by default, or until unplugged) is a
setting on its card; after it ends, or after an unplug or a reset, the key answers
`PIN_AUTH_INVALID` to a request that uses the old token, as a real key does.

## TODO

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
docs/CONTROL.md       the control socket
apps/desktop/         the control window (Wails, its own Go module)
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
