# Socket protocol

A connection to the simulator is a **byte stream of 64-byte HID reports**, in
both directions. Nothing else: no length prefix, no handshake, no report id.
Each report is exactly what a USB HID FIDO device (usage page 0xF1D0, usage 1,
64-byte input and output reports) would send or receive, so a client that
already speaks CTAPHID only has to swap its read/write calls.

- **Host to key:** write 64 bytes per report. A message longer than one
  report is an initialisation packet followed by continuation packets, as in
  the CTAPHID specification.
- **Key to host:** read 64 bytes per report. While the key waits for user
  presence it sends `CTAPHID_KEEPALIVE` (status 2, "user presence needed")
  about every 100 ms; the reply arrives after the presence decision.
- Short reads are normal on a stream: read until you have 64 bytes.
- The channel id is allocated by `CTAPHID_INIT` on the broadcast channel
  (0xffffffff), as on a real key. One connection is one session; the key (its
  credentials, PIN, and counters) is shared by all connections, and CTAP
  commands run one at a time.
- Commands: INIT (0x06), PING (0x01), WINK (0x08), CBOR (0x10). MSG (U2F) and
  anything else answer `CTAPHID_ERROR` (0x3f) invalid command.
- Capabilities in the INIT reply: WINK (0x01) and CBOR (0x04). NMSG (0x08) is
  not set although CTAP1 is not supported: clients that check for CBOR only
  are fine; clients that insist on NMSG semantics are not covered.

## Transports

- **Unix socket** (default): the CLI creates it with mode 0600 and removes it
  on exit. A stale socket file is replaced; any other kind of file at that path,
  or a socket in use, is refused. Unix socket paths are limited to about 100
  bytes on macOS.
- **TCP** (`-tcp`): loopback only unless `-allow-remote`. Anyone who can
  connect can ask the key to sign, so do not expose it.

## Using it with libfido2

libfido2 reads and writes reports of 64 bytes plus a leading report id byte
(always 0). Strip it on write and add nothing on read:
`examples/libfido2/demo.c`.

## Other transports later

The same report stream can be bridged to a virtual USB HID device (Linux
`/dev/uhid`, with report descriptor usage page 0xF1D0): feed the device's
output reports to `Session.Report` and send what the session emits as input
reports.
