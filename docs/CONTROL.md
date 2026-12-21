# Control protocol

A running bench (`fido2-simulator -dir <folder>`) listens on `<folder>/control.ctl`,
a Unix socket readable and writable by its owner only. A control surface (the
control window in `apps/desktop`, a script) talks to it with one JSON object per
line and gets one JSON object per line back.

Request:

```json
{"action": "plug", "id": "b", "on": true}
```

Actions: `state` (nothing changes), `plug` (`id`, `on`), `auto` (`id`, `on`:
confirm automatically), `rename` (`id`, `name`), `pin` (`id`, `pin`: 4 to 63
characters), `mode` (`id`, `mode`: `touchid` or `screen`, how a key that is not automatic confirms), `token` (`id`, `tokenLifetime`: `30s`, `1m`, `5m`, `10m` or `unplugged`: how long a PIN/UV auth token stays valid), `approve` (`id`, `on`: answer a request waiting on screen), `reset` (`id`: wipe the credentials), `remove` (`id`), `add`.

Answer:

```json
{"ok": true, "dir": "/tmp/keys", "keys": [
  {"id": "a", "name": "Key A", "state": "idle", "what": "", "plugged": true,
   "auto": false, "mode": "touchid", "touchid": true, "asking": false, "tokenLifetime": "10m", "tokenActive": false, "pin": "1234", "retries": 8, "socket": "/tmp/keys/a.sock",
   "log": [{"time": "2026-12-21T14:07:32Z", "text": "Plugged in"}]}]}
```

or `{"ok": false, "error": "…"}`. `state` is one of `unplugged`, `idle`, `in use`,
`waiting for confirm`; `what` says what is being asked while it is in use.
Poll `state` a few times a second to follow along.

The keys themselves are separate sockets (`<id>.sock`, one per plugged-in key)
that speak the report stream of [PROTOCOL.md](PROTOCOL.md). `control.ctl` is
not a key and does not end in `.sock`.
