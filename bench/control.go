package bench

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
)

// Command is one thing a control surface asks the bench to do. Action is
// "plug", "auto", "rename", "pin", "reset", "remove", "approve" or "add".
type Command struct {
	Action string `json:"action"`
	ID     string `json:"id"`
	On     bool   `json:"on"`
	Name   string `json:"name"`
	Mode   string `json:"mode"`
	Token  string `json:"tokenLifetime"`
	PIN    string `json:"pin"`
}

var errUnknownAction = errors.New("bench: unknown action")

// Apply carries out a command.
func (b *Bench) Apply(c Command) error {
	switch c.Action {
	case "plug":
		return b.Plug(c.ID, c.On)
	case "auto":
		return b.SetAuto(c.ID, c.On)
	case "rename":
		return b.Rename(c.ID, c.Name)
	case "pin":
		return b.SetPIN(c.ID, c.PIN)
	case "reset":
		return b.Reset(c.ID)
	case "remove":
		return b.RemoveKey(c.ID)
	case "add":
		_, err := b.AddKey()
		return err
	case "token":
		return b.SetTokenLifetime(c.ID, c.Token)
	case "mode":
		return b.SetMode(c.ID, c.Mode)
	case "approve":
		return b.Approve(c.ID, c.On)
	case "state":
		return nil
	}
	return errUnknownAction
}

// ControlSocket is the name of the control socket inside the bench folder. It
// does not end in .sock: only plugged-in keys do.
const ControlSocket = "control.ctl"

// ServeControl listens on <dir>/control.ctl (mode 0600) for a local control
// surface: each line is a JSON [Command]; each answer is one JSON line,
// {"ok":true,"dir":...,"keys":[...]} or {"ok":false,"error":"..."}. Anything
// that can reach the file can plug keys in and out, so it is owner-only.
func (b *Bench) ServeControl() (stop func(), err error) {
	path := filepath.Join(b.dir, ControlSocket)
	if fi, e := os.Lstat(path); e == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("bench: " + path + " exists and is not a socket")
		}
		if c, e := net.Dial("unix", path); e == nil {
			c.Close()
			return nil, errors.New("bench: " + path + " is in use")
		}
		os.Remove(path)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	_ = os.Chmod(path, 0o600)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go b.controlConn(c)
		}
	}()
	return func() { ln.Close(); os.Remove(path) }, nil
}

func (b *Bench) controlConn(c net.Conn) {
	defer c.Close()
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 0, 4096), 8192)
	enc := json.NewEncoder(c)
	for sc.Scan() {
		var cmd Command
		if err := json.Unmarshal(sc.Bytes(), &cmd); err != nil {
			enc.Encode(map[string]any{"ok": false, "error": "bad request"})
			continue
		}
		if err := b.Apply(cmd); err != nil {
			enc.Encode(map[string]any{"ok": false, "error": err.Error()})
			continue
		}
		enc.Encode(map[string]any{"ok": true, "dir": b.dir, "keys": b.Snapshot()})
	}
}
