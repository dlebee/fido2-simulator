// Package bench runs several simulated keys at once, the way a person has
// several security keys: each key can be plugged in or unplugged, has its own
// PIN and credentials, and shows what it is doing. A plugged-in key listens on
// its own Unix socket in one folder; unplugging closes the socket and its
// connections, so a client sees the key leave, as with USB.
package bench

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/dlebee/fido2-simulator/authenticator"
)

// State of a key as shown: unplugged, idle (plugged in), in use (a request is
// being handled) or waiting (for the user to confirm).
const (
	Unplugged = "unplugged"
	Idle      = "idle"
	InUse     = "in use"
	Waiting   = "waiting for confirm"
)

// LogLine is one line of a key's recent activity.
type LogLine struct {
	Time time.Time `json:"time"`
	Text string    `json:"text"`
}

// Key is one simulated key.
type Key struct {
	b    *Bench
	id   string
	dev  *authenticator.Device
	pin  string
	name string

	mu        sync.Mutex
	plugged   bool
	auto      bool
	tokenLife string // "30s", "1m", "5m", "10m" or "unplugged"
	mode      string // "touchid" or "screen": how a request that is not automatic is confirmed
	state     string
	what      string
	log       []LogLine
	ask       chan bool // an in-window confirm in progress: the answer comes here
	ln        net.Listener
	conns     map[net.Conn]bool
	acceptWG  sync.WaitGroup
}

// Bench is the set of keys.
type Bench struct {
	dir      string
	presence authenticator.Presence

	mu   sync.Mutex
	keys []*Key
	next int
}

type saved struct {
	Keys []savedKey `json:"keys"`
}
type savedKey struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	PIN     string `json:"pin"`
	Auto    bool   `json:"auto"`
	Plugged bool   `json:"plugged"`
	Mode    string `json:"mode"`
	Token   string `json:"tokenLifetime"`
}

// Open opens (or creates) a bench in dir. presence answers for keys that are
// not set to auto-confirm. A new bench has two keys, the first plugged in.
func Open(dir string, presence authenticator.Presence) (*Bench, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	b := &Bench{dir: dir, presence: presence}
	raw, err := os.ReadFile(filepath.Join(dir, "bench.json"))
	var sv saved
	if err == nil {
		if err := json.Unmarshal(raw, &sv); err != nil {
			return nil, err
		}
	}
	if len(sv.Keys) == 0 {
		sv.Keys = []savedKey{
			{ID: "a", Name: "Key A", PIN: "1234", Plugged: true},
			{ID: "b", Name: "Key B", PIN: "5678"},
		}
	}
	for _, k := range sv.Keys {
		if _, err := b.add(k); err != nil {
			return nil, err
		}
	}
	return b, b.save()
}

func (b *Bench) save() error {
	b.mu.Lock()
	var sv saved
	for _, k := range b.keys {
		k.mu.Lock()
		sv.Keys = append(sv.Keys, savedKey{ID: k.id, Name: k.name, PIN: k.pin, Auto: k.auto, Plugged: k.plugged, Mode: k.mode, Token: k.tokenLife})
		k.mu.Unlock()
	}
	b.mu.Unlock()
	raw, _ := json.MarshalIndent(sv, "", "  ")
	return os.WriteFile(filepath.Join(b.dir, "bench.json"), raw, 0o600)
}

func (b *Bench) add(sk savedKey) (*Key, error) {
	k := &Key{b: b, id: sk.ID, name: sk.Name, pin: sk.PIN, auto: sk.Auto, mode: b.modeOrDefault(sk.Mode), tokenLife: tokenOrDefault(sk.Token), state: Unplugged, conns: map[net.Conn]bool{}}
	dev, err := authenticator.New(authenticator.Options{
		Store:         authenticator.FileStore{Path: filepath.Join(b.dir, "key-"+sk.ID+".json")},
		TokenLifetime: tokenDuration(k.tokenLife),
		Presence:      k,
		OnEvent:       k.onEvent,
	})
	if err != nil {
		return nil, err
	}
	k.dev = dev
	if sk.PIN != "" {
		if err := dev.SetPIN(sk.PIN); err != nil {
			return nil, err
		}
	}
	b.mu.Lock()
	b.keys = append(b.keys, k)
	var n int
	if _, e := fmt.Sscanf(sk.ID, "k%d", &n); e == nil && n >= b.next {
		b.next = n + 1
	}
	b.mu.Unlock()
	if sk.Plugged {
		if err := k.plug(); err != nil {
			return nil, err
		}
	}
	return k, nil
}

// Token lifetimes a key can be set to.
var tokenLifetimes = map[string]time.Duration{
	"30s": 30 * time.Second, "1m": time.Minute, "5m": 5 * time.Minute, "10m": 10 * time.Minute,
	"unplugged": -1, // until the key is unplugged
}

func tokenOrDefault(v string) string {
	if _, ok := tokenLifetimes[v]; ok {
		return v
	}
	return "10m"
}

func tokenDuration(v string) time.Duration { return tokenLifetimes[tokenOrDefault(v)] }

func (k *Key) sock() string { return filepath.Join(k.b.dir, k.id+".sock") }

func (k *Key) addLog(text string) {
	k.log = append(k.log, LogLine{Time: time.Now(), Text: text})
	if len(k.log) > 40 {
		k.log = k.log[len(k.log)-40:]
	}
}

func (k *Key) onEvent(e authenticator.Event) {
	k.mu.Lock()
	defer k.mu.Unlock()
	switch e.Kind {
	case "register":
		k.state, k.what = InUse, "register with "+e.RP
		k.addLog("Asked to register with " + e.RP)
	case "assert":
		k.state, k.what = InUse, "confirm for "+e.RP
		k.addLog("Asked to confirm for " + e.RP)
	case "waiting":
		k.state = Waiting
	case "confirmed":
		k.state = InUse
		k.addLog("Confirmed")
	case "denied":
		k.state = InUse
		k.addLog("Not confirmed")
	case "pin-ok":
		k.addLog("PIN accepted")
	case "pin-wrong":
		k.addLog("Wrong PIN")
	case "pin-set":
		k.addLog("PIN set by the client")
	case "done":
		if k.plugged {
			k.state = Idle
		}
		k.what = ""
	}
}

// confirm answers a presence request: automatically, or through the bench's
// presence provider (Touch ID, a terminal prompt).
func (k *Key) Confirm(op authenticator.Operation) bool {
	return k.Decide(op) == authenticator.Confirmed
}

// Decide answers a presence request and says whether the person declined or
// nobody answered.
func (k *Key) Decide(op authenticator.Operation) authenticator.Decision {
	k.mu.Lock()
	auto := k.auto
	k.mu.Unlock()
	if auto {
		return authenticator.Confirmed
	}
	k.mu.Lock()
	mode := k.mode
	k.mu.Unlock()
	if mode == ModeTouchID && k.b.presence != nil {
		if k.b.presence.Confirm(op) {
			return authenticator.Confirmed
		}
		return authenticator.Denied
	}
	// On screen: the window's Confirm and Deny buttons answer (or nobody does,
	// and it times out as an untouched key).
	ch := make(chan bool, 1)
	k.mu.Lock()
	k.ask = ch
	k.mu.Unlock()
	defer func() {
		k.mu.Lock()
		k.ask = nil
		k.mu.Unlock()
	}()
	select {
	case ok := <-ch:
		if ok {
			return authenticator.Confirmed
		}
		return authenticator.Denied
	case <-time.After(25 * time.Second):
		return authenticator.TimedOut
	}
}

// Modes of confirmation for a key that is not automatic.
const (
	ModeTouchID = "touchid" // the system's Touch ID prompt (macOS)
	ModeScreen  = "screen"  // Approve and Deny on the key's card
)

// modeOrDefault is the saved mode, or Touch ID where a presence provider
// exists and on-screen elsewhere.
func (b *Bench) modeOrDefault(m string) string {
	if m == ModeScreen || (m == ModeTouchID && b.presence != nil) {
		return m
	}
	if b.presence != nil {
		return ModeTouchID
	}
	return ModeScreen
}

// SetMode chooses how a key's requests are confirmed.
func (b *Bench) SetMode(id, mode string) error {
	k, err := b.key(id)
	if err != nil {
		return err
	}
	if mode != ModeScreen && !(mode == ModeTouchID && b.presence != nil) {
		return errors.New("bench: that confirmation mode is not available here")
	}
	k.mu.Lock()
	k.mode = mode
	k.mu.Unlock()
	return b.save()
}

// SetTokenLifetime chooses how long a PIN/UV auth token stays valid for a key:
// "30s", "1m", "5m", "10m" or "unplugged".
func (b *Bench) SetTokenLifetime(id, v string) error {
	k, err := b.key(id)
	if err != nil {
		return err
	}
	if _, ok := tokenLifetimes[v]; !ok {
		return errors.New("bench: a token lifetime is 30s, 1m, 5m, 10m or unplugged")
	}
	k.mu.Lock()
	k.tokenLife = v
	k.mu.Unlock()
	k.dev.SetTokenLifetime(tokenLifetimes[v])
	return b.save()
}

// Approve answers a confirmation the window is showing (on: confirm).
func (b *Bench) Approve(id string, on bool) error {
	k, err := b.key(id)
	if err != nil {
		return err
	}
	k.mu.Lock()
	ch := k.ask
	k.mu.Unlock()
	if ch == nil {
		return errors.New("bench: nothing is waiting to be confirmed")
	}
	select {
	case ch <- on:
	default:
	}
	return nil
}

func (k *Key) plug() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.plugged {
		return nil
	}
	_ = os.Remove(k.sock())
	ln, err := net.Listen("unix", k.sock())
	if err != nil {
		return err
	}
	_ = os.Chmod(k.sock(), 0o600)
	k.ln, k.plugged, k.state = ln, true, Idle
	k.addLog("Plugged in")
	k.acceptWG.Add(1)
	go k.accept(ln)
	return nil
}

func (k *Key) accept(ln net.Listener) {
	defer k.acceptWG.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		k.mu.Lock()
		if !k.plugged {
			k.mu.Unlock()
			c.Close()
			continue
		}
		k.conns[c] = true
		k.mu.Unlock()
		go func() {
			serveConn(c, k.dev)
			k.mu.Lock()
			delete(k.conns, c)
			k.mu.Unlock()
		}()
	}
}

func (k *Key) unplug() {
	k.mu.Lock()
	if !k.plugged {
		k.mu.Unlock()
		return
	}
	ln := k.ln
	conns := make([]net.Conn, 0, len(k.conns))
	for c := range k.conns {
		conns = append(conns, c)
	}
	k.plugged, k.state, k.what, k.ln = false, Unplugged, "", nil
	k.addLog("Unplugged")
	k.mu.Unlock()
	k.dev.InvalidateToken() // a PIN/UV auth token does not survive unplugging
	ln.Close()
	_ = os.Remove(k.sock())
	for _, c := range conns {
		c.Close()
	}
}

// ---- operations ----

var errNoKey = errors.New("bench: no such key")

func (b *Bench) key(id string) (*Key, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, k := range b.keys {
		if k.id == id {
			return k, nil
		}
	}
	return nil, errNoKey
}

// AddKey adds a key (unplugged) with a PIN derived from its number.
func (b *Bench) AddKey() (string, error) {
	b.mu.Lock()
	n := b.next
	for {
		exists := false
		for _, k := range b.keys {
			if k.id == fmt.Sprintf("k%d", n) {
				exists = true
			}
		}
		if !exists {
			break
		}
		n++
	}
	b.next = n + 1
	count := len(b.keys)
	b.mu.Unlock()
	letter := string(rune('A' + count%26))
	id := fmt.Sprintf("k%d", n)
	if _, err := b.add(savedKey{ID: id, Name: "Key " + letter, PIN: fmt.Sprintf("%04d", 1111*((count%9)+1))}); err != nil {
		return "", err
	}
	return id, b.save()
}

// RemoveKey unplugs a key and deletes it (and its state).
func (b *Bench) RemoveKey(id string) error {
	k, err := b.key(id)
	if err != nil {
		return err
	}
	k.unplug()
	b.mu.Lock()
	for i, x := range b.keys {
		if x == k {
			b.keys = append(b.keys[:i], b.keys[i+1:]...)
			break
		}
	}
	b.mu.Unlock()
	_ = os.Remove(filepath.Join(b.dir, "key-"+id+".json"))
	return b.save()
}

// Plug plugs a key in or out.
func (b *Bench) Plug(id string, in bool) error {
	k, err := b.key(id)
	if err != nil {
		return err
	}
	if in {
		err = k.plug()
	} else {
		k.unplug()
	}
	if err != nil {
		return err
	}
	return b.save()
}

// SetAuto turns auto-confirm on or off for a key.
func (b *Bench) SetAuto(id string, on bool) error {
	k, err := b.key(id)
	if err != nil {
		return err
	}
	k.mu.Lock()
	k.auto = on
	k.mu.Unlock()
	return b.save()
}

// Rename renames a key.
func (b *Bench) Rename(id, name string) error {
	k, err := b.key(id)
	if err != nil {
		return err
	}
	if name == "" || len(name) > 40 {
		return errors.New("bench: a name is 1 to 40 characters")
	}
	k.mu.Lock()
	k.name = name
	k.mu.Unlock()
	return b.save()
}

// SetPIN changes a key's PIN (4 to 63 characters) and resets its tries.
func (b *Bench) SetPIN(id, pin string) error {
	k, err := b.key(id)
	if err != nil {
		return err
	}
	if len(pin) < 4 || len(pin) > 63 {
		return errors.New("bench: a PIN is 4 to 63 characters")
	}
	if err := k.dev.SetPIN(pin); err != nil {
		return err
	}
	k.mu.Lock()
	k.pin = pin
	k.addLog("PIN changed")
	k.mu.Unlock()
	return b.save()
}

// Reset wipes a key's credentials and PIN, then gives it its PIN again, as a
// factory reset followed by setting the PIN.
func (b *Bench) Reset(id string) error {
	k, err := b.key(id)
	if err != nil {
		return err
	}
	if err := k.dev.Reset(); err != nil {
		return err
	}
	k.mu.Lock()
	pin := k.pin
	k.addLog("Reset: credentials wiped")
	k.mu.Unlock()
	if pin != "" {
		return k.dev.SetPIN(pin)
	}
	return nil
}

// KeyInfo is what the control surface shows for one key.
type KeyInfo struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	State   string `json:"state"`
	What    string `json:"what"`
	Plugged bool   `json:"plugged"`
	Auto    bool   `json:"auto"`
	// Asking is true while the window is expected to answer (Confirm / Deny).
	Asking bool `json:"asking"`
	// Mode is "touchid" or "screen"; TouchID says whether Touch ID exists here.
	Mode    string `json:"mode"`
	TouchID bool   `json:"touchid"`
	// TokenLifetime is how long a PIN/UV auth token stays valid; TokenActive says
	// whether one is held now.
	TokenLifetime string    `json:"tokenLifetime"`
	TokenActive   bool      `json:"tokenActive"`
	PIN           string    `json:"pin"`
	Retries       int       `json:"retries"`
	Socket        string    `json:"socket"`
	Log           []LogLine `json:"log"`
}

// Snapshot is the current state of every key, in order.
func (b *Bench) Snapshot() []KeyInfo {
	b.mu.Lock()
	keys := append([]*Key(nil), b.keys...)
	b.mu.Unlock()
	out := make([]KeyInfo, 0, len(keys))
	for _, k := range keys {
		retries := k.dev.Retries()
		k.mu.Lock()
		info := KeyInfo{ID: k.id, Name: k.name, State: k.state, What: k.what, Plugged: k.plugged, Auto: k.auto, Asking: k.ask != nil, Mode: k.mode, TouchID: k.b.presence != nil, TokenLifetime: k.tokenLife, TokenActive: k.dev.TokenActive(), PIN: k.pin, Retries: retries, Socket: k.sock(), Log: append([]LogLine{}, k.log...)}
		k.mu.Unlock()
		out = append(out, info)
	}
	return out
}

// Dir is the folder whose *.sock files are the plugged-in keys.
func (b *Bench) Dir() string { return b.dir }

// Close unplugs every key.
func (b *Bench) Close() {
	b.mu.Lock()
	keys := append([]*Key(nil), b.keys...)
	b.mu.Unlock()
	for _, k := range keys {
		k.unplug()
	}
}

// Sockets lists the sockets of the plugged-in keys, sorted.
func (b *Bench) Sockets() []string {
	var out []string
	for _, k := range b.Snapshot() {
		if k.Plugged {
			out = append(out, k.Socket)
		}
	}
	sort.Strings(out)
	return out
}
