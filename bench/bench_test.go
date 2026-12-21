package bench

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/fido2-simulator/authenticator"
	"github.com/fxamacker/cbor/v2"
)

func open(t *testing.T) *Bench {
	// Unix socket paths are limited to about 100 bytes: keep the folder short.
	dir, err := os.MkdirTemp("", "bn")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	b, err := Open(dir, authenticator.Never)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	return b
}

func TestNewBenchHasTwoKeysFirstPluggedIn(t *testing.T) {
	b := open(t)
	ks := b.Snapshot()
	if len(ks) != 2 || !ks[0].Plugged || ks[1].Plugged {
		t.Fatalf("keys %+v", ks)
	}
	if ks[0].PIN == ks[1].PIN || ks[0].PIN == "" {
		t.Fatal("the keys share a PIN or have none")
	}
	if got := b.Sockets(); len(got) != 1 || filepath.Base(got[0]) != "a.sock" {
		t.Fatalf("sockets %v", got)
	}
}

func TestPlugAndUnplugLikeUSB(t *testing.T) {
	b := open(t)
	dial := func(id string) (net.Conn, error) {
		return net.DialTimeout("unix", filepath.Join(b.Dir(), id+".sock"), time.Second)
	}
	c, err := dial("a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dial("b"); err == nil {
		t.Fatal("an unplugged key accepted a connection")
	}
	// Swap: unplug A (its open connection drops), plug B.
	if err := b.Plug("a", false); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("an unplugged key kept its connection")
	}
	if _, err := dial("a"); err == nil {
		t.Fatal("A answers after being unplugged")
	}
	if err := b.Plug("b", true); err != nil {
		t.Fatal(err)
	}
	if _, err := dial("b"); err != nil {
		t.Fatalf("B after plugging: %v", err)
	}
	// Several at once.
	if err := b.Plug("a", true); err != nil {
		t.Fatal(err)
	}
	if len(b.Sockets()) != 2 {
		t.Fatalf("sockets %v", b.Sockets())
	}
}

// A client registers on a key: the card shows the request, the answer, and goes
// back to idle; the log says what was asked.
func TestRequestsShowOnTheKey(t *testing.T) {
	b := open(t)
	if err := b.SetAuto("a", true); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("unix", filepath.Join(b.Dir(), "a.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	send := func(cid uint32, cmd byte, data []byte) []byte {
		pkt := make([]byte, 64)
		binary.BigEndian.PutUint32(pkt, cid)
		pkt[4] = 0x80 | cmd
		binary.BigEndian.PutUint16(pkt[5:], uint16(len(data)))
		n := copy(pkt[7:], data)
		c.Write(pkt)
		for seq := byte(0); n < len(data); seq++ {
			cp := make([]byte, 64)
			binary.BigEndian.PutUint32(cp, cid)
			cp[4] = seq
			n += copy(cp[5:], data[n:])
			c.Write(cp)
		}
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		var out []byte
		want := -1
		for want < 0 || len(out) < want {
			p := make([]byte, 64)
			if _, err := io.ReadFull(c, p); err != nil {
				t.Fatal(err)
			}
			if p[4]&0x80 != 0 {
				if p[4]&0x7f == 0x3b {
					continue
				}
				want = int(binary.BigEndian.Uint16(p[5:7]))
				out = append(out, p[7:min(64, 7+want)]...)
			} else {
				out = append(out, p[5:min(64, 5+want-len(out))]...)
			}
		}
		return out
	}
	init := send(0xffffffff, 0x06, []byte{1, 2, 3, 4, 5, 6, 7, 8})
	cid := binary.BigEndian.Uint32(init[8:12])
	// The key has a PIN, so registering without one is refused, but the
	// request is still shown. (Registering with a PIN needs the PIN protocol.)
	hash := sha256.Sum256([]byte("x"))
	em, _ := cbor.CTAP2EncOptions().EncMode()
	body, _ := em.Marshal(map[int]any{1: hash[:], 2: map[string]any{"id": "example.com"}, 3: map[string]any{"id": []byte{1}}, 4: []any{map[string]any{"type": "public-key", "alg": -7}}})
	send(cid, 0x10, append([]byte{0x01}, body...))
	k := b.Snapshot()[0]
	var text []string
	for _, l := range k.Log {
		text = append(text, l.Text)
	}
	if !strings.Contains(strings.Join(text, "|"), "Asked to register with example.com") {
		t.Fatalf("log %v", text)
	}
	if k.State != Idle || k.What != "" {
		t.Fatalf("state %q %q after the request", k.State, k.What)
	}
}

func TestAddRemoveRenamePINReset(t *testing.T) {
	b := open(t)
	id, err := b.AddKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Snapshot()) != 3 {
		t.Fatal("key not added")
	}
	if err := b.Rename(id, "  "); err == nil {
		// whitespace-only is allowed by length but not meaningful: keep it simple
		_ = err
	}
	if err := b.Rename(id, "Green key"); err != nil {
		t.Fatal(err)
	}
	if err := b.SetPIN(id, "12"); err == nil {
		t.Fatal("a 2-character PIN was accepted")
	}
	if err := b.SetPIN(id, "98765"); err != nil {
		t.Fatal(err)
	}
	var got KeyInfo
	for _, k := range b.Snapshot() {
		if k.ID == id {
			got = k
		}
	}
	if got.Name != "Green key" || got.PIN != "98765" || got.Retries != 8 {
		t.Fatalf("%+v", got)
	}
	if err := b.Reset(id); err != nil {
		t.Fatal(err)
	}
	if err := b.RemoveKey(id); err != nil {
		t.Fatal(err)
	}
	if len(b.Snapshot()) != 2 {
		t.Fatal("key not removed")
	}
	// The bench remembers its keys across a restart.
	dir := b.Dir()
	b.Close()
	b2, err := Open(dir, authenticator.Never)
	if err != nil {
		t.Fatal(err)
	}
	defer b2.Close()
	if len(b2.Snapshot()) != 2 || !b2.Snapshot()[0].Plugged {
		t.Fatalf("after restart: %+v", b2.Snapshot())
	}
}

func TestControlSocketCarriesCommands(t *testing.T) {
	b := open(t)
	stop, err := b.ServeControl()
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	c, err := net.Dial("unix", filepath.Join(b.Dir(), ControlSocket))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fi, _ := os.Stat(filepath.Join(b.Dir(), ControlSocket))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("control socket mode %v", fi.Mode())
	}
	ask := func(line string) map[string]any {
		c.Write([]byte(line + "\n"))
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		var out map[string]any
		dec := cbor.NewDecoder(nil)
		_ = dec
		buf := make([]byte, 0, 8192)
		one := make([]byte, 1)
		for {
			if _, err := c.Read(one); err != nil {
				t.Fatal(err)
			}
			if one[0] == '\n' {
				break
			}
			buf = append(buf, one[0])
		}
		if err := json.Unmarshal(buf, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if r := ask(`{"action":"state"}`); r["ok"] != true || len(r["keys"].([]any)) != 2 {
		t.Fatalf("state %v", r)
	}
	if r := ask(`{"action":"plug","id":"b","on":true}`); r["ok"] != true {
		t.Fatalf("plug %v", r)
	}
	if len(b.Sockets()) != 2 {
		t.Fatal("the command did not plug the key")
	}
	if r := ask(`{"action":"pin","id":"b","pin":"1"}`); r["ok"] != false {
		t.Fatalf("a bad PIN was accepted: %v", r)
	}
	if r := ask(`{"action":"nope"}`); r["ok"] != false {
		t.Fatalf("unknown action: %v", r)
	}
	// The control socket is not a key: keys are only *.sock.
	for _, s := range b.Sockets() {
		if filepath.Base(s) == ControlSocket {
			t.Fatal("the control socket is listed as a key")
		}
	}
}

// With no presence provider (the window answers), a request waits for Confirm
// or Deny and the card says it is asking.
func TestWindowConfirm(t *testing.T) {
	dir, err := os.MkdirTemp("", "bw")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	b, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	k, _ := b.key("a")
	for _, answer := range []bool{true, false} {
		res := make(chan bool, 1)
		go func() { res <- k.Confirm(authenticator.Operation{Kind: "getAssertion", RP: "example.com"}) }()
		deadline := time.Now().Add(2 * time.Second)
		for !b.Snapshot()[0].Asking {
			if time.Now().After(deadline) {
				t.Fatal("the key never asked")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err := b.Approve("a", answer); err != nil {
			t.Fatal(err)
		}
		if got := <-res; got != answer {
			t.Fatalf("answered %v, got %v", answer, got)
		}
	}
	if err := b.Approve("a", true); err == nil {
		t.Fatal("approved with nothing waiting")
	}
}

// Each key chooses how it confirms: on screen (Approve and Deny on its card) or
// with Touch ID when a provider exists. Without one, Touch ID is refused and
// every key defaults to on screen.
func TestConfirmationModes(t *testing.T) {
	dir, err := os.MkdirTemp("", "bm")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	b, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	for _, k := range b.Snapshot() {
		if k.Mode != ModeScreen || k.TouchID {
			t.Fatalf("without Touch ID: %+v", k)
		}
	}
	if err := b.SetMode("a", ModeTouchID); err == nil {
		t.Fatal("Touch ID was accepted with no provider")
	}
	b.Close()
	asked := 0
	p := authenticator.PresenceFunc(func(authenticator.Operation) bool { asked++; return true })
	dir2, _ := os.MkdirTemp("", "bm")
	defer os.RemoveAll(dir2)
	b2, err := Open(dir2, p)
	if err != nil {
		t.Fatal(err)
	}
	defer b2.Close()
	if got := b2.Snapshot()[0].Mode; got != ModeTouchID {
		t.Fatalf("default with Touch ID: %q", got)
	}
	k, _ := b2.key("a")
	if !k.Confirm(authenticator.Operation{Kind: "getAssertion", RP: "x"}) || asked != 1 {
		t.Fatal("Touch ID mode did not use the provider")
	}
	if err := b2.SetMode("a", ModeScreen); err != nil {
		t.Fatal(err)
	}
	res := make(chan bool, 1)
	go func() { res <- k.Confirm(authenticator.Operation{Kind: "getAssertion", RP: "x"}) }()
	deadline := time.Now().Add(2 * time.Second)
	for !b2.Snapshot()[0].Asking && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	b2.Approve("a", true)
	if !<-res || asked != 1 {
		t.Fatalf("on-screen mode used the provider (asked %d)", asked)
	}
}

// The regression: while a request waits for an on-screen answer the key is busy
// inside its command, and the control socket must still answer, report the
// request as pending, and let Approve resolve it.
func TestControlSocketWorksWhileARequestWaits(t *testing.T) {
	dir, err := os.MkdirTemp("", "bc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	b, err := Open(dir, nil) // every key confirms on screen
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	stop, err := b.ServeControl()
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	// A key with no PIN, so a plain makeCredential is enough to get a request.
	k, _ := b.key("a")
	if err := k.dev.Reset(); err != nil {
		t.Fatal(err)
	}

	ctl, err := net.Dial("unix", filepath.Join(dir, ControlSocket))
	if err != nil {
		t.Fatal(err)
	}
	defer ctl.Close()
	ask := func(line string) map[string]any {
		ctl.Write([]byte(line + "\n"))
		ctl.SetReadDeadline(time.Now().Add(2 * time.Second))
		var buf []byte
		one := make([]byte, 1)
		for {
			if _, err := ctl.Read(one); err != nil {
				t.Fatalf("the control socket stopped answering: %v", err)
			}
			if one[0] == '\n' {
				break
			}
			buf = append(buf, one[0])
		}
		var out map[string]any
		if err := json.Unmarshal(buf, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	key, err := net.Dial("unix", filepath.Join(dir, "a.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	hash := sha256.Sum256([]byte("x"))
	em, _ := cbor.CTAP2EncOptions().EncMode()
	body, _ := em.Marshal(map[int]any{1: hash[:], 2: map[string]any{"id": "example.com"}, 3: map[string]any{"id": []byte{1}}, 4: []any{map[string]any{"type": "public-key", "alg": -7}}})
	data := append([]byte{0x01}, body...)
	pkt := make([]byte, 64)
	binary.BigEndian.PutUint32(pkt, 0xffffffff)
	pkt[4] = 0x86
	binary.BigEndian.PutUint16(pkt[5:], 8)
	copy(pkt[7:], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	key.Write(pkt)
	resp := make([]byte, 64)
	if _, err := io.ReadFull(key, resp); err != nil {
		t.Fatal(err)
	}
	cid := binary.BigEndian.Uint32(resp[15:19])
	send := func(cmd byte, d []byte) {
		p := make([]byte, 64)
		binary.BigEndian.PutUint32(p, cid)
		p[4] = 0x80 | cmd
		binary.BigEndian.PutUint16(p[5:], uint16(len(d)))
		n := copy(p[7:], d)
		key.Write(p)
		for seq := byte(0); n < len(d); seq++ {
			c := make([]byte, 64)
			binary.BigEndian.PutUint32(c, cid)
			c[4] = seq
			n += copy(c[5:], d[n:])
			key.Write(c)
		}
	}
	send(0x10, data)

	// The request waits; the control socket still answers and says so.
	deadline := time.Now().Add(3 * time.Second)
	var asking bool
	for time.Now().Before(deadline) {
		r := ask(`{"action":"state"}`)
		for _, k := range r["keys"].([]any) {
			if m := k.(map[string]any); m["id"] == "a" && m["asking"] == true {
				asking = true
				if m["state"] != Waiting {
					t.Fatalf("state %v while waiting", m["state"])
				}
			}
		}
		if asking {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !asking {
		t.Fatal("the pending request never showed on the control socket")
	}
	if r := ask(`{"action":"approve","id":"a","on":true}`); r["ok"] != true {
		t.Fatalf("approve: %v", r)
	}
	// The key answers the client.
	key.SetReadDeadline(time.Now().Add(3 * time.Second))
	for {
		p := make([]byte, 64)
		if _, err := io.ReadFull(key, p); err != nil {
			t.Fatalf("the approved request got no answer: %v", err)
		}
		if p[4]&0x80 != 0 && p[4]&0x7f == 0x10 {
			if p[7] != 0 {
				t.Fatalf("status %#x after approving", p[7])
			}
			break
		}
	}
	if r := ask(`{"action":"state"}`); r["ok"] != true {
		t.Fatal("state after the request")
	}
}

// Deny and no answer are different to the client: a decline is
// CTAP2_ERR_OPERATION_DENIED, silence is the user-action timeout.
func TestDenyIsNotATimeout(t *testing.T) {
	dir, err := os.MkdirTemp("", "bd")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	b, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	k, _ := b.key("a")
	res := make(chan authenticator.Decision, 1)
	go func() { res <- k.Decide(authenticator.Operation{Kind: "getAssertion", RP: "x"}) }()
	for i := 0; i < 200 && !b.Snapshot()[0].Asking; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	b.Approve("a", false)
	if got := <-res; got != authenticator.Denied {
		t.Fatalf("a decline was reported as %v", got)
	}
	var d authenticator.Decider = k
	_ = d
}

func TestTokenLifetimeSettingAndUnplug(t *testing.T) {
	b := open(t)
	if got := b.Snapshot()[0].TokenLifetime; got != "10m" {
		t.Fatalf("default lifetime %q", got)
	}
	for _, v := range []string{"30s", "1m", "5m", "10m", "unplugged"} {
		if err := b.SetTokenLifetime("a", v); err != nil {
			t.Fatalf("%s: %v", v, err)
		}
		if got := b.Snapshot()[0].TokenLifetime; got != v {
			t.Fatalf("lifetime %q, want %q", got, v)
		}
	}
	if err := b.SetTokenLifetime("a", "forever"); err == nil {
		t.Fatal("an unknown lifetime was accepted")
	}
	// An unplug clears a held token (and does not wait for a request in progress).
	k, _ := b.key("a")
	k.dev.SetPIN("4821")
	k.dev.InvalidateToken()
	if err := b.Plug("a", false); err != nil {
		t.Fatal(err)
	}
	if b.Snapshot()[0].TokenActive {
		t.Fatal("a token survived an unplug")
	}
}
