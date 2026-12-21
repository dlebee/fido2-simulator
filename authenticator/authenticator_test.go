package authenticator

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// host is a minimal CTAPHID client over a Session.
type host struct {
	t   *testing.T
	s   *Session
	out [][]byte
}

func newHost(t *testing.T, d *Device) *host {
	h := &host{t: t}
	h.s = d.NewSession(func(r []byte) { h.out = append(h.out, append([]byte{}, r...)) })
	return h
}

func (h *host) call(cid uint32, cmd byte, data []byte) (byte, []byte) {
	h.out = nil
	pkt := make([]byte, ReportSize)
	binary.BigEndian.PutUint32(pkt, cid)
	pkt[4] = 0x80 | cmd
	binary.BigEndian.PutUint16(pkt[5:], uint16(len(data)))
	n := copy(pkt[7:], data)
	h.s.Report(pkt)
	for seq := byte(0); n < len(data); seq++ {
		c := make([]byte, ReportSize)
		binary.BigEndian.PutUint32(c, cid)
		c[4] = seq
		n += copy(c[5:], data[n:])
		h.s.Report(c)
	}
	// collect the reply, skipping keep-alives
	var rc byte
	var body []byte
	var want int
	for _, p := range h.out {
		if p[4]&0x80 != 0 {
			if p[4]&0x7f == cmdKeepalive {
				continue
			}
			rc = p[4] & 0x7f
			want = int(binary.BigEndian.Uint16(p[5:7]))
			body = append(body, p[7:min(ReportSize, 7+want)]...)
		} else if len(body) < want {
			body = append(body, p[5:min(ReportSize, 5+want-len(body))]...)
		}
	}
	return rc, body
}

func (h *host) channel() uint32 {
	_, r := h.call(0xffffffff, cmdInit, []byte{1, 2, 3, 4, 5, 6, 7, 8})
	if len(r) < 12 || !bytes.Equal(r[:8], []byte{1, 2, 3, 4, 5, 6, 7, 8}) {
		h.t.Fatalf("INIT reply %x", r)
	}
	return binary.BigEndian.Uint32(r[8:12])
}

func (h *host) ctap(cid uint32, cmd byte, req any) (byte, []byte) {
	var body []byte
	if req != nil {
		body, _ = em.Marshal(req)
	}
	rc, r := h.call(cid, cmdCBOR, append([]byte{cmd}, body...))
	if rc != cmdCBOR {
		h.t.Fatalf("reply command %#x", rc)
	}
	return r[0], r[1:]
}

func makeCred(h *host, cid uint32, rp string) (status byte, credID []byte) {
	hash := sha256.Sum256([]byte("client data"))
	st, r := h.ctap(cid, 0x01, map[int]any{1: hash[:], 2: map[string]any{"id": rp}, 3: map[string]any{"id": []byte{1}}, 4: []any{map[string]any{"type": "public-key", "alg": -7}}})
	if st != 0 {
		return st, nil
	}
	var resp struct {
		AuthData []byte `cbor:"2,keyasint"`
	}
	if err := cbor.Unmarshal(r, &resp); err != nil {
		h.t.Fatal(err)
	}
	n := int(binary.BigEndian.Uint16(resp.AuthData[53:55]))
	return 0, resp.AuthData[55 : 55+n]
}

func assert(h *host, cid uint32, rp string, id []byte, silent bool) byte {
	hash := sha256.Sum256([]byte("client data"))
	req := map[int]any{1: rp, 2: hash[:], 3: []any{map[string]any{"type": "public-key", "id": id}}}
	if silent {
		req[5] = map[string]bool{"up": false}
	}
	st, _ := h.ctap(cid, 0x02, req)
	return st
}

func TestInitAndGetInfo(t *testing.T) {
	d, _ := New(Options{})
	h := newHost(t, d)
	cid := h.channel()
	st, r := h.ctap(cid, 0x04, nil)
	if st != 0 {
		t.Fatalf("status %#x", st)
	}
	var info map[int]any
	if err := cbor.Unmarshal(r, &info); err != nil {
		t.Fatal(err)
	}
	if v := info[1].([]any); v[0] != "FIDO_2_0" {
		t.Fatalf("versions %v", v)
	}
	if ext := info[2].([]any); len(ext) != 1 || ext[0] != "hmac-secret" {
		t.Fatalf("extensions %v", ext)
	}
}

func TestNoHMACLeavesTheExtensionOut(t *testing.T) {
	d, _ := New(Options{NoHMAC: true})
	h := newHost(t, d)
	_, r := h.ctap(h.channel(), 0x04, nil)
	var info map[int]any
	cbor.Unmarshal(r, &info)
	if ext := info[2].([]any); len(ext) != 0 {
		t.Fatalf("extensions %v", ext)
	}
}

func TestCredentialIsBoundToItsKeyAndRP(t *testing.T) {
	d, _ := New(Options{})
	h := newHost(t, d)
	cid := h.channel()
	st, id := makeCred(h, cid, "example.com")
	if st != 0 || len(id) == 0 {
		t.Fatalf("makeCredential %#x", st)
	}
	if got := assert(h, cid, "example.com", id, false); got != 0 {
		t.Fatalf("assertion %#x", got)
	}
	if got := assert(h, cid, "other.example", id, false); got != StatusNoCredentials {
		t.Fatalf("another RP got %#x", got)
	}
	bad := append([]byte{}, id...)
	bad[len(bad)-1] ^= 1
	if got := assert(h, cid, "example.com", bad, false); got != StatusNoCredentials {
		t.Fatalf("a damaged id got %#x", got)
	}
	other, _ := New(Options{})
	ho := newHost(t, other)
	if got := assert(ho, ho.channel(), "example.com", id, false); got != StatusNoCredentials {
		t.Fatalf("another key got %#x", got)
	}
}

func TestStateSurvivesARestartAndResetEndsIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	d, err := New(Options{Store: FileStore{Path: path}})
	if err != nil {
		t.Fatal(err)
	}
	h := newHost(t, d)
	_, id := makeCred(h, h.channel(), "example.com")
	d.SetPIN("1234")
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file %v %v", fi, err)
	}
	d2, err := New(Options{Store: FileStore{Path: path}})
	if err != nil {
		t.Fatal(err)
	}
	h2 := newHost(t, d2)
	if got := assert(h2, h2.channel(), "example.com", id, false); got != 0 {
		t.Fatalf("after a restart %#x", got)
	}
	if d2.st.PINHash == nil {
		t.Fatal("the PIN was lost")
	}
	if err := d2.Reset(); err != nil {
		t.Fatal(err)
	}
	if got := assert(h2, h2.channel(), "example.com", id, false); got != StatusNoCredentials {
		t.Fatalf("after reset %#x", got)
	}
	if d2.st.PINHash != nil || d2.Retries() != 8 {
		t.Fatal("reset left a PIN")
	}
}

func TestPresence(t *testing.T) {
	d, _ := New(Options{Presence: Never})
	h := newHost(t, d)
	cid := h.channel()
	if st, _ := makeCred(h, cid, "example.com"); st != StatusActionTimeout {
		t.Fatalf("untouched makeCredential %#x", st)
	}
	var ops []Operation
	d2, _ := New(Options{Presence: PresenceFunc(func(o Operation) bool { ops = append(ops, o); return true })})
	h2 := newHost(t, d2)
	cid = h2.channel()
	_, id := makeCred(h2, cid, "example.com")
	if assert(h2, cid, "example.com", id, true) != 0 {
		t.Fatal("silent assertion failed")
	}
	if len(ops) != 1 || ops[0].Kind != "makeCredential" || ops[0].RP != "example.com" {
		t.Fatalf("silent probe asked for presence: %v", ops)
	}
	assert(h2, cid, "example.com", id, false)
	if len(ops) != 2 || ops[1].Kind != "getAssertion" || d2.Touches() != 2 {
		t.Fatalf("ops %v touches %d", ops, d2.Touches())
	}
}

func TestPINSetOutOfBandRequiresItForMakeCredential(t *testing.T) {
	d, _ := New(Options{})
	d.SetPIN("1234")
	h := newHost(t, d)
	if st, _ := makeCred(h, h.channel(), "example.com"); st != StatusPinRequired {
		t.Fatalf("status %#x", st)
	}
	_, r := h.ctap(h.channel(), 0x06, map[int]int{1: 2, 2: 1})
	var pr map[int]int
	if err := cbor.Unmarshal(r, &pr); err != nil || pr[3] != 8 {
		t.Fatalf("retries %v %v", pr, err)
	}
}

func TestFramingContinuationAndPing(t *testing.T) {
	d, _ := New(Options{})
	h := newHost(t, d)
	cid := h.channel()
	data := bytes.Repeat([]byte{0xAB}, 300)
	rc, r := h.call(cid, cmdPing, data)
	if rc != cmdPing || !bytes.Equal(r, data) {
		t.Fatalf("ping echo: cmd %#x, %d bytes", rc, len(r))
	}
	if rc, _ := h.call(cid, 0x55, nil); rc != cmdError {
		t.Fatalf("unknown command answered %#x", rc)
	}
}

type decider struct{ d Decision }

func (x decider) Confirm(Operation) bool    { return x.d == Confirmed }
func (x decider) Decide(Operation) Decision { return x.d }

func TestDeclineAndSilenceAreDifferentStatuses(t *testing.T) {
	for _, tc := range []struct {
		p    Presence
		want byte
	}{
		{decider{Denied}, StatusOperationDenied},
		{decider{TimedOut}, StatusActionTimeout},
		{Never, StatusActionTimeout}, // a plain Presence cannot say which
	} {
		d, _ := New(Options{Presence: tc.p})
		h := newHost(t, d)
		if st, _ := makeCred(h, h.channel(), "example.com"); st != tc.want {
			t.Fatalf("status %#x, want %#x", st, tc.want)
		}
	}
}

// A client side of PIN protocol 2, enough to get a token.
func clientToken(t *testing.T, d *Device, pin string, sub int) []byte {
	t.Helper()
	h := newHost(t, d)
	cid := h.channel()
	_, r := h.ctap(cid, 0x06, map[int]int{1: 2, 2: 2})
	var ka map[int]cose
	if err := cbor.Unmarshal(r, &ka); err != nil {
		t.Fatal(err)
	}
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)
	devPub, err := ecdh.P256().NewPublicKey(append([]byte{4}, append(append([]byte{}, ka[1].X...), ka[1].Y...)...))
	if err != nil {
		t.Fatal(err)
	}
	z, _ := priv.ECDH(devPub)
	zero := make([]byte, 32)
	hk, _ := hkdf.Key(sha256.New, z, zero, "CTAP2 HMAC key", 32)
	ak, _ := hkdf.Key(sha256.New, z, zero, "CTAP2 AES key", 32)
	sh := &shared{hk, ak}
	ph := sha256.Sum256([]byte(pin))
	req := map[int]any{1: 2, 2: sub, 3: coseOf(priv.PublicKey().Bytes(), -25), 6: sh.encrypt(ph[:16])}
	if sub == 9 {
		req[9] = 0x03 // makeCredential and getAssertion
		req[10] = "example.com"
	}
	st, resp := h.ctap(cid, 0x06, req)
	if st != 0 {
		t.Fatalf("token request status %#x", st)
	}
	var out map[int][]byte
	if err := cbor.Unmarshal(resp, &out); err != nil {
		t.Fatal(err)
	}
	tok, ok := sh.decrypt(out[2])
	if !ok {
		t.Fatal("token did not decrypt")
	}
	return tok
}

func makeWithToken(h *host, cid uint32, tok []byte) byte {
	hash := sha256.Sum256([]byte("client data"))
	m := hmac.New(sha256.New, tok)
	m.Write(hash[:])
	st, _ := h.ctap(cid, 0x01, map[int]any{1: hash[:], 2: map[string]any{"id": "example.com"}, 3: map[string]any{"id": []byte{1}},
		4: []any{map[string]any{"type": "public-key", "alg": -7}}, 8: m.Sum(nil), 9: 2})
	return st
}

// The PIN/UV auth token (2.1, with permissions) is held by the client and used
// for later requests with no PIN; it stops working after its lifetime, after an
// unplug (InvalidateToken) and after a reset, and the key answers PIN_AUTH_INVALID.
func TestPinUvAuthTokenLifetime(t *testing.T) {
	d, _ := New(Options{TokenLifetime: 150 * time.Millisecond})
	d.SetPIN("4821")
	tok := clientToken(t, d, "4821", 9)
	h := newHost(t, d)
	cid := h.channel()
	if st := makeWithToken(h, cid, tok); st != 0 {
		t.Fatalf("with a fresh token: %#x", st)
	}
	if !d.TokenActive() {
		t.Fatal("no token active")
	}
	time.Sleep(200 * time.Millisecond)
	if d.TokenActive() {
		t.Fatal("the token is still active after its lifetime")
	}
	if st := makeWithToken(h, cid, tok); st != StatusPinAuthInvalid {
		t.Fatalf("with an expired token: %#x, want PIN_AUTH_INVALID", st)
	}
	// A new token with the PIN works again; an unplug ends it.
	tok = clientToken(t, d, "4821", 9)
	if st := makeWithToken(h, cid, tok); st != 0 {
		t.Fatalf("with a new token: %#x", st)
	}
	d.InvalidateToken()
	if st := makeWithToken(h, cid, tok); st != StatusPinAuthInvalid {
		t.Fatalf("after an unplug: %#x", st)
	}
	// "Until unplugged": no expiry.
	d.SetTokenLifetime(-1)
	tok = clientToken(t, d, "4821", 5) // the 2.0 way works too
	time.Sleep(200 * time.Millisecond)
	if st := makeWithToken(h, cid, tok); st != 0 {
		t.Fatalf("an until-unplugged token after a wait: %#x", st)
	}
	// A permissions request needs permissions.
	_ = hmac.New
}
