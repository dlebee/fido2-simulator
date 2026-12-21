// Package authenticator is a software FIDO2 (CTAP 2.0) authenticator: a
// stand-in for a hardware security key for development and tests. It speaks
// CTAPHID framing on 64-byte reports (see Session) and implements getInfo,
// clientPin, makeCredential and getAssertion with the hmac-secret extension
// and PIN/UV auth protocol 2. It is a test tool, not a secure key: the root
// secret is stored by the Store you give it.
package authenticator

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"math/big"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// Real libfido2 and browsers reject non-canonical CBOR, so every reply uses
// the CTAP2 canonical encoding: sorted keys, definite lengths.
var em, _ = cbor.CTAP2EncOptions().EncMode()

// CTAP status bytes.
const (
	StatusOK              = 0x00
	StatusInvalidCmd      = 0x01
	StatusInvalidParam    = 0x02
	StatusMissingParam    = 0x14
	StatusNoCredentials   = 0x2E
	StatusOperationDenied = 0x27 // the person declined
	StatusActionTimeout   = 0x2F // user presence not given
	StatusPinInvalid      = 0x31
	StatusPinBlocked      = 0x32
	StatusPinAuthInvalid  = 0x33
	StatusPinNotSet       = 0x35
	StatusPinRequired     = 0x36
)

// Options configure a Device.
type Options struct {
	Store    Store    // default: a MemStore
	Presence Presence // default: Always
	// NoHMAC leaves hmac-secret out of getInfo, like a key without the extension.
	NoHMAC bool
	// TokenLifetime is how long a PIN/UV auth token stays valid after the PIN
	// is given: 0 means the default (10 minutes), negative means until the key
	// is unplugged (InvalidateToken) or reset. A token that is too old makes
	// the next request answer PIN_AUTH_INVALID.
	TokenLifetime time.Duration
	// OnEvent, when set, is told what the key is doing (see Event). It is
	// called while the key handles a command: it must return quickly and must
	// not call back into the Device.
	OnEvent func(Event)
}

// Event is something the key did, for a control surface to show.
type Event struct {
	// Kind: "register" and "assert" (a request started), "waiting" (waiting for
	// presence), "confirmed" or "denied" (the presence answer), "pin-ok",
	// "pin-wrong", "pin-set", and "done" (the request ended).
	Kind string
	RP   string
}

func (d *Device) emit(kind, rp string) {
	if d.opts.OnEvent != nil {
		d.opts.OnEvent(Event{Kind: kind, RP: rp})
	}
}

// HasPIN reports whether a PIN is set.
func (d *Device) HasPIN() bool { d.mu.Lock(); defer d.mu.Unlock(); return d.st.PINHash != nil }

// Device is one simulated key. It is safe for concurrent use by several
// transport connections; CTAP commands run one at a time.
type Device struct {
	opts Options

	mu        sync.Mutex // serialises CTAP commands and state
	st        State
	kaKey     *ecdh.PrivateKey // key agreement key (PIN protocol)
	pinToken  []byte
	tokenLife time.Duration
	// tokenOn and tokenExp mirror the token's validity so a control surface can
	// read and clear it without waiting for a command in progress (unplugging
	// must not block on a request that waits for the person).
	tokenOn  atomic.Bool
	tokenExp atomic.Int64 // unix nanoseconds; 0 = until invalidated

	nextCID atomic.Uint32

	// retries mirrors the PIN tries left for readers that must never wait for
	// a command in progress (a control surface polling while a request waits
	// for the person).
	retries atomic.Int32

	// Counters, for tests.
	touches, assertions atomic.Int64
}

// New opens a device on its store, creating fresh state the first time.
func New(o Options) (*Device, error) {
	if o.Store == nil {
		o.Store = &MemStore{}
	}
	if o.Presence == nil {
		o.Presence = Always
	}
	st, ok, err := o.Store.Load()
	if err != nil {
		return nil, err
	}
	if !ok {
		st = newState()
		if err := o.Store.Save(st); err != nil {
			return nil, err
		}
	}
	d := &Device{opts: o, st: st, tokenLife: o.TokenLifetime}
	if d.tokenLife == 0 {
		d.tokenLife = 10 * time.Minute
	}
	d.retries.Store(int32(st.Retries))
	d.kaKey, _ = ecdh.P256().GenerateKey(rand.Reader)
	d.nextCID.Store(0xC0DE0000)
	return d, nil
}

// Touches counts presence checks asked; Assertions counts completed assertions.
func (d *Device) Touches() int64    { return d.touches.Load() }
func (d *Device) Assertions() int64 { return d.assertions.Load() }

// SetPIN sets the PIN directly (a convenience for tests and the CLI; the
// clientPin setPIN command also works).
func (d *Device) SetPIN(pin string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	h := sha256.Sum256([]byte(pin))
	d.st.PINHash = h[:16]
	d.st.Retries = 8
	d.retries.Store(8)
	return d.opts.Store.Save(d.st)
}

// SetTokenLifetime changes how long a token stays valid (see Options).
func (d *Device) SetTokenLifetime(l time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if l == 0 {
		l = 10 * time.Minute
	}
	d.tokenLife = l
}

// InvalidateToken forgets the current PIN/UV auth token, as unplugging does.
func (d *Device) InvalidateToken() { d.tokenOn.Store(false) }

// TokenActive reports whether a token is held and still valid, without
// waiting for a command in progress.
func (d *Device) TokenActive() bool {
	if !d.tokenOn.Load() {
		return false
	}
	exp := d.tokenExp.Load()
	return exp == 0 || time.Now().UnixNano() < exp
}

// Retries is how many PIN tries are left.
func (d *Device) Retries() int { return int(d.retries.Load()) }

// Reset is a factory reset: new root secret, no PIN. Every credential
// issued before stops working.
func (d *Device) Reset() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	aaguid := d.st.AAGUID
	d.st = newState()
	d.retries.Store(8)
	d.st.AAGUID = aaguid
	d.pinToken = nil
	d.tokenOn.Store(false)
	return d.opts.Store.Save(d.st)
}

type cose struct {
	Kty int    `cbor:"1,keyasint"`
	Alg int    `cbor:"3,keyasint"`
	Crv int    `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}

func coseOf(pub []byte, alg int) cose { // pub = 0x04||X||Y
	return cose{Kty: 2, Alg: alg, Crv: 1, X: pub[1:33], Y: pub[33:65]}
}

// ctap runs one CTAP2 command and returns its status and CBOR body.
func (d *Device) ctap(cmd byte, body []byte) (byte, []byte) {
	enc := func(v any) []byte { b, _ := em.Marshal(v); return b }
	d.mu.Lock()
	defer d.mu.Unlock()
	switch cmd {
	case 0x04: // getInfo
		return 0, enc(map[int]any{
			1: []string{"FIDO_2_0", "FIDO_2_1"},
			2: d.extensions(),
			3: d.st.AAGUID[:],
			4: map[string]bool{"rk": false, "up": true, "plat": false, "clientPin": d.st.PINHash != nil, "pinUvAuthToken": true},
			5: 1200,
			6: []int{2},
		})
	case 0x06:
		return d.clientPin(body)
	case 0x01:
		defer d.emit("done", "")
		return d.makeCredential(body)
	case 0x02:
		defer d.emit("done", "")
		return d.getAssertion(body)
	}
	return StatusInvalidCmd, nil
}

func (d *Device) extensions() []string {
	if d.opts.NoHMAC {
		return []string{}
	}
	return []string{"hmac-secret"}
}

// ---- credentials: non-resident, wrapped under the root secret ----

type cred struct {
	id       []byte
	rpHash   [32]byte
	key      *ecdsa.PrivateKey
	randNoUV []byte
	randUV   []byte
}

func (d *Device) wrapKey() cipher.AEAD {
	k, _ := hkdf.Key(sha256.New, d.st.Master, nil, "fido2-simulator credential wrap", 32)
	b, _ := aes.NewCipher(k)
	g, _ := cipher.NewGCM(b)
	return g
}

func (d *Device) newCred(rpHash [32]byte) *cred {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &cred{rpHash: rpHash, key: key, randNoUV: make([]byte, 32), randUV: make([]byte, 32)}
	rand.Read(c.randNoUV)
	rand.Read(c.randUV)
	g := d.wrapKey()
	nonce := make([]byte, g.NonceSize())
	rand.Read(nonce)
	plain := append(append(append([]byte{}, key.D.FillBytes(make([]byte, 32))...), c.randNoUV...), c.randUV...)
	c.id = append(nonce, g.Seal(nil, nonce, plain, rpHash[:])...)
	return c
}

// openCred unwraps a credential id; it fails for another RP, another key
// (or after Reset), or a damaged id.
func (d *Device) openCred(id []byte, rpHash [32]byte) *cred {
	g := d.wrapKey()
	if len(id) < g.NonceSize()+16 {
		return nil
	}
	plain, err := g.Open(nil, id[:g.NonceSize()], id[g.NonceSize():], rpHash[:])
	if err != nil || len(plain) != 96 {
		return nil
	}
	key := new(ecdsa.PrivateKey)
	key.Curve = elliptic.P256()
	key.D = new(big.Int).SetBytes(plain[:32])
	key.X, key.Y = key.Curve.ScalarBaseMult(plain[:32])
	return &cred{id: id, rpHash: rpHash, key: key, randNoUV: plain[32:64], randUV: plain[64:96]}
}

// ---- PIN / UV auth protocol 2 ----

type shared struct{ hmacKey, aesKey []byte }

func (d *Device) agree(c cose) (*shared, bool) {
	raw := append([]byte{4}, append(append([]byte{}, c.X...), c.Y...)...)
	pub, err := ecdh.P256().NewPublicKey(raw)
	if err != nil {
		return nil, false
	}
	z, err := d.kaKey.ECDH(pub)
	if err != nil {
		return nil, false
	}
	zero := make([]byte, 32)
	h, _ := hkdf.Key(sha256.New, z, zero, "CTAP2 HMAC key", 32)
	a, _ := hkdf.Key(sha256.New, z, zero, "CTAP2 AES key", 32)
	return &shared{h, a}, true
}

func (s *shared) auth(msg []byte) []byte {
	m := hmac.New(sha256.New, s.hmacKey)
	m.Write(msg)
	return m.Sum(nil)
}

func (s *shared) encrypt(p []byte) []byte {
	iv := make([]byte, 16)
	rand.Read(iv)
	b, _ := aes.NewCipher(s.aesKey)
	out := make([]byte, len(p))
	cipher.NewCBCEncrypter(b, iv).CryptBlocks(out, p)
	return append(iv, out...)
}

func (s *shared) decrypt(c []byte) ([]byte, bool) {
	if len(c) < 32 || (len(c)-16)%16 != 0 {
		return nil, false
	}
	b, _ := aes.NewCipher(s.aesKey)
	out := make([]byte, len(c)-16)
	cipher.NewCBCDecrypter(b, c[:16]).CryptBlocks(out, c[16:])
	return out, true
}

func (d *Device) save() {
	d.retries.Store(int32(d.st.Retries))
	_ = d.opts.Store.Save(d.st)
}

func (d *Device) clientPin(body []byte) (byte, []byte) {
	var req struct {
		Proto  int    `cbor:"1,keyasint"`
		Sub    int    `cbor:"2,keyasint"`
		KA     *cose  `cbor:"3,keyasint"`
		Auth   []byte `cbor:"4,keyasint"`
		NewPin []byte `cbor:"5,keyasint"`
		PinEnc []byte `cbor:"6,keyasint"`
		Perms  int    `cbor:"9,keyasint"`
		RPID   string `cbor:"10,keyasint"`
	}
	if cbor.Unmarshal(body, &req) != nil {
		return StatusInvalidParam, nil
	}
	enc := func(v any) []byte { b, _ := em.Marshal(v); return b }
	switch req.Sub {
	case 1: // getPinRetries
		return 0, enc(map[int]int{3: d.st.Retries})
	case 2: // getKeyAgreement
		return 0, enc(map[int]cose{1: coseOf(d.kaKey.PublicKey().Bytes(), -25)})
	case 3: // setPIN
		if d.st.PINHash != nil || req.KA == nil {
			return StatusInvalidParam, nil
		}
		s, ok := d.agree(*req.KA)
		if !ok || !hmac.Equal(s.auth(req.NewPin), req.Auth) {
			return StatusPinAuthInvalid, nil
		}
		pin, ok := s.decrypt(req.NewPin)
		if !ok || len(pin) != 64 {
			return StatusInvalidParam, nil
		}
		n := 0
		for n < 64 && pin[n] != 0 {
			n++
		}
		h := sha256.Sum256(pin[:n])
		d.st.PINHash = h[:16]
		d.st.Retries = 8
		d.save()
		d.emit("pin-set", "")
		return 0, nil
	case 5, 9: // getPinToken (2.0), getPinUvAuthTokenUsingPinWithPermissions (2.1)
		if req.Sub == 9 && req.Perms == 0 {
			return StatusMissingParam, nil
		}
		if d.st.PINHash == nil {
			return StatusPinNotSet, nil
		}
		if d.st.Retries == 0 {
			return StatusPinBlocked, nil
		}
		if req.KA == nil {
			return StatusMissingParam, nil
		}
		s, ok := d.agree(*req.KA)
		if !ok {
			return StatusInvalidParam, nil
		}
		got, ok := s.decrypt(req.PinEnc)
		d.st.Retries--
		d.save()
		if !ok || subtle.ConstantTimeCompare(got, d.st.PINHash) != 1 {
			d.emit("pin-wrong", "")
			if d.st.Retries == 0 {
				return StatusPinBlocked, nil
			}
			return StatusPinInvalid, nil
		}
		d.st.Retries = 8
		d.save()
		d.emit("pin-ok", "")
		d.pinToken = make([]byte, 32)
		rand.Read(d.pinToken)
		d.tokenOn.Store(true)
		if d.tokenLife > 0 {
			d.tokenExp.Store(time.Now().Add(d.tokenLife).UnixNano())
		} else {
			d.tokenExp.Store(0)
		}
		return 0, enc(map[int][]byte{2: s.encrypt(d.pinToken)})
	}
	return StatusInvalidParam, nil
}

func (d *Device) uvOK(param, clientDataHash []byte) (uv bool, status byte) {
	if d.st.PINHash == nil {
		return false, 0
	}
	if param == nil {
		return false, StatusPinRequired
	}
	// A token that expired or was invalidated (unplugged, reset) no longer
	// verifies: the client must get a new one with the PIN.
	if !d.TokenActive() || d.pinToken == nil {
		return false, StatusPinAuthInvalid
	}
	m := hmac.New(sha256.New, d.pinToken)
	m.Write(clientDataHash)
	if !hmac.Equal(m.Sum(nil), param) {
		return false, StatusPinAuthInvalid
	}
	return true, 0
}

// present asks the presence provider. The device lock is held meanwhile, so
// commands are serialised, as on a real key.
func (d *Device) present(kind, rp string) (bool, byte) {
	d.touches.Add(1)
	d.emit("waiting", rp)
	op := Operation{Kind: kind, RP: rp}
	dec := TimedOut
	if dd, ok := d.opts.Presence.(Decider); ok {
		dec = dd.Decide(op)
	} else if d.opts.Presence.Confirm(op) {
		dec = Confirmed
	}
	switch dec {
	case Confirmed:
		d.emit("confirmed", rp)
		return true, 0
	case Denied:
		d.emit("denied", rp)
		return false, StatusOperationDenied
	}
	d.emit("denied", rp)
	return false, StatusActionTimeout
}

func (d *Device) makeCredential(body []byte) (byte, []byte) {
	var req struct {
		Hash []byte `cbor:"1,keyasint"`
		RP   struct {
			ID string `cbor:"id"`
		} `cbor:"2,keyasint"`
		Ext   map[string]any `cbor:"6,keyasint"`
		PAuth []byte         `cbor:"8,keyasint"`
	}
	if cbor.Unmarshal(body, &req) != nil || req.Hash == nil {
		return StatusInvalidParam, nil
	}
	d.emit("register", req.RP.ID)
	uv, st := d.uvOK(req.PAuth, req.Hash)
	if st != 0 {
		return st, nil
	}
	if ok, st := d.present("makeCredential", req.RP.ID); !ok {
		return st, nil
	}
	c := d.newCred(sha256.Sum256([]byte(req.RP.ID)))
	pub := elliptic.Marshal(elliptic.P256(), c.key.X, c.key.Y)
	flags := byte(0x01 | 0x40)
	if uv {
		flags |= 0x04
	}
	var ext []byte
	if _, ok := req.Ext["hmac-secret"]; ok && !d.opts.NoHMAC {
		flags |= 0x80
		ext, _ = em.Marshal(map[string]bool{"hmac-secret": true})
	}
	ad := append(c.rpHash[:], flags, 0, 0, 0, 0)
	ad = append(ad, d.st.AAGUID[:]...)
	ad = binary.BigEndian.AppendUint16(ad, uint16(len(c.id)))
	ad = append(ad, c.id...)
	k, _ := em.Marshal(coseOf(pub, -7))
	ad = append(append(ad, k...), ext...)
	out, _ := em.Marshal(map[int]any{1: "none", 2: ad, 3: map[string]any{}})
	return 0, out
}

func (d *Device) getAssertion(body []byte) (byte, []byte) {
	var req struct {
		RP    string `cbor:"1,keyasint"`
		Hash  []byte `cbor:"2,keyasint"`
		Allow []struct {
			ID []byte `cbor:"id"`
		} `cbor:"3,keyasint"`
		Ext struct {
			HS *struct {
				KA    cose   `cbor:"1,keyasint"`
				Enc   []byte `cbor:"2,keyasint"`
				Auth  []byte `cbor:"3,keyasint"`
				Proto int    `cbor:"4,keyasint"`
			} `cbor:"hmac-secret"`
		} `cbor:"4,keyasint"`
		Opts  map[string]bool `cbor:"5,keyasint"`
		PAuth []byte          `cbor:"6,keyasint"`
	}
	if cbor.Unmarshal(body, &req) != nil || req.Hash == nil {
		return StatusInvalidParam, nil
	}
	uv, st := d.uvOK(req.PAuth, req.Hash)
	if st != 0 && req.PAuth != nil { // a wrong token is an error; no token just means no UV
		return st, nil
	}
	rpHash := sha256.Sum256([]byte(req.RP))
	var c *cred
	for _, a := range req.Allow {
		if x := d.openCred(a.ID, rpHash); x != nil {
			c = x
			break
		}
	}
	if c == nil {
		return StatusNoCredentials, nil
	}
	if up, ok := req.Opts["up"]; !ok || up {
		d.emit("assert", req.RP)
	}
	flags := byte(0x01)
	if up, ok := req.Opts["up"]; ok && !up {
		flags = 0 // a silent check that the credential is here: no presence
	} else if ok, st := d.present("getAssertion", req.RP); !ok {
		return st, nil
	}
	d.assertions.Add(1)
	if uv {
		flags |= 0x04
	}
	ad := append(rpHash[:], flags, 0, 0, 0, 1)
	if hs := req.Ext.HS; hs != nil && !d.opts.NoHMAC {
		s, ok := d.agree(hs.KA)
		if !ok || len(hs.Enc) != 48 && len(hs.Enc) != 80 {
			return StatusInvalidParam, nil
		}
		if !hmac.Equal(s.auth(hs.Enc), hs.Auth) {
			return StatusPinAuthInvalid, nil
		}
		salts, _ := s.decrypt(hs.Enc)
		cr := c.randNoUV
		if uv {
			cr = c.randUV
		}
		var res []byte
		for i := 0; i < len(salts); i += 32 {
			m := hmac.New(sha256.New, cr)
			m.Write(salts[i : i+32])
			res = append(res, m.Sum(nil)...)
		}
		ext, _ := em.Marshal(map[string][]byte{"hmac-secret": s.encrypt(res)})
		ad[32] |= 0x80
		ad = append(ad, ext...)
	}
	digest := sha256.Sum256(append(append([]byte{}, ad...), req.Hash...))
	sig, _ := ecdsa.SignASN1(rand.Reader, c.key, digest[:])
	out, _ := em.Marshal(map[int]any{1: map[string]any{"id": c.id, "type": "public-key"}, 2: ad, 3: sig})
	return 0, out
}
