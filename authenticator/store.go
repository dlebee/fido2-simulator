package authenticator

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
)

// State is everything the simulator keeps between runs. Credentials are not
// stored: like a real non-resident key, each credential id is the credential
// wrapped under Master, so a fresh Master (Reset) invalidates all of them.
type State struct {
	Master  []byte   `json:"master"`            // 32 random bytes; the key's root secret
	AAGUID  [16]byte `json:"aaguid"`            // identifies this simulated model
	PINHash []byte   `json:"pinHash,omitempty"` // LEFT(SHA-256(pin), 16); empty = no PIN
	Retries int      `json:"retries"`
}

func newState() State {
	s := State{Master: make([]byte, 32), Retries: 8}
	rand.Read(s.Master)
	rand.Read(s.AAGUID[:])
	return s
}

// Store keeps State. Load returns ok=false when nothing was saved yet.
// Implementations: MemStore (tests), FileStore (a 0600 JSON file, headless
// CI), and room for others (a Secure Enclave wrapped store on macOS, a
// keyring on Linux): the root secret is the only thing that needs protecting.
type Store interface {
	Load() (s State, ok bool, err error)
	Save(State) error
}

// MemStore keeps state in memory only.
type MemStore struct {
	mu sync.Mutex
	s  *State
}

func (m *MemStore) Load() (State, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.s == nil {
		return State{}, false, nil
	}
	return *m.s, true, nil
}

func (m *MemStore) Save(s State) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := s
	m.s = &c
	return nil
}

// FileStore keeps state in a JSON file with mode 0600. The root secret is in
// the clear: this is a test key, not a protected one.
type FileStore struct{ Path string }

func (f FileStore) Load() (State, bool, error) {
	b, err := os.ReadFile(f.Path)
	if errors.Is(err, os.ErrNotExist) {
		return State{}, false, nil
	}
	if err != nil {
		return State{}, false, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return State{}, false, err
	}
	if len(s.Master) != 32 {
		return State{}, false, errors.New("authenticator: state file has no valid root secret")
	}
	return s, true, nil
}

func (f FileStore) Save(s State) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(f.Path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(f.Path), ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), f.Path)
}
