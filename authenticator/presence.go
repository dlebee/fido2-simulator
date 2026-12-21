package authenticator

import (
	"bufio"
	"fmt"
	"io"
	"strings"
	"sync"
)

// Operation describes what the relying party asked the key to do, so a
// presence provider can show it ("touch to register example.com").
type Operation struct {
	Kind string // "makeCredential" or "getAssertion"
	RP   string // relying party id
}

// Presence decides whether the user is present for an operation: the
// simulator's replacement for tapping the key. Confirm may block (a prompt, a
// biometric dialog); the transport sends keep-alive packets meanwhile.
type Presence interface {
	Confirm(Operation) bool
}

// PresenceFunc adapts a function to Presence.
type PresenceFunc func(Operation) bool

func (f PresenceFunc) Confirm(op Operation) bool { return f(op) }

// Always is a key that is touched every time (headless CI).
var Always Presence = PresenceFunc(func(Operation) bool { return true })

// Never is a key nobody touches: every operation that needs presence times
// out with CTAP2_ERR_USER_ACTION_TIMEOUT.
var Never Presence = PresenceFunc(func(Operation) bool { return false })

// Terminal asks on a terminal: "touch? [y/N]" for each operation.
func Terminal(in io.Reader, out io.Writer) Presence {
	var mu sync.Mutex
	r := bufio.NewReader(in)
	return PresenceFunc(func(op Operation) bool {
		mu.Lock()
		defer mu.Unlock()
		fmt.Fprintf(out, "[fido2-simulator] %s for %q: touch the key? [y/N] ", op.Kind, op.RP)
		line, _ := r.ReadString('\n')
		return strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "y")
	})
}

// Decision is what the person did about a request.
type Decision int

const (
	Confirmed Decision = iota
	Denied             // the person said no: CTAP2_ERR_OPERATION_DENIED
	TimedOut           // nobody answered: CTAP2_ERR_USER_ACTION_TIMEOUT
)

// Decider is a Presence that can tell a refusal from no answer. A key whose
// provider is only a Presence reports any "no" as a timeout.
type Decider interface {
	Decide(Operation) Decision
}
