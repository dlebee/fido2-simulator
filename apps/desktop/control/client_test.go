package control

import (
	"errors"
	"os"
	"testing"

	"github.com/dlebee/fido2-simulator/authenticator"
	"github.com/dlebee/fido2-simulator/bench"
)

// startBench runs a real bench with its control socket in a short folder
// (Unix socket paths are limited to about 100 bytes).
func startBench(t *testing.T) (dir string, stop func()) {
	t.Helper()
	dir, err := os.MkdirTemp("", "ct")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	b, err := bench.Open(dir, authenticator.Never)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	stop, err = b.ServeControl()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	return dir, stop
}

func TestStateAndCommands(t *testing.T) {
	dir, _ := startBench(t)
	c := New(dir)
	st, err := c.Send(Command{Action: "state"})
	if err != nil {
		t.Fatal(err)
	}
	if st.Dir != dir || len(st.Keys) != 2 || !st.Keys[0].Plugged || st.Keys[1].Plugged {
		t.Fatalf("state %+v", st)
	}
	if st.Keys[0].PIN == "" || st.Keys[0].Retries == 0 || st.Keys[0].TokenLifetime == "" {
		t.Fatalf("key fields missing: %+v", st.Keys[0])
	}
	st, err = c.Send(Command{Action: "plug", ID: "b", On: true})
	if err != nil || !st.Keys[1].Plugged {
		t.Fatalf("plug b: %v %+v", err, st)
	}
	// On false is left out of the line; the bench reads that as off.
	st, err = c.Send(Command{Action: "plug", ID: "b"})
	if err != nil || st.Keys[1].Plugged {
		t.Fatalf("unplug b: %v %+v", err, st)
	}
	st, err = c.Send(Command{Action: "token", ID: "a", TokenLifetime: "30s"})
	if err != nil || st.Keys[0].TokenLifetime != "30s" {
		t.Fatalf("token: %v %+v", err, st)
	}
}

func TestRefusedCarriesTheReason(t *testing.T) {
	dir, _ := startBench(t)
	_, err := New(dir).Send(Command{Action: "pin", ID: "a", PIN: "12"})
	var r Refused
	if !errors.As(err, &r) || r.Reason == "" {
		t.Fatalf("short PIN: %v", err)
	}
	if _, err := New(dir).Send(Command{Action: "nonsense"}); !errors.As(err, &r) {
		t.Fatalf("unknown action: %v", err)
	}
}

func TestNoBenchIsUnreachable(t *testing.T) {
	dir, stop := startBench(t)
	stop()
	if _, err := New(dir).Send(Command{Action: "state"}); !errors.Is(err, ErrUnreachable) {
		t.Fatalf("stopped bench: %v", err)
	}
	if _, err := New(t.TempDir()).Send(Command{Action: "state"}); !errors.Is(err, ErrUnreachable) {
		t.Fatalf("empty folder: %v", err)
	}
}
