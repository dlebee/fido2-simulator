package transport

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dlebee/fido2-simulator/authenticator"
)

func TestServeOverAUnixSocket(t *testing.T) {
	d, _ := authenticator.New(authenticator.Options{})
	path := filepath.Join(t.TempDir(), "s.sock")
	ln, err := ListenUnix(path)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { Serve(ln, d); close(done) }()
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode %v", fi.Mode())
	}
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	req := make([]byte, 64)
	copy(req, []byte{0xff, 0xff, 0xff, 0xff, 0x86, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8})
	c.Write(req)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	resp := make([]byte, 64)
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatal(err)
	}
	if resp[4] != 0x86 || resp[7] != 1 || resp[14] != 8 {
		t.Fatalf("INIT reply % x", resp[:20])
	}
	c.Close()
	ln.Close()
	<-done
}

func TestListenUnixRefusesAFileAndABusySocket(t *testing.T) {
	// Unix socket paths are limited to about 100 bytes: keep this short.
	dir, err := os.MkdirTemp("", "f2s")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	f := filepath.Join(dir, "plain")
	os.WriteFile(f, []byte("x"), 0o600)
	if _, err := ListenUnix(f); err == nil {
		t.Fatal("replaced a regular file")
	}
	if _, err := os.Stat(f); err != nil {
		t.Fatal("removed a regular file")
	}
	p := filepath.Join(dir, "s.sock")
	ln, err := ListenUnix(p)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if _, err := ListenUnix(p); err == nil {
		t.Fatal("took over a socket that is in use")
	}
}

func TestListenTCPOnlyLoopbackByDefault(t *testing.T) {
	for _, a := range []string{"0.0.0.0:0", "192.0.2.1:0", "example.com:0"} {
		if _, err := ListenTCP(a, false); err == nil {
			t.Fatalf("listened on %s", a)
		}
	}
	ln, err := ListenTCP("127.0.0.1:0", false)
	if err != nil {
		t.Fatal(err)
	}
	ln.Close()
}
