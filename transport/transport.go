// Package transport carries CTAPHID reports between a host and a simulated
// key over a stream socket. The protocol is the whole of docs/PROTOCOL.md:
// the byte stream is a sequence of 64-byte HID reports, in both directions,
// exactly what a USB HID FIDO device would carry.
package transport

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"

	"github.com/dlebee/fido2-simulator/authenticator"
)

// ListenUnix listens on a Unix socket at path (mode 0600). A stale socket
// file left by a previous run is replaced; any other kind of file is refused.
func ListenUnix(path string) (net.Listener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("transport: %s exists and is not a socket", path)
		}
		if c, err := net.Dial("unix", path); err == nil {
			c.Close()
			return nil, fmt.Errorf("transport: %s is in use", path)
		}
		os.Remove(path)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	os.Chmod(path, 0o600)
	return ln, nil
}

// ListenTCP listens on a TCP address. A key anyone can reach is not a test
// key anymore, so only loopback addresses are accepted unless allowRemote.
func ListenTCP(addr string, allowRemote bool) (net.Listener, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if !allowRemote {
		ip := net.ParseIP(host)
		if host == "localhost" {
			ip = net.IPv4(127, 0, 0, 1)
		}
		if ip == nil || !ip.IsLoopback() {
			return nil, fmt.Errorf("transport: %q is not a loopback address (pass allowRemote to listen there)", host)
		}
	}
	return net.Listen("tcp", addr)
}

// Serve accepts connections on ln until it is closed; each connection is one
// CTAPHID session on dev. It returns the Accept error (net.ErrClosed after a
// normal Close).
func Serve(ln net.Listener, dev *authenticator.Device) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			ServeConn(c, dev)
		}()
	}
}

// ServeConn runs one session over conn until it closes.
func ServeConn(conn net.Conn, dev *authenticator.Device) {
	defer conn.Close()
	var wmu sync.Mutex
	sess := dev.NewSession(func(r []byte) {
		wmu.Lock()
		defer wmu.Unlock()
		conn.Write(r)
	})
	buf := make([]byte, authenticator.ReportSize)
	for {
		if _, err := io.ReadFull(conn, buf); err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				// a torn report: drop the connection
			}
			return
		}
		sess.Report(append([]byte{}, buf...))
	}
}
