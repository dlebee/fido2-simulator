package bench

import (
	"io"
	"net"
	"sync"

	"github.com/dlebee/fido2-simulator/authenticator"
)

// serveConn runs one CTAPHID session over conn until it closes.
func serveConn(conn net.Conn, dev *authenticator.Device) {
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
			return
		}
		sess.Report(append([]byte{}, buf...))
	}
}
