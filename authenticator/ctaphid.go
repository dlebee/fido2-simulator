package authenticator

import (
	"encoding/binary"
	"sync"
	"time"
)

// ReportSize is the CTAPHID report size: every packet in either direction is
// exactly this many bytes (no report id).
const ReportSize = 64

// CTAPHID commands used here.
const (
	cmdPing      = 0x01
	cmdMsg       = 0x03
	cmdInit      = 0x06
	cmdWink      = 0x08
	cmdCBOR      = 0x10
	cmdKeepalive = 0x3b
	cmdError     = 0x3f
)

// A Session is one transport connection's CTAPHID state: packet reassembly
// and the channel. Feed it the reports the host writes; it calls send with
// each report the key sends back. One Session per connection; Sessions of
// the same Device share the key.
type Session struct {
	d    *Device
	send func([]byte)

	smu sync.Mutex // serialises send
	buf []byte
	cmd byte
	cid uint32
	n   int
	seq byte
}

// NewSession starts a session. send is called with 64-byte reports, possibly
// from several goroutines (keep-alives while waiting for presence); the
// Session serialises the calls.
func (d *Device) NewSession(send func(report []byte)) *Session {
	return &Session{d: d, send: send}
}

func (s *Session) out(cid uint32, cmd byte, data []byte) {
	s.smu.Lock()
	defer s.smu.Unlock()
	pkt := make([]byte, ReportSize)
	binary.BigEndian.PutUint32(pkt[0:4], cid)
	pkt[4] = 0x80 | cmd
	binary.BigEndian.PutUint16(pkt[5:7], uint16(len(data)))
	n := copy(pkt[7:], data)
	s.send(pkt)
	for seq := byte(0); n < len(data); seq++ {
		c := make([]byte, ReportSize)
		binary.BigEndian.PutUint32(c[0:4], cid)
		c[4] = seq
		n += copy(c[5:], data[n:])
		s.send(c)
	}
}

// Report handles one 64-byte report from the host. It returns when the
// command it completes has been answered, so a command that waits for
// presence blocks the caller (the reads on a connection are in order).
func (s *Session) Report(r []byte) {
	if len(r) != ReportSize {
		return
	}
	cid := binary.BigEndian.Uint32(r[0:4])
	if r[4]&0x80 != 0 { // initialisation packet
		s.cmd = r[4] & 0x7f
		s.n = int(binary.BigEndian.Uint16(r[5:7]))
		s.buf = append([]byte{}, r[7:min(ReportSize, 7+s.n)]...)
		s.seq = 0
		s.cid = cid
	} else { // continuation packet
		if cid != s.cid || r[4] != s.seq {
			s.out(cid, cmdError, []byte{0x04}) // invalid sequence
			s.buf = nil
			return
		}
		rest := s.n - len(s.buf)
		s.buf = append(s.buf, r[5:min(ReportSize, 5+rest)]...)
		s.seq++
	}
	if len(s.buf) >= s.n {
		data := s.buf[:s.n]
		s.buf = nil
		s.handle(s.cid, s.cmd, data)
	}
}

func (s *Session) handle(cid uint32, cmd byte, data []byte) {
	switch cmd {
	case cmdInit:
		if len(data) != 8 {
			s.out(cid, cmdError, []byte{0x03})
			return
		}
		newCID := cid
		if cid == 0xffffffff {
			newCID = s.d.nextCID.Add(1)
		}
		// nonce, new channel, protocol 2, device version 1.0.0, capabilities: WINK, CBOR
		resp := append(append([]byte{}, data...), 0, 0, 0, 0, 2, 1, 0, 0, 0x05)
		binary.BigEndian.PutUint32(resp[8:12], newCID)
		s.out(cid, cmdInit, resp)
	case cmdPing:
		s.out(cid, cmdPing, data)
	case cmdWink:
		s.out(cid, cmdWink, nil)
	case cmdCBOR:
		if len(data) == 0 {
			s.out(cid, cmdCBOR, []byte{StatusInvalidParam})
			return
		}
		// Keep-alives (status 2: user presence needed) tell the host to
		// keep waiting while Confirm blocks.
		done := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			t := time.NewTicker(100 * time.Millisecond)
			defer t.Stop()
			for {
				select {
				case <-done:
					return
				case <-t.C:
					s.out(cid, cmdKeepalive, []byte{2})
				}
			}
		}()
		status, body := s.d.ctap(data[0], data[1:])
		close(done)
		wg.Wait()
		s.out(cid, cmdCBOR, append([]byte{status}, body...))
	default:
		s.out(cid, cmdError, []byte{0x01}) // invalid command (this includes U2F MSG)
	}
}
