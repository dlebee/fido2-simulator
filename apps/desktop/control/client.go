// Package control is a client of the bench's control socket
// (docs/CONTROL.md): one JSON command per line over <dir>/control.ctl, one
// JSON answer per line. It knows nothing about the window.
package control

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"time"
)

// SocketName is the control socket inside a bench folder.
const SocketName = "control.ctl"

// LogLine is one entry of a key's short log.
type LogLine struct {
	Time time.Time `json:"time"`
	Text string    `json:"text"`
}

// Key is one simulated key as the bench reports it.
type Key struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	State         string    `json:"state"` // unplugged, idle, in use, waiting for confirm
	What          string    `json:"what"`
	Plugged       bool      `json:"plugged"`
	Auto          bool      `json:"auto"`
	Asking        bool      `json:"asking"`
	Mode          string    `json:"mode"`    // touchid or screen
	TouchID       bool      `json:"touchid"` // Touch ID is available to this simulator
	TokenLifetime string    `json:"tokenLifetime"`
	TokenActive   bool      `json:"tokenActive"`
	PIN           string    `json:"pin"`
	Retries       int       `json:"retries"`
	Log           []LogLine `json:"log"`
}

// State is the bench's answer to any command.
type State struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
	Dir   string `json:"dir"`
	Keys  []Key  `json:"keys"`
}

// Command is one request; empty fields are left out.
type Command struct {
	Action        string `json:"action"`
	ID            string `json:"id,omitempty"`
	On            bool   `json:"on,omitempty"`
	Name          string `json:"name,omitempty"`
	PIN           string `json:"pin,omitempty"`
	Mode          string `json:"mode,omitempty"`
	TokenLifetime string `json:"tokenLifetime,omitempty"`
}

// ErrUnreachable means there is no bench answering in the folder: it is not
// running, or it stopped mid-answer.
var ErrUnreachable = errors.New("the simulator is not running here")

// Refused is the bench's own "no" to a command, such as a PIN that is too short.
type Refused struct{ Reason string }

func (r Refused) Error() string { return r.Reason }

// Client talks to the bench in one folder.
type Client struct {
	Path    string
	Timeout time.Duration
}

// New returns a client of the bench in dir.
func New(dir string) *Client {
	return &Client{Path: filepath.Join(dir, SocketName), Timeout: 2 * time.Second}
}

// Send runs one command and returns the state the bench answers with.
func (c *Client) Send(cmd Command) (*State, error) {
	conn, err := net.DialTimeout("unix", c.Path, c.Timeout)
	if err != nil {
		return nil, ErrUnreachable
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(c.Timeout))
	line, err := json.Marshal(cmd)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		return nil, ErrUnreachable
	}
	answer, err := bufio.NewReaderSize(conn, 16<<10).ReadBytes('\n')
	if err != nil {
		return nil, ErrUnreachable
	}
	var st State
	if err := json.Unmarshal(answer, &st); err != nil {
		return nil, errors.New("the simulator gave an answer this app does not understand")
	}
	if !st.OK {
		if st.Error == "" {
			st.Error = "that did not work"
		}
		return nil, Refused{st.Error}
	}
	return &st, nil
}
