// Command fido2-simulator runs a software FIDO2 security key and serves it on
// a Unix socket (or loopback TCP) as a stream of CTAPHID reports. See
// docs/PROTOCOL.md and examples/libfido2.
package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/dlebee/fido2-simulator/authenticator"
	"github.com/dlebee/fido2-simulator/bench"
	"github.com/dlebee/fido2-simulator/presence/touchid"
	"github.com/dlebee/fido2-simulator/transport"
)

func main() {
	sock := flag.String("socket", "", "Unix socket to listen on (default: fido2-simulator.sock in the temp dir)")
	tcp := flag.String("tcp", "", "also listen on this TCP address (loopback only unless -allow-remote)")
	remote := flag.Bool("allow-remote", false, "let -tcp listen on a non-loopback address (anyone who can reach it can use the key)")
	state := flag.String("state", "", "state file (root secret, PIN): keeps credentials between runs; empty = memory only")
	presence := flag.String("presence", "ask", "user presence: always | never | ask (terminal y/N) | touchid (macOS Touch ID prompt) | window (Confirm button in the control window, with -dir)")
	pin := flag.String("pin", "", "set this PIN at start")
	noHMAC := flag.Bool("no-hmac-secret", false, "leave the hmac-secret extension out, like a key without it")
	dir := flag.String("dir", "", "run several keys: a folder whose <key>.sock files are the plugged-in keys, with a control page (-ui); each key has its own PIN and state")
	ui := flag.String("ui", "", "with -dir: also serve the control page in a browser at this loopback address (e.g. 127.0.0.1:0); off by default")
	app := flag.Bool("app", false, "with -dir: open the control window (an app-style window, no tabs) alongside the simulator")
	window := flag.Bool("window", false, "with -dir: only open the control window of a simulator that is already running there, then exit")
	open := flag.Bool("open", false, "with -dir: open the control page in the default browser")
	reset := flag.Bool("reset", false, "factory reset the key at start (new root secret, no PIN)")
	flag.Parse()

	var p authenticator.Presence
	switch *presence {
	case "always":
		p = authenticator.Always
	case "never":
		p = authenticator.Never
	case "ask":
		p = authenticator.Terminal(os.Stdin, os.Stderr)
	case "window", "screen":
		p = nil // keys wait for the window's Approve and Deny buttons (with -dir)
	case "touchid":
		if !touchid.Available() {
			fatal("Touch ID is not available here (macOS with a biometric sensor and cgo is needed)")
		}
		p = touchid.Presence()
	default:
		fatal("unknown -presence %q", *presence)
	}
	if *dir != "" && *window {
		raw, err := os.ReadFile(filepath.Join(*dir, "ui.url"))
		if err != nil {
			fatal("no simulator with a control window is running in %s (start it with -app)", *dir)
		}
		if err := openWindow(strings.TrimSpace(string(raw)), filepath.Join(*dir, ".window-profile")); err != nil {
			fatal("%v", err)
		}
		return
	}
	if *dir != "" {
		runBench(*dir, *ui, *open, *app, p)
		return
	}
	var st authenticator.Store = &authenticator.MemStore{}
	if *state != "" {
		st = authenticator.FileStore{Path: *state}
	}
	dev, err := authenticator.New(authenticator.Options{Store: st, Presence: p, NoHMAC: *noHMAC})
	if err != nil {
		fatal("%v", err)
	}
	if *reset {
		if err := dev.Reset(); err != nil {
			fatal("%v", err)
		}
	}
	if *pin != "" {
		if err := dev.SetPIN(*pin); err != nil {
			fatal("%v", err)
		}
	}

	if *sock == "" && *tcp == "" {
		*sock = filepath.Join(os.TempDir(), "fido2-simulator.sock")
	}
	var lns []net.Listener
	if *sock != "" {
		ln, err := transport.ListenUnix(*sock)
		if err != nil {
			fatal("%v", err)
		}
		lns = append(lns, ln)
		fmt.Fprintf(os.Stderr, "fido2-simulator: unix socket %s\n", *sock)
	}
	if *tcp != "" {
		ln, err := transport.ListenTCP(*tcp, *remote)
		if err != nil {
			fatal("%v", err)
		}
		lns = append(lns, ln)
		fmt.Fprintf(os.Stderr, "fido2-simulator: tcp %s\n", ln.Addr())
	}
	fmt.Fprintln(os.Stderr, "fido2-simulator: a SOFTWARE key for testing; not a secure authenticator")
	for _, ln := range lns {
		go transport.Serve(ln, dev)
	}
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	<-c
	for _, ln := range lns {
		ln.Close() // a Unix listener removes its socket file when closed
	}
}

func fatal(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "fido2-simulator: "+f+"\n", a...)
	os.Exit(1)
}

// runBench runs several keys with a control page until interrupted.
func runBench(dir, ui string, open, app bool, p authenticator.Presence) {
	b, err := bench.Open(dir, p)
	if err != nil {
		fatal("%v", err)
	}
	defer b.Close()
	stopCtl, err := b.ServeControl()
	if err != nil {
		fatal("%v", err)
	}
	defer stopCtl()
	fmt.Fprintf(os.Stderr, "fido2-simulator: keys in %s (a plugged-in key is a <key>.sock file there)\n", dir)
	fmt.Fprintf(os.Stderr, "fido2-simulator: control socket %s\n", filepath.Join(dir, bench.ControlSocket))
	url := ""
	if app && ui == "" {
		ui = "127.0.0.1:0"
	}
	if ui != "" {
		u, stop, err := b.ServeUI(ui)
		if err != nil {
			fatal("%v", err)
		}
		defer stop()
		url = u
		fmt.Fprintf(os.Stderr, "fido2-simulator: control page %s\n", url)
		_ = os.WriteFile(filepath.Join(dir, "ui.url"), []byte(url+"\n"), 0o600)
		defer os.Remove(filepath.Join(dir, "ui.url"))
	}
	if app && url != "" {
		if err := openWindow(url, filepath.Join(dir, ".window-profile")); err != nil {
			fmt.Fprintf(os.Stderr, "fido2-simulator: could not open the window: %v\n", err)
		}
	}
	fmt.Fprintln(os.Stderr, "fido2-simulator: SOFTWARE keys for testing; not secure authenticators")
	if open && url != "" {
		_ = exec.Command("open", url).Start()
	}
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	<-c
}
