package main

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/dlebee/fido2-simulator/apps/desktop/control"
	"github.com/dlebee/fido2-simulator/authenticator"
	"github.com/dlebee/fido2-simulator/bench"
)

type fakeWindow struct {
	mu     sync.Mutex
	w, h   int
	fronts int
	views  []View
}

func (f *fakeWindow) Size() (int, int) { f.mu.Lock(); defer f.mu.Unlock(); return f.w, f.h }
func (f *fakeWindow) SetSize(w, h int) { f.mu.Lock(); f.w, f.h = w, h; f.mu.Unlock() }
func (f *fakeWindow) Front()           { f.mu.Lock(); f.fronts++; f.mu.Unlock() }
func (f *fakeWindow) Emit(v View)      { f.mu.Lock(); f.views = append(f.views, v); f.mu.Unlock() }

func shortDir(t *testing.T) string {
	dir, err := os.MkdirTemp("", "ap")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func realBench(t *testing.T) (string, func()) {
	dir := shortDir(t)
	b, err := bench.Open(dir, authenticator.Never)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Close)
	stop, err := b.ServeControl()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	return dir, stop
}

// fakeBench answers every command with the state *keys holds at the time.
func fakeBench(t *testing.T, keys *[]control.Key, mu *sync.Mutex) string {
	dir := shortDir(t)
	ln, err := net.Listen("unix", filepath.Join(dir, control.SocketName))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					mu.Lock()
					b, _ := json.Marshal(control.State{OK: true, Dir: dir, Keys: *keys})
					mu.Unlock()
					c.Write(append(b, '\n'))
				}
			}()
		}
	}()
	return dir
}

func TestDisconnectKeepsTheKeysAndSaysSo(t *testing.T) {
	dir, stop := realBench(t)
	a := NewApp(dir, nil)
	w := &fakeWindow{}
	a.win = w
	a.refresh()
	if v := a.State(); len(v.Keys) != 2 || v.Problem != "" {
		t.Fatalf("connected view %+v", v)
	}
	stop()
	a.refresh()
	v := a.State()
	if len(v.Keys) != 2 || v.Problem == "" {
		t.Fatalf("disconnected view %+v", v)
	}
	if len(w.views) != 2 || w.views[1].Problem == "" {
		t.Fatalf("emitted %+v", w.views)
	}
}

func TestConfirmSwitchesBetweenAutoAndAMode(t *testing.T) {
	dir, _ := realBench(t)
	a := NewApp(dir, nil)
	a.refresh()
	v, err := a.Confirm("a", "auto")
	if err != nil || !v.Keys[0].Auto {
		t.Fatalf("auto: %v %+v", err, v.Keys[0])
	}
	v, err = a.Confirm("a", "screen")
	if err != nil || v.Keys[0].Auto || v.Keys[0].Mode != "screen" {
		t.Fatalf("screen: %v %+v", err, v.Keys[0])
	}
}

func TestARefusalIsAnErrorNotADisconnect(t *testing.T) {
	dir, _ := realBench(t)
	a := NewApp(dir, nil)
	a.refresh()
	v, err := a.SetPIN("a", "1")
	if err == nil || v.Problem != "" || len(v.Keys) != 2 {
		t.Fatalf("short PIN: %v %+v", err, v)
	}
	if _, err := a.SetPIN("a", "4321"); err != nil {
		t.Fatal(err)
	}
	if a.State().Keys[0].PIN != "4321" {
		t.Fatal("PIN not changed")
	}
}

func TestANewRequestBringsTheWindowForward(t *testing.T) {
	var mu sync.Mutex
	keys := []control.Key{{ID: "a", Name: "Key A", State: "idle", Plugged: true}}
	a := NewApp(fakeBench(t, &keys, &mu), nil)
	w := &fakeWindow{}
	a.win = w
	a.refresh()
	set := func(asking bool) {
		mu.Lock()
		keys[0].Asking = asking
		mu.Unlock()
	}
	set(true)
	a.refresh()
	a.refresh() // still the same request: once is enough
	set(false)
	a.refresh()
	set(true)
	a.refresh()
	if w.fronts != 2 {
		t.Fatalf("brought forward %d times, want 2", w.fronts)
	}
}

func TestUseDirSwitchesAndSaves(t *testing.T) {
	dir, _ := realBench(t)
	var saved string
	a := NewApp(shortDir(t), func(d string) { saved = d })
	a.refresh()
	if a.State().Problem == "" {
		t.Fatal("an empty folder looked connected")
	}
	v := a.UseDir(dir)
	if saved != dir || v.Problem != "" || len(v.Keys) != 2 {
		t.Fatalf("saved %q view %+v", saved, v)
	}
}

func TestFitAddsTheWindowFrame(t *testing.T) {
	a := NewApp(shortDir(t), nil)
	w := &fakeWindow{w: 360, h: 250}
	a.win = w
	a.Fit(300, 222) // 28 px of frame
	if w.w != 360 || w.h != 328 {
		t.Fatalf("size %dx%d", w.w, w.h)
	}
	a.Fit(5000, 300) // capped
	if w.h != 900+28 {
		t.Fatalf("capped height %d", w.h)
	}
}

func TestStartDir(t *testing.T) {
	home, _ := os.UserHomeDir()
	if got := startDir([]string{"~/keys"}); got != filepath.Join(home, "keys") {
		t.Fatalf("tilde: %q", got)
	}
	if got := startDir([]string{"/x/y"}); got != "/x/y" {
		t.Fatalf("plain: %q", got)
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("AppData", os.Getenv("HOME"))
	if got := startDir([]string{"-psn_0_1"}); filepath.Base(got) != "keys" {
		t.Fatalf("default: %q", got)
	}
	saveDir("/saved/folder")
	if got := startDir(nil); got != "/saved/folder" {
		t.Fatalf("saved: %q", got)
	}
}
