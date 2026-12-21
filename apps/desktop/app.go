package main

import (
	"errors"
	"runtime"
	"sync"
	"time"

	"github.com/dlebee/fido2-simulator/apps/desktop/control"
)

// View is what the window draws: the bench's keys, or why there are none.
type View struct {
	Dir     string        `json:"dir"`
	Keys    []control.Key `json:"keys"`
	Problem string        `json:"problem"` // not connected: the keys shown are stale
	OS      string        `json:"os"`
}

// Window is the part of the window the app drives; Wails in the real app, a
// fake in tests.
type Window interface {
	Size() (w, h int)
	SetSize(w, h int)
	Front()
	Emit(v View)
}

// App holds the connection to one bench folder and the latest state. Its
// exported methods are what the page calls.
type App struct {
	mu     sync.Mutex
	dir    string
	client *control.Client
	view   View
	asking map[string]bool
	win    Window
	save   func(dir string)
	stop   chan struct{}
}

// NewApp returns an app for the bench in dir; save keeps a folder the person
// picks for the next start.
func NewApp(dir string, save func(string)) *App {
	return &App{dir: dir, client: control.New(dir), asking: map[string]bool{}, save: save,
		view: View{Dir: dir, OS: runtime.GOOS}}
}

// attach starts following the bench a few times a second.
func (a *App) attach(w Window) {
	a.mu.Lock()
	a.win = w
	a.stop = make(chan struct{})
	stop := a.stop
	a.mu.Unlock()
	a.refresh()
	go func() {
		t := time.NewTicker(400 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				a.refresh()
			}
		}
	}()
}

func (a *App) detach() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.stop != nil {
		close(a.stop)
		a.stop = nil
	}
}

func (a *App) refresh() { a.run(control.Command{Action: "state"}) }

// run sends one command. A bench that is not there marks the view
// disconnected (its keys stay, dimmed); a bench that says no keeps the view and
// returns the reason, for the page to show.
func (a *App) run(cmd control.Command) (View, error) {
	a.mu.Lock()
	c, dir := a.client, a.dir
	a.mu.Unlock()
	st, err := c.Send(cmd)

	a.mu.Lock()
	if dir != a.dir { // the folder changed while this was in flight
		v := a.view
		a.mu.Unlock()
		return v, nil
	}
	var refused control.Refused
	switch {
	case err == nil:
		a.view.Keys, a.view.Problem = st.Keys, ""
	case errors.As(err, &refused):
		a.mu.Unlock()
		v, _ := a.run(control.Command{Action: "state"})
		return v, err
	default:
		a.view.Problem = err.Error()
	}
	// A request that needs an answer brings the window to the front.
	newAsk := false
	now := map[string]bool{}
	for _, k := range a.view.Keys {
		if k.Asking {
			now[k.ID] = true
			newAsk = newAsk || !a.asking[k.ID]
		}
	}
	if err == nil {
		a.asking = now
	}
	v, w := a.view, a.win
	a.mu.Unlock()
	if w != nil {
		if newAsk && err == nil {
			w.Front()
		}
		w.Emit(v)
	}
	return v, err
}

// State returns the latest view without asking the bench.
func (a *App) State() View {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.view
}

// UseDir switches to the bench in another folder.
func (a *App) UseDir(dir string) View {
	dir = expandHome(dir)
	a.mu.Lock()
	a.dir, a.client = dir, control.New(dir)
	a.view = View{Dir: dir, OS: runtime.GOOS}
	a.asking = map[string]bool{}
	save := a.save
	a.mu.Unlock()
	if save != nil {
		save(dir)
	}
	v, _ := a.run(control.Command{Action: "state"})
	return v
}

func (a *App) Plug(id string, on bool) (View, error) {
	return a.run(control.Command{Action: "plug", ID: id, On: on})
}
func (a *App) Auto(id string, on bool) (View, error) {
	return a.run(control.Command{Action: "auto", ID: id, On: on})
}
func (a *App) Rename(id, name string) (View, error) {
	return a.run(control.Command{Action: "rename", ID: id, Name: name})
}
func (a *App) SetPIN(id, pin string) (View, error) {
	return a.run(control.Command{Action: "pin", ID: id, PIN: pin})
}
func (a *App) Mode(id, mode string) (View, error) {
	return a.run(control.Command{Action: "mode", ID: id, Mode: mode})
}
func (a *App) TokenLifetime(id, v string) (View, error) {
	return a.run(control.Command{Action: "token", ID: id, TokenLifetime: v})
}
func (a *App) Approve(id string, on bool) (View, error) {
	return a.run(control.Command{Action: "approve", ID: id, On: on})
}
func (a *App) Reset(id string) (View, error) {
	return a.run(control.Command{Action: "reset", ID: id})
}
func (a *App) Remove(id string) (View, error) {
	return a.run(control.Command{Action: "remove", ID: id})
}
func (a *App) AddKey() (View, error) { return a.run(control.Command{Action: "add"}) }

// Confirm sets how a key confirms: "auto", "screen" or "touchid".
func (a *App) Confirm(id, how string) (View, error) {
	if how == "auto" {
		return a.Auto(id, true)
	}
	if v := a.State(); keyAuto(v, id) {
		if _, err := a.Auto(id, false); err != nil {
			return a.State(), err
		}
	}
	return a.Mode(id, how)
}

func keyAuto(v View, id string) bool {
	for _, k := range v.Keys {
		if k.ID == id {
			return k.Auto
		}
	}
	return false
}

// Fit sizes the window to the page: content is the height the page needs,
// viewport the height it has now, so the difference is the window's own frame.
func (a *App) Fit(content, viewport int) {
	a.mu.Lock()
	w := a.win
	a.mu.Unlock()
	if w == nil || content <= 0 || viewport <= 0 {
		return
	}
	cw, ch := w.Size()
	frame := max(ch-viewport, 0)
	want := min(max(content, 120), 900) + frame
	if d := want - ch; d > 1 || d < -1 {
		w.SetSize(cw, want)
	}
}
