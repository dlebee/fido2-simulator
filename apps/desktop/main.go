// Command fido2-simulator-control is the control window of fido2-simulator:
// one slim row per simulated key. It talks to a running bench
// (fido2-simulator -dir <folder>) over <folder>/control.ctl only; it opens no
// network listener and no browser.
//
// Usage: fido2-simulator-control [folder]
package main

import (
	"context"
	"embed"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/mac"
	wr "github.com/wailsapp/wails/v2/pkg/runtime"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	app := NewApp(startDir(os.Args[1:]), saveDir)
	err := wails.Run(&options.App{
		Title:            "FIDO2 Simulator",
		Width:            360,
		Height:           220,
		MinWidth:         320,
		MinHeight:        120,
		AssetServer:      &assetserver.Options{Assets: assets},
		BackgroundColour: &options.RGBA{R: 243, G: 242, B: 250, A: 255},
		OnStartup:        func(ctx context.Context) { app.attach(wailsWindow{ctx}) },
		OnShutdown:       func(context.Context) { app.detach() },
		Bind:             []any{app},
		Mac: &mac.Options{
			About: &mac.AboutInfo{Title: "FIDO2 Simulator", Message: "Software security keys for testing."},
		},
	})
	if err != nil {
		println("fido2-simulator-control:", err.Error())
		os.Exit(1)
	}
}

// wailsWindow is the real window.
type wailsWindow struct{ ctx context.Context }

func (w wailsWindow) Size() (int, int)     { return wr.WindowGetSize(w.ctx) }
func (w wailsWindow) SetSize(width, h int) { wr.WindowSetSize(w.ctx, width, h) }
func (w wailsWindow) Emit(v View)          { wr.EventsEmit(w.ctx, "state", v) }
func (w wailsWindow) Front() {
	wr.WindowUnminimise(w.ctx)
	wr.WindowShow(w.ctx)
	// Being on top for a moment raises the window over the app that asked.
	wr.WindowSetAlwaysOnTop(w.ctx, true)
	time.AfterFunc(300*time.Millisecond, func() { wr.WindowSetAlwaysOnTop(w.ctx, false) })
}

// startDir is the bench folder: the first argument, else the last one used,
// else ~/.fido2-simulator/keys.
func startDir(args []string) string {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return expandHome(args[0])
	}
	if b, err := os.ReadFile(configPath()); err == nil {
		var c struct{ Dir string }
		if json.Unmarshal(b, &c) == nil && c.Dir != "" {
			return c.Dir
		}
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".fido2-simulator", "keys")
}

func configPath() string {
	d, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(d, "fido2-simulator", "control.json")
}

func saveDir(dir string) {
	p := configPath()
	if p == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	b, _ := json.Marshal(struct{ Dir string }{dir})
	_ = os.WriteFile(p, b, 0o600)
}

func expandHome(p string) string {
	p = strings.TrimSpace(p)
	if p == "~" || strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[1:])
		}
	}
	return p
}
