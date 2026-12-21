package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// openWindow shows the control page in its own app-style window: a Chromium
// based browser (Chrome, Edge, Brave, Chromium) in --app mode, with a profile
// of its own, so it is a window with no tabs or address bar rather than a tab.
// Without one it falls back to the system's default browser.
func openWindow(url, profileDir string) error {
	for _, bin := range chromiumCandidates() {
		if path, err := exec.LookPath(bin); err == nil {
			return exec.Command(path, "--app="+url, "--user-data-dir="+profileDir, "--no-first-run", "--no-default-browser-check", "--window-size=980,720").Start()
		}
		if _, err := os.Stat(bin); err == nil && filepath.IsAbs(bin) {
			return exec.Command(bin, "--app="+url, "--user-data-dir="+profileDir, "--no-first-run", "--no-default-browser-check", "--window-size=980,720").Start()
		}
	}
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", url).Start()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "linux":
		return exec.Command("xdg-open", url).Start()
	}
	return errors.New("no browser to open the control window in")
}

func chromiumCandidates() []string {
	switch runtime.GOOS {
	case "darwin":
		return []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
			"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
		}
	case "windows":
		pf, pf86, local := os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), os.Getenv("LocalAppData")
		return []string{
			filepath.Join(pf, `Google\Chrome\Application\chrome.exe`),
			filepath.Join(pf86, `Google\Chrome\Application\chrome.exe`),
			filepath.Join(local, `Google\Chrome\Application\chrome.exe`),
			filepath.Join(pf86, `Microsoft\Edge\Application\msedge.exe`),
			filepath.Join(pf, `Microsoft\Edge\Application\msedge.exe`),
		}
	default:
		return []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "brave-browser"}
	}
}
