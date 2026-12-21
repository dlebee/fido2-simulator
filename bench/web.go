package bench

import (
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
)

//go:embed webui/index.html
var indexHTML []byte

// ServeUI serves the control page on a loopback address behind a random path
// token, and returns the URL. Only loopback addresses are accepted.
func (b *Bench) ServeUI(addr string) (url string, stop func(), err error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return "", nil, err
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return "", nil, fmt.Errorf("bench: the control page listens on loopback only, not %q", host)
	}
	var tok [16]byte
	if _, err := rand.Read(tok[:]); err != nil {
		return "", nil, err
	}
	token := hex.EncodeToString(tok[:])
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", nil, err
	}
	prefix := "/" + token + "/"
	mux := http.NewServeMux()
	mux.HandleFunc(prefix, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != prefix {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Write(indexHTML)
	})
	mux.HandleFunc(prefix+"api/state", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		json.NewEncoder(w).Encode(map[string]any{"dir": b.dir, "keys": b.Snapshot()})
	})
	mux.HandleFunc(prefix+"api/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var q struct {
			ID   string `json:"id"`
			On   bool   `json:"on"`
			Name string `json:"name"`
			PIN  string `json:"pin"`
		}
		raw, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &q); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
		}
		var err error
		switch strings.TrimPrefix(r.URL.Path, prefix+"api/") {
		case "plug":
			err = b.Plug(q.ID, q.On)
		case "auto":
			err = b.SetAuto(q.ID, q.On)
		case "rename":
			err = b.Rename(q.ID, q.Name)
		case "pin":
			err = b.SetPIN(q.ID, q.PIN)
		case "reset":
			err = b.Reset(q.ID)
		case "remove":
			err = b.RemoveKey(q.ID)
		case "add":
			_, err = b.AddKey()
		default:
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte("{}"))
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	return "http://" + ln.Addr().String() + prefix, func() { srv.Close() }, nil
}
