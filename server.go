// Copyright (C) 2026, DrDonk. SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// maxVMXSize is far above any real .vmx (typically a few KB).
const maxVMXSize = 4 << 20

// server serves the embedded page and a small JSON API. Every API call needs
// the per-run token, which only the served page knows, and saving is limited
// to files that were opened through this server.
type server struct {
	page    []byte // macguest.html with the token and CSP change applied
	token   string
	host    string                            // "127.0.0.1:<port>", checked against the Host header
	picker  func(last string) (string, error) // last: previously opened .vmx, may be ""
	initial string                            // .vmx given on the command line, may be ""
	state   string                            // file remembering the last .vmx; "" = don't remember

	mu       sync.Mutex
	opened   map[string][32]byte // absolute path -> sha256 of the text sent to the page
	lastPing time.Time           // last API call; zero until the page first connects
}

func newServer(html []byte, token, host string, picker func(string) (string, error), initial, state string) (*server, error) {
	page, err := preparePage(html, token)
	if err != nil {
		return nil, err
	}
	return &server{
		page:    page,
		token:   token,
		host:    host,
		picker:  picker,
		initial: initial,
		state:   state,
		opened:  map[string][32]byte{},
	}, nil
}

// preparePage tells the page it is running under the helper (a meta tag with
// the token) and lets it call back to this origin. The copy on GitHub Pages
// keeps connect-src at 'none', so it can't make network requests at all.
func preparePage(html []byte, token string) ([]byte, error) {
	const csp = "default-src 'none';"
	if bytes.Count(html, []byte(csp)) != 1 {
		return nil, errors.New("page has no single \"default-src 'none';\" CSP to extend")
	}
	html = bytes.Replace(html, []byte(csp), []byte(csp+" connect-src 'self';"), 1)

	meta := fmt.Sprintf(`<meta name="macguest" content="%s" />`+"\n    </head>", token)
	if bytes.Count(html, []byte("</head>")) != 1 {
		return nil, errors.New("page has no single </head>")
	}
	return bytes.Replace(html, []byte("</head>"), []byte(meta), 1), nil
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handlePage)
	mux.HandleFunc("/api/pick", s.api(s.handlePick))
	mux.HandleFunc("/api/initial", s.api(s.handleInitial))
	mux.HandleFunc("/api/save", s.api(s.handleSave))
	mux.HandleFunc("/api/ping", s.api(s.handlePing))
	return s.checkHost(mux)
}

// checkHost rejects requests whose Host isn't our own address. This stops
// DNS rebinding: a web page that points its own domain at 127.0.0.1 still
// sends its domain in Host.
func (s *server) checkHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != s.host {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) handlePage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		http.NotFound(w, r)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	w.Write(s.page)
}

type apiError struct {
	status int
	msg    string
}

func (e *apiError) Error() string { return e.msg }

func fail(status int, format string, args ...any) error {
	return &apiError{status, fmt.Sprintf(format, args...)}
}

// api wraps a handler: POST only, JSON body, token required. The custom
// X-OC4VM-Token header also means a cross-origin page can't send the request
// without a CORS preflight, which this server never approves.
func (s *server) api(h func(r *http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		var out any
		var err error
		switch {
		case r.Method != http.MethodPost:
			err = fail(http.StatusMethodNotAllowed, "POST only")
		case subtle.ConstantTimeCompare([]byte(r.Header.Get("X-OC4VM-Token")), []byte(s.token)) != 1:
			err = fail(http.StatusForbidden, "bad or missing token")
		case !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json"):
			err = fail(http.StatusUnsupportedMediaType, "JSON only")
		default:
			s.mu.Lock()
			s.lastPing = time.Now()
			s.mu.Unlock()
			out, err = h(r)
		}
		if err != nil {
			status := http.StatusInternalServerError
			var ae *apiError
			if errors.As(err, &ae) {
				status = ae.status
			}
			w.WriteHeader(status)
			out = map[string]string{"error": err.Error()}
		}
		json.NewEncoder(w).Encode(out)
	}
}

type openResult struct {
	Path    string `json:"path"`
	Name    string `json:"name"`
	Text    string `json:"text"`
	Warning string `json:"warning,omitempty"`
}

// openVMX reads a .vmx for the page and remembers it, so it can be saved later.
func (s *server) openVMX(path string) (*openResult, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fail(http.StatusBadRequest, "%v", err)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, fail(http.StatusNotFound, "can't open %s: %v", abs, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fail(http.StatusBadRequest, "%s is not a regular file", abs)
	}
	if info.Size() > maxVMXSize {
		return nil, fail(http.StatusBadRequest, "%s is too large for a .vmx (%d bytes)", abs, info.Size())
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return nil, fail(http.StatusInternalServerError, "can't read %s: %v", abs, err)
	}
	// JSON can only carry valid UTF-8; anything else would be altered on the
	// way back, so refuse rather than risk damaging the file.
	if !utf8.Valid(data) {
		return nil, fail(http.StatusBadRequest, "%s is not valid UTF-8, so it can't be edited safely here", abs)
	}

	s.mu.Lock()
	s.opened[abs] = sha256.Sum256(data)
	s.mu.Unlock()
	s.rememberLast(abs)

	res := &openResult{Path: abs, Name: filepath.Base(abs), Text: string(data)}
	if vmLocked(abs) {
		res.Warning = "VMware has this VM open (" + filepath.Base(abs) + ".lck exists). Power it off completely before saving, or VMware may overwrite the changes."
	}
	return res, nil
}

// vmLocked reports whether VMware holds the VM open: it creates <vmx>.lck
// (a directory) while the VM is powered on or suspended-in-use.
func vmLocked(vmx string) bool {
	_, err := os.Stat(vmx + ".lck")
	return err == nil
}

func (s *server) handlePick(r *http.Request) (any, error) {
	path, err := s.picker(s.lastOpened())
	if err != nil {
		return nil, fail(http.StatusInternalServerError, "%v", err)
	}
	if path == "" {
		return map[string]bool{"cancelled": true}, nil
	}
	return s.openVMX(path)
}

func (s *server) handleInitial(r *http.Request) (any, error) {
	s.mu.Lock()
	path := s.initial
	s.initial = "" // only on the first page load, not on every reload
	s.mu.Unlock()
	if path == "" {
		return struct{}{}, nil
	}
	return s.openVMX(path)
}

type saveRequest struct {
	Path   string `json:"path"`
	Text   string `json:"text"`
	Backup bool   `json:"backup"`
}

func (s *server) handleSave(r *http.Request) (any, error) {
	var req saveRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 2*maxVMXSize)).Decode(&req); err != nil {
		return nil, fail(http.StatusBadRequest, "bad request: %v", err)
	}

	s.mu.Lock()
	sum, ok := s.opened[req.Path]
	s.mu.Unlock()
	if !ok {
		return nil, fail(http.StatusForbidden, "%s was not opened through this helper", req.Path)
	}

	// Refuse if the file changed since it was opened (VMware rewrites the
	// .vmx while a VM runs, or another editor saved it).
	current, err := os.ReadFile(req.Path)
	if err != nil {
		return nil, fail(http.StatusInternalServerError, "can't read %s: %v", req.Path, err)
	}
	if sha256.Sum256(current) != sum {
		return nil, fail(http.StatusConflict, "%s changed on disk since it was opened. Open it again to pick up the changes, then redo yours.", filepath.Base(req.Path))
	}

	info, err := os.Stat(req.Path)
	if err != nil {
		return nil, fail(http.StatusInternalServerError, "%v", err)
	}
	backup := ""
	if req.Backup {
		backup = req.Path + ".bak"
		if err := writeFileAtomic(backup, current, info.Mode().Perm()); err != nil {
			return nil, fail(http.StatusInternalServerError, "backup failed, nothing saved: %v", err)
		}
	}
	if err := writeFileAtomic(req.Path, []byte(req.Text), info.Mode().Perm()); err != nil {
		return nil, fail(http.StatusInternalServerError, "save failed: %v", err)
	}

	s.mu.Lock()
	s.opened[req.Path] = sha256.Sum256([]byte(req.Text))
	s.mu.Unlock()

	res := map[string]any{"ok": true}
	if backup != "" {
		res["backup"] = backup
	}
	return res, nil
}

func (s *server) handlePing(r *http.Request) (any, error) {
	return map[string]bool{"ok": true}, nil
}

// sinceLastPing is how long the page has been silent; 0 until it first
// connects, so a slow first start never counts as "closed".
func (s *server) sinceLastPing() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastPing.IsZero() {
		return 0
	}
	return time.Since(s.lastPing)
}

// writeFileAtomic writes to a temporary file in the same folder and renames
// it over the target, so a crash or full disk never leaves a half-written
// .vmx. os.Rename replaces an existing file on Windows too.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // no-op once renamed

	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, perm); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// The last .vmx opened is kept in a small text file in the user's config
// folder, so the next Open... dialog starts where the previous one ended,
// across runs too. Failing to read or write it only loses that convenience.

func (s *server) lastOpened() string {
	if s.state == "" {
		return ""
	}
	data, err := os.ReadFile(s.state)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func (s *server) rememberLast(path string) {
	if s.state == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(s.state), 0o700); err != nil {
		return
	}
	writeFileAtomic(s.state, []byte(path+"\n"), 0o600)
}

// defaultStateFile is <user config dir>/macguest/last-vmx: ~/.config on
// Linux, ~/Library/Application Support on macOS, %AppData% on Windows.
func defaultStateFile() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "macguest", "last-vmx")
}
