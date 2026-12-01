// Copyright (C) 2026, DrDonk. SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const testPage = `<!DOCTYPE html><html><head>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'" />
</head><body>page</body></html>`

const testToken = "t0ken"

type fixture struct {
	t        *testing.T
	srv      *server
	ts       *httptest.Server
	host     string
	dir      string
	picked   string   // what the fake picker returns
	lastSeen []string // the "last" argument of each picker call
	state    string
}

func newFixture(t *testing.T, initial string) *fixture {
	t.Helper()
	f := &fixture{t: t, dir: t.TempDir()}
	ts := httptest.NewUnstartedServer(nil)
	f.host = ts.Listener.Addr().String()
	f.state = filepath.Join(t.TempDir(), "state", "last-vmx")
	srv, err := newServer([]byte(testPage), testToken, f.host, func(last string) (string, error) {
		f.lastSeen = append(f.lastSeen, last)
		return f.picked, nil
	}, initial, f.state)
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = srv.routes()
	ts.Start()
	t.Cleanup(ts.Close)
	f.srv, f.ts = srv, ts
	return f
}

func (f *fixture) vmx(name, text string) string {
	f.t.Helper()
	p := filepath.Join(f.dir, name)
	if err := os.WriteFile(p, []byte(text), 0o640); err != nil {
		f.t.Fatal(err)
	}
	return p
}

// call sends an API request the way the page does; mutate can break it.
func (f *fixture) call(name string, body any, mutate func(*http.Request)) (int, map[string]any) {
	f.t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, f.ts.URL+"/api/"+name, strings.NewReader(string(b)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-OC4VM-Token", testToken)
	if mutate != nil {
		mutate(req)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func TestPageIsPrepared(t *testing.T) {
	f := newFixture(t, "")
	res, err := http.Get(f.ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	page := string(body)
	if !strings.Contains(page, `<meta name="macguest" content="t0ken" />`) {
		t.Error("token meta missing")
	}
	if !strings.Contains(page, "default-src 'none'; connect-src 'self';") {
		t.Error("CSP not extended with connect-src 'self'")
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Error("page may be cached (it holds the token)")
	}
	if r, _ := http.Get(f.ts.URL + "/other"); r.StatusCode != http.StatusNotFound {
		t.Errorf("/other: %d", r.StatusCode)
	}
}

func TestPreparePageRefusesUnexpectedPage(t *testing.T) {
	if _, err := preparePage([]byte("<html><head></head></html>"), "x"); err == nil {
		t.Error("page without the CSP accepted")
	}
}

func TestRealPageIsPrepared(t *testing.T) {
	// the embedded macguest.html must still have exactly what preparePage edits
	if _, err := preparePage(pageHTML, "x"); err != nil {
		t.Fatal(err)
	}
}

func TestSecurityChecks(t *testing.T) {
	f := newFixture(t, "")
	cases := []struct {
		name   string
		mutate func(*http.Request)
		want   int
	}{
		{"no token", func(r *http.Request) { r.Header.Del("X-OC4VM-Token") }, http.StatusForbidden},
		{"wrong token", func(r *http.Request) { r.Header.Set("X-OC4VM-Token", "t0kem") }, http.StatusForbidden},
		{"form post", func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, http.StatusUnsupportedMediaType},
		{"GET", func(r *http.Request) { r.Method = http.MethodGet }, http.StatusMethodNotAllowed},
		{"rebound host", func(r *http.Request) { r.Host = "evil.example:" + strings.Split(f.host, ":")[1] }, http.StatusForbidden},
		{"localhost name", func(r *http.Request) { r.Host = "localhost:" + strings.Split(f.host, ":")[1] }, http.StatusForbidden},
	}
	for _, c := range cases {
		if code, _ := f.call("ping", nil, c.mutate); code != c.want {
			t.Errorf("%s: %d, want %d", c.name, code, c.want)
		}
	}
	if code, _ := f.call("ping", nil, nil); code != http.StatusOK {
		t.Errorf("valid ping: %d", code)
	}
	// the page itself is also behind the Host check
	req, _ := http.NewRequest(http.MethodGet, f.ts.URL+"/", nil)
	req.Host = "evil.example"
	if res, _ := http.DefaultClient.Do(req); res.StatusCode != http.StatusForbidden {
		t.Errorf("page with foreign Host: %d", res.StatusCode)
	}
}

func TestPickOpenSave(t *testing.T) {
	f := newFixture(t, "")
	orig := ".encoding = \"UTF-8\"\r\nguestOS = \"darwin23-64\"\r\n"
	p := f.vmx("macOS.vmx", orig)

	// cancelled dialog
	f.picked = ""
	if code, out := f.call("pick", nil, nil); code != 200 || out["cancelled"] != true {
		t.Fatalf("cancel: %d %v", code, out)
	}

	f.picked = p
	code, out := f.call("pick", nil, nil)
	if code != 200 || out["path"] != p || out["name"] != "macOS.vmx" || out["text"] != orig {
		t.Fatalf("pick: %d %v", code, out)
	}
	if _, has := out["warning"]; has {
		t.Error("warning without a .lck")
	}

	// save with backup: exact bytes (CRLF kept), mode kept, .bak = original
	next := orig + "guestinfo.oc4vm.cloak = \"true\"\r\n"
	code, out = f.call("save", map[string]any{"path": p, "text": next, "backup": true}, nil)
	if code != 200 || out["ok"] != true || out["backup"] != p+".bak" {
		t.Fatalf("save: %d %v", code, out)
	}
	if got, _ := os.ReadFile(p); string(got) != next {
		t.Errorf("saved %q", got)
	}
	if got, _ := os.ReadFile(p + ".bak"); string(got) != orig {
		t.Errorf("backup %q", got)
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(p); info.Mode().Perm() != 0o640 {
			t.Errorf("mode %v, want 0640", info.Mode().Perm())
		}
	}
	// no temp files left behind
	if entries, _ := os.ReadDir(f.dir); len(entries) != 2 {
		t.Errorf("%d files in folder, want 2 (.vmx and .bak)", len(entries))
	}

	// a second save builds on the first (the saved text is the new baseline)
	code, out = f.call("save", map[string]any{"path": p, "text": next + "x = \"1\"\r\n"}, nil)
	if code != 200 || out["backup"] != nil {
		t.Errorf("second save: %d %v", code, out)
	}
}

func TestSaveRefusals(t *testing.T) {
	f := newFixture(t, "")
	p := f.vmx("a.vmx", "a = \"1\"\n")
	other := f.vmx("b.vmx", "b = \"1\"\n")

	// never opened: refused, file untouched
	if code, _ := f.call("save", map[string]any{"path": other, "text": "x"}, nil); code != http.StatusForbidden {
		t.Errorf("unopened path: %d", code)
	}
	if got, _ := os.ReadFile(other); string(got) != "b = \"1\"\n" {
		t.Error("unopened file was changed")
	}
	// a path that merely looks the same isn't accepted either
	f.picked = p
	f.call("pick", nil, nil)
	if code, _ := f.call("save", map[string]any{"path": f.dir + string(filepath.Separator) + "x" + string(filepath.Separator) + ".." + string(filepath.Separator) + "a.vmx", "text": "x"}, nil); code != http.StatusForbidden {
		t.Errorf("non-canonical path: %d", code)
	}

	// changed on disk since it was opened (VMware rewrote it): conflict, both kept
	os.WriteFile(p, []byte("a = \"2\"\n"), 0o644)
	code, out := f.call("save", map[string]any{"path": p, "text": "mine", "backup": true}, nil)
	if code != http.StatusConflict || !strings.Contains(out["error"].(string), "changed on disk") {
		t.Errorf("conflict: %d %v", code, out)
	}
	if got, _ := os.ReadFile(p); string(got) != "a = \"2\"\n" {
		t.Error("file overwritten despite the conflict")
	}
	if _, err := os.Stat(p + ".bak"); err == nil {
		t.Error("backup written despite the conflict")
	}

	// bad JSON
	req := func(r *http.Request) { r.Body = io.NopCloser(strings.NewReader("{")); r.ContentLength = 1 }
	if code, _ := f.call("save", nil, req); code != http.StatusBadRequest {
		t.Errorf("bad json: %d", code)
	}
}

func TestOpenChecks(t *testing.T) {
	f := newFixture(t, "")
	bad := f.vmx("latin1.vmx", "displayName = \"caf\xe9\"\n")
	f.picked = bad
	if code, out := f.call("pick", nil, nil); code != http.StatusBadRequest || !strings.Contains(out["error"].(string), "UTF-8") {
		t.Errorf("invalid UTF-8: %d %v", code, out)
	}
	f.picked = filepath.Join(f.dir, "missing.vmx")
	if code, _ := f.call("pick", nil, nil); code != http.StatusNotFound {
		t.Errorf("missing: %d", code)
	}
	f.picked = f.dir
	if code, _ := f.call("pick", nil, nil); code != http.StatusBadRequest {
		t.Errorf("directory: %d", code)
	}

	// VMware's lock folder means the VM is open
	p := f.vmx("running.vmx", "a = \"1\"\n")
	os.Mkdir(p+".lck", 0o755)
	f.picked = p
	if code, out := f.call("pick", nil, nil); code != 200 || !strings.Contains(out["warning"].(string), "running.vmx.lck") {
		t.Errorf("lock warning: %d %v", code, out)
	}
}

func TestInitialFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "start.vmx")
	os.WriteFile(p, []byte("a = \"1\"\n"), 0o644)

	// relative path on the command line is made absolute
	wd, _ := os.Getwd()
	os.Chdir(dir)
	defer os.Chdir(wd)
	f := newFixture(t, "start.vmx")

	code, out := f.call("initial", nil, nil)
	real, _ := filepath.EvalSymlinks(dir)
	if code != 200 || (out["path"] != p && out["path"] != filepath.Join(real, "start.vmx")) {
		t.Fatalf("initial: %d %v", code, out)
	}
	// opened through initial, so it can be saved
	if code, _ := f.call("save", map[string]any{"path": out["path"], "text": "a = \"2\"\n"}, nil); code != 200 {
		t.Errorf("save of initial file: %d", code)
	}
	// only once: a reload doesn't reopen it
	if code, out := f.call("initial", nil, nil); code != 200 || len(out) != 0 {
		t.Errorf("second initial: %d %v", code, out)
	}
}

func TestIdleClock(t *testing.T) {
	f := newFixture(t, "")
	if f.srv.sinceLastPing() != 0 {
		t.Error("idle clock running before the page connected")
	}
	f.call("ping", nil, nil)
	if d := f.srv.sinceLastPing(); d <= 0 || d > 5e9 {
		t.Errorf("after ping: %v", d)
	}
	// rejected requests don't keep the helper alive
	f.srv.mu.Lock()
	f.srv.lastPing = f.srv.lastPing.Add(-1e12)
	f.srv.mu.Unlock()
	f.call("ping", nil, func(r *http.Request) { r.Header.Del("X-OC4VM-Token") })
	if f.srv.sinceLastPing() < 1e11 {
		t.Error("request without token reset the idle clock")
	}
}

func TestRemembersLastFile(t *testing.T) {
	f := newFixture(t, "")
	a := f.vmx("a.vmx", "a = \"1\"\n")
	b := f.vmx("b.vmx", "b = \"1\"\n")

	f.picked = ""
	f.call("pick", nil, nil) // first ever dialog: nothing remembered
	f.picked = a
	f.call("pick", nil, nil)
	f.picked = ""
	f.call("pick", nil, nil) // after opening a.vmx
	if len(f.lastSeen) != 3 || f.lastSeen[0] != "" || f.lastSeen[1] != "" || f.lastSeen[2] != a {
		t.Fatalf("picker saw %q", f.lastSeen)
	}

	// a failed open doesn't replace it
	f.picked = filepath.Join(f.dir, "missing.vmx")
	f.call("pick", nil, nil)
	if got := f.srv.lastOpened(); got != a {
		t.Errorf("after failed open: %q", got)
	}

	// kept across runs: a new server with the same state file starts from it
	f.picked = b
	f.call("pick", nil, nil)
	g, err := newServer([]byte(testPage), testToken, "x", nil, "", f.state)
	if err != nil {
		t.Fatal(err)
	}
	if got := g.lastOpened(); got != b {
		t.Errorf("next run starts from %q, want %q", got, b)
	}
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(f.state); info.Mode().Perm() != 0o600 {
			t.Errorf("state file mode %v", info.Mode().Perm())
		}
	}

	// the command-line file counts as opened too
	c := f.vmx("c.vmx", "c = \"1\"\n")
	h := newFixture(t, c)
	h.state = f.state
	h.srv.state = f.state
	h.call("initial", nil, nil)
	if got := h.srv.lastOpened(); got != c {
		t.Errorf("after command-line file: %q", got)
	}

	// no state file configured: nothing remembered, nothing written
	n, _ := newServer([]byte(testPage), testToken, "x", nil, "", "")
	n.rememberLast(a)
	if n.lastOpened() != "" {
		t.Error("remembered without a state file")
	}
}

func TestPickStart(t *testing.T) {
	dir := t.TempDir()
	vmx := filepath.Join(dir, "m.vmx")
	os.WriteFile(vmx, nil, 0o644)

	if d, f := pickStart(vmx); d != dir || f != vmx {
		t.Errorf("existing file: %q %q", d, f)
	}
	if d, f := pickStart(filepath.Join(dir, "gone.vmx")); d != dir || f != "" {
		t.Errorf("file gone, folder kept: %q %q", d, f)
	}
	if d, f := pickStart(filepath.Join(dir, "nofolder", "x.vmx")); d != defaultVMFolder() || f != "" {
		t.Errorf("folder gone: %q %q", d, f)
	}
	if d, f := pickStart(""); d != defaultVMFolder() || f != "" {
		t.Errorf("nothing remembered: %q %q", d, f)
	}
	// zenity always gets a file path inside the folder (see zenityStart)
	if got := zenityStart(dir, vmx); got != vmx {
		t.Errorf("zenity with file: %q", got)
	}
	if got := zenityStart(dir, ""); filepath.Dir(got) != dir || got == dir {
		t.Errorf("zenity without file: %q", got)
	}
}
