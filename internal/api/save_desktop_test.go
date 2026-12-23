package api

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/auth"
	ie "github.com/lumarack/lumarack/internal/core/importexport"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// fakeExporter writes content for an export, or fails with err.
type fakeExporter struct {
	content string
	err     error
	broken  error // after the content
	after   func(context.Context) error
	calls   int
	actor   string
	format  string
}

func (f *fakeExporter) Export(ctx context.Context, actorID, _, format string, out func(string, string, int64) io.Writer) error {
	f.calls++
	f.actor, f.format = actorID, format
	if f.err != nil {
		return f.err
	}
	if f.broken != nil {
		_, _ = io.WriteString(out("x", "application/json", int64(len(f.content)+1)), f.content)
		return f.broken
	}
	_, err := io.WriteString(out("x", "application/json", int64(len(f.content))), f.content)
	if f.after != nil {
		return f.after(ctx)
	}
	return err
}

func (*fakeExporter) Preview(context.Context, string, string, ie.Options, io.Reader) (ie.Preview, error) {
	return ie.Preview{}, errors.New("unused")
}

func (*fakeExporter) Import(context.Context, string, string, ie.Options, string, io.Reader) (ie.Preview, error) {
	return ie.Preview{}, errors.New("unused")
}

func newDialogHarness(t *testing.T, exp *fakeExporter, dialog SaveDialog, grant bool) desktopHarness {
	t.Helper()
	user := "u-" + auth.LocalUsername
	h := newDesktopHarness(t, func(cfg *Config) {
		g := map[string]bool{string(rbac.PermManageVault): true}
		if grant {
			g["w1/"+string(rbac.PermView)] = true
		}
		cfg.RBAC = &fakeRBAC{grants: map[string]map[string]bool{user: g}, member: map[string]map[string]bool{user: {"w1": true}}}
		cfg.ImportExport = exp
		cfg.DesktopSaveDialog = dialog
	})
	h.d.setUp = true
	return h
}

const (
	savePath = "/api/desktop/save"
	saveCSV  = `{"from":"/api/workspaces/w1/export?format=csv","name":"inv.csv"}`
)

// TestSaveDialog: the file the user picks in the OS panel receives the
// export, written beside it and renamed into place; the page learns only
// the base name (T91, T60).
func TestSaveDialog(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "inv.json")
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	var asked string
	exp := &fakeExporter{content: `{"hosts":[]}`}
	h := newDialogHarness(t, exp, func(_ context.Context, name string) (string, error) {
		asked = name
		return target, nil
	}, true)
	rec := h.do(t, http.MethodPost, savePath, `{"from":"/api/workspaces/w1/export?format=json","name":"../inv:1.json"}`, h.csrf(t))
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"saved":true,"name":"inv.json"}` {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), dir) {
		t.Fatal("the answer names the folder")
	}
	if b, _ := os.ReadFile(target); string(b) != `{"hosts":[]}` { //nolint:gosec // test path
		t.Fatalf("file %q", b)
	}
	if asked != "_inv_1.json" || exp.format != "json" {
		t.Fatalf("suggested %q, format %q", asked, exp.format)
	}
	if es, _ := os.ReadDir(dir); len(es) != 1 {
		t.Fatalf("temporary files left: %v", es)
	}
}

// TestSaveDialogRefusals: a cancelled panel saves nothing; a refused or
// failed export leaves the chosen file untouched and no temporary file; a
// page cannot choose a path or skip the checks.
func TestSaveDialogRefusals(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "inv.csv")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	pick := func(p string) SaveDialog { return func(context.Context, string) (string, error) { return p, nil } }
	check := func(name string, rec int, want int) {
		t.Helper()
		if rec != want {
			t.Errorf("%s: %d, want %d", name, rec, want)
		}
		if b, _ := os.ReadFile(target); string(b) != "keep" { //nolint:gosec // test path
			t.Errorf("%s: the chosen file changed: %q", name, b)
		}
		if es, _ := os.ReadDir(dir); len(es) != 1 {
			t.Errorf("%s: temporary files left", name)
		}
	}

	exp := &fakeExporter{content: "x"}
	h := newDialogHarness(t, exp, pick(""), true)
	rec := h.do(t, http.MethodPost, savePath, saveCSV, h.csrf(t))
	check("cancelled", rec.Code, http.StatusOK)
	if strings.TrimSpace(rec.Body.String()) != `{"saved":false}` || exp.calls != 0 {
		t.Errorf("cancelled: %s, %d exports", rec.Body, exp.calls)
	}

	h = newDialogHarness(t, &fakeExporter{err: ie.ErrTooLarge}, pick(target), true)
	rec = h.do(t, http.MethodPost, savePath, saveCSV, h.csrf(t))
	check("refused export", rec.Code, http.StatusRequestEntityTooLarge)

	h = newDialogHarness(t, &fakeExporter{content: "part", broken: errors.New("lost")}, pick(target), true)
	rec = h.do(t, http.MethodPost, savePath, saveCSV, h.csrf(t))
	check("broken off", rec.Code, http.StatusBadGateway)

	h = newDialogHarness(t, &fakeExporter{content: "x"}, pick(filepath.Join(dir, "no-such-dir", "f")), true)
	rec = h.do(t, http.MethodPost, savePath, saveCSV, h.csrf(t))
	check("unwritable place", rec.Code, http.StatusInternalServerError)

	for _, p := range []string{"relative.csv", target + "/../inv.csv", "/" + strings.Repeat("a", maxSavePath), "/x\x00y"} {
		h = newDialogHarness(t, &fakeExporter{content: "x"}, pick(p), true)
		rec = h.do(t, http.MethodPost, savePath, saveCSV, h.csrf(t))
		check("bad path "+p[:min(len(p), 12)], rec.Code, http.StatusInternalServerError)
	}

	h = newDialogHarness(t, &fakeExporter{content: "x"}, func(context.Context, string) (string, error) {
		return "", errors.New("no display")
	}, true)
	rec = h.do(t, http.MethodPost, savePath, saveCSV, h.csrf(t))
	check("panel failed", rec.Code, http.StatusInternalServerError)

	// Not allowed, no panel, wrong body: the panel is never opened.
	opened := false
	spy := func(context.Context, string) (string, error) { opened = true; return target, nil }
	h = newDialogHarness(t, &fakeExporter{content: "x"}, pick(target), false)
	check("no view permission", h.do(t, http.MethodPost, savePath, saveCSV, h.csrf(t)).Code, http.StatusForbidden)
	h = newDialogHarness(t, &fakeExporter{content: "x"}, spy, true)
	check("no csrf", h.do(t, http.MethodPost, savePath, saveCSV, nil).Code, http.StatusForbidden)
	for _, from := range []string{"", "export?format=csv", "//evil.example/api/x", "https://evil.example/api/x", "/api/hosts/../../x", "/healthz",
		"/api/workspaces", "/api/workspaces/w1/export/x", "/api/desktop/files/folders", "/api/desktop/save"} {
		check("no download "+from[:min(len(from), 40)], h.do(t, http.MethodPost, savePath, `{"from":"`+from+`"}`, h.csrf(t)).Code, http.StatusBadRequest)
	}
	check("a path from the page", h.do(t, http.MethodPost, savePath, `{"from":"/api/workspaces/w1/export?format=csv","path":"/etc/passwd"}`, h.csrf(t)).Code,
		http.StatusBadRequest)
	check("not json", h.do(t, http.MethodPost, savePath, `format=csv`, http.Header{CSRFHeader: h.csrf(t).Values(CSRFHeader), "Content-Type": {"text/plain"}}).Code,
		http.StatusUnsupportedMediaType)
	if opened {
		t.Fatal("the panel opened for a refused request")
	}
	// The route itself refuses, or answers with something else than a file.
	h = newDialogHarness(t, &fakeExporter{content: "x"}, pick(target), true)
	rec = h.do(t, http.MethodPost, savePath, `{"from":"/api/workspaces/w1/export?format=xml"}`, h.csrf(t))
	check("bad format", rec.Code, http.StatusBadRequest)
	if !strings.Contains(rec.Body.String(), "json or csv") {
		t.Errorf("the reason is lost: %s", rec.Body)
	}
	h = newDialogHarness(t, &fakeExporter{content: "x"}, nil, true)
	check("no panel", h.do(t, http.MethodPost, savePath, saveCSV, h.csrf(t)).Code, http.StatusServiceUnavailable)
}

// TestSaveDialogServerMode: the route does not exist outside desktop mode.
func TestSaveDialogServerMode(t *testing.T) {
	t.Parallel()
	s := NewServer(testConfig(nil))
	for _, rt := range s.apiRoutes {
		if strings.Contains(rt.pattern, "/api/desktop/save") {
			t.Fatalf("%s exists on the server", rt.pattern)
		}
	}
}

// TestSaveDialogOneAtATime: a second request while a panel is open is
// refused with 409 and never opens another panel.
func TestSaveDialogOneAtATime(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	opened := make(chan struct{})
	var n int
	h := newDialogHarness(t, &fakeExporter{content: "x"}, func(context.Context, string) (string, error) {
		n++
		close(opened)
		<-release
		return "", nil
	}, true)
	done := make(chan int, 1)
	go func() { done <- h.do(t, http.MethodPost, savePath, saveCSV, h.csrf(t)).Code }()
	<-opened
	if rec := h.do(t, http.MethodPost, savePath, saveCSV, h.csrf(t)); rec.Code != http.StatusConflict {
		t.Errorf("second request: %d %s", rec.Code, rec.Body)
	}
	close(release)
	if code := <-done; code != http.StatusOK || n != 1 {
		t.Errorf("first request: %d, %d panels", code, n)
	}
}

// The Windows webview sends no Content-Length: the desktop takes a small
// body of unknown length, and still a bounded one.
func TestStreamPostUnknownLength(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"small", saveCSV, http.StatusOK},
		{"too large", `{"name":"` + strings.Repeat("x", maxBodyBytes) + `"}`, http.StatusRequestEntityTooLarge},
	} {
		target := filepath.Join(t.TempDir(), "inv.json")
		h := newDialogHarness(t, &fakeExporter{content: "{}"},
			func(context.Context, string) (string, error) { return target, nil }, true)
		inner := h.h
		h.h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.ContentLength = -1
			inner.ServeHTTP(w, r)
		})
		if rec := h.do(t, http.MethodPost, savePath, tc.body, h.csrf(t)); rec.Code != tc.status {
			t.Errorf("%s: %d %s", tc.name, rec.Code, rec.Body)
		}
	}
}

// The same for an upload: the desktop takes the length the page declares.
func TestStreamPutUnknownLength(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		query  string
		status int
	}{
		{"?size=3&dir=/tmp&name=a", http.StatusNotFound}, // past the length check: no such host
		{"", http.StatusLengthRequired},
		{"?size=-1", http.StatusLengthRequired},
	} {
		th := newTerminalHarness(t)
		dt := newDesktopTerminalAs(t, th, th.root)
		path := "http://" + DesktopHost + "/api/workspaces/" + dt.a.ID + "/hosts/nope/endpoints/nope/sftp/file" + tc.query
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPut, path, strings.NewReader("abc"))
		r.ContentLength = -1
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Origin", "http://"+DesktopHost)
		r.Header.Set("Content-Type", "application/octet-stream")
		r.Header.Set(CSRFHeader, csrfToken(dt.token))
		rec := httptest.NewRecorder()
		dt.s.Handler().ServeHTTP(rec, r)
		if rec.Code != tc.status {
			t.Errorf("%q: %d %s", tc.query, rec.Code, rec.Body)
		}
	}
}

// A panel that was open while the app was locked saves nothing (G9).
func TestSaveDialogLocked(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	exp := &fakeExporter{content: "x"}
	var h desktopHarness
	h = newDialogHarness(t, exp, func(context.Context, string) (string, error) {
		h.s.endLocal("x")
		return filepath.Join(dir, "inv.csv"), nil
	}, true)
	rec := h.do(t, http.MethodPost, savePath, saveCSV, h.csrf(t))
	if es, _ := os.ReadDir(dir); rec.Code != http.StatusConflict || exp.calls != 0 || len(es) != 0 {
		t.Errorf("%d %s, %d exports, files %v", rec.Code, rec.Body, exp.calls, es)
	}
}

// A Lock while the download is on its way ends it, and one after its last
// byte still leaves nothing at the chosen name (G9).
func TestSaveLockedWhileDownloading(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	exp := &fakeExporter{content: "x"}
	h := newDialogHarness(t, exp, func(context.Context, string) (string, error) { return filepath.Join(dir, "inv.csv"), nil }, true)
	refused := func(what string) {
		t.Helper()
		rec := h.do(t, http.MethodPost, savePath, saveCSV, h.csrf(t))
		if es, _ := os.ReadDir(dir); rec.Code != http.StatusConflict || len(es) != 0 {
			t.Errorf("%s: %d %s, files %v", what, rec.Code, rec.Body, es)
		}
	}
	exp.after = func(context.Context) error { h.s.endLocal("x"); return nil }
	refused("after the last byte")
	exp.after = func(ctx context.Context) error {
		h.s.endLocal("x")
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Second):
			t.Error("the download goes on after Lock")
		}
		return ctx.Err()
	}
	refused("on its way")
	// The next one is not affected.
	exp.after = nil
	if rec := h.do(t, http.MethodPost, savePath, saveCSV, h.csrf(t)); rec.Code != http.StatusOK {
		t.Errorf("the next save: %d %s", rec.Code, rec.Body)
	}
}

// Lock ends the rest at once while a file is put in place on a slow share,
// and then waits for it.
func TestSaveLockWaitsLast(t *testing.T) {
	t.Parallel()
	h := &saveHandlers{}
	unlocked := h.untilLock()
	h.placing.Lock()
	wait := h.lock()
	if unlocked.Err() == nil {
		t.Fatal("the save goes on")
	}
	done := make(chan struct{})
	go func() { wait(); close(done) }()
	select {
	case <-done:
		t.Fatal("Lock ended before the file was in place")
	case <-time.After(20 * time.Millisecond):
	}
	h.placing.Unlock()
	<-done
}

// A team window saves from its own server only (T141).
func TestSaveFromTeamWindow(t *testing.T) {
	t.Parallel()
	const id = "a0b1c2d3e4f50617"
	rt := newRouter(&fakeAuth{}, &fakeRBAC{}, nil, discardLogger(), time.Now)
	rt.desktop = true
	rt.relay("GET "+teamPrefix+"{rest...}", instance(rbac.PermManageVault), func(http.ResponseWriter, *http.Request) {})
	rt.stream("GET /api/workspaces/{workspace}/export", workspace(rbac.PermView), func(http.ResponseWriter, *http.Request) {})
	h := &saveHandlers{rt: rt}
	for from, want := range map[string]bool{
		"/api/desktop/team/" + id + "/api/workspaces/w/export":       true,
		"/api/desktop/team/0000000000000000/api/workspaces/w/export": false,
		"/api/workspaces/w/export":                                   false,
		"/api/desktop/team/" + id + "/../../../workspaces/w/export":  true, // the router redirects it: no file
	} {
		r := httptest.NewRequestWithContext(context.WithValue(t.Context(), teamWindowKey{}, id), http.MethodPost, savePath, nil)
		if _, ok := h.download(r, from); ok != want {
			t.Errorf("%s: %v", from, ok)
		}
	}
}
