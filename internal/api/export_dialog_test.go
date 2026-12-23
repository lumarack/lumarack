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

	"github.com/lumarack/lumarack/internal/core/auth"
	ie "github.com/lumarack/lumarack/internal/core/importexport"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// fakeExporter writes content for an export, or fails with err.
type fakeExporter struct {
	content string
	err     error
	calls   int
	actor   string
	format  string
}

func (f *fakeExporter) Export(_ context.Context, actorID, _, format string, out func(string, string, int64) io.Writer) error {
	f.calls++
	f.actor, f.format = actorID, format
	if f.err != nil {
		return f.err
	}
	_, err := io.WriteString(out("x", "application/json", int64(len(f.content))), f.content)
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
		g := map[string]bool{}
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

const dialogPath = "/api/workspaces/w1/export/dialog"

// TestExportDialog: the file the user picks in the OS panel receives the
// export, written beside it and renamed into place; the page learns only
// the base name (T91, T60).
func TestExportDialog(t *testing.T) {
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
	rec := h.do(t, http.MethodPost, dialogPath, `{"format":"json"}`, h.csrf(t))
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"saved":true,"name":"inv.json"}` {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), dir) {
		t.Fatal("the answer names the folder")
	}
	if b, _ := os.ReadFile(target); string(b) != `{"hosts":[]}` { //nolint:gosec // test path
		t.Fatalf("file %q", b)
	}
	if !strings.HasPrefix(asked, "lumarack-inventory-") || !strings.HasSuffix(asked, ".json") || exp.format != "json" {
		t.Fatalf("suggested %q, format %q", asked, exp.format)
	}
	if es, _ := os.ReadDir(dir); len(es) != 1 {
		t.Fatalf("temporary files left: %v", es)
	}
}

// TestExportDialogRefusals: a cancelled panel saves nothing; a refused or
// failed export leaves the chosen file untouched and no temporary file; a
// page cannot choose a path or skip the checks.
func TestExportDialogRefusals(t *testing.T) {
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
	rec := h.do(t, http.MethodPost, dialogPath, `{"format":"csv"}`, h.csrf(t))
	check("cancelled", rec.Code, http.StatusOK)
	if strings.TrimSpace(rec.Body.String()) != `{"saved":false}` || exp.calls != 0 {
		t.Errorf("cancelled: %s, %d exports", rec.Body, exp.calls)
	}

	h = newDialogHarness(t, &fakeExporter{err: ie.ErrTooLarge}, pick(target), true)
	rec = h.do(t, http.MethodPost, dialogPath, `{"format":"csv"}`, h.csrf(t))
	check("refused export", rec.Code, http.StatusRequestEntityTooLarge)

	h = newDialogHarness(t, &fakeExporter{content: "x"}, pick(filepath.Join(dir, "no-such-dir", "f")), true)
	rec = h.do(t, http.MethodPost, dialogPath, `{"format":"csv"}`, h.csrf(t))
	check("unwritable place", rec.Code, http.StatusInternalServerError)

	for _, p := range []string{"relative.csv", target + "/../inv.csv", "/" + strings.Repeat("a", maxSavePath), "/x\x00y"} {
		h = newDialogHarness(t, &fakeExporter{content: "x"}, pick(p), true)
		rec = h.do(t, http.MethodPost, dialogPath, `{"format":"csv"}`, h.csrf(t))
		check("bad path "+p[:min(len(p), 12)], rec.Code, http.StatusInternalServerError)
	}

	h = newDialogHarness(t, &fakeExporter{content: "x"}, func(context.Context, string) (string, error) {
		return "", errors.New("no display")
	}, true)
	rec = h.do(t, http.MethodPost, dialogPath, `{"format":"csv"}`, h.csrf(t))
	check("panel failed", rec.Code, http.StatusInternalServerError)

	// Not allowed, no panel, wrong body: the panel is never opened.
	opened := false
	spy := func(context.Context, string) (string, error) { opened = true; return target, nil }
	h = newDialogHarness(t, &fakeExporter{content: "x"}, spy, false)
	check("no view permission", h.do(t, http.MethodPost, dialogPath, `{"format":"csv"}`, h.csrf(t)).Code, http.StatusForbidden)
	h = newDialogHarness(t, &fakeExporter{content: "x"}, spy, true)
	check("no csrf", h.do(t, http.MethodPost, dialogPath, `{"format":"csv"}`, nil).Code, http.StatusForbidden)
	check("bad format", h.do(t, http.MethodPost, dialogPath, `{"format":"xml"}`, h.csrf(t)).Code, http.StatusBadRequest)
	check("a path from the page", h.do(t, http.MethodPost, dialogPath, `{"format":"csv","path":"/etc/passwd"}`, h.csrf(t)).Code,
		http.StatusBadRequest)
	check("not json", h.do(t, http.MethodPost, dialogPath, `format=csv`, http.Header{CSRFHeader: h.csrf(t).Values(CSRFHeader), "Content-Type": {"text/plain"}}).Code,
		http.StatusUnsupportedMediaType)
	if opened {
		t.Fatal("the panel opened for a refused request")
	}
	h = newDialogHarness(t, &fakeExporter{content: "x"}, nil, true)
	check("no panel", h.do(t, http.MethodPost, dialogPath, `{"format":"csv"}`, h.csrf(t)).Code, http.StatusServiceUnavailable)
}

// TestExportDialogServerMode: the route does not exist outside desktop mode.
func TestExportDialogServerMode(t *testing.T) {
	t.Parallel()
	s := NewServer(testConfig(nil))
	for _, rt := range s.apiRoutes {
		if strings.Contains(rt.pattern, "export/dialog") {
			t.Fatalf("%s exists on the server", rt.pattern)
		}
	}
}

// TestExportDialogOneAtATime: a second request while a panel is open is
// refused with 409 and never opens another panel.
func TestExportDialogOneAtATime(t *testing.T) {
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
	go func() { done <- h.do(t, http.MethodPost, dialogPath, `{"format":"csv"}`, h.csrf(t)).Code }()
	<-opened
	if rec := h.do(t, http.MethodPost, dialogPath, `{"format":"csv"}`, h.csrf(t)); rec.Code != http.StatusConflict {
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
		{"small", `{"format":"json"}`, http.StatusOK},
		{"too large", `{"format":"` + strings.Repeat("x", maxBodyBytes) + `"}`, http.StatusRequestEntityTooLarge},
	} {
		target := filepath.Join(t.TempDir(), "inv.json")
		h := newDialogHarness(t, &fakeExporter{content: "{}"},
			func(context.Context, string) (string, error) { return target, nil }, true)
		inner := h.h
		h.h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.ContentLength = -1
			inner.ServeHTTP(w, r)
		})
		if rec := h.do(t, http.MethodPost, dialogPath, tc.body, h.csrf(t)); rec.Code != tc.status {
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
