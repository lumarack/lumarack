package desktopapp

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/lumarack/lumarack/internal/api"
	"github.com/lumarack/lumarack/internal/desktop"
)

// serverOnly are the services the server sets and the desktop leaves out on
// purpose, each with the reason. Anything else the server sets and the
// desktop does not is a feature that answers "not available" (R0.15: the
// Runbooks page did).
var serverOnly = map[string]string{
	"OIDC":           "one local user, no sign-in",
	"SSOProviders":   "one local user, no sign-in",
	"Directory":      "one local user, no sign-in",
	"GroupMappings":  "one local user, no groups",
	"Addr":           "no network listener",
	"TLSCertificate": "no network listener",
	"TrustedProxies": "no network listener",
	"AllowedHosts":   "answers the WebView's host only",
	"BMCCertificate": "panels are served on loopback over HTTP",
	"TwoFactor":      "the local user has no password, so no second factor",
	"TOTPPolicy":     "the local user has no password, so no second factor",
	"TOTPEnrolment":  "the local user has no password, so no second factor",
	"Requests":       "no metrics listener",
}

// desktopOnly are the fields only the desktop sets.
var desktopOnly = map[string]string{
	"Desktop": "desktop mode", "DesktopOpen": "the default browser", "DesktopOpenLink": "the default browser",
	"DesktopOpenBMC":    "the default browser",
	"DesktopOpenFolder": "this computer's file manager",
	"DesktopClipboard":  "this computer's clipboard", "DesktopWindows": "secondary windows",
	"DesktopOrigin": "the WebView's origin", "DesktopDirectSockets": "macOS and Linux",
	"DesktopSaveDialog": "the system's Save panel", "DesktopListen": "port forwards on loopback",
	"Team": "team servers", "Forwards": "port forwards on loopback", "Serial": "this computer's ports",
	"SerialPrefs": "this computer's ports", "LocalTerminal": "this computer's shells",
	"LocalFiles": "this computer's files", "RDPClient": "this computer's Remote Desktop client",
	"Updates": "the update notice",
}

// neitherSets are fields with a working default, or for tests.
var neitherSets = map[string]string{
	"AuthEvents": "written to Audit", "Now": "time.Now", "RequestTimeout": "30 seconds",
}

type stubWindows struct{ api.DesktopWindows }

// TestDesktopOffersWhatTheServerDoes compares the API configuration of the
// desktop with the server's: every service one of them sets is set by the
// other too, or is listed above.
func TestDesktopOffersWhatTheServerDoes(t *testing.T) {
	t.Parallel()
	dir, err := desktop.PrepareDataDir(filepath.Join(t.TempDir(), "Lumarack"))
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	text := func(context.Context) (string, error) { return "", nil }
	open := func(string) error { return nil }
	app, err := Open(t.Context(), Options{DataDir: dir, Keychain: &memKeychain{items: map[string][]byte{}},
		RedfishInterval: -1, UI: fstest.MapFS{"index.html": {Data: []byte("<!doctype html>")}},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Version: "0.0.1", Listener: ln, OpenURL: open,
		OpenLink: open, OpenBMC: open, OpenFolder: open, OpenRelease: open, Clipboard: text, ChooseFolder: text, Windows: stubWindows{},
		SaveDialog:           func(context.Context, string) (string, error) { return "", nil },
		ConfirmLocalTerminal: func(context.Context) (bool, error) { return false, nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(app.Close)

	server := serverFields(t)
	v := reflect.ValueOf(app.cfg)
	for i := range v.NumField() {
		f := v.Type().Field(i)
		if !f.IsExported() {
			continue
		}
		_, sOnly := serverOnly[f.Name]
		_, dOnly := desktopOnly[f.Name]
		_, none := neitherSets[f.Name]
		set := isSet(v.Field(i))
		switch {
		case server[f.Name] && sOnly:
			if set {
				t.Errorf("%s is listed as the server's only, but the desktop sets it", f.Name)
			}
		case server[f.Name] && !set:
			t.Errorf("the server sets %s and the desktop does not: its pages would answer \"not available\"", f.Name)
		case server[f.Name]:
		case dOnly:
			if !set && !maybeUnset(f.Name) {
				t.Errorf("%s is listed as the desktop's, but it is not set", f.Name)
			}
		case none:
		default:
			t.Errorf("%s is set by neither the server nor listed here", f.Name)
		}
	}
	for name := range serverOnly {
		if !server[name] {
			t.Errorf("%s is listed as the server's, but the server does not set it", name)
		}
	}
}

// maybeUnset are fields that depend on the platform or the build.
func maybeUnset(name string) bool {
	switch name {
	case "DesktopDirectSockets", "DesktopOrigin", "LocalTerminal", "LocalFiles":
		return true
	}
	return false
}

func isSet(v reflect.Value) bool {
	if v.Kind() == reflect.Interface && !v.IsNil() {
		if e := v.Elem(); e.Kind() == reflect.Pointer {
			return !e.IsNil() // a typed nil would panic later
		}
		return true
	}
	return !v.IsZero()
}

// serverFields reads the fields cmd/server sets in its api.Config.
func serverFields(t *testing.T) map[string]bool {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "..", "cmd", "server", "main.go"), nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		c, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		if sel, ok := c.Type.(*ast.SelectorExpr); !ok || sel.Sel.Name != "Config" {
			return true
		} else if x, ok := sel.X.(*ast.Ident); !ok || x.Name != "api" {
			return true
		}
		for _, e := range c.Elts {
			if kv, ok := e.(*ast.KeyValueExpr); ok {
				if id, ok := kv.Key.(*ast.Ident); ok {
					out[id.Name] = true
				}
			}
		}
		return true
	})
	if len(out) < 30 {
		t.Fatalf("read only %d fields of the server's api.Config", len(out))
	}
	return out
}

// TestDesktopRunbooks writes, reads and previews a runbook in the desktop app.
func TestDesktopRunbooks(t *testing.T) {
	if testing.Short() {
		t.Skip("runs Argon2id at the default cost")
	}
	t.Parallel()
	dir, err := desktop.PrepareDataDir(filepath.Join(t.TempDir(), "Lumarack"))
	if err != nil {
		t.Fatal(err)
	}
	h := open(t, dir, &memKeychain{items: map[string][]byte{}}, io.Discard).Handler()
	if rec := call(t, h, http.MethodPost, "/api/desktop/setup", `{"passphrase":"correct horse battery staple"}`, nil); rec.Code != http.StatusCreated {
		t.Fatalf("setup: %d %s", rec.Code, rec.Body)
	}
	csrf := http.Header{api.CSRFHeader: {jsonField(t, call(t, h, http.MethodGet, "/api/session", "", nil), "csrfToken")}}
	ws := jsonField(t, call(t, h, http.MethodGet, "/api/workspaces", "", nil), "id")
	base := "/api/workspaces/" + ws
	host := jsonField(t, call(t, h, http.MethodPost, base+"/hosts", `{"name":"web-01"}`, csrf), "id")

	body := `{"body":"name: hello\ntargets:\n  environment: [lab]\nsteps:\n  - name: greet\n    run: echo hello\n  - name: motd\n    copy: { file: motd.txt, dest: /etc/motd, mode: \\"0644\\" }\n"}`
	body = strings.ReplaceAll(body, `\\"`, `\"`)
	rec := call(t, h, http.MethodPost, base+"/runbooks", body, csrf)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create runbook: %d %s", rec.Code, rec.Body)
	}
	id := jsonField(t, rec, "id")
	if rec := call(t, h, http.MethodGet, base+"/runbooks", "", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), id) {
		t.Errorf("list: %d %s", rec.Code, rec.Body)
	}
	if rec := call(t, h, http.MethodGet, base+"/runbooks/"+id+"/files", "", nil); rec.Code != http.StatusOK {
		t.Errorf("files: %d %s", rec.Code, rec.Body)
	}
	// The runs service knows the store: the missing file is found, where
	// without the store the answer was 503.
	preview := `{"revision":1,"targets":{"hostIds":["` + host + `"]}}`
	rec = call(t, h, http.MethodPost, base+"/runbooks/"+id+"/preview", preview, csrf)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "files_missing") {
		t.Fatalf("preview without the file: %d %s", rec.Code, rec.Body)
	}
}

// TestDesktopWorkspacesAndReveal: a new workspace can be used at once, and a
// stored password is shown only after the vault passphrase.
func TestDesktopWorkspacesAndReveal(t *testing.T) {
	if testing.Short() {
		t.Skip("runs Argon2id at the default cost")
	}
	t.Parallel()
	dir, err := desktop.PrepareDataDir(filepath.Join(t.TempDir(), "Lumarack"))
	if err != nil {
		t.Fatal(err)
	}
	h := open(t, dir, &memKeychain{items: map[string][]byte{}}, io.Discard).Handler()
	if rec := call(t, h, http.MethodPost, "/api/desktop/setup", `{"passphrase":"correct horse battery staple"}`, nil); rec.Code != http.StatusCreated {
		t.Fatalf("setup: %d %s", rec.Code, rec.Body)
	}
	csrf := http.Header{api.CSRFHeader: {jsonField(t, call(t, h, http.MethodGet, "/api/session", "", nil), "csrfToken")}}
	rec := call(t, h, http.MethodPost, "/api/admin/workspaces", `{"name":"Second"}`, csrf)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create workspace: %d %s", rec.Code, rec.Body)
	}
	base := "/api/workspaces/" + jsonField(t, rec, "id")
	if rec := call(t, h, http.MethodGet, "/api/workspaces", "", nil); strings.Count(rec.Body.String(), `"id"`) != 2 {
		t.Fatalf("workspaces: %s", rec.Body)
	}
	rec = call(t, h, http.MethodPost, base+"/credential-profiles",
		`{"name":"p","kind":"ssh","username":"root","secret":"stored-secret"}`, csrf)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create profile in the new workspace: %d %s", rec.Code, rec.Body)
	}
	reveal := base + "/credential-profiles/" + jsonField(t, rec, "id") + "/reveal"
	for _, tc := range []struct {
		body, want string
		code       int
	}{
		{`{}`, `"method":"passphrase"`, http.StatusForbidden},
		{`{"passphrase":"not the passphrase"}`, "wrong_passphrase", http.StatusForbidden},
		{`{"passphrase":"correct horse battery staple"}`, "stored-secret", http.StatusOK},
		{`{}`, "stored-secret", http.StatusOK},
	} {
		if rec := call(t, h, http.MethodPost, reveal, tc.body, csrf); rec.Code != tc.code || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("reveal: %d %s, want %d %s", rec.Code, rec.Body, tc.code, tc.want)
		}
	}
	if rec := call(t, h, http.MethodGet, "/api/admin/audit?action=vault.reveal_confirm", "", nil); strings.Count(rec.Body.String(), `"success"`) != 1 {
		t.Fatalf("the proof is not in the audit log: %d %s", rec.Code, rec.Body)
	}
	// The desktop's backup asks for the same (T189); the reveal's holds here.
	backup := `{"kind":"encrypted","passphrase":"an export passphrase"}`
	if rec := call(t, h, http.MethodPost, "/api/admin/backups", backup, csrf); rec.Code != http.StatusCreated {
		t.Fatalf("encrypted backup: %d %s", rec.Code, rec.Body)
	}
	// Lock ends the confirmation, also after the vault is open again.
	call(t, h, http.MethodPost, "/api/desktop/lock", "{}", csrf)
	if rec := call(t, h, http.MethodPost, "/api/vault/unseal", `{"passphrase":"correct horse battery staple"}`, csrf); rec.Code != http.StatusNoContent {
		t.Fatalf("unseal: %d %s", rec.Code, rec.Body)
	}
	if rec := call(t, h, http.MethodPost, reveal, `{}`, csrf); rec.Code != http.StatusForbidden {
		t.Fatalf("reveal after Lock: %d %s", rec.Code, rec.Body)
	}
	if rec := call(t, h, http.MethodPost, "/api/admin/backups", backup, csrf); rec.Code != http.StatusForbidden ||
		!strings.Contains(rec.Body.String(), `"method":"passphrase"`) {
		t.Fatalf("encrypted backup after Lock: %d %s", rec.Code, rec.Body)
	}
}

// jsonField is the first string field named key anywhere in rec's body.
func jsonField(t *testing.T, rec *httptest.ResponseRecorder, key string) string {
	t.Helper()
	m := regexp.MustCompile(`"` + key + `":"([^"]+)"`).FindStringSubmatch(rec.Body.String())
	if m == nil {
		t.Fatalf("no %s in %d %s", key, rec.Code, rec.Body)
	}
	return m[1]
}
