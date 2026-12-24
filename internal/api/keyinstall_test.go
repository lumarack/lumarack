package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/login"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

// fakeInstaller answers key installations and keeps what it was asked.
type fakeInstaller struct {
	out sshx.KeyInstalled
	err error
	got []sshx.KeyInstall
}

func (f *fakeInstaller) PlanKeyInstall(context.Context, string, string, string, string) (sshx.KeyPlan, error) {
	return sshx.KeyPlan{Username: "root", Profile: credential.Profile{ID: "p1", Name: "old", SecretType: credential.SecretPassword},
		HostName: "web-01", Address: "10.0.0.5", Port: 22, Prod: true}, f.err
}

func (f *fakeInstaller) InstallKey(_ context.Context, _, _, _, _ string, in sshx.KeyInstall) (sshx.KeyInstalled, error) {
	f.got = append(f.got, in)
	return f.out, f.err
}

// TestKeyInstallRoutes: who may, what is passed on, and plain words for each
// outcome; refused keys count like refused logins (T157, T180, T181).
func TestKeyInstallRoutes(t *testing.T) {
	t.Parallel()
	keys := &fakeInstaller{}
	ch := newCredentialHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, authz *rbac.Service, v *vault.Service) {
		cfg.Logins = &login.Service{Creds: credential.NewForTests(db.DB, log, v, authz), Inv: inventory.New(db.DB, log, authz), Authz: authz, Keys: keys}
	})
	ws := "/api/workspaces/" + ch.a.ID
	path := ws + "/hosts/h1/endpoints/e1/key-install"
	for _, m := range []string{"GET", "POST"} {
		if rec := ch.do(t, req{method: m, path: path, cookie: ch.ops, body: `{"profileId":"p","username":"root"}`}); rec.Code != http.StatusForbidden {
			t.Errorf("operator %s: %d", m, rec.Code)
		}
	}
	rec := ch.do(t, req{method: "GET", path: path, cookie: ch.root})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"username":"root"`) || !strings.Contains(rec.Body.String(), `"prod":true`) {
		t.Fatalf("preview: %d %s", rec.Code, rec.Body)
	}
	post := func(body string) (int, string) {
		t.Helper()
		rec := ch.do(t, req{method: "POST", path: path, cookie: ch.root, body: body})
		return rec.Code, rec.Body.String()
	}
	for _, bad := range []string{`{}`, `{"profileId":"p"}`, `{"profileId":"p","username":"root","confirm":"yes"}`, `{"profileId":"p","username":"root","x":1}`} {
		if code, got := post(bad); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", bad, code, got)
		}
	}
	if len(keys.got) != 0 {
		t.Fatal("a refused request reached the service")
	}
	const body = `{"profileId":"p","username":"root","confirm":"prod"}`
	for _, tc := range []struct {
		err, test error
		code      int
		want      string
	}{
		{nil, nil, 200, `"accepted"`},
		{sshx.ErrKeyProd, nil, 409, "prod_unconfirmed"},
		{sshx.ErrKeyUnsafe, nil, 409, "The key was not added"},
		{sshx.ErrSFTPRefused, nil, 502, "SFTP"},
		{sshx.ErrHostKeyChanged, nil, 502, "host key changed"},
		{nil, sshx.ErrUnreachable, 200, `"unclear"`},
		{errors.New("secret detail"), nil, 500, "server log"},
		{nil, sshx.ErrAuthFailed, 200, `"refused"`},
	} {
		keys.err, keys.out = tc.err, sshx.KeyInstalled{State: sshx.KeyAdded, Fingerprint: "SHA256:x", Test: tc.test}
		code, got := post(body)
		if code != tc.code || !strings.Contains(got, tc.want) || strings.Contains(got, "secret detail") {
			t.Errorf("%v/%v: %d %s", tc.err, tc.test, code, got)
		}
	}
	for err, want := range map[error]string{errors.Join(sshx.ErrKeyUnrecorded, sshx.ErrNotAudited): "The key was added to the host, but",
		sshx.ErrKeyTooSlow: "The key was not added"} {
		rec := httptest.NewRecorder()
		(&loginHandlers{logger: slog.New(slog.DiscardHandler)}).keyInstallError(rec, "installing a key", err)
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%v: %s", err, rec.Body)
		}
	}
	if in := keys.got[0]; in != (sshx.KeyInstall{ProfileID: "p", Username: "root", ProdConfirmed: true}) {
		t.Fatalf("passed on %+v", in)
	}
	// Two more refused keys, and the device is left alone for a while.
	for range 2 {
		if code, got := post(body); code != 200 {
			t.Fatalf("refused again: %d %s", code, got)
		}
	}
	n := len(keys.got)
	if code, _ := post(body); code != http.StatusTooManyRequests || len(keys.got) != n {
		t.Fatalf("no limit: %d", code)
	}
}
