package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	ie "github.com/lumarack/lumarack/internal/core/importexport"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

// storeSnap adapts *store.DB as cmd/server does.
type storeSnap struct{ *store.DB }

func (s storeSnap) BackupNamed(ctx context.Context, name string) (ie.BackupFile, error) {
	i, err := s.DB.BackupNamed(ctx, name)
	if errors.Is(err, store.ErrBackupExists) {
		err = fmt.Errorf("%w: %w", ie.ErrBackupExists, err)
	}
	return ie.BackupFile{Name: i.Name, Size: i.Size, SHA256: i.SHA256}, err
}

func (s storeSnap) BackupFiles() ([]ie.BackupFile, error) {
	files, err := s.DB.BackupFiles()
	out := make([]ie.BackupFile, 0, len(files))
	for _, f := range files {
		out = append(out, ie.BackupFile{Name: f.Name, Size: f.Size})
	}
	return out, err
}

func (s storeSnap) SealedBackupNamed(ctx context.Context, name string, seal func(context.Context, io.Writer, io.Reader) error) (ie.BackupFile, error) {
	i, err := s.DB.SealedBackupNamed(ctx, name, seal)
	if errors.Is(err, store.ErrBackupExists) {
		err = fmt.Errorf("%w: %w", ie.ErrBackupExists, err)
	}
	return ie.BackupFile{Name: i.Name, Size: i.Size, SHA256: i.SHA256}, err
}

func (s storeSnap) OpenBackupFile(name string) (io.ReadCloser, ie.BackupFile, error) {
	f, i, err := s.DB.OpenBackupFile(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			err = fmt.Errorf("%w: %w", ie.ErrBackupNotFound, err)
		}
		return nil, ie.BackupFile{}, err
	}
	return f, ie.BackupFile{Name: i.Name, Size: i.Size}, nil
}

// TestBackupRoutes: only instance admins (manage_vault) list and create;
// create needs CSRF and a body of exactly {"kind":"db"}, so no path can be
// sent; nothing serves a .db file; every create is audited (T6.1c; T13,
// T19, T53).
func TestBackupRoutes(t *testing.T) {
	t.Parallel()
	var db *store.DB
	oh := newOrgHarnessWith(t, func(cfg *Config, d *store.DB, log *audit.Log, authz *rbac.Service) {
		db = d
		cfg.Backups = ie.NewBackups(ie.BackupConfig{Store: storeSnap{d}, Audit: log, Authz: authz})
	})
	const path = "/api/admin/backups"
	js := "application/json"

	// Workspace admins, operators and viewers are refused.
	for _, c := range []string{oh.otherTeam, oh.ops, oh.viewer} {
		if rec := oh.do(t, req{method: "GET", path: path, cookie: c}); rec.Code != http.StatusForbidden {
			t.Errorf("list as non-admin: %d", rec.Code)
		}
		if rec := oh.do(t, req{method: "POST", path: path, cookie: c, ctype: js, body: `{"kind":"db"}`}); rec.Code != http.StatusForbidden {
			t.Errorf("create as non-admin: %d", rec.Code)
		}
	}

	outside := filepath.Join(t.TempDir(), "evil.db")
	for _, tc := range []struct {
		name string
		r    req
		want int
	}{
		{"no csrf", req{csrf: "-", body: `{"kind":"db"}`}, http.StatusForbidden},
		{"path in body", req{body: `{"kind":"db","path":"` + filepath.ToSlash(outside) + `"}`}, http.StatusBadRequest},
		{"name in body", req{body: `{"kind":"db","name":"../../x.db"}`}, http.StatusBadRequest},
		{"encrypted", req{body: `{"kind":"encrypted","passphrase":"x"}`}, http.StatusBadRequest},
		{"no kind", req{body: `{}`}, http.StatusBadRequest},
		{"too large", req{body: `{"kind":"` + strings.Repeat("d", maxBackupBody) + `"}`}, http.StatusRequestEntityTooLarge},
		{"form body", req{ctype: "application/x-www-form-urlencoded", body: "kind=db"}, http.StatusUnsupportedMediaType},
	} {
		tc.r.method, tc.r.path, tc.r.cookie = "POST", path, oh.root
		if tc.r.ctype == "" {
			tc.r.ctype = js
		}
		if rec := oh.do(t, tc.r); rec.Code != tc.want {
			t.Errorf("%s: %d %s, want %d", tc.name, rec.Code, rec.Body, tc.want)
		}
	}
	if _, err := os.Stat(outside); err == nil {
		t.Fatal("a backup was written to a client-chosen path")
	}

	rec := oh.do(t, req{method: "POST", path: path, cookie: oh.root, ctype: js, body: `{"kind":"db"}`})
	got := decodeInto[backupJSON](t, rec.Body.Bytes())
	if rec.Code != http.StatusCreated || got.Kind != "db" || got.Reason != "manual" || got.Size == 0 ||
		!strings.HasPrefix(got.Name, "lumarack-") || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("create %d %s", rec.Code, rec.Body)
	}
	if _, err := os.Stat(filepath.Join(db.BackupDir(), got.Name)); err != nil {
		t.Fatalf("backup file: %v", err)
	}
	if rec := oh.do(t, req{method: "POST", path: path, cookie: oh.root, ctype: js, body: `{"kind":"db"}`}); rec.Code != http.StatusTooManyRequests ||
		!strings.Contains(rec.Body.String(), `"code":"too_soon"`) {
		t.Fatalf("second create within a minute: %d %s", rec.Code, rec.Body)
	}

	rec = oh.do(t, req{method: "GET", path: path, cookie: oh.root})
	list := decodeInto[struct {
		Backups []map[string]any `json:"backups"`
	}](t, rec.Body.Bytes())
	if rec.Code != http.StatusOK || len(list.Backups) != 1 || list.Backups[0]["name"] != got.Name ||
		list.Backups[0]["created_at"] == "" || len(list.Backups[0]) != 5 {
		t.Fatalf("list %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), filepath.ToSlash(db.BackupDir())) || strings.Contains(rec.Body.String(), "path") {
		t.Fatalf("list exposes a path: %s", rec.Body)
	}

	// No .db download, by name or traversal.
	for _, p := range []string{path + "/" + got.Name, path + "/..%2Flumarack.db", path + "/" + got.Name + "/download"} {
		rec := oh.do(t, req{method: "GET", path: p, cookie: oh.root, header: sameOrigin()})
		if rec.Code == http.StatusOK || strings.HasPrefix(rec.Body.String(), "SQLite format") {
			t.Errorf("GET %s: %d", p, rec.Code)
		}
	}

	var n int
	if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_events WHERE action = ? AND result = 'success' AND user_id = 'u-root'`,
		ie.ActionBackupCreate).Scan(&n); err != nil || n != 1 {
		t.Fatalf("success events = %d, %v", n, err)
	}
}

const (
	apiUnseal = "unseal-passphrase-0123"
	apiExport = "export-passphrase-4567"
)

// backupHarness is an org harness whose backup service seals with an
// unsealed passphrase vault.
func backupHarness(t *testing.T) (orgHarness, *store.DB, *vault.Service) {
	t.Helper()
	var db *store.DB
	var v *vault.Service
	oh := newOrgHarnessWith(t, func(cfg *Config, d *store.DB, log *audit.Log, authz *rbac.Service) {
		db, v = d, vault.New(d.DB)
		if err := v.Initialize(t.Context(), vault.InitOptions{Passphrase: []byte(apiUnseal)}); err != nil {
			t.Fatal(err)
		}
		cfg.Backups = ie.NewBackups(ie.BackupConfig{Store: storeSnap{d}, Audit: log, Authz: authz, Vault: v, AppVersion: "test"})
	})
	// Confirmed a moment ago; TestEncryptedBackupNeedsConfirmation asks.
	oh.srv.confirmed.grant(sessionRef(oh.root))
	return oh, db, v
}

// TestEncryptedBackupRoutes: an instance admin creates an encrypted backup
// with a passphrase and downloads it as an attachment, same-origin only;
// nobody else can, and nothing is served without a session (T6.1d2; T13,
// T19, T25, T53).
func TestEncryptedBackupRoutes(t *testing.T) {
	t.Parallel()
	oh, db, _ := backupHarness(t)
	const path = "/api/admin/backups"
	js := "application/json"
	for _, tc := range []struct {
		name, body string
		want       int
		code       string
	}{
		{"short passphrase", `{"kind":"encrypted","passphrase":"fifteen-bytes!!"}`, http.StatusBadRequest, "weak_passphrase"},
		{"no passphrase", `{"kind":"encrypted"}`, http.StatusBadRequest, "invalid"},
		{"db with passphrase", `{"kind":"db","passphrase":"` + apiExport + `"}`, http.StatusBadRequest, "invalid"},
		{"db with proof", `{"kind":"db","confirm":{"password":"x"}}`, http.StatusBadRequest, "invalid"},
		{"path in body", `{"kind":"encrypted","passphrase":"` + apiExport + `","path":"x"}`, http.StatusBadRequest, ""},
	} {
		rec := oh.do(t, req{method: "POST", path: path, cookie: oh.root, ctype: js, body: tc.body})
		if rec.Code != tc.want || !strings.Contains(rec.Body.String(), tc.code) {
			t.Errorf("%s: %d %s", tc.name, rec.Code, rec.Body)
		}
	}
	body := `{"kind":"encrypted","passphrase":"` + apiExport + `"}`
	if rec := oh.do(t, req{method: "POST", path: path, cookie: oh.root, ctype: js, body: body, csrf: "-"}); rec.Code != http.StatusForbidden {
		t.Errorf("no csrf: %d", rec.Code)
	}
	if rec := oh.do(t, req{method: "POST", path: path, cookie: oh.ops, ctype: js, body: body}); rec.Code != http.StatusForbidden {
		t.Errorf("operator: %d", rec.Code)
	}
	rec := oh.do(t, req{method: "POST", path: path, cookie: oh.root, ctype: js, body: body})
	got := decodeInto[backupJSON](t, rec.Body.Bytes())
	if rec.Code != http.StatusCreated || got.Kind != "encrypted" || !strings.HasSuffix(got.Name, ".lrbk") ||
		strings.Contains(rec.Body.String(), apiExport) {
		t.Fatalf("create %d %s", rec.Code, rec.Body)
	}
	raw, err := os.ReadFile(filepath.Join(db.BackupDir(), got.Name)) // #nosec G304 -- the backup this test wrote
	if err != nil {
		t.Fatal(err)
	}

	dl := path + "/" + got.Name
	rec = oh.do(t, req{method: "GET", path: dl, cookie: oh.root, header: sameOrigin()})
	h := rec.Header()
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), raw) ||
		h.Get("Content-Disposition") != attachment(got.Name) || !strings.HasPrefix(h.Get("Content-Disposition"), "attachment;") ||
		h.Get("Content-Type") != "application/octet-stream" || h.Get("X-Content-Type-Options") != "nosniff" ||
		h.Get("Cache-Control") != "no-store" {
		t.Fatalf("download %d %v", rec.Code, h)
	}
	for _, tc := range []struct {
		name string
		r    req
		want int
	}{
		{"no fetch site", req{cookie: oh.root}, http.StatusForbidden},
		{"cross site", req{cookie: oh.root, header: http.Header{"Sec-Fetch-Site": {"same-site"}}}, http.StatusForbidden},
		{"no session", req{header: sameOrigin()}, http.StatusUnauthorized},
		{"operator", req{cookie: oh.ops, header: sameOrigin()}, http.StatusForbidden},
		{"workspace admin", req{cookie: oh.otherTeam, header: sameOrigin()}, http.StatusForbidden},
	} {
		tc.r.method, tc.r.path = "GET", dl
		if rec := oh.do(t, tc.r); rec.Code != tc.want || bytes.Contains(rec.Body.Bytes(), raw[:16]) {
			t.Errorf("%s: %d", tc.name, rec.Code)
		}
	}
	missing := path + "/lumarack-20200101T000000Z-v0001.lrbk"
	if rec := oh.do(t, req{method: "GET", path: missing, cookie: oh.root, header: sameOrigin()}); rec.Code != http.StatusNotFound {
		t.Errorf("unknown backup: %d", rec.Code)
	}

	var downloads int
	if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_events WHERE action = ? AND result = 'success' AND user_id = 'u-root'`,
		ie.ActionBackupDownload).Scan(&downloads); err != nil || downloads != 1 {
		t.Errorf("download events = %d, %v", downloads, err)
	}
}

// TestEncryptedBackupVaultRefusals: a sealed vault answers 423; the
// unseal passphrase as export passphrase answers passphrase_reused, and
// another try within a minute too_soon (the vault's limit, T6.1d1).
func TestEncryptedBackupVaultRefusals(t *testing.T) {
	t.Parallel()
	oh, _, v := backupHarness(t)
	post := func(pass string) *httptest.ResponseRecorder {
		return oh.do(t, req{method: "POST", path: "/api/admin/backups", cookie: oh.root, ctype: "application/json",
			body: `{"kind":"encrypted","passphrase":"` + pass + `"}`})
	}
	v.Seal()
	if rec := post(apiExport); rec.Code != http.StatusLocked || !strings.Contains(rec.Body.String(), `"code":"sealed"`) {
		t.Fatalf("sealed: %d %s", rec.Code, rec.Body)
	}
	if err := v.UnsealWithPassphrase(t.Context(), []byte(apiUnseal)); err != nil {
		t.Fatal(err)
	}
	if rec := post(apiUnseal); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"code":"passphrase_reused"`) {
		t.Fatalf("reused: %d %s", rec.Code, rec.Body)
	}
	if rec := post(apiExport); rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), `"code":"too_soon"`) {
		t.Fatalf("too soon: %d %s", rec.Code, rec.Body)
	}
}
