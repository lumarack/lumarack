package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	ie "github.com/lumarack/lumarack/internal/core/importexport"
	"github.com/lumarack/lumarack/internal/core/rbac"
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
