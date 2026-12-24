package importexport

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

const (
	testUnseal = "unseal-passphrase-0123"
	testExport = "export-passphrase-4567"
)

// encEnv is a service environment with an unsealed passphrase vault.
func encEnv(t *testing.T) (svcEnv, *vault.Service, *Backups) {
	t.Helper()
	e := newSvcEnv(t)
	v := vault.New(e.db.DB)
	if err := v.Initialize(t.Context(), vault.InitOptions{Passphrase: []byte(testUnseal)}); err != nil {
		t.Fatal(err)
	}
	log := audit.New(e.db.DB)
	b := NewBackups(BackupConfig{Store: snap{DB: e.db}, Audit: log, Authz: rbac.New(e.db.DB, log), Vault: v,
		AppVersion: "v1.0.0-test", Now: func() time.Time { return time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC) }})
	return e, v, b
}

func (e svcEnv) events(t *testing.T, action string) []map[string]any {
	t.Helper()
	rows, err := e.db.QueryContext(t.Context(), `SELECT result, details FROM audit_events WHERE action = ? ORDER BY seq`, action)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []map[string]any
	for rows.Next() {
		var result, details string
		if err := rows.Scan(&result, &details); err != nil {
			t.Fatal(err)
		}
		m := map[string]any{}
		if err := json.Unmarshal([]byte(details), &m); err != nil {
			t.Fatal(err)
		}
		m["result"] = result
		out = append(out, m)
	}
	return out
}

// TestEncryptedBackupRoundTrip: an encrypted backup holds no plaintext,
// opens with the export passphrase alone into a database without sessions
// whose secrets decrypt with the DEK inside, lists as encrypted, downloads
// byte for byte, and both steps are audited (T6.1 Decision 5; G2, T7).
func TestEncryptedBackupRoundTrip(t *testing.T) {
	t.Parallel()
	e, v, b := encEnv(t)
	ctx := t.Context()
	secret := []byte("TOPSECRET-encrypted-backup-0123456789")
	secretID, err := v.PutSecret(ctx, bytes.Clone(secret))
	if err != nil {
		t.Fatal(err)
	}
	sessionID := bytes.Repeat([]byte("ab"), 32)
	if _, err := e.db.ExecContext(ctx, `INSERT INTO sessions (id, user_id, created_at, last_seen, expires_at) VALUES (?, 'u-root', 'x', 'x', 'x')`,
		string(sessionID)); err != nil {
		t.Fatal(err)
	}

	entry, err := b.CreateEncrypted(ctx, "u-root", []byte(testExport), "password")
	if err != nil {
		t.Fatalf("CreateEncrypted: %v", err)
	}
	version, _ := e.db.SchemaVersion(ctx)
	if want := fmt.Sprintf("lumarack-20261205T120000Z-v%04d.lrbk", version); entry.Name != want || entry.Kind != BackupKindEncrypted {
		t.Fatalf("entry = %+v, want %s", entry, want)
	}
	raw, err := os.ReadFile(filepath.Join(e.db.BackupDir(), entry.Name)) // #nosec G304 -- the backup this test wrote
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, secret) || bytes.Contains(raw, sessionID) || bytes.Contains(raw, []byte("u-root")) {
		t.Fatal("encrypted backup holds plaintext")
	}
	listed, err := b.List(ctx, "u-root")
	if err != nil || len(listed) != 1 || listed[0].Name != entry.Name || listed[0].Kind != BackupKindEncrypted || listed[0].Size != int64(len(raw)) {
		t.Fatalf("list = %+v, %v", listed, err)
	}

	// Restore by hand: the offline path of T6.1d2b.
	rb, err := vault.OpenBackup(ctx, bytes.NewReader(raw), []byte(testExport))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rb.Close() })
	plain, err := io.ReadAll(rb)
	if err != nil {
		t.Fatal(err)
	}
	if m := rb.Meta(); m.SchemaVersion != version || m.AppVersion != "v1.0.0-test" {
		t.Errorf("meta = %+v", m)
	}
	path := filepath.Join(t.TempDir(), "restored.db")
	if err := os.WriteFile(path, plain, 0o600); err != nil { // #nosec G703 -- test temp file
		t.Fatal(err)
	}
	rdb, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rdb.Close() })
	var check string
	var sessions int
	if err := rdb.QueryRowContext(ctx, `SELECT (SELECT integrity_check FROM pragma_integrity_check), (SELECT count(*) FROM sessions)`).
		Scan(&check, &sessions); err != nil || check != "ok" || sessions != 0 {
		t.Fatalf("restored: integrity %q, %d sessions, %v", check, sessions, err)
	}
	rv, err := rb.Vault(rdb.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer rv.Seal()
	if got, err := rv.GetSecret(ctx, secretID); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("secret from backup = %q, %v", got, err)
	}

	rc, got, err := b.Open(ctx, "u-root", entry.Name)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	dl, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(dl, raw) || got.Size != int64(len(raw)) {
		t.Error("download differs from the file")
	}

	created := e.events(t, ActionBackupCreate)
	if len(created) != 1 || created[0]["result"] != "success" || created[0]["kind"] != "encrypted" ||
		created[0]["file"] != entry.Name || created[0]["backup_id"] != rb.Meta().ID || created[0]["confirmed_by"] != "password" || len(created[0]["sha256"].(string)) != 64 {
		t.Errorf("create events = %v", created)
	}
	downloads := e.events(t, ActionBackupDownload)
	if len(downloads) != 1 || downloads[0]["result"] != "success" || downloads[0]["file"] != entry.Name {
		t.Errorf("download events = %v", downloads)
	}
}

// TestEncryptedBackupRefusals: every refusal is audited with its code and
// no passphrase; a passphrase equal to the unseal passphrase is refused,
// and the next attempt within a minute is too soon (the vault's limit on
// that comparison, T6.1d1).
func TestEncryptedBackupRefusals(t *testing.T) {
	t.Parallel()
	e, v, b := encEnv(t)
	ctx := t.Context()
	v.Seal()
	if _, err := b.CreateEncrypted(ctx, "u-root", []byte(testExport), "password"); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("sealed: err = %v", err)
	}
	if err := v.UnsealWithPassphrase(ctx, []byte(testUnseal)); err != nil {
		t.Fatal(err)
	}
	// Without a confirmation nobody makes one: who may is asked, which is no
	// event, and who may not is refused.
	if _, err := b.CreateEncrypted(ctx, "u-root", []byte(testExport), ""); !errors.Is(err, ErrBackupUnconfirmed) {
		t.Fatalf("unconfirmed: err = %v", err)
	}
	if _, err := b.CreateEncrypted(ctx, "u-op", []byte(testExport), ""); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("operator, unconfirmed: err = %v", err)
	}
	steps := []struct {
		user, pass string
		want       error
	}{
		{"u-op", testExport, rbac.ErrForbidden},
		{"u-root", "fifteen-bytes!!", ErrBackupPassphrase},
		{"u-root", testUnseal, vault.ErrExportPassphraseReused},
		// Refused before any snapshot is taken.
		{"u-root", testExport, ErrBackupTooSoon},
	}
	for _, s := range steps {
		if _, err := b.CreateEncrypted(ctx, s.user, []byte(s.pass), "password"); !errors.Is(err, s.want) {
			t.Fatalf("%s %q: err = %v, want %v", s.user, s.pass, err, s.want)
		}
	}
	evs := e.events(t, ActionBackupCreate)
	want := []string{"sealed", "forbidden", "forbidden", "weak_passphrase", "passphrase_reused", "too_soon"}
	if len(evs) != len(want) {
		t.Fatalf("events = %v", evs)
	}
	for i, ev := range evs {
		if ev["result"] != "failure" || ev["error"] != want[i] || ev["kind"] != "encrypted" {
			t.Errorf("event %d = %v, want error %s", i, ev, want[i])
		}
		raw, _ := json.Marshal(ev)
		if bytes.Contains(raw, []byte("passphrase-")) {
			t.Errorf("event %d holds a passphrase: %s", i, raw)
		}
	}
	entries, _ := os.ReadDir(e.db.BackupDir())
	if len(entries) != 0 {
		t.Errorf("files left: %v", entries)
	}
}

// TestBackupOpenRefusals: only a listed .lrbk file that starts like a
// backup opens, never a .db or a plain copy named .lrbk,
// another name or a path, and only for instance admins; each refusal is
// audited (T53).
func TestBackupOpenRefusals(t *testing.T) {
	t.Parallel()
	e, _, b := encEnv(t)
	ctx := t.Context()
	db, err := b.Create(ctx, "u-root", BackupKindDB)
	if err != nil {
		t.Fatal(err)
	}
	dir := e.db.BackupDir()
	if err := os.WriteFile(filepath.Join(dir, "x.lrbk"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	plain := "lumarack-20200101T000000Z-v0001.lrbk"
	if err := os.WriteFile(filepath.Join(dir, plain), []byte("SQLite format 3 plain copy"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		user, name string
		want       error
	}{
		{"u-root", db.Name, ErrBackupNotFound},
		{"u-root", "x.lrbk", ErrBackupNotFound},
		{"u-root", "../test.db", ErrBackupNotFound},
		{"u-root", plain, ErrBackupNotFound},
		{"u-root", "lumarack-20261205T120000Z-v0001.lrbk", ErrBackupNotFound},
		{"u-op", "lumarack-20261205T120000Z-v0001.lrbk", rbac.ErrForbidden},
	} {
		if rc, _, err := b.Open(ctx, tc.user, tc.name); !errors.Is(err, tc.want) {
			if rc != nil {
				_ = rc.Close()
			}
			t.Errorf("%s %q: err = %v, want %v", tc.user, tc.name, err, tc.want)
		}
	}
	evs := e.events(t, ActionBackupDownload)
	want := []string{"not_found", "not_found", "not_found", "not_a_backup", "not_found", "forbidden"}
	if len(evs) != len(want) {
		t.Fatalf("events = %v", evs)
	}
	for i, ev := range evs {
		if ev["result"] != "failure" || ev["error"] != want[i] {
			t.Errorf("event %d = %v", i, ev)
		}
	}
}
