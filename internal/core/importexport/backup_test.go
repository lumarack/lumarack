package importexport

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

// snap adapts *store.DB as cmd/server does, with a failure and a gate
// to inject.
type snap struct {
	*store.DB
	fail error
	gate chan struct{}
}

func (s snap) BackupNamed(ctx context.Context, name string) (BackupFile, error) {
	if s.gate != nil {
		<-s.gate
	}
	if s.fail != nil {
		return BackupFile{}, s.fail
	}
	i, err := s.DB.BackupNamed(ctx, name)
	if errors.Is(err, store.ErrBackupExists) {
		err = fmt.Errorf("%w: %w", ErrBackupExists, err)
	}
	return BackupFile{Name: i.Name, Size: i.Size, SHA256: i.SHA256}, err
}

func (s snap) BackupFiles() ([]BackupFile, error) {
	files, err := s.DB.BackupFiles()
	var out []BackupFile
	for _, f := range files {
		out = append(out, BackupFile{Name: f.Name, Size: f.Size})
	}
	return out, err
}

func (s snap) SealedBackupNamed(ctx context.Context, name string, seal func(context.Context, io.Writer, io.Reader) error) (BackupFile, error) {
	i, err := s.DB.SealedBackupNamed(ctx, name, seal)
	if errors.Is(err, store.ErrBackupExists) {
		err = fmt.Errorf("%w: %w", ErrBackupExists, err)
	}
	return BackupFile{Name: i.Name, Size: i.Size, SHA256: i.SHA256}, err
}

func (s snap) OpenBackupFile(name string) (io.ReadCloser, BackupFile, error) {
	f, i, err := s.DB.OpenBackupFile(name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			err = fmt.Errorf("%w: %w", ErrBackupNotFound, err)
		}
		return nil, BackupFile{}, err
	}
	return f, BackupFile{Name: i.Name, Size: i.Size}, nil
}

func newBackups(e svcEnv, s snap, now string) *Backups {
	log := audit.New(e.db.DB)
	return NewBackups(BackupConfig{Store: s, Audit: log, Authz: rbac.New(e.db.DB, log), Now: func() time.Time {
		ts, _ := time.Parse(backupTimeLayout, now)
		return ts
	}})
}

func (e svcEnv) backupEvents(t *testing.T) []map[string]any {
	t.Helper()
	rows, err := e.db.QueryContext(t.Context(), `SELECT result, COALESCE(user_id, ''), details FROM audit_events WHERE action = ? ORDER BY seq`,
		ActionBackupCreate)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []map[string]any
	for rows.Next() {
		var result, user, details string
		if err := rows.Scan(&result, &user, &details); err != nil {
			t.Fatal(err)
		}
		m := map[string]any{}
		if err := json.Unmarshal([]byte(details), &m); err != nil {
			t.Fatal(err)
		}
		m["result"], m["user"] = result, user
		out = append(out, m)
	}
	return out
}

// manualName is the name of a manual backup at the fixed test time.
func (e svcEnv) manualName(t *testing.T) string {
	t.Helper()
	v, err := e.db.SchemaVersion(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("lumarack-20261205T120000Z-v%04d.db", v)
}

// A backup is an openable SQLite file holding only the wrapped DEK: it is
// sealed until the unseal key is given, and no secret is in its bytes (G2).
func TestBackupHoldsOnlyWrappedKeys(t *testing.T) {
	t.Parallel()
	e := newSvcEnv(t)
	ctx := t.Context()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	v := vault.New(e.db.DB)
	if err := v.Initialize(ctx, vault.InitOptions{Key: bytes.Clone(key)}); err != nil {
		t.Fatal(err)
	}
	secret := []byte("TOPSECRET-backup-plaintext-0123456789")
	secretID, err := v.PutSecret(ctx, bytes.Clone(secret))
	if err != nil {
		t.Fatal(err)
	}
	b := newBackups(e, snap{DB: e.db}, "20261205T120000Z")
	entry, err := b.Create(ctx, "u-root", BackupKindDB)
	if err != nil {
		t.Fatal(err)
	}
	if entry.Name != e.manualName(t) {
		t.Fatalf("name = %q", entry.Name)
	}
	path := filepath.Join(e.db.BackupDir(), entry.Name)
	raw, err := os.ReadFile(path) // #nosec G304 -- the backup this test wrote
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, secret) || bytes.Contains(raw, key) {
		t.Fatal("backup holds a plaintext secret or the unseal key")
	}

	bdb, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = bdb.Close() })
	var check string
	if err := bdb.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&check); err != nil || check != "ok" {
		t.Fatalf("integrity_check = %q, %v", check, err)
	}
	bv := vault.New(bdb.DB)
	if _, err := bv.GetSecret(ctx, secretID); err == nil {
		t.Fatal("secret readable from the backup without unsealing")
	}
	if err := bv.UnsealWithKey(ctx, bytes.Clone(key)); err != nil {
		t.Fatalf("unseal backup: %v", err)
	}
	got, err := bv.GetSecret(ctx, secretID)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("secret from backup = %q, %v", got, err)
	}
}

func TestBackupCreateAccessAndAudit(t *testing.T) {
	t.Parallel()
	e := newSvcEnv(t)
	ctx := t.Context()
	b := newBackups(e, snap{DB: e.db}, "20261205T120000Z")
	e.workspace(t, "W") // u-root is a workspace admin, u-op an operator
	for _, user := range []string{"u-op", "u-view", "", "u-nobody"} {
		if _, err := b.Create(ctx, user, BackupKindDB); !errors.Is(err, rbac.ErrForbidden) {
			t.Errorf("%q: err = %v, want ErrForbidden", user, err)
		}
		if _, err := b.List(ctx, user); !errors.Is(err, rbac.ErrForbidden) {
			t.Errorf("%q list: err = %v, want ErrForbidden", user, err)
		}
	}
	if _, err := b.Create(ctx, "u-root", "encrypted"); !errors.Is(err, ErrBackupKind) {
		t.Fatalf("encrypted: err = %v", err)
	}
	entry, err := b.Create(ctx, "u-root", BackupKindDB)
	if err != nil {
		t.Fatal(err)
	}
	// Within a minute: too soon.
	if _, err := b.Create(ctx, "u-root", BackupKindDB); !errors.Is(err, ErrBackupTooSoon) {
		t.Fatalf("again: err = %v, want ErrBackupTooSoon", err)
	}
	// The same name from another process (here a second service): busy,
	// never overwritten.
	other := newBackups(e, snap{DB: e.db}, "20261205T120000Z")
	if _, err := other.Create(ctx, "u-root", BackupKindDB); !errors.Is(err, ErrBackupBusy) {
		t.Fatalf("same name: err = %v, want ErrBackupBusy", err)
	}
	evs := e.backupEvents(t)
	if len(evs) != 8 {
		t.Fatalf("%d events, want 8: %v", len(evs), evs)
	}
	for i, ev := range evs[:4] {
		if ev["result"] != "failure" || ev["error"] != "forbidden" {
			t.Errorf("event %d = %v", i, ev)
		}
	}
	if evs[4]["error"] != "invalid_kind" {
		t.Errorf("kind event = %v", evs[4])
	}
	ok := evs[5]
	if ok["result"] != "success" || ok["user"] != "u-root" || ok["kind"] != "db" || ok["reason"] != "manual" ||
		ok["file"] != entry.Name || ok["size"] != float64(entry.Size) || len(ok["sha256"].(string)) != 64 {
		t.Errorf("success event = %v", ok)
	}
	if evs[6]["error"] != "too_soon" || evs[7]["error"] != "busy" {
		t.Errorf("refusal events = %v, %v", evs[6], evs[7])
	}
}

func TestBackupBusy(t *testing.T) {
	t.Parallel()
	e := newSvcEnv(t)
	gate := make(chan struct{})
	b := newBackups(e, snap{DB: e.db, gate: gate}, "20261205T120000Z")
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		if _, err := b.Create(context.Background(), "u-root", BackupKindDB); err != nil {
			t.Errorf("first: %v", err)
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if b.mu.TryLock() {
			b.mu.Unlock()
			if time.Now().After(deadline) {
				t.Fatal("first backup never started")
			}
			time.Sleep(time.Millisecond)
			continue
		}
		break
	}
	if _, err := b.Create(t.Context(), "u-root", BackupKindDB); !errors.Is(err, ErrBackupBusy) {
		t.Errorf("second: err = %v, want ErrBackupBusy", err)
	}
	close(gate)
	wg.Wait()
}

func TestBackupFailureAudited(t *testing.T) {
	t.Parallel()
	e := newSvcEnv(t)
	b := newBackups(e, snap{DB: e.db, fail: errors.New("disk full")}, "20261205T120000Z")
	if _, err := b.Create(t.Context(), "u-root", BackupKindDB); err == nil {
		t.Fatal("Create succeeded")
	}
	evs := e.backupEvents(t)
	if len(evs) != 1 || evs[0]["result"] != "failure" || evs[0]["error"] != "error" ||
		evs[0]["file"] != e.manualName(t) || strings.Contains(evs[0]["file"].(string), "/") {
		t.Fatalf("events = %v", evs)
	}
}

func TestBackupList(t *testing.T) {
	t.Parallel()
	e := newSvcEnv(t)
	b := newBackups(e, snap{DB: e.db}, "20261205T120000Z")
	if _, err := b.Create(t.Context(), "u-root", BackupKindDB); err != nil {
		t.Fatal(err)
	}
	dir := e.db.BackupDir()
	for _, name := range []string{
		"pre-migrate-v0010-to-v0011-20261101T000000Z.db",
		"lumarack-20261205T120000Z-v0011.db.tmp", "notes.txt", "lumarack-2026-v1.db",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "lumarack-20261204T000000Z-v0011.db"), 0o700); err != nil {
		t.Fatal(err)
	}
	got, err := b.List(t.Context(), "u-root")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != e.manualName(t) || got[0].Reason != BackupReasonManual ||
		got[1].Reason != BackupReasonPreMigration || got[1].Kind != BackupKindDB || got[1].Size != 1 ||
		!got[1].Created.Equal(time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("list = %+v", got)
	}
}
