package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	ie "github.com/lumarack/lumarack/internal/core/importexport"
	"github.com/lumarack/lumarack/internal/store"
)

func TestAdminBackup(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "data")
	db, _ := openData(t, dir)

	code, stdout, stderr := runAdmin(t, &fakeConsole{}, "backup", "--data-dir", dir)
	if code != exitOK || !strings.HasPrefix(stdout, "Backup written: "+filepath.Join(dir, store.BackupDirName, "lumarack-")) {
		t.Fatalf("backup: %d %q %q", code, stdout, stderr)
	}
	path := strings.TrimPrefix(strings.SplitN(stdout, "\n", 2)[0], "Backup written: ")
	b, err := store.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	var check string
	if err := b.QueryRowContext(t.Context(), `PRAGMA integrity_check`).Scan(&check); err != nil || check != "ok" {
		t.Fatalf("integrity_check = %q, %v", check, err)
	}
	_ = b.Close()
	if runtime.GOOS != "windows" {
		for p, want := range map[string]os.FileMode{filepath.Dir(path): 0o700, path: 0o600} {
			if st, err := os.Stat(p); err != nil || st.Mode().Perm() != want {
				t.Errorf("%s: %v %v, want %o", p, st.Mode(), err, want)
			}
		}
	}

	// --out to a new file works; an existing one is refused and kept.
	out := filepath.Join(t.TempDir(), "copy.db")
	if code, stdout, stderr := runAdmin(t, &fakeConsole{}, "backup", "--data-dir", dir, "--out", out); code != exitOK {
		t.Fatalf("--out: %d %q %q", code, stdout, stderr)
	}
	if err := os.WriteFile(out, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runAdmin(t, &fakeConsole{}, "backup", "--data-dir", dir, "--out", out)
	if code != exitFailed || !strings.Contains(stderr, "already exists") {
		t.Fatalf("existing --out: %d %q", code, stderr)
	}
	if got, _ := os.ReadFile(out); string(got) != "keep" { // #nosec G304 -- test temp file
		t.Fatalf("existing --out was overwritten: %q", got)
	}

	events := auditEvents(t, db, ie.ActionBackupCreate)
	if len(events) != 3 {
		t.Fatalf("events = %v", events)
	}
	if !strings.Contains(events[1], `"location":"custom"`) || strings.Contains(events[0], "location") {
		t.Errorf("--out not marked: %v", events)
	}
	if !strings.HasPrefix(events[2], "failure backup ") || !strings.Contains(events[2], `"error":"exists"`) {
		t.Errorf("refusal event %s", events[2])
	}
	for _, ev := range events[:2] {
		if !strings.HasPrefix(ev, "success backup:") || !strings.Contains(ev, `"actor":"cli"`) || !strings.Contains(ev, `"reason":"manual"`) ||
			strings.Contains(ev, filepath.ToSlash(dir)) {
			t.Errorf("event %s", ev)
		}
	}
}

func TestAdminBackupRefusals(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "none")
	if code, _, stderr := runAdmin(t, &fakeConsole{}, "backup", "--data-dir", missing); code != exitFailed ||
		!strings.Contains(stderr, "no database") {
		t.Fatalf("missing database: %d %q", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(missing, dbFileName)); err == nil {
		t.Fatal("backup created a database")
	}
	if code, _, _ := runAdmin(t, &fakeConsole{}, "backup", "--data-dir", missing, "extra"); code != exitUsage {
		t.Fatalf("extra argument: %d", code)
	}
	if runtime.GOOS == "windows" {
		return
	}
	dir := filepath.Join(t.TempDir(), "data")
	openData(t, dir)
	backups := filepath.Join(dir, store.BackupDirName)
	if err := os.Mkdir(backups, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(backups, 0o755); err != nil { // #nosec G302 -- the wide mode under test
		t.Fatal(err)
	}
	code, _, stderr := runAdmin(t, &fakeConsole{}, "backup", "--data-dir", dir)
	if code != exitFailed || !strings.Contains(stderr, backups) {
		t.Fatalf("wide backup directory: %d %q", code, stderr)
	}
}

func TestWidePermissionsCoversBackups(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("Unix file modes do not apply on Windows")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- a directory needs the x bit
		t.Fatal(err)
	}
	backups := filepath.Join(dir, store.BackupDirName)
	if err := os.Mkdir(backups, 0o700); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(backups, "lumarack-20261205T000000Z-v0011.db")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(f, 0o644); err != nil { // #nosec G302 -- the wide mode under test
		t.Fatal(err)
	}
	wide := widePermissions(dir)
	if len(wide) != 1 || wide[0].path != f {
		t.Fatalf("wide = %v, want only %s", wide, f)
	}
}

func TestRecordPreMigration(t *testing.T) {
	t.Parallel()
	db, _ := openData(t, t.TempDir())
	if err := recordPreMigration(t.Context(), db, store.PreMigration{}, "startup"); err != nil {
		t.Fatal(err)
	}
	pm := store.PreMigration{From: 10, To: 11, Backup: &store.BackupInfo{Path: "/data/backups/x.db",
		Name: "pre-migrate-v0010-to-v0011-20261205T000000Z.db", Size: 4096, SHA256: strings.Repeat("ab", 32)}}
	if err := recordPreMigration(t.Context(), db, pm, "startup"); err != nil {
		t.Fatal(err)
	}
	events := auditEvents(t, db, ie.ActionBackupCreate)
	if len(events) != 1 {
		t.Fatalf("events = %v", events)
	}
	for _, want := range []string{"success backup:pre-migrate-v0010-to-v0011-", `"reason":"pre_migration"`, `"from_version":10`,
		`"to_version":11`, `"size":4096`, `"kind":"db"`, `"actor":"startup"`} {
		if !strings.Contains(events[0], want) {
			t.Errorf("event %s lacks %s", events[0], want)
		}
	}
	if strings.Contains(events[0], "/data/backups") {
		t.Errorf("event holds the path: %s", events[0])
	}
}
