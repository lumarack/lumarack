package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	ie "github.com/lumarack/lumarack/internal/core/importexport"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

const (
	cliUnsealPass = "unseal-passphrase-0123" // #nosec G101 -- test passphrase
	cliExportPass = "export-passphrase-4567"
)

// encryptedData makes a data directory with a vault that has a passphrase
// slot and a key slot, and one secret. It returns the key file's path.
func encryptedData(t *testing.T) (dir, keyFile, secretID string, db *store.DB) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "data")
	db, _ = openData(t, dir)
	key := vault.NewKey()
	k, err := vault.ParseKey(key)
	if err != nil {
		t.Fatal(err)
	}
	v := vault.New(db.DB)
	if err := v.Initialize(t.Context(), vault.InitOptions{Passphrase: []byte(cliUnsealPass), Key: k}); err != nil {
		t.Fatal(err)
	}
	if secretID, err = v.PutSecret(t.Context(), []byte("TOPSECRET-cli-backup")); err != nil {
		t.Fatal(err)
	}
	v.Seal()
	keyFile = filepath.Join(t.TempDir(), "vault.key")
	if err := os.WriteFile(keyFile, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, keyFile, secretID, db
}

// openLRBK checks that path opens with the export passphrase and that the
// secret decrypts with the DEK inside.
func openLRBK(t *testing.T, path, secretID string) {
	t.Helper()
	f, err := os.Open(path) // #nosec G304 -- the backup this test wrote
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	rb, err := vault.OpenBackup(t.Context(), f, []byte(cliExportPass))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rb.Close() }()
	restored := filepath.Join(t.TempDir(), "r.db")
	out, err := os.OpenFile(restored, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- test temp file
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, rb); err != nil {
		t.Fatal(err)
	}
	_ = out.Close()
	rdb, err := store.Open(t.Context(), restored)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rdb.Close() }()
	rv, err := rb.Vault(rdb.DB)
	if err != nil {
		t.Fatal(err)
	}
	defer rv.Seal()
	if got, err := rv.GetSecret(t.Context(), secretID); err != nil || string(got) != "TOPSECRET-cli-backup" {
		t.Fatalf("secret = %q, %v", got, err)
	}
}

// TestAdminEncryptedBackup: with the unseal passphrase or the key file,
// the CLI writes a .lrbk that opens with the export passphrase alone; an
// existing --out is refused; every outcome is audited without a
// passphrase (T6.1d2; G2, T7).
func TestAdminEncryptedBackup(t *testing.T) {
	t.Parallel()
	dir, keyFile, secretID, db := encryptedData(t)
	tty := func(secrets ...string) *fakeConsole { return &fakeConsole{tty: true, secrets: secrets} }

	code, stdout, stderr := runAdmin(t, tty(cliExportPass, cliExportPass, cliUnsealPass), "backup", "--encrypted", "--data-dir", dir)
	prefix := "Encrypted backup written: " + filepath.Join(dir, store.BackupDirName, "lumarack-")
	if code != exitOK || !strings.HasPrefix(stdout, prefix) || !strings.Contains(stdout, ".lrbk\n") {
		t.Fatalf("passphrase: %d %q %q", code, stdout, stderr)
	}
	path := strings.TrimPrefix(strings.SplitN(stdout, "\n", 2)[0], "Encrypted backup written: ")
	openLRBK(t, path, secretID)

	out := filepath.Join(t.TempDir(), "copy.lrbk")
	if code, stdout, stderr := runAdmin(t, tty(cliExportPass, cliExportPass), "backup", "--encrypted", "--key-file", keyFile,
		"--data-dir", dir, "--out", out); code != exitOK {
		t.Fatalf("key file: %d %q %q", code, stdout, stderr)
	}
	openLRBK(t, out, secretID)
	if code, _, stderr := runAdmin(t, tty(cliExportPass, cliExportPass), "backup", "--encrypted", "--key-file", keyFile,
		"--data-dir", dir, "--out", out); code != exitFailed || !strings.Contains(stderr, "already exists") {
		t.Fatalf("existing --out: %d %q", code, stderr)
	}

	events := auditEvents(t, db, ie.ActionBackupCreate)
	if len(events) != 3 {
		t.Fatalf("events = %v", events)
	}
	for i, ev := range events[:2] {
		if !strings.HasPrefix(ev, "success backup:") || !strings.Contains(ev, `"kind":"encrypted"`) ||
			!strings.Contains(ev, `"actor":"cli"`) || !strings.Contains(ev, `"backup_id":"`) {
			t.Errorf("event %d = %s", i, ev)
		}
	}
	if !strings.Contains(events[1], `"location":"custom"`) || !strings.Contains(events[2], `"error":"exists"`) {
		t.Errorf("events = %v", events)
	}
	for _, ev := range events {
		if strings.Contains(ev, "passphrase-") {
			t.Errorf("event holds a passphrase: %s", ev)
		}
	}
}

// TestAdminEncryptedBackupRefusals: no terminal, mismatched or short
// export passphrases, a wrong unseal passphrase or key file, and the
// unseal passphrase reused as export passphrase each write nothing.
func TestAdminEncryptedBackupRefusals(t *testing.T) {
	t.Parallel()
	dir, _, _, db := encryptedData(t)
	badKey := filepath.Join(t.TempDir(), "bad.key")
	if err := os.WriteFile(badKey, []byte(vault.NewKey()), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		console *fakeConsole
		args    []string
		want    string
		event   string
	}{
		{"no terminal", &fakeConsole{}, nil, "terminal only", ""},
		{"mismatch", &fakeConsole{tty: true, secrets: []string{cliExportPass, cliExportPass + "x"}}, nil, "do not match", ""},
		{"short", &fakeConsole{tty: true, secrets: []string{"short-pass", "short-pass"}}, nil, "16 to 1024", "weak_passphrase"},
		{"wrong unseal", &fakeConsole{tty: true, secrets: []string{cliExportPass, cliExportPass, "wrong-unseal-passphrase"}},
			nil, "unseal passphrase is wrong", "unseal_failed"},
		{"wrong key", &fakeConsole{tty: true, secrets: []string{cliExportPass, cliExportPass}},
			[]string{"--key-file", badKey}, "does not unseal", "unseal_failed"},
		{"reused", &fakeConsole{tty: true, secrets: []string{cliUnsealPass, cliUnsealPass, cliUnsealPass}},
			nil, "must differ", "passphrase_reused"},
	} {
		args := append([]string{"backup", "--encrypted", "--data-dir", dir}, tc.args...)
		code, stdout, stderr := runAdmin(t, tc.console, args...)
		if code != exitFailed || stdout != "" || !strings.Contains(stderr, tc.want) {
			t.Errorf("%s: %d %q %q", tc.name, code, stdout, stderr)
		}
		events := auditEvents(t, db, ie.ActionBackupCreate)
		if tc.event != "" && (len(events) == 0 || !strings.Contains(events[len(events)-1], `"error":"`+tc.event+`"`)) {
			t.Errorf("%s: events = %v", tc.name, events)
		}
	}
	if code, _, _ := runAdmin(t, &fakeConsole{}, "backup", "--key-file", "x", "--data-dir", dir); code != exitUsage {
		t.Errorf("--key-file without --encrypted: %d", code)
	}
	if entries, _ := os.ReadDir(filepath.Join(dir, store.BackupDirName)); len(entries) != 0 {
		t.Errorf("files left: %v", entries)
	}
	var out bytes.Buffer
	for _, ev := range auditEvents(t, db, ie.ActionBackupCreate) {
		out.WriteString(ev)
	}
	if strings.Contains(out.String(), "passphrase-") {
		t.Error("an event holds a passphrase")
	}
}
