package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	ie "github.com/lumarack/lumarack/internal/core/importexport"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

const (
	restoreNewPass = "new-unseal-passphrase-89" // #nosec G101 -- test passphrase
	profileSecret  = "TOPSECRET-profile-77"
)

type allowAllAuthz struct{}

func (allowAllAuthz) Authorize(context.Context, string, rbac.Permission, string) error { return nil }

// restoreFixture is a live data directory with a passphrase and a key
// slot, an unbound secret, a credential profile with a bound secret, a
// session, and 2.5 MiB of padding so the backup has three chunks; and an
// encrypted backup of it made by the CLI.
type restoreFixture struct {
	live, keyFile, backup string
	secretID, ws, profile string
}

func newRestoreFixture(t *testing.T) restoreFixture {
	t.Helper()
	dir, keyFile, secretID, db := encryptedData(t)
	ctx := t.Context()
	v := vault.New(db.DB)
	if err := v.UnsealWithPassphrase(ctx, []byte(cliUnsealPass)); err != nil {
		t.Fatal(err)
	}
	log := audit.New(db.DB)
	w, err := org.New(db.DB, log, allowAllAuthz{}).CreateWorkspace(ctx, "actor", "DC1", "")
	if err != nil {
		t.Fatal(err)
	}
	p, err := credential.New(db.DB, log, v, allowAllAuthz{}).CreateProfile(ctx, "actor", w.ID, credential.NewProfile{
		Name: "iDRAC root", Kind: credential.KindBMC, SecretType: credential.SecretPassword, Username: "root",
		Secret: []byte(profileSecret)})
	if err != nil {
		t.Fatal(err)
	}
	v.Seal()
	for _, q := range []string{
		`INSERT INTO users (id, username) VALUES ('u1', 'alice')`,
		`INSERT INTO sessions (id, user_id, created_at, last_seen, expires_at) VALUES (printf('%064d', 1), 'u1', '', '', '')`,
		`CREATE TABLE pad (b BLOB)`,
		`INSERT INTO pad VALUES (randomblob(2621440))`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	backup := filepath.Join(t.TempDir(), "b.lrbk")
	if code, stdout, stderr := runAdmin(t, &fakeConsole{tty: true, secrets: []string{cliExportPass, cliExportPass}},
		"backup", "--encrypted", "--key-file", keyFile, "--data-dir", dir, "--out", backup); code != exitOK {
		t.Fatalf("backup: %d %q %q", code, stdout, stderr)
	}
	return restoreFixture{live: dir, keyFile: keyFile, backup: backup, secretID: secretID, ws: w.ID, profile: p.ID}
}

// sealedAs is a genuine backup of the live database whose header claims
// schema version v, after stmts ran on the snapshot.
func (f restoreFixture) sealedAs(t *testing.T, v int, stmts ...string) []byte {
	t.Helper()
	db, err := store.Open(t.Context(), filepath.Join(f.live, dbFileName))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	snap := filepath.Join(t.TempDir(), "snap.db")
	if _, err := db.Backup(t.Context(), snap); err != nil {
		t.Fatal(err)
	}
	if len(stmts) > 0 {
		sdb, err := store.Open(t.Context(), snap)
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range stmts {
			if _, err := sdb.ExecContext(t.Context(), q); err != nil {
				t.Fatal(err)
			}
		}
		_ = sdb.Close()
	}
	in, err := os.Open(snap) // #nosec G304 -- test file
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	vlt := vault.New(db.DB)
	if err := vlt.UnsealWithPassphrase(t.Context(), []byte(cliUnsealPass)); err != nil {
		t.Fatal(err)
	}
	defer vlt.Seal()
	var out bytes.Buffer
	if _, err := vlt.WriteBackup(t.Context(), &out, in, vault.BackupMeta{AppVersion: "test", SchemaVersion: v},
		[]byte(cliExportPass)); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// treeHashes maps every file under dir to its SHA-256.
func treeHashes(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(path) // #nosec G304 G122 -- test files under a temp directory
		if err != nil {
			return err
		}
		s := sha256.Sum256(b)
		out[path] = hex.EncodeToString(s[:])
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// restoredVault opens the restored directory as the server does and
// unseals it with unseal.
func restoredVault(t *testing.T, dir string, unseal func(*vault.Service) error) (*store.DB, *vault.Service) {
	t.Helper()
	db, err := openStore(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	v := vault.New(db.DB)
	if err := unseal(v); err != nil {
		t.Fatalf("unseal: %v", err)
	}
	t.Cleanup(v.Seal)
	return db, v
}

func withPass(p string) func(*vault.Service) error {
	return func(v *vault.Service) error { return v.UnsealWithPassphrase(context.Background(), []byte(p)) }
}

func withKeyFile(t *testing.T, path string) func(*vault.Service) error {
	return func(v *vault.Service) error {
		data, err := os.ReadFile(path) // #nosec G304 -- test key file
		if err != nil {
			t.Fatal(err)
		}
		k, err := vault.ParseKeyBytes(data)
		if err != nil {
			t.Fatal(err)
		}
		return v.UnsealWithKey(context.Background(), k)
	}
}

// checkSecrets: both secrets decrypt, the bound one through the
// credential service.
func (f restoreFixture) checkSecrets(t *testing.T, db *store.DB, v *vault.Service) {
	t.Helper()
	if got, err := v.GetSecret(t.Context(), f.secretID); err != nil || string(got) != "TOPSECRET-cli-backup" {
		t.Fatalf("secret = %q, %v", got, err)
	}
	got, err := credential.New(db.DB, audit.New(db.DB), v, allowAllAuthz{}).Reveal(t.Context(), "actor", f.ws, f.profile, credential.ConfirmedPassword)
	if err != nil || string(got) != profileSecret {
		t.Fatalf("profile secret = %q, %v", got, err)
	}
}

func modes(t *testing.T, v *vault.Service) string {
	t.Helper()
	st, err := v.Status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var s []string
	for _, m := range st.Modes {
		s = append(s, string(m))
	}
	return strings.Join(s, ",")
}

func noSecretsIn(t *testing.T, texts ...string) {
	t.Helper()
	for _, s := range texts {
		for _, secret := range []string{cliExportPass, cliUnsealPass, restoreNewPass, "TOPSECRET"} {
			if strings.Contains(s, secret) {
				t.Errorf("output holds a secret: %q", s)
			}
		}
	}
}

// TestAdminRestore: a backup restores into a new directory with a new
// passphrase, into an empty one with a key file only, and with
// --keep-unseal; every secret decrypts, sessions are empty, the chain
// verifies with backup.restore at its end, and the live directory is
// untouched (T6.1d2b; G2, T7, T52).
func TestAdminRestore(t *testing.T) {
	t.Parallel()
	f := newRestoreFixture(t)
	before := treeHashes(t, f.live)
	raw, err := os.ReadFile(f.backup)
	if err != nil {
		t.Fatal(err)
	}
	fileSum := sha256.Sum256(raw)

	// A new directory, a new passphrase.
	target := filepath.Join(t.TempDir(), "data")
	code, stdout, stderr := runAdmin(t, &fakeConsole{tty: true, secrets: []string{cliExportPass, restoreNewPass, restoreNewPass}},
		"restore", "--data-dir", target, f.backup)
	if code != exitOK || !strings.Contains(stdout, "restored into "+dbPath(target)) ||
		!strings.Contains(stdout, hex.EncodeToString(fileSum[:])) {
		t.Fatalf("restore: %d %q %q", code, stdout, stderr)
	}
	noSecretsIn(t, stdout, stderr)
	if entries, _ := os.ReadDir(target); len(entries) != 1 || entries[0].Name() != dbFileName {
		t.Fatalf("restored directory holds %v", entries)
	}
	if runtime.GOOS != "windows" {
		for path, want := range map[string]os.FileMode{target: 0o700, filepath.Join(target, dbFileName): 0o600} {
			if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != want {
				t.Errorf("%s mode %v, want %04o", path, fi.Mode().Perm(), want)
			}
		}
	}
	db, v := restoredVault(t, target, withPass(restoreNewPass))
	f.checkSecrets(t, db, v)
	if m := modes(t, v); m != "passphrase" {
		t.Errorf("modes = %s", m)
	}
	if err := vault.New(db.DB).UnsealWithPassphrase(t.Context(), []byte(cliUnsealPass)); !errors.Is(err, vault.ErrUnsealFailed) {
		t.Errorf("old passphrase: %v", err)
	}
	var sessions int
	if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM sessions`).Scan(&sessions); err != nil || sessions != 0 {
		t.Errorf("sessions = %d, %v", sessions, err)
	}
	rep, err := audit.New(db.DB).Verify(t.Context())
	if err != nil || !rep.OK() {
		t.Fatalf("verify: %+v %v", rep, err)
	}
	events := auditEvents(t, db, ie.ActionBackupRestore)
	if len(events) != 1 || !strings.Contains(events[0], `"sha256":"`+hex.EncodeToString(fileSum[:])+`"`) ||
		!strings.Contains(events[0], `"backup_chain":"ok"`) || !strings.Contains(events[0], `"unseal":"replaced"`) ||
		!strings.Contains(events[0], `"backup_head":"`) || !strings.HasPrefix(events[0], "success backup:") {
		t.Fatalf("events = %v", events)
	}
	noSecretsIn(t, events...)

	// An empty existing directory, a new key file only.
	keyOnly := privateDir(t)
	newKey := filepath.Join(t.TempDir(), "new.key")
	if err := os.WriteFile(newKey, []byte(vault.NewKey()), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := runAdmin(t, &fakeConsole{tty: true, secrets: []string{cliExportPass, "", ""}},
		"restore", "--data-dir", keyOnly, "--key-file", newKey, f.backup); code != exitOK {
		t.Fatalf("key only: %d %q %q", code, stdout, stderr)
	}
	db, v = restoredVault(t, keyOnly, withKeyFile(t, newKey))
	f.checkSecrets(t, db, v)
	if m := modes(t, v); m != "key" {
		t.Errorf("key only: modes = %s", m)
	}

	// The backup's own slots.
	kept := filepath.Join(t.TempDir(), "kept")
	if code, stdout, stderr := runAdmin(t, &fakeConsole{tty: true, secrets: []string{cliExportPass}},
		"restore", "--keep-unseal", "--data-dir", kept, f.backup); code != exitOK {
		t.Fatalf("keep: %d %q %q", code, stdout, stderr)
	}
	db, v = restoredVault(t, kept, withPass(cliUnsealPass))
	f.checkSecrets(t, db, v)
	if ev := auditEvents(t, db, ie.ActionBackupRestore); len(ev) != 1 || !strings.Contains(ev[0], `"unseal":"kept"`) {
		t.Errorf("keep: events = %v", ev)
	}

	after := treeHashes(t, f.live)
	if len(after) != len(before) {
		t.Fatalf("live directory files changed: %v -> %v", before, after)
	}
	for path, sum := range before {
		if after[path] != sum {
			t.Errorf("live file %s changed", path)
		}
	}
}

// hookConsole is a fakeConsole that runs last after its final secret.
type hookConsole struct {
	fakeConsole
	last func()
}

func (c *hookConsole) ReadSecret(p string) ([]byte, error) {
	b, err := c.fakeConsole.ReadSecret(p)
	if len(c.secrets) == 0 && c.last != nil {
		c.last()
		c.last = nil
	}
	return b, err
}

// TestAdminRestoreRefusals: a wrong passphrase, every kind of damage, a
// newer schema, a non-empty or wrong target, bad new passphrases, an
// interruption and a database appearing meanwhile each fail with a
// constant message, restore nothing and leave the target as it was: a
// directory restore created is removed, an existing one stays empty
// (T52).
func TestAdminRestoreRefusals(t *testing.T) {
	t.Parallel()
	f := newRestoreFixture(t)
	raw, err := os.ReadFile(f.backup)
	if err != nil {
		t.Fatal(err)
	}
	hlen := int(binary.BigEndian.Uint32(raw[16:20]))
	keysAt := 20 + hlen
	chunksAt := keysAt + 92
	chunk := 1<<20 + 16
	if len(raw) < chunksAt+2*chunk+1 {
		t.Fatalf("backup has fewer than three chunks: %d bytes", len(raw))
	}
	flip := func(at int) []byte { b := bytes.Clone(raw); b[at] ^= 1; return b }
	header := func(old, repl string) []byte {
		if len(old) != len(repl) || !bytes.Contains(raw[:keysAt], []byte(old)) {
			t.Fatalf("header has no %s", old)
		}
		return bytes.Replace(bytes.Clone(raw), []byte(old), []byte(repl), 1)
	}
	bigHeader := bytes.Clone(raw)
	binary.BigEndian.PutUint32(bigHeader[16:20], 4097)
	version := `"schema_version":` + func() string { s, _ := json2(raw[20:keysAt], "schema_version"); return s }()

	const unreadable = "wrong passphrase or damaged file; nothing was restored"
	const format = "not a Lumarack backup"
	pass := []string{cliExportPass, restoreNewPass, restoreNewPass}
	for _, tc := range []struct {
		name    string
		file    []byte // nil: the intact backup
		secrets []string
		want    string
	}{
		{name: "wrong passphrase", secrets: []string{"wrong-export-passphrase", restoreNewPass, restoreNewPass}, want: unreadable},
		{name: "header bit", file: flip(25)}, // a format or an authentication error, both constant
		{name: "keys bit", file: flip(keysAt + 40), want: unreadable},
		{name: "first chunk bit", file: flip(chunksAt + 10), want: unreadable},
		{name: "middle chunk bit", file: flip(chunksAt + chunk + 10), want: unreadable},
		{name: "last chunk bit", file: flip(len(raw) - 1), want: unreadable},
		{name: "truncated at chunk", file: raw[:chunksAt+chunk], want: unreadable},
		{name: "truncated in chunk", file: raw[:chunksAt+chunk+100], want: unreadable},
		{name: "truncated in keys", file: raw[:keysAt+10], want: unreadable},
		{name: "appended", file: append(bytes.Clone(raw), 0), want: unreadable},
		{name: "chunks swapped", file: swapChunks(raw, chunksAt, chunk), want: unreadable},
		{name: "wrong magic", file: append([]byte("LUMARACK-BACKUP\r"), raw[16:]...), want: format},
		{name: "version 2", file: header(`"v":1`, `"v":2`), want: format},
		{name: "header too large", file: bigHeader, want: format},
		{name: "empty file", file: []byte{}, want: format},
		{name: "schema edited", file: header(version, `"schema_version":9999`[:len(version)]), want: unreadable},
		{name: "newer schema", file: f.sealedAs(t, store.LatestVersion()+1), want: "newer Lumarack"},
		{name: "schema mismatch", file: f.sealedAs(t, store.LatestVersion()-1), want: "does not match its header"},
		{name: "secret damaged", file: f.sealedAs(t, store.LatestVersion(),
			`UPDATE secrets SET ciphertext = randomblob(length(ciphertext))`), want: "does not decrypt"},
		{name: "unseal mismatch", secrets: []string{cliExportPass, restoreNewPass, restoreNewPass + "x"}, want: "do not match"},
		{name: "unseal short", secrets: []string{cliExportPass, "short", "short"}, want: "12 to 1024"},
		{name: "unseal empty without key", secrets: []string{cliExportPass, "", ""}, want: "12 to 1024"},
		{name: "unseal equals export", secrets: []string{cliExportPass, cliExportPass, cliExportPass}, want: "differ from the export"},
	} {
		path := f.backup
		if tc.file != nil {
			path = filepath.Join(t.TempDir(), "x.lrbk")
			if err := os.WriteFile(path, tc.file, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		secrets := tc.secrets
		if secrets == nil {
			secrets = pass
		}
		target := filepath.Join(t.TempDir(), "new")
		code, stdout, stderr := runAdmin(t, &fakeConsole{tty: true, secrets: secrets}, "restore", "--data-dir", target, path)
		if code != exitFailed || stdout != "" || !strings.Contains(stderr, tc.want) {
			t.Errorf("%s: %d %q %q", tc.name, code, stdout, stderr)
		}
		if tc.want == "" && !strings.Contains(stderr, unreadable) && !strings.Contains(stderr, format) {
			t.Errorf("%s: %q", tc.name, stderr)
		}
		noSecretsIn(t, stderr)
		if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: target left behind", tc.name)
		}
	}

	// An existing empty directory stays, empty; a cancelled restore
	// deletes its plaintext.
	empty := privateDir(t)
	ctx, cancel := context.WithCancel(t.Context())
	c := &hookConsole{fakeConsole: fakeConsole{tty: true, secrets: pass}, last: cancel}
	var out, errOut bytes.Buffer
	if code := adminCommand(ctx, []string{"restore", "--data-dir", empty, f.backup},
		adminIO{console: c, stdout: &out, stderr: &errOut}); code != exitFailed || !strings.Contains(errOut.String(), "interrupted") {
		t.Errorf("cancelled: %d %q", code, errOut.String())
	}
	assertEmpty(t, empty)
	if code, _, stderr := runAdmin(t, &fakeConsole{tty: true, secrets: []string{"wrong-export-passphrase"}},
		"restore", "--data-dir", empty, f.backup); code != exitFailed || !strings.Contains(stderr, unreadable) {
		t.Errorf("wrong passphrase into empty: %d %q", code, stderr)
	}
	assertEmpty(t, empty)

	// A database that appears while restoring (a server started there) is
	// never replaced.
	racing := privateDir(t)
	appeared := filepath.Join(racing, dbFileName)
	c = &hookConsole{fakeConsole: fakeConsole{tty: true, secrets: pass}, last: func() {
		if err := os.WriteFile(appeared, []byte("server"), 0o600); err != nil {
			t.Error(err)
		}
	}}
	// It is caught by the check after the prompts, or else by the link.
	if code, _, stderr := runAdmin(t, c, "restore", "--data-dir", racing, f.backup); code != exitFailed ||
		(!strings.Contains(stderr, "is not empty") && !strings.Contains(stderr, "a database appeared")) {
		t.Errorf("race: %d %q", code, stderr)
	}
	if b, err := os.ReadFile(appeared); err != nil || string(b) != "server" { // #nosec G304 -- test file
		t.Errorf("the other database was changed: %q %v", b, err)
	}
	if entries, _ := os.ReadDir(racing); len(entries) != 1 {
		t.Errorf("race: files left %v", entries)
	}

	// --keep-unseal needs slots in the backup.
	noSlots := filepath.Join(t.TempDir(), "x.lrbk")
	if err := os.WriteFile(noSlots, f.sealedAs(t, store.LatestVersion(), `DELETE FROM vault_keys`), 0o600); err != nil {
		t.Fatal(err)
	}
	keepTarget := filepath.Join(t.TempDir(), "kept")
	if code, _, stderr := runAdmin(t, &fakeConsole{tty: true, secrets: []string{cliExportPass}},
		"restore", "--keep-unseal", "--data-dir", keepTarget, noSlots); code != exitFailed || !strings.Contains(stderr, "no unseal slot") {
		t.Errorf("keep without slots: %d %q", code, stderr)
	}
	if _, err := os.Lstat(keepTarget); !errors.Is(err, fs.ErrNotExist) {
		t.Error("keep without slots: target left behind")
	}

	// A link in place of the directory, made before or while restoring.
	linkTarget := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(privateDir(t), linkTarget); err == nil {
		if code, _, stderr := runAdmin(t, &fakeConsole{tty: true, secrets: pass},
			"restore", "--data-dir", linkTarget, f.backup); code != exitFailed || !strings.Contains(stderr, "is a link") {
			t.Errorf("link: %d %q", code, stderr)
		}
		late := filepath.Join(t.TempDir(), "late")
		other := privateDir(t)
		c := &hookConsole{fakeConsole: fakeConsole{tty: true, secrets: pass}, last: func() {
			if err := os.Symlink(other, late); err != nil {
				t.Error(err)
			}
		}}
		if code, _, stderr := runAdmin(t, c, "restore", "--data-dir", late, f.backup); code != exitFailed ||
			!strings.Contains(stderr, "is a link") {
			t.Errorf("late link: %d %q", code, stderr)
		}
		assertEmpty(t, other)
	} else {
		t.Logf("no symlinks here: %v", err)
	}

	// A leftover temporary file is named.
	leftover := privateDir(t)
	if err := os.WriteFile(filepath.Join(leftover, ".restore-1.partial"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	// The target and the arguments.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	full := privateDir(t)
	if err := os.WriteFile(filepath.Join(full, "keep.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		console *fakeConsole
		args    []string
		want    string
		code    int
	}{
		{"not empty", &fakeConsole{tty: true, secrets: pass}, []string{"--data-dir", full, f.backup}, "is not empty", exitFailed},
		{"live directory", &fakeConsole{tty: true, secrets: pass}, []string{"--data-dir", f.live, f.backup}, "is not empty", exitFailed},
		{"a file", &fakeConsole{tty: true, secrets: pass}, []string{"--data-dir", file, f.backup}, "not a directory", exitFailed},
		{"no terminal", &fakeConsole{}, []string{"--data-dir", full, f.backup}, "terminal only", exitFailed},
		{"bad key file", &fakeConsole{tty: true}, []string{"--data-dir", full, "--key-file", file, f.backup}, "key file", exitFailed},
		{"missing backup", &fakeConsole{tty: true, secrets: pass}, []string{"--data-dir", filepath.Join(t.TempDir(), "n"), file + "x"},
			"opening", exitFailed},
		{"leftover", &fakeConsole{tty: true, secrets: pass}, []string{"--data-dir", leftover, f.backup}, "interrupted restore", exitFailed},
		{"unsafe name", &fakeConsole{tty: true, secrets: pass}, []string{"--data-dir", filepath.Join(t.TempDir(), "a%b"), f.backup},
			"must not contain", exitFailed},
		{"no parent", &fakeConsole{tty: true, secrets: pass}, []string{"--data-dir", filepath.Join(t.TempDir(), "a", "b"), f.backup},
			"parent directory must exist", exitFailed},
		{"no data dir", &fakeConsole{tty: true, secrets: pass}, []string{f.backup}, "usage", exitUsage},
		{"no file", &fakeConsole{tty: true}, []string{"--data-dir", full}, "usage", exitUsage},
		{"keep and key", &fakeConsole{tty: true}, []string{"--keep-unseal", "--key-file", f.keyFile, f.backup}, "usage", exitUsage},
	} {
		code, stdout, stderr := runAdmin(t, tc.console, append([]string{"restore"}, tc.args...)...)
		if code != tc.code || stdout != "" || !strings.Contains(stderr, tc.want) {
			t.Errorf("%s: %d %q %q", tc.name, code, stdout, stderr)
		}
	}
	if entries, _ := os.ReadDir(full); len(entries) != 1 {
		t.Errorf("non-empty target changed: %v", entries)
	}
}

func assertEmpty(t *testing.T, dir string) {
	t.Helper()
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("%s holds %v (%v)", dir, entries, err)
	}
}

// swapChunks swaps the first two chunks.
func swapChunks(raw []byte, at, size int) []byte {
	b := bytes.Clone(raw)
	copy(b[at:at+size], raw[at+size:at+2*size])
	copy(b[at+size:at+2*size], raw[at:at+size])
	return b
}

// json2 returns the raw text of a top-level number field in header JSON.
func json2(header []byte, field string) (string, bool) {
	key := `"` + field + `":`
	i := bytes.Index(header, []byte(key))
	if i < 0 {
		return "", false
	}
	j := i + len(key)
	k := j
	for k < len(header) && header[k] >= '0' && header[k] <= '9' {
		k++
	}
	return string(header[j:k]), true
}

// TestRestoreSameTemp: a temporary file replaced after it was written is
// refused before it is opened or named.
func TestRestoreSameTemp(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	f, err := os.CreateTemp(dir, restoreTempPattern)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := f.Stat()
	r := &restore{dir: dir, tmp: f.Name(), tmpInfo: info, tmpFile: f} // held open, as restore does
	defer r.closeTemp()
	if err := r.sameTemp(); err != nil {
		t.Fatalf("same file: %v", err)
	}
	if err := os.Remove(f.Name()); err != nil {
		t.Skipf("an open file cannot be deleted here: %v", err) // Windows without FILE_SHARE_DELETE
	}
	if err := os.WriteFile(f.Name(), []byte("attacker"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.sameTemp(); err == nil {
		t.Error("replaced file accepted")
	}
}
