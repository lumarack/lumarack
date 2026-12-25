package credential

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/id"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

type env struct {
	s     *Service
	org   *org.Service
	rbac  *rbac.Service
	vault *vault.Service
	db    *store.DB
}

func newEnv(t *testing.T) env {
	t.Helper()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	v := vault.New(db.DB)
	if err := v.Initialize(t.Context(), vault.InitOptions{Key: bytes.Repeat([]byte{7}, 32)}); err != nil {
		t.Fatalf("vault: %v", err)
	}
	log := audit.New(db.DB)
	authz := rbac.New(db.DB, log)
	return env{s: NewForTests(db.DB, log, v, authz), org: org.New(db.DB, log, allowAll{}), rbac: authz, vault: v, db: db}
}

func ptr[T any](v T) *T { return &v }

// allowAll lets every user assign profiles in org; these tests cover the
// credential service, and org tests cover assignment (T45).
type allowAll struct{}

func (allowAll) Authorize(context.Context, string, rbac.Permission, string) error { return nil }

func (e env) workspace(t *testing.T, name string) string {
	t.Helper()
	w, err := e.org.CreateWorkspace(t.Context(), "actor", name, "")
	if err != nil {
		t.Fatal(err)
	}
	return w.ID
}

func (e env) exec(t *testing.T, query string, args ...any) {
	t.Helper()
	if _, err := e.db.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func (e env) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var n int
	if err := e.db.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

type event struct {
	action, result string
	details        map[string]any
	raw            string
}

func (e env) lastEvent(t *testing.T) event {
	t.Helper()
	var ev event
	if err := e.db.QueryRowContext(t.Context(), `SELECT action, result, details FROM audit_events
		ORDER BY seq DESC LIMIT 1`).Scan(&ev.action, &ev.result, &ev.raw); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(ev.raw), &ev.details); err != nil {
		t.Fatal(err)
	}
	return ev
}

func (e env) wantEvent(t *testing.T, action, result string) event {
	t.Helper()
	ev := e.lastEvent(t)
	if ev.action != action || ev.result != result {
		t.Fatalf("event %s/%s %s, want %s/%s", ev.action, ev.result, ev.raw, action, result)
	}
	return ev
}

// allSecrets lists every secret a test submitted, so that a test can check
// none reached an event, an error or a profile row.
type secrets struct {
	mu   sync.Mutex
	list [][]byte
}

func (s *secrets) add(b []byte) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.list = append(s.list, bytes.Clone(b))
	return b
}

func (s *secrets) assertAbsent(t *testing.T, where string, text []byte) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sec := range s.list {
		if len(sec) >= 4 && bytes.Contains(text, sec) {
			t.Fatalf("%s contains a secret: %s", where, text)
		}
	}
}

// Test keys are generated once per run; RSA generation is slow.
var keys struct {
	once                                              sync.Once
	ed, edPKCS8, rsa2048, rsa1024, ecdsa, edEncrypted []byte
}

func testKeys(t *testing.T) {
	t.Helper()
	keys.once.Do(func() {
		pemOf := func(k any, passphrase string) []byte {
			var blk *pem.Block
			var err error
			if passphrase != "" {
				blk, err = ssh.MarshalPrivateKeyWithPassphrase(k, "", []byte(passphrase))
			} else {
				blk, err = ssh.MarshalPrivateKey(k, "")
			}
			if err != nil {
				panic(err)
			}
			return pem.EncodeToMemory(blk)
		}
		_, ed, _ := ed25519.GenerateKey(rand.Reader)
		keys.ed = pemOf(ed, "")
		keys.edEncrypted = pemOf(ed, "a passphrase")
		der, err := x509.MarshalPKCS8PrivateKey(ed)
		if err != nil {
			panic(err)
		}
		keys.edPKCS8 = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		r2048, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		keys.rsa2048 = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(r2048)})
		r1024, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // a weak key the service must refuse
		if err != nil {
			panic(err)
		}
		keys.rsa1024 = pemOf(r1024, "")
		ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		keys.ecdsa = pemOf(ec, "")
	})
}

func TestCreateProfileEncryptsSecret(t *testing.T) {
	t.Parallel()
	testKeys(t)
	e := newEnv(t)
	ws := e.workspace(t, "A")
	var sec secrets
	tests := []NewProfile{
		{Name: " DC1 iDRAC root ", Kind: KindBMC, SecretType: SecretPassword, Username: "root", Secret: sec.add([]byte("calvin-pässword 1"))},
		{Name: "web ssh", Kind: KindSSH, SecretType: SecretPassword, Username: "deploy", Secret: sec.add([]byte("hunter2-hunter2"))},
		{Name: "ed key", Kind: KindSSH, SecretType: SecretPrivateKey, Username: "svc.backup_01", Secret: sec.add(keys.ed)},
		{Name: "rsa key", Kind: KindSSH, SecretType: SecretPrivateKey, Username: "root", Secret: sec.add(keys.rsa2048)},
		{Name: "ed pkcs8", Kind: KindSSH, SecretType: SecretPrivateKey, Username: "root", Secret: sec.add(append([]byte("\r\n\n"), keys.edPKCS8...))},
	}
	for _, in := range tests {
		p, err := e.s.CreateProfile(t.Context(), "admin", ws, in)
		if err != nil {
			t.Fatalf("create %q: %v", in.Name, err)
		}
		if p.Name != strings.TrimSpace(in.Name) || p.Kind != in.Kind || p.SecretType != in.SecretType ||
			p.Username != in.Username || p.CreatedAt.IsZero() || p.RotatedAt != nil {
			t.Fatalf("profile %+v", p)
		}
		ev := e.wantEvent(t, ActionCreate, "success")
		if ev.details["name"] != p.Name || ev.details["kind"] != string(in.Kind) ||
			ev.details["secret_type"] != string(in.SecretType) || ev.details["username"] != in.Username {
			t.Fatalf("event %s", ev.raw)
		}
		sec.assertAbsent(t, "event", []byte(ev.raw))

		var ref string
		if err := e.db.QueryRowContext(t.Context(), `SELECT secret_ref FROM credential_profiles WHERE id = ?`, p.ID).Scan(&ref); err != nil {
			t.Fatal(err)
		}
		got, err := e.vault.BoundSecret(t.Context(), e.db, ref, binding(p.WorkspaceID, p.ID, p.Kind, p.SecretType))
		if err != nil {
			t.Fatal(err)
		}
		if in.SecretType == SecretPassword && !bytes.Equal(got, in.Secret) {
			t.Fatal("stored password differs")
		}
		if in.SecretType == SecretPrivateKey {
			// Keys are stored re-encoded in OpenSSH form: the same key.
			if !bytes.HasPrefix(got, []byte("-----BEGIN OPENSSH PRIVATE KEY-----\n")) || !samePublicKey(t, got, in.Secret) {
				t.Fatalf("stored key %q", got[:min(40, len(got))])
			}
		}
	}
	// No table holds a plaintext secret.
	for _, q := range []string{`SELECT ciphertext FROM secrets`, `SELECT name || username || kind FROM credential_profiles`} {
		rows, err := e.db.QueryContext(t.Context(), q)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var b []byte
			if err := rows.Scan(&b); err != nil {
				t.Fatal(err)
			}
			sec.assertAbsent(t, q, b)
		}
		_ = rows.Close()
	}

	list, err := e.s.Profiles(t.Context(), ws)
	if err != nil || len(list) != 5 {
		t.Fatalf("list %v, %v", list, err)
	}
	if list[0].Name != "DC1 iDRAC root" || list[4].Name != "web ssh" {
		t.Fatalf("order %+v", list)
	}
}

func TestCreateProfileRefusals(t *testing.T) {
	t.Parallel()
	testKeys(t)
	e := newEnv(t)
	ws := e.workspace(t, "A")
	if _, err := e.s.CreateProfile(t.Context(), "admin", ws, NewProfile{Name: "Taken", Kind: KindBMC,
		SecretType: SecretPassword, Username: "root", Secret: []byte("first-pass")}); err != nil {
		t.Fatal(err)
	}
	var sec secrets
	pw := func(s string) []byte { return sec.add([]byte(s)) }
	bmc := func(name, user string, secret []byte) NewProfile {
		return NewProfile{Name: name, Kind: KindBMC, SecretType: SecretPassword, Username: user, Secret: secret}
	}
	key := func(secret []byte) NewProfile {
		return NewProfile{Name: "k", Kind: KindSSH, SecretType: SecretPrivateKey, Username: "root", Secret: sec.add(secret)}
	}
	// An 8,200-bit key (T2.3a follow-up): generating one takes too long in
	// a test, so it is a fixed vector: base64 PKCS#1 DER, kept without PEM
	// armour so secret scanners do not flag a test key.
	b64, err := os.ReadFile(filepath.Join("testdata", "rsa8200.der.b64"))
	if err != nil {
		t.Fatal(err)
	}
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b64)))
	if err != nil {
		t.Fatal(err)
	}
	// It is refused for its size alone: otherwise a valid key.
	if k, err := x509.ParsePKCS1PrivateKey(der); err != nil || k.N.BitLen() != 8200 || k.Validate() != nil {
		t.Fatalf("rsa8200.der.b64: %v", err)
	}
	rsa8200 := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der})
	big := make([]byte, MaxPrivateKeyBytes+1)
	copy(big, keys.ed)
	tests := []struct {
		name string
		ws   string
		in   NewProfile
		want error
	}{
		{"empty name", ws, bmc(" ", "root", pw("pass-1234")), ErrInvalidName},
		{"control in name", ws, bmc("a\x00b", "root", pw("pass-1234")), ErrInvalidName},
		{"name taken ignoring case", ws, bmc("taken", "root", pw("pass-1234")), ErrNameTaken},
		{"unknown kind", ws, NewProfile{Name: "x", Kind: "api", SecretType: SecretPassword, Username: "root", Secret: pw("pass-1234")}, ErrInvalidKind},
		{"BMC with a key", ws, NewProfile{Name: "x", Kind: KindBMC, SecretType: SecretPrivateKey, Username: "root", Secret: sec.add(keys.ed)}, ErrInvalidKind},
		{"unknown secret type", ws, NewProfile{Name: "x", Kind: KindSSH, SecretType: "token", Username: "root", Secret: pw("pass-1234")}, ErrInvalidKind},
		{"empty username", ws, bmc("x", "", pw("pass-1234")), ErrInvalidUsername},
		{"BMC username with control", ws, bmc("x", "ro\not", pw("pass-1234")), ErrInvalidUsername},
		{"BMC username with space around", ws, bmc("x", " root", pw("pass-1234")), ErrInvalidUsername},
		{"BMC username too long", ws, bmc("x", strings.Repeat("a", 65), pw("pass-1234")), ErrInvalidUsername},
		{"SSH username as option", ws, NewProfile{Name: "x", Kind: KindSSH, SecretType: SecretPassword, Username: "-oProxyCommand", Secret: pw("pass-1234")}, ErrInvalidUsername},
		{"empty password", ws, bmc("x", "root", []byte{}), ErrInvalidPassword},
		{"nil password", ws, bmc("x", "root", nil), ErrInvalidPassword},
		{"password with control", ws, bmc("x", "root", pw("pass\x01word")), ErrInvalidPassword},
		{"password not UTF-8", ws, bmc("x", "root", pw("pass\xffword")), ErrInvalidPassword},
		{"password too long", ws, bmc("x", "root", pw(strings.Repeat("p", MaxPasswordBytes+1))), ErrInvalidPassword},
		{"key garbage", ws, key([]byte("-----BEGIN OPENSSH PRIVATE KEY-----\nnot a key\n-----END OPENSSH PRIVATE KEY-----\n")), ErrInvalidPrivateKey},
		{"key encrypted", ws, key(keys.edEncrypted), ErrInvalidPrivateKey},
		{"key ECDSA", ws, key(keys.ecdsa), ErrInvalidPrivateKey},
		{"key RSA 1024", ws, key(keys.rsa1024), ErrInvalidPrivateKey},
		{"key RSA 8200", ws, key(rsa8200), ErrInvalidPrivateKey},
		{"key too large", ws, key(big), ErrInvalidPrivateKey},
		{"text after the key", ws, key(append(bytes.Clone(keys.ed), "trailing note"...)), ErrInvalidPrivateKey},
		{"text before the key", ws, key(append([]byte("note\n"), keys.ed...)), ErrInvalidPrivateKey},
		{"second key after the key", ws, key(append(bytes.Clone(keys.ed), keys.ecdsa...)), ErrInvalidPrivateKey},
		{"password as key", ws, key([]byte("pass-1234-pass")), ErrInvalidPrivateKey},
		{"unknown workspace", id.New(), bmc("x", "root", pw("pass-1234")), ErrNotFound},
	}
	for _, tc := range tests {
		_, err := e.s.CreateProfile(t.Context(), "admin", tc.ws, tc.in)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
			continue
		}
		sec.assertAbsent(t, tc.name+" error", []byte(err.Error()))
		ev := e.wantEvent(t, ActionCreate, "failure")
		if ev.details["error"] != tc.want.Error() {
			t.Errorf("%s: event error %v", tc.name, ev.details["error"])
		}
		sec.assertAbsent(t, tc.name+" event", []byte(ev.raw))
	}
	if n := e.count(t, `SELECT count(*) FROM credential_profiles`); n != 1 {
		t.Fatalf("profiles = %d, want 1", n)
	}
	if n := e.count(t, `SELECT count(*) FROM secrets`); n != 1 {
		t.Fatalf("secrets = %d, want 1 (refused creates leave none)", n)
	}
}

func TestProfileLimit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	for i := range MaxProfiles {
		e.exec(t, `INSERT INTO credential_profiles (id, workspace_id, name, kind) VALUES (?, ?, ?, 'bmc')`,
			id.New(), ws, fmt.Sprintf("p%d", i))
	}
	_, err := e.s.CreateProfile(t.Context(), "admin", ws, NewProfile{Name: "one more", Kind: KindBMC,
		SecretType: SecretPassword, Username: "root", Secret: []byte("pass-1234")})
	if !errors.Is(err, ErrTooMany) {
		t.Fatalf("err = %v, want ErrTooMany", err)
	}
}

func TestUpdateProfile(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	var sec secrets
	p, err := e.s.CreateProfile(t.Context(), "admin", ws, NewProfile{Name: "DC1", Kind: KindBMC,
		SecretType: SecretPassword, Username: "root", Secret: sec.add([]byte("old-password"))})
	if err != nil {
		t.Fatal(err)
	}
	other, err := e.s.CreateProfile(t.Context(), "admin", ws, NewProfile{Name: "DC2", Kind: KindSSH,
		SecretType: SecretPassword, Username: "root", Secret: sec.add([]byte("other-password"))})
	if err != nil {
		t.Fatal(err)
	}

	up, err := e.s.UpdateProfile(t.Context(), "admin", ws, p.ID, ProfileUpdate{Name: ptr("DC1 iDRAC"),
		Username: ptr("admin"), Secret: sec.add([]byte("new-password"))})
	if err != nil {
		t.Fatal(err)
	}
	if up.Name != "DC1 iDRAC" || up.Username != "admin" || up.Kind != KindBMC || up.RotatedAt == nil {
		t.Fatalf("updated %+v", up)
	}
	ev := e.wantEvent(t, ActionUpdate, "success")
	if fmt.Sprint(ev.details["changed"]) != "[name username secret]" || ev.details["old_name"] != "DC1" ||
		ev.details["old_username"] != "root" || ev.details["username"] != "admin" {
		t.Fatalf("event %s", ev.raw)
	}
	sec.assertAbsent(t, "event", []byte(ev.raw))
	var ref string
	if err := e.db.QueryRowContext(t.Context(), `SELECT secret_ref FROM credential_profiles WHERE id = ?`, p.ID).Scan(&ref); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.vault.BoundSecret(t.Context(), e.db, ref, binding(p.WorkspaceID, p.ID, p.Kind, p.SecretType)); string(got) != "new-password" {
		t.Fatal("secret not replaced")
	}
	if n := e.count(t, `SELECT count(*) FROM secrets`); n != 3 {
		t.Fatalf("secrets = %d, want 3 (replaced in place, the earlier one kept)", n)
	}

	tests := []struct {
		name string
		id   string
		u    ProfileUpdate
		want error
	}{
		{"name taken", p.ID, ProfileUpdate{Name: ptr("dc2")}, ErrNameTaken},
		{"bad name", p.ID, ProfileUpdate{Name: ptr("")}, ErrInvalidName},
		{"bad username", p.ID, ProfileUpdate{Username: ptr("")}, ErrInvalidUsername},
		{"SSH username rule", other.ID, ProfileUpdate{Username: ptr("-x")}, ErrInvalidUsername},
		{"key on a password profile", p.ID, ProfileUpdate{Secret: []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbg==\n")}, ErrInvalidPassword},
		{"empty secret", p.ID, ProfileUpdate{Secret: []byte{}}, ErrInvalidPassword},
		{"unknown profile", id.New(), ProfileUpdate{Name: ptr("x")}, ErrNotFound},
	}
	for _, tc := range tests {
		if _, err := e.s.UpdateProfile(t.Context(), "admin", ws, tc.id, tc.u); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", tc.name, err, tc.want)
			continue
		}
		e.wantEvent(t, ActionUpdate, "failure")
	}

	// A rename to the same name ignoring case is the profile's own name.
	if _, err := e.s.UpdateProfile(t.Context(), "admin", ws, p.ID, ProfileUpdate{Name: ptr("dc1 idrac")}); err != nil {
		t.Fatalf("case-only rename: %v", err)
	}
}

func TestSealedVault(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	p, err := e.s.CreateProfile(t.Context(), "admin", ws, NewProfile{Name: "DC1", Kind: KindBMC,
		SecretType: SecretPassword, Username: "root", Secret: []byte("pass-1234")})
	if err != nil {
		t.Fatal(err)
	}
	e.vault.Seal()

	in := NewProfile{Name: "DC2", Kind: KindBMC, SecretType: SecretPassword, Username: "root", Secret: []byte("pass-1234")}
	if _, err := e.s.CreateProfile(t.Context(), "admin", ws, in); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("create sealed: %v", err)
	}
	if ev := e.wantEvent(t, ActionCreate, "failure"); ev.details["error"] != vault.ErrSealed.Error() {
		t.Fatalf("event %s", ev.raw)
	}
	if _, err := e.s.UpdateProfile(t.Context(), "admin", ws, p.ID, ProfileUpdate{Secret: []byte("pass-5678")}); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("replace secret sealed: %v", err)
	}
	if err := e.s.DeleteProfile(t.Context(), "admin", ws, p.ID); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("delete sealed: %v", err)
	}
	// Metadata stays readable and editable while sealed.
	if _, err := e.s.UpdateProfile(t.Context(), "admin", ws, p.ID, ProfileUpdate{Name: ptr("DC1 root")}); err != nil {
		t.Fatalf("rename sealed: %v", err)
	}
	if list, err := e.s.Profiles(t.Context(), ws); err != nil || len(list) != 1 || list[0].Name != "DC1 root" {
		t.Fatalf("list sealed: %v, %v", list, err)
	}
	if n := e.count(t, `SELECT count(*) FROM secrets`); n != 1 {
		t.Fatalf("secrets = %d, want 1", n)
	}
}

func TestDeleteProfile(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	mk := func(name string, kind Kind) Profile {
		p, err := e.s.CreateProfile(t.Context(), "admin", ws, NewProfile{Name: name, Kind: kind,
			SecretType: SecretPassword, Username: "root", Secret: []byte("pass-1234")})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	bmc, sshp := mk("bmc", KindBMC), mk("ssh", KindSSH)

	f, err := e.org.CreateFolder(t.Context(), "actor", ws, org.NewFolder{Name: "DC1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.org.SetFolderSettings(t.Context(), "actor", ws, f.ID, org.Settings{BMCCredentialProfile: &bmc.ID}); err != nil {
		t.Fatal(err)
	}
	hostID := id.New()
	e.exec(t, `INSERT INTO hosts (id, workspace_id, name, setting_overrides) VALUES (?, ?, 'h', json_object('ssh_credential_profile', ?))`,
		hostID, ws, sshp.ID)

	for _, p := range []Profile{bmc, sshp} {
		if err := e.s.DeleteProfile(t.Context(), "admin", ws, p.ID); !errors.Is(err, ErrInUse) {
			t.Fatalf("delete %s in use: %v", p.Name, err)
		}
	}
	ev := e.wantEvent(t, ActionDelete, "failure")
	if ev.details["used_by_folders"] != float64(0) || ev.details["used_by_hosts"] != float64(1) || ev.details["error"] != ErrInUse.Error() {
		t.Fatalf("event %s", ev.raw)
	}

	if err := e.org.SetFolderSettings(t.Context(), "actor", ws, f.ID, org.Settings{}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.DeleteProfile(t.Context(), "admin", ws, bmc.ID); err != nil {
		t.Fatalf("delete unused: %v", err)
	}
	if ev := e.wantEvent(t, ActionDelete, "success"); ev.details["name"] != "bmc" || ev.details["username"] != "root" ||
		ev.details["secret_type"] != "password" {
		t.Fatalf("event %s", ev.raw)
	}
	if n := e.count(t, `SELECT count(*) FROM secrets`); n != 1 {
		t.Fatalf("secrets = %d, want 1 (deleted with its profile)", n)
	}
	if err := e.s.DeleteProfile(t.Context(), "admin", ws, bmc.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete twice: %v", err)
	}
}

func TestProfilesStayInWorkspace(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, b := e.workspace(t, "A"), e.workspace(t, "B")
	p, err := e.s.CreateProfile(t.Context(), "admin", a, NewProfile{Name: "DC1", Kind: KindBMC,
		SecretType: SecretPassword, Username: "root", Secret: []byte("pass-1234")})
	if err != nil {
		t.Fatal(err)
	}
	// The same name is free in another workspace.
	if _, err := e.s.CreateProfile(t.Context(), "admin", b, NewProfile{Name: "DC1", Kind: KindBMC,
		SecretType: SecretPassword, Username: "root", Secret: []byte("pass-1234")}); err != nil {
		t.Fatalf("same name in B: %v", err)
	}
	if _, err := e.s.Profile(t.Context(), b, p.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("read through B: %v", err)
	}
	if _, err := e.s.UpdateProfile(t.Context(), "admin", b, p.ID, ProfileUpdate{Name: ptr("x")}); !errors.Is(err, ErrNotFound) {
		t.Errorf("update through B: %v", err)
	}
	if err := e.s.DeleteProfile(t.Context(), "admin", b, p.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete through B: %v", err)
	}
	if list, _ := e.s.Profiles(t.Context(), b); len(list) != 1 || list[0].ID == p.ID {
		t.Errorf("B lists %+v", list)
	}
	at := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	if err := e.s.MarkUsed(t.Context(), b, p.ID, p.Revision, at); !errors.Is(err, ErrNotFound) {
		t.Errorf("mark used through B: %v", err)
	}
	if got, _ := e.s.Profile(t.Context(), a, p.ID); got.LastUsedAt != nil {
		t.Errorf("marked used through B: %v", got.LastUsedAt)
	}
	if err := e.s.MarkUsed(t.Context(), a, p.ID, p.Revision, at); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.s.Profile(t.Context(), a, p.ID); got.LastUsedAt == nil || !got.LastUsedAt.Equal(at) {
		t.Errorf("last used %v", got.LastUsedAt)
	}
	// A folder in B cannot reference A's profile.
	f, err := e.org.CreateFolder(t.Context(), "actor", b, org.NewFolder{Name: "F"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.org.SetFolderSettings(t.Context(), "actor", b, f.ID, org.Settings{BMCCredentialProfile: &p.ID}); !errors.Is(err, org.ErrUnknownRef) {
		t.Errorf("B references A's profile: %v", err)
	}
}

func TestSecretsRedacted(t *testing.T) {
	t.Parallel()
	const secret = "s3cret-value"
	in := NewProfile{Name: "n", Kind: KindBMC, SecretType: SecretPassword, Username: "root", Secret: []byte(secret)}
	u := ProfileUpdate{Name: ptr("n"), Secret: []byte(secret)}
	for _, v := range []any{in, &in, u, &u} {
		var text, js bytes.Buffer
		slog.New(slog.NewTextHandler(&text, nil)).Info("x", "v", v)
		slog.New(slog.NewJSONHandler(&js, nil)).Info("x", "v", v)
		m, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		out := fmt.Sprintf("%v %+v %#v %s %d %x %q", v, v, v, v, v, v, v) + text.String() + js.String() + string(m)
		if strings.Contains(out, secret) || strings.Contains(out, fmt.Sprintf("%x", secret)) {
			t.Fatalf("secret in output: %s", out)
		}
		if !strings.Contains(out, "[REDACTED]") {
			t.Fatalf("no redaction marker: %s", out)
		}
	}
}

func samePublicKey(t *testing.T, a, b []byte) bool {
	t.Helper()
	ka, err := ssh.ParsePrivateKey(a)
	if err != nil {
		t.Fatalf("parse stored key: %v", err)
	}
	kb, err := ssh.ParsePrivateKey(bytes.TrimSpace(b))
	if err != nil {
		t.Fatalf("parse submitted key: %v", err)
	}
	return bytes.Equal(ka.PublicKey().Marshal(), kb.PublicKey().Marshal())
}
