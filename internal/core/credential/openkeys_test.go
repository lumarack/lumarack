package credential

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/credential/keyfile"
	"github.com/lumarack/lumarack/internal/core/credential/keyfile/keyfiletest"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

const keyPass = "a Passphrase-77" //nolint:gosec // G101: a test value

// lockedFile is a new Ed25519 key as a locked .ppk, with its fingerprint.
func lockedFile(t *testing.T) (file []byte, fingerprint string) {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return keyfiletest.Write(k, keyfiletest.PPK{Version: 3, Comment: "ops key", Passphrase: keyPass}), ssh.FingerprintSHA256(s.PublicKey())
}

type lockedEnv struct {
	env
	ws, host, ops string
	file          []byte
	fp            string
	p             Profile
}

func newLockedEnv(t *testing.T) lockedEnv {
	t.Helper()
	e := lockedEnv{env: newEnv(t)}
	e.ws = e.workspace(t, "A")
	e.ops, e.host = e.member(t, e.ws, rbac.RoleOperator), "h1"
	e.exec(t, `INSERT INTO hosts (id, workspace_id, name) VALUES (?, ?, 'h1')`, e.host, e.ws)
	e.file, e.fp = lockedFile(t)
	var err error
	e.p, err = e.s.CreateProfile(t.Context(), "actor", e.ws, NewProfile{Name: "ops", Kind: KindSSH, SecretType: SecretPrivateKey,
		Username: "ops", Secret: bytes.Clone(e.file), Passphrase: []byte(keyPass), KeepLocked: true})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (e lockedEnv) use(ctx context.Context, user string) (string, error) {
	c, err := e.s.UseForHost(ctx, user, e.ws, e.host, e.p.ID, KindSSH, Address{})
	if err != nil {
		return "", err
	}
	defer c.Clear()
	s, err := ssh.ParsePrivateKey(c.Secret)
	if err != nil {
		return "", err
	}
	return ssh.FingerprintSHA256(s.PublicKey()), nil
}

func (e lockedEnv) wantUse(ctx context.Context, t *testing.T, user, what string, want error) {
	t.Helper()
	fp, err := e.use(ctx, user)
	if !errors.Is(err, want) || want == nil && fp != e.fp {
		t.Fatalf("%s: %q, %v, want %v", what, fp, err, want)
	}
	if open := e.s.KeyOpen(ctx, user, e.p); open != (want == nil) {
		t.Fatalf("%s: KeyOpen %v", what, open)
	}
}

func at(t *testing.T, id string, alive func(context.Context) bool) context.Context {
	t.Helper()
	return WithKeySession(t.Context(), KeySession{ID: id, Alive: alive})
}

// TestLockedKeyStored (T221): the file is stored as it is, inside the vault,
// and the passphrase nowhere. The vault's protection gives the other form.
func TestLockedKeyStored(t *testing.T) {
	t.Parallel()
	e := newLockedEnv(t)
	if !e.p.KeyLocked {
		t.Fatal("not marked as locked")
	}
	admin := e.member(t, e.ws, rbac.RoleAdmin)
	got, err := e.s.Reveal(t.Context(), admin, e.ws, e.p.ID, ConfirmedPassword)
	if err != nil || !bytes.Equal(got, e.file) {
		t.Fatalf("stored form differs: %v", err)
	}
	line, err := e.s.PublicKey(t.Context(), admin, e.ws, e.p.ID)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || ssh.FingerprintSHA256(pub) != e.fp {
		t.Fatalf("public key %q, %v", line, err)
	}

	open, err := e.s.CreateProfile(t.Context(), "actor", e.ws, NewProfile{Name: "vault", Kind: KindSSH, SecretType: SecretPrivateKey,
		Username: "ops", Secret: bytes.Clone(e.file), Passphrase: []byte(keyPass)})
	if err != nil || open.KeyLocked {
		t.Fatalf("%+v, %v", open, err)
	}
	if got, err = e.s.Reveal(t.Context(), admin, e.ws, open.ID, ConfirmedPassword); err != nil {
		t.Fatal(err)
	}
	if s, err := ssh.ParsePrivateKey(got); err != nil || ssh.FingerprintSHA256(s.PublicKey()) != e.fp {
		t.Fatalf("opened form: %v", err)
	}

	for name, in := range map[string]NewProfile{
		"wrong passphrase": {Secret: e.file, Passphrase: []byte("no"), KeepLocked: true},
		"no passphrase":    {Secret: e.file},
		"not locked":       {Secret: got, KeepLocked: true},
		"password":         {SecretType: SecretPassword, Secret: []byte("x"), KeepLocked: true},
		"generated":        {Generate: GenerateEd25519, KeepLocked: true},
	} {
		in.Name, in.Kind, in.Username = name, KindSSH, "ops"
		if in.SecretType == "" {
			in.SecretType = SecretPrivateKey
		}
		if _, err := e.s.CreateProfile(t.Context(), "actor", e.ws, in); !errors.Is(err, ErrInvalidPrivateKey) && !errors.Is(err, ErrKeyNotLocked) {
			t.Errorf("%s: %v", name, err)
		}
	}
	rows, err := e.db.QueryContext(t.Context(), `SELECT details FROM audit_events`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil || strings.Contains(d, keyPass) || strings.Contains(d, "PuTTY-User") {
			t.Fatalf("event %s, %v", d, err)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

// TestOpenKeySessions (T221): an opened key serves the session that opened it
// and what its user started without one, nobody else, until the session ends.
func TestOpenKeySessions(t *testing.T) {
	t.Parallel()
	e := newLockedEnv(t)
	colleague := e.member(t, e.ws, rbac.RoleOperator)
	var alive atomic.Bool
	alive.Store(true)
	mine := at(t, "s1", func(context.Context) bool { return alive.Load() })
	e.wantUse(mine, t, e.ops, "before", ErrKeyLocked)
	if err := e.s.OpenKey(mine, e.ops, e.ws, e.host, e.p.ID, []byte(keyPass)); err != nil {
		t.Fatal(err)
	}
	if ev := e.wantEvent(t, ActionKeyOpen, "success"); ev.details["name"] != "ops" || strings.Contains(ev.raw, keyPass) {
		t.Fatalf("event %s", ev.raw)
	}
	e.wantUse(mine, t, e.ops, "session", nil)
	e.wantUse(mine, t, e.ops, "again", nil)
	e.wantUse(WithAnyOpenKey(t.Context()), t, e.ops, "a schedule", nil)
	e.wantUse(KeepKeySession(t.Context(), mine), t, e.ops, "a run it started", nil)
	e.wantUse(KeepKeySession(t.Context(), at(t, "s2", nil)), t, e.ops, "a run of another session", ErrKeyLocked)
	e.wantUse(at(t, "s2", nil), t, e.ops, "another session of the user", ErrKeyLocked)
	e.wantUse(mine, t, colleague, "another user in that session", ErrKeyLocked)
	e.wantUse(WithAnyOpenKey(t.Context()), t, colleague, "another user", ErrKeyLocked)
	e.wantUse(t.Context(), t, e.ops, "a context that names nothing", ErrKeyLocked)

	alive.Store(false)
	e.wantUse(WithAnyOpenKey(t.Context()), t, e.ops, "work after the session ended", ErrKeyLocked)
	e.s.keys.sweep(t.Context(), time.Now())
	if n := len(e.s.keys.sessions); n != 0 {
		t.Fatalf("%d sessions after the sweep", n)
	}
}

func TestOpenKeyEnds(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(e lockedEnv) error{
		"logout": func(e lockedEnv) error { e.s.EndKeySession("s1"); return nil },
		"sealed": func(e lockedEnv) error { e.vault.OnSeal(e.s.DropOpenKeys); e.vault.Seal(); return nil },
		"new passphrase": func(e lockedEnv) error {
			_, err := e.s.UpdateProfile(context.Background(), "actor", e.ws, e.p.ID,
				ProfileUpdate{Secret: bytes.Clone(e.file), Passphrase: []byte(keyPass), KeepLocked: true})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newLockedEnv(t)
			ctx := at(t, "s1", nil)
			if err := e.s.OpenKey(ctx, e.ops, e.ws, e.host, e.p.ID, []byte(keyPass)); err != nil {
				t.Fatal(err)
			}
			held := e.s.keys.sessions["s1"].keys[e.p.ID].pem
			e.wantUse(ctx, t, e.ops, "open", nil)
			if err := end(e); err != nil {
				t.Fatal(err)
			}
			if _, err := e.use(ctx, e.ops); !errors.Is(err, ErrKeyLocked) && !errors.Is(err, vault.ErrSealed) {
				t.Fatalf("after: %v", err)
			}
			if name != "new passphrase" && !bytes.Equal(held, make([]byte, len(held))) {
				t.Fatal("the key was not overwritten")
			}
		})
	}
}

// TestOpenKeyRefusals: no right, no session, a wrong passphrase, and too many
// of them. A right one after that has to wait too.
func TestOpenKeyRefusals(t *testing.T) {
	t.Parallel()
	e := newLockedEnv(t)
	other := e.workspace(t, "B")
	viewer, stranger := e.member(t, e.ws, rbac.RoleViewer), e.member(t, other, rbac.RoleAdmin)
	now := time.Now()
	e.s.now = func() time.Time { return now }
	ctx := at(t, "s1", nil)
	pw := []byte(keyPass)
	if err := e.s.OpenKey(ctx, viewer, e.ws, e.host, e.p.ID, pw); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer: %v", err)
	}
	if err := e.s.OpenKey(ctx, stranger, e.ws, e.host, e.p.ID, pw); !errors.Is(err, rbac.ErrNotMember) {
		t.Fatalf("stranger: %v", err)
	}
	if err := e.s.OpenKey(ctx, stranger, other, e.host, e.p.ID, pw); err == nil {
		t.Fatal("through another workspace")
	}
	if err := e.s.OpenKey(t.Context(), e.ops, e.ws, e.host, e.p.ID, pw); !errors.Is(err, ErrKeyLocked) {
		t.Fatalf("no session: %v", err)
	}
	plain := e.mkProfile(t, e.ws, "plain", KindSSH, "secret-1")
	if err := e.s.OpenKey(ctx, e.ops, e.ws, e.host, plain.ID, pw); !errors.Is(err, ErrKeyNotLocked) {
		t.Fatalf("password profile: %v", err)
	}
	for i := range keyTries {
		if err := e.s.OpenKey(ctx, e.ops, e.ws, e.host, e.p.ID, []byte("wrong-secret-guess")); !errors.Is(err, ErrKeyPassphrase) {
			t.Fatalf("try %d: %v", i, err)
		}
	}
	if ev := e.wantEvent(t, ActionKeyOpen, "failure"); strings.Contains(ev.raw, "wrong-secret-guess") {
		t.Fatalf("event %s", ev.raw)
	}
	if err := e.s.OpenKey(ctx, e.ops, e.ws, e.host, e.p.ID, pw); !errors.Is(err, ErrKeyTries) {
		t.Fatalf("after too many: %v", err)
	}
	e.wantUse(ctx, t, e.ops, "still locked", ErrKeyLocked)
	now = now.Add(keyTriesEvery)
	if err := e.s.OpenKey(ctx, e.ops, e.ws, e.host, e.p.ID, pw); err != nil {
		t.Fatal(err)
	}
	if s := fmt.Sprintf("%v %+v %#v", e.s.keys, e.s.keys, e.s.keys); strings.Contains(s, "PRIVATE") {
		t.Fatal("printed keys")
	}
}

// TestRestoreLockedKey: going back to the login before a change also goes back
// to whether its key is locked.
func TestRestoreLockedKey(t *testing.T) {
	t.Parallel()
	e := newLockedEnv(t)
	admin := e.member(t, e.ws, rbac.RoleAdmin)
	p, err := e.s.UpdateProfile(t.Context(), admin, e.ws, e.p.ID, ProfileUpdate{Secret: bytes.Clone(e.file), Passphrase: []byte(keyPass)})
	if err != nil || p.KeyLocked {
		t.Fatalf("%+v, %v", p, err)
	}
	e.p = p
	e.wantUse(t.Context(), t, e.ops, "protected by the vault", nil)
	for _, locked := range []bool{true, false} {
		if p, err = e.s.RestorePrevious(t.Context(), admin, e.ws, p.ID, p.Revision); err != nil || p.KeyLocked != locked {
			t.Fatalf("restored: %+v, %v, want locked %v", p, err, locked)
		}
	}
}

func TestInspectKey(t *testing.T) {
	t.Parallel()
	file, fp := lockedFile(t)
	got, err := InspectKey(file, nil)
	if err != nil || got != (KeyFile{Format: keyfile.FormatPPK3, Type: ssh.KeyAlgoED25519, Fingerprint: fp, Comment: "ops key", Bits: 256, Locked: true}) {
		t.Fatalf("%+v, %v", got, err)
	}
	if got, err = InspectKey(file, []byte(keyPass)); err != nil || !got.Opened {
		t.Fatalf("%+v, %v", got, err)
	}
	if _, err = InspectKey(file, []byte("x")); !errors.Is(err, keyfile.ErrPassphrase) || !errors.Is(err, ErrInvalidPrivateKey) {
		t.Fatal(err)
	}
	if _, err = InspectKey([]byte("x"), nil); !errors.Is(err, keyfile.ErrFormat) {
		t.Fatal(err)
	}
}

// TestNoUnlockedCopy (T221): a key that is stored locked now does not stay
// beside that without its passphrase, also not by way of a wrong key.
func TestNoUnlockedCopy(t *testing.T) {
	t.Parallel()
	for name, between := range map[string]bool{"at once": false, "a wrong key in between": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newLockedEnv(t)
			open, err := e.s.CreateProfile(t.Context(), "actor", e.ws, NewProfile{Name: "open", Kind: KindSSH, SecretType: SecretPrivateKey,
				Username: "ops", Secret: bytes.Clone(e.file), Passphrase: []byte(keyPass)})
			if err != nil {
				t.Fatal(err)
			}
			id := open.ID
			change := func(u ProfileUpdate) Profile {
				t.Helper()
				p, err := e.s.UpdateProfile(t.Context(), "actor", e.ws, id, u)
				if err != nil {
					t.Fatal(err)
				}
				return p
			}
			if between {
				other, _ := lockedFile(t)
				if p := change(ProfileUpdate{Secret: other, Passphrase: []byte(keyPass)}); p.Previous == nil {
					t.Fatal("the earlier key is not kept")
				}
			}
			if p := change(ProfileUpdate{Secret: bytes.Clone(e.file), Passphrase: []byte(keyPass), KeepLocked: true}); p.Previous != nil {
				t.Fatal("the unlocked key stays")
			}
			rows, err := e.db.QueryContext(t.Context(), `SELECT secret_ref FROM credential_previous`)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				t.Fatal("a login is still kept")
			}
			if err := rows.Err(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestUnprovenKey (T221): a locked key can be stored without its passphrase.
// Its public half is not given out before the first opening proved it.
func TestUnprovenKey(t *testing.T) {
	t.Parallel()
	e := newLockedEnv(t)
	admin := e.member(t, e.ws, rbac.RoleAdmin)
	open, err := e.s.CreateProfile(t.Context(), "actor", e.ws, NewProfile{Name: "open", Kind: KindSSH, SecretType: SecretPrivateKey,
		Username: "ops", Secret: bytes.Clone(e.file), Passphrase: []byte(keyPass)})
	if err != nil {
		t.Fatal(err)
	}
	p, err := e.s.UpdateProfile(t.Context(), "actor", e.ws, open.ID, ProfileUpdate{Secret: bytes.Clone(e.file), KeepLocked: true})
	if err != nil || !p.KeyLocked || !p.KeyUnproven || p.Previous == nil {
		t.Fatalf("%+v, %v", p, err)
	}
	if ev := e.wantEvent(t, ActionUpdate, "success"); ev.details["key_unproven"] != true {
		t.Fatalf("event %s", ev.raw)
	}
	if _, err := e.s.PublicKey(t.Context(), admin, e.ws, p.ID); !errors.Is(err, ErrKeyUnproven) {
		t.Fatalf("public key: %v", err)
	}
	mine := at(t, "s1", nil)
	if err := e.s.OpenKey(mine, e.ops, e.ws, e.host, p.ID, []byte("wrong")); !errors.Is(err, ErrKeyPassphrase) {
		t.Fatal(err)
	}
	if _, err := e.s.PublicKey(t.Context(), admin, e.ws, p.ID); !errors.Is(err, ErrKeyUnproven) {
		t.Fatalf("after a wrong passphrase: %v", err)
	}
	if err := e.s.OpenKey(mine, e.ops, e.ws, e.host, p.ID, []byte(keyPass)); err != nil {
		t.Fatal(err)
	}
	var events int
	if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_events WHERE action = ? AND details LIKE '%key_proven%'
		AND details LIKE '%"previous_dropped":true%'`, ActionUpdate).Scan(&events); err != nil || events != 1 {
		t.Fatalf("%d events, %v", events, err)
	}
	if !e.s.KeyOpen(mine, e.ops, p) {
		t.Fatal("not open")
	}
	line, err := e.s.PublicKey(t.Context(), admin, e.ws, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line)); err != nil || ssh.FingerprintSHA256(pub) != e.fp {
		t.Fatalf("%q, %v", line, err)
	}
	if p, err = e.s.Profile(t.Context(), e.ws, p.ID); err != nil || p.KeyUnproven || p.Previous != nil {
		t.Fatalf("after opening: %+v, %v", p, err)
	}
}
