package sshx

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/credential/keyfile/keyfiletest"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

func (e *env) asked(t *testing.T, login *credential.Credential) error {
	t.Helper()
	tm, err := e.s.OpenTerminalAsked(t.Context(), e.oper, e.ws, e.host.ID, e.ep.ID, login, TerminalSize{Cols: 80, Rows: 24})
	if tm != nil {
		t.Cleanup(func() { _ = tm.Close(EndClientClosed) })
	}
	return err
}

func typedLogin(t *testing.T, user, password string) *credential.Credential {
	t.Helper()
	c, err := credential.TypedLogin(credential.KindSSH, credential.SecretPassword, user, []byte(password), nil)
	if err != nil {
		t.Fatal(err)
	}
	return &c
}

// TestAskedLogin (T222): the host key comes first, a typed login is sent only
// after it matched, and never in place of a stored one.
func TestAskedLogin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	d := e.at(epAddr+":22", &device{key: edKey(t), user: "root", password: "typed-pw"})
	if err := e.asked(t, typedLogin(t, "root", "typed-pw")); !errors.Is(err, ErrHostKeyUnconfirmed) || d.authTries() != 0 {
		t.Fatalf("unconfirmed key: %v, %d tries", err, d.authTries())
	}
	if err := e.asked(t, nil); !errors.Is(err, ErrHostKeyUnconfirmed) {
		t.Fatalf("the key is looked at before the login: %v", err)
	}
	e.confirmPending(t, e.host.ID, e.ep.ID)
	if err := e.asked(t, nil); !errors.Is(err, ErrNoCredential) || d.authTries() != 0 {
		t.Fatalf("no login: %v, %d tries", err, d.authTries())
	}
	if err := e.asked(t, typedLogin(t, "root", "typed-pw")); err != nil {
		t.Fatal(err)
	}
	p := e.profile(t, "stored", "root", credential.SecretPassword, []byte("old-pw"))
	e.override(t, e.host.ID, org.Settings{SSHCredentialProfile: &p})
	if err := e.asked(t, typedLogin(t, "root", "typed-pw")); !errors.Is(err, ErrLoginStored) {
		t.Fatalf("a typed login took the place of the stored one: %v", err)
	}
	// Work without a person to ask still says so before it dials.
	e.override(t, e.host.ID, org.Settings{})
	n := e.net.dialCount()
	if _, err := e.connect(t, e.oper, e.host.ID, e.ep.ID); !errors.Is(err, ErrNoCredential) || e.net.dialCount() != n {
		t.Fatalf("unattended: %v", err)
	}
}

// TestLockedKeyOnTheWay (T221): a locked key, also a jump host's, is named
// before anything is dialed, and opens only for a host that needs it.
func TestLockedKeyOnTheWay(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const pass = "a Passphrase-77" //nolint:gosec // G101: a test value
	p, err := e.creds.CreateProfile(t.Context(), e.admin, e.ws, credential.NewProfile{Name: "jump key", Kind: credential.KindSSH,
		SecretType: credential.SecretPrivateKey, Username: "jump", Passphrase: []byte(pass), KeepLocked: true,
		Secret: keyfiletest.Write(k, keyfiletest.PPK{Version: 3, Passphrase: pass})})
	if err != nil {
		t.Fatal(err)
	}
	own := e.profile(t, "own", "root", credential.SecretPassword, []byte("pw"))
	j, _ := e.mkHost(t, e.ws, "jump", "198.51.100.21")
	other, _ := e.mkHost(t, e.ws, "other", "198.51.100.22")
	e.override(t, j.ID, org.Settings{SSHCredentialProfile: &p.ID})
	e.override(t, e.host.ID, org.Settings{SSHCredentialProfile: &own, JumpHost: &j.ID})
	_, err = e.connect(t, e.oper, e.host.ID, e.ep.ID)
	locked, ok := errors.AsType[*KeyLockedError](err)
	if !ok || !errors.Is(err, ErrKeyLocked) || locked.ProfileID != p.ID || locked.Name != "jump key" || e.net.dialCount() != 0 {
		t.Fatalf("connect: %v, dialed %v", err, e.net.dials)
	}
	if ev := e.wantEvent(t, ActionConnect, "failure"); ev.details["error"] != ErrKeyLocked.Error() {
		t.Fatalf("event %s", ev.raw)
	}
	ctx := credential.WithKeySession(context.Background(), credential.KeySession{ID: "s1"})
	if err := e.s.OpenKey(ctx, e.oper, e.ws, other.ID, p.ID, []byte(pass)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("for a host that does not need it: %v", err)
	}
	if err := e.s.OpenKey(ctx, e.viewer, e.ws, e.host.ID, p.ID, []byte(pass)); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer: %v", err)
	}
	if err := e.s.OpenKey(ctx, e.oper, e.ws, e.host.ID, p.ID, []byte(pass)); err != nil {
		t.Fatal(err)
	}
	if !e.creds.KeyOpen(ctx, e.oper, p) {
		t.Fatal("not open")
	}
}

// TestLoginKinds: a server that does not take the kind of login there is says
// so, and one without a stored login is asked for it whatever it takes.
func TestLoginKinds(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, only string
		typed      bool
		want       error
	}{
		{"nothing stored, wants a key", "publickey", false, ErrNoCredential},
		{"nothing stored, wants a password", "password", false, ErrNoCredential},
		{"a password, wants a key", "publickey", true, ErrNoPassword},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			d := e.at(epAddr+":22", &device{key: edKey(t), user: "root", password: "typed-pw", only: tc.only})
			if err := e.asked(t, nil); !errors.Is(err, ErrHostKeyUnconfirmed) {
				t.Fatal(err)
			}
			e.confirmPending(t, e.host.ID, e.ep.ID)
			var login *credential.Credential
			if tc.typed {
				login = typedLogin(t, "root", "typed-pw")
			}
			if err := e.asked(t, login); !errors.Is(err, tc.want) || d.authTries() != 0 {
				t.Fatalf("%v, %d tries, want %v", err, d.authTries(), tc.want)
			}
		})
	}
	t.Run("outdated encryption", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.at(epAddr+":22", &device{key: edKey(t), old: true})
		if err := e.asked(t, nil); !errors.Is(err, ErrAlgorithms) || !errors.Is(err, ErrHandshake) {
			t.Fatal(err)
		}
	})
}

// TestPasswordByQuestion: a server that asks for the password as a question
// gets it once, and no other question is answered.
func TestPasswordByQuestion(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		password  string
		questions []string
		echo      bool
		mute      bool
		want      error
		tries     int
	}{
		"right":             {"typed-pw", nil, false, false, nil, 1},
		"wrong":             {"other", nil, false, false, ErrAuthFailed, 1},
		"visible":           {"typed-pw", nil, true, false, ErrNoPassword, 0},
		"password and code": {"typed-pw", []string{"Password: ", "Code: "}, false, false, ErrNoPassword, 0},
		"only a code":       {"typed-pw", []string{"Verification code: "}, false, false, ErrNoPassword, 0},
		"names the host":    {"typed-pw", []string{"Password for root@new-db:"}, false, false, nil, 1},
		"a new password":    {"typed-pw", []string{"New password: "}, false, false, ErrNoPassword, 0},
		"no question":       {"typed-pw", []string{}, false, false, ErrNoPassword, 0},
		"refused at once":   {"typed-pw", nil, false, true, ErrNoPassword, 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			d := e.at(epAddr+":22", &device{key: edKey(t), user: "root", password: "typed-pw", only: "question", questions: tc.questions, visible: tc.echo, mute: tc.mute})
			login := typedLogin(t, "root", tc.password)
			if err := e.asked(t, login); !errors.Is(err, ErrHostKeyUnconfirmed) || d.authTries() != 0 {
				t.Fatalf("unconfirmed: %v, %d tries", err, d.authTries())
			}
			e.confirmPending(t, e.host.ID, e.ep.ID)
			if err := e.asked(t, nil); !errors.Is(err, ErrNoCredential) || d.authTries() != 0 {
				t.Fatalf("no login: %v, %d tries", err, d.authTries())
			}
			before := d.timesAsked()
			if err := e.asked(t, login); !errors.Is(err, tc.want) || d.authTries() != tc.tries || d.timesAsked() != before+1 {
				t.Fatalf("%v, %d tries, asked %d times", err, d.authTries(), d.timesAsked()-before)
			}
		})
	}
}

// TestRefusedWhy: a refusal says which key and user it was about, and that a
// server took the login but wants a second step.
func TestRefusedWhy(t *testing.T) {
	t.Parallel()
	signer := edKey(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	mine, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		authKey   ssh.PublicKey
		secondKey bool
		want      RefusedError
	}{
		"another key": {signer.PublicKey(), false, RefusedError{User: "root", Key: ssh.FingerprintSHA256(mine)}},
		"second step": {mine, true, RefusedError{User: "root", Key: ssh.FingerprintSHA256(mine), SecondStep: true}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.at(epAddr+":22", &device{key: edKey(t), user: "root", authKey: tc.authKey, secondKey: tc.secondKey})
			login, err := credential.TypedLogin(credential.KindSSH, credential.SecretPrivateKey, "root", pem.EncodeToMemory(block), nil)
			if err != nil {
				t.Fatal(err)
			}
			_ = e.asked(t, nil)
			e.confirmPending(t, e.host.ID, e.ep.ID)
			err = e.asked(t, &login)
			got, ok := errors.AsType[*RefusedError](err)
			if !ok || *got != tc.want || !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("%+v, %v", got, err)
			}
		})
	}
}

// keyLogin is a stored login with a key that the servers of the test take.
func (e *env) keyLogin(t *testing.T) (id string, pub ssh.PublicKey, file []byte) {
	t.Helper()
	pub, file = ed25519PEM(t)
	return e.profile(t, "key", "root", credential.SecretPrivateKey, file), pub, file
}

// TestPasswordAfterKey (T226): a server that takes the key and wants a
// password as well gets the one that was typed, once, and nothing else does.
func TestPasswordAfterKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id, pub, _ := e.keyLogin(t)
	e.override(t, e.host.ID, org.Settings{SSHCredentialProfile: &id})
	d := e.at(epAddr+":22", &device{key: edKey(t), user: "root", authKey: pub, afterKey: "password", password: "login-pw"})
	ctx := credential.WithKeySession(t.Context(), credential.KeySession{ID: "s1", OneUser: true})
	connect := func(ctx context.Context) error {
		c, err := e.s.Connect(ctx, e.oper, e.ws, e.host.ID, e.ep.ID)
		if c != nil {
			_ = c.Close()
		}
		return err
	}
	wants := func(what string, refused bool, err error) {
		t.Helper()
		got, ok := errors.AsType[*SecondPasswordError](err)
		if !ok || !errors.Is(err, ErrPasswordNeeded) || errors.Is(err, ErrAuthFailed) || got.ProfileID != id || got.EndpointID != e.ep.ID || got.Refused != refused {
			t.Fatalf("%s: %+v, %v", what, got, err)
		}
	}
	hold := func(password string) {
		t.Helper()
		if err := e.s.HoldPassword(ctx, e.oper, e.ws, e.host.ID, e.ep.ID, id, []byte(password)); err != nil {
			t.Fatal(err)
		}
	}
	_ = connect(ctx)
	e.confirmPending(t, e.host.ID, e.ep.ID)
	wants("nothing typed", false, connect(ctx))
	if err := e.s.HoldPassword(ctx, e.viewer, e.ws, e.host.ID, e.ep.ID, id, []byte("x")); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer: %v", err)
	}
	other, otherEP := e.mkHost(t, e.ws, "other", "198.51.100.22")
	for _, at := range [][2]string{{other.ID, otherEP.ID}, {e.host.ID, otherEP.ID}} {
		if err := e.s.HoldPassword(ctx, e.oper, e.ws, at[0], at[1], id, []byte("x")); !errors.Is(err, ErrNotFound) {
			t.Fatalf("not its login: %v", err)
		}
	}
	hold("wrong-pw")
	wants("wrong", true, connect(ctx))
	wants("a refused one is forgotten", false, connect(ctx))
	if got := d.sentPasswords(); len(got) != 1 {
		t.Fatalf("sent %q", got)
	}
	hold("login-pw")
	for range 2 {
		if err := connect(ctx); err != nil {
			t.Fatal(err)
		}
	}
	wants("another session", false, connect(credential.WithKeySession(t.Context(), credential.KeySession{ID: "s2"})))
	wants("no session", false, connect(t.Context()))
	if err := connect(credential.WithAnyOpenKey(t.Context())); err != nil {
		t.Fatalf("a schedule: %v", err)
	}
	if err := e.db.QueryRowContext(t.Context(), `SELECT 1 FROM audit_events WHERE details LIKE '%login-pw%' OR details LIKE '%wrong-pw%'`).Scan(new(int)); err == nil {
		t.Fatal("an event holds the password")
	}
}

// TestPasswordAfterKeyQuestions: a server that asks for it as a question gets
// it, and no other question is answered.
func TestPasswordAfterKeyQuestions(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		after     string
		questions []string
		second    bool
		password  string
		sent      int
		want      *RefusedError // nil: it connects
	}{
		"question":       {"question", []string{"Password: "}, false, "login-pw", 1, nil},
		"wrong":          {"question", []string{"Password: "}, false, "wrong-pw", 1, &RefusedError{Password: true}},
		"wrong plain":    {"password", nil, false, "wrong-pw", 1, &RefusedError{Password: true}},
		"a code":         {"question", []string{"Verification code: "}, false, "login-pw", 0, &RefusedError{SecondStep: true}},
		"then a code":    {"question", []string{"Password: ", "Verification code: "}, false, "login-pw", 0, &RefusedError{SecondStep: true}},
		"asked twice":    {"question", []string{"Password: ", "Password: "}, false, "login-pw", 0, &RefusedError{SecondStep: true}},
		"yet a third":    {"password", nil, true, "login-pw", 1, &RefusedError{SecondStep: true}},
		"right password": {"password", nil, false, "login-pw", 1, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			pub, file := ed25519PEM(t)
			d := e.at(epAddr+":22", &device{key: edKey(t), user: "root", authKey: pub, afterKey: tc.after, questions: tc.questions, second: tc.second, password: "login-pw"})
			key, err := credential.TypedLogin(credential.KindSSH, credential.SecretPrivateKey, "root", file, nil)
			if err != nil {
				t.Fatal(err)
			}
			login, err := key.WithSecond([]byte(tc.password))
			if err != nil {
				t.Fatal(err)
			}
			_ = e.asked(t, nil)
			e.confirmPending(t, e.host.ID, e.ep.ID)
			err = e.asked(t, &login)
			got, _ := errors.AsType[*RefusedError](err)
			if (err == nil) != (tc.want == nil) || tc.want != nil && (got == nil || got.SecondStep != tc.want.SecondStep || got.Password != tc.want.Password || got.Lost) {
				t.Fatalf("%+v, %v", got, err)
			}
			if sent := d.sentPasswords(); len(sent) != tc.sent {
				t.Fatalf("sent %q", sent)
			}
		})
	}
}

// TestPasswordAtJumpHost: the jump host that wants the password is named, and
// it is typed for that one.
func TestPasswordAtJumpHost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id, pub, _ := e.keyLogin(t)
	own := e.profile(t, "own", "root", credential.SecretPassword, []byte("pw"))
	j, jep := e.mkHost(t, e.ws, "jump", "198.51.100.21")
	e.override(t, j.ID, org.Settings{SSHCredentialProfile: &id})
	e.override(t, e.host.ID, org.Settings{SSHCredentialProfile: &own, JumpHost: &j.ID})
	e.at("198.51.100.21:22", &device{key: edKey(t), user: "root", authKey: pub, afterKey: "password", password: "login-pw"})
	ctx := credential.WithKeySession(t.Context(), credential.KeySession{ID: "s1"})
	_, _ = e.s.Connect(ctx, e.oper, e.ws, e.host.ID, e.ep.ID)
	e.confirmPending(t, j.ID, jep.ID)
	_, err := e.s.Connect(ctx, e.oper, e.ws, e.host.ID, e.ep.ID)
	got, ok := errors.AsType[*SecondPasswordError](err)
	if !ok || got.ProfileID != id || got.EndpointID != jep.ID {
		t.Fatalf("%+v, %v", got, err)
	}
	if err := e.s.HoldPassword(ctx, e.oper, e.ws, e.host.ID, got.EndpointID, id, []byte("login-pw")); err != nil {
		t.Fatal(err)
	}
	if _, err = e.s.Connect(ctx, e.oper, e.ws, e.host.ID, e.ep.ID); errors.Is(err, ErrPasswordNeeded) || err == nil {
		t.Fatalf("past the jump host: %v", err)
	}
}

// TestPasswordAfterKeyWrong: however a server turns a wrong password down, it
// is sent once, forgotten and asked for again.
func TestPasswordAfterKeyWrong(t *testing.T) {
	t.Parallel()
	for name, d := range map[string]*device{
		"lists the key again": {afterKey: "password", relist: true},
		"hangs up":            {afterKey: "password", hangUp: true},
		"by question":         {afterKey: "question", questions: []string{"Password: "}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			id, pub, _ := e.keyLogin(t)
			e.override(t, e.host.ID, org.Settings{SSHCredentialProfile: &id})
			d.key, d.user, d.authKey, d.password = edKey(t), "root", pub, "login-pw"
			e.at(epAddr+":22", d)
			ctx := credential.WithKeySession(t.Context(), credential.KeySession{ID: "s1", OneUser: true})
			_, _ = e.s.Connect(ctx, e.oper, e.ws, e.host.ID, e.ep.ID)
			e.confirmPending(t, e.host.ID, e.ep.ID)
			if err := e.s.HoldPassword(ctx, e.oper, e.ws, e.host.ID, e.ep.ID, id, []byte("wrong-pw")); err != nil {
				t.Fatal(err)
			}
			for _, refused := range []bool{true, false} {
				_, err := e.s.Connect(ctx, e.oper, e.ws, e.host.ID, e.ep.ID)
				if got, ok := errors.AsType[*SecondPasswordError](err); !ok || got.Refused != refused {
					t.Fatalf("%+v, %v", got, err)
				}
			}
			if got := d.sentPasswords(); len(got) != 1 {
				t.Fatalf("sent %q", got)
			}
		})
	}
}

// TestPasswordAfterKeyTaken: a right password stays when the server then wants
// a code as well.
func TestPasswordAfterKeyTaken(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	id, pub, _ := e.keyLogin(t)
	e.override(t, e.host.ID, org.Settings{SSHCredentialProfile: &id})
	d := e.at(epAddr+":22", &device{key: edKey(t), user: "root", authKey: pub, afterKey: "password", password: "login-pw", second: true})
	ctx := credential.WithKeySession(t.Context(), credential.KeySession{ID: "s1"})
	_, _ = e.s.Connect(ctx, e.oper, e.ws, e.host.ID, e.ep.ID)
	e.confirmPending(t, e.host.ID, e.ep.ID)
	if err := e.s.HoldPassword(ctx, e.oper, e.ws, e.host.ID, e.ep.ID, id, []byte("login-pw")); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		_, err := e.s.Connect(ctx, e.oper, e.ws, e.host.ID, e.ep.ID)
		if got, ok := errors.AsType[*RefusedError](err); !ok || !got.SecondStep {
			t.Fatalf("%+v, %v", got, err)
		}
	}
	if got := d.sentPasswords(); len(got) != 4 {
		t.Fatalf("sent %q", got)
	}
}
