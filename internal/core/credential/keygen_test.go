package credential

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

func TestGeneratedKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	admin, ops := e.member(t, ws, rbac.RoleAdmin), e.member(t, ws, rbac.RoleOperator)

	for kind, want := range map[string]string{
		GenerateEd25519: ssh.KeyAlgoED25519,
		GenerateRSA3072: ssh.KeyAlgoRSA,
	} {
		p, err := e.s.CreateProfile(t.Context(), admin, ws, NewProfile{Name: kind, Kind: KindSSH,
			SecretType: SecretPrivateKey, Username: "root", Generate: kind, Comment: "me@rack"})
		if err != nil {
			t.Fatal(err)
		}
		if ev := e.wantEvent(t, ActionCreate, "success"); ev.details["generated"] != kind ||
			strings.Contains(ev.raw, "PRIVATE") {
			t.Fatalf("event %s", ev.raw)
		}
		line, err := e.s.PublicKey(t.Context(), admin, ws, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		key, comment, _, rest, err := ssh.ParseAuthorizedKey([]byte(line))
		if err != nil || key.Type() != want || comment != "me@rack" || len(rest) != 0 {
			t.Fatalf("public key %q: %v", line, err)
		}
		e.wantEvent(t, ActionPublicKey, "success")
		// The stored key is the private half of the line shown.
		secret, err := e.s.Reveal(t.Context(), admin, ws, p.ID, ConfirmedPassword)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.ParsePrivateKey(secret)
		if err != nil || string(signer.PublicKey().Marshal()) != string(key.Marshal()) {
			t.Fatalf("stored key does not match: %v", err)
		}
		if _, err := e.s.PublicKey(t.Context(), ops, ws, p.ID); !errors.Is(err, rbac.ErrForbidden) {
			t.Fatalf("operator: %v", err)
		}
		e.wantEvent(t, ActionPublicKey, "failure")
	}

	pw := e.mkProfile(t, ws, "password", KindSSH, "pw-Secret-1")
	if _, err := e.s.PublicKey(t.Context(), admin, ws, pw.ID); !errors.Is(err, ErrWrongKind) {
		t.Fatalf("password profile: %v", err)
	}

	base := NewProfile{Name: "bad", Kind: KindSSH, SecretType: SecretPrivateKey, Username: "root",
		Generate: GenerateEd25519}
	for name, tc := range map[string]struct {
		change func(*NewProfile)
		want   error
	}{
		"unknown type":   {func(p *NewProfile) { p.Generate = "rsa1024" }, ErrInvalidGenerate},
		"with a secret":  {func(p *NewProfile) { p.Secret = []byte("x") }, ErrInvalidGenerate},
		"password":       {func(p *NewProfile) { p.SecretType = SecretPassword }, ErrInvalidGenerate},
		"newline":        {func(p *NewProfile) { p.Comment = "a\nssh-ed25519 AAAA" }, ErrInvalidComment},
		"long comment":   {func(p *NewProfile) { p.Comment = strings.Repeat("a", 129) }, ErrInvalidComment},
		"format control": {func(p *NewProfile) { p.Comment = "a\u202eb" }, ErrInvalidComment},
	} {
		in := base
		tc.change(&in)
		if _, err := e.s.CreateProfile(t.Context(), admin, ws, in); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}

	comment := "new"
	if _, err := e.s.UpdateProfile(t.Context(), admin, ws, pw.ID, ProfileUpdate{Comment: &comment}); !errors.Is(err, ErrInvalidComment) {
		t.Fatalf("comment on a password: %v", err)
	}
	e.vault.Seal()
	p := e.lastProfile(t, ws, GenerateEd25519)
	if p.Comment != "me@rack" {
		t.Fatalf("comment %q", p.Comment)
	}
	if _, err := e.s.PublicKey(t.Context(), admin, ws, p.ID); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("sealed: %v", err)
	}
}

func (e env) lastProfile(t *testing.T, ws, name string) Profile {
	t.Helper()
	list, err := e.s.Profiles(t.Context(), ws)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range list {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("no profile %q", name)
	return Profile{}
}
