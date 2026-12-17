package auth

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestSessionTokensAre256Bits checks that session tokens carry 256 random
// bits and differ between logins (T3).
func TestSessionTokensAre256Bits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	mustUser(t, e, "alice", false)
	seen := map[string]bool{}
	for range 3 {
		token, _, err := e.s.Login(t.Context(), "alice", pw, "")
		if err != nil {
			t.Fatalf("login: %v", err)
		}
		if raw, err := base64.RawURLEncoding.DecodeString(token); err != nil || len(raw) != 32 {
			t.Fatalf("session token is not 256 bits: %d bytes, %v", len(raw), err)
		}
		if seen[token] {
			t.Fatal("session token repeated")
		}
		seen[token] = true
	}
}

// TestUnknownUserRunsDummyHash checks that a login for an unknown or invalid
// username still runs Argon2id at the default cost, so its timing matches a
// real user's (T2). Argon2id allocates its whole memory cost, so the
// allocation count proves the run without a flaky timing measurement.
func TestUnknownUserRunsDummyHash(t *testing.T) {
	// Not parallel: it measures the process's allocations.
	e := newEnv(t)
	root := mustUser(t, e, "alice", true)
	// An SSO-only account has an empty hash: its login costs the same as a
	// wrong password (T10.3a).
	sso := mustUser(t, e, "sso", false)
	if err := e.s.LinkIdentity(t.Context(), root.ID, sso.ID, corp, true); err != nil {
		t.Fatal(err)
	}
	allocated := func(user string) uint64 {
		t.Helper()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		if _, _, err := e.s.Login(t.Context(), user, pw, ""); !errors.Is(err, ErrInvalidCredentials) {
			t.Fatalf("%s: err = %v, want ErrInvalidCredentials", user, err)
		}
		runtime.ReadMemStats(&after)
		return after.TotalAlloc - before.TotalAlloc
	}
	want := uint64(defaultCost.MemoryKiB) * 1024
	for _, user := range []string{"mallory", "bad name", "sso"} {
		got := allocated(user)
		if got < want {
			t.Errorf("%s: login allocated %d bytes, want at least %d (no dummy Argon2id run)", user, got, want)
		}
	}
}

// TestSetupTokenNotStored checks that neither the setup token nor its hash
// reaches the database files, before or after setup (T5).
func TestSetupTokenNotStored(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	token := issueToken(t, e.s)
	sum := sha256.Sum256([]byte(token))
	needles := [][]byte{[]byte(token), []byte(hex.EncodeToString(sum[:])), sum[:]}
	check := func(when string) {
		t.Helper()
		files, err := filepath.Glob(filepath.Join(e.dir, "*"))
		if err != nil || len(files) == 0 {
			t.Fatalf("list %s: %v, %v", e.dir, files, err)
		}
		for _, f := range files {
			data, err := os.ReadFile(f) //nolint:gosec // G304: the test's own temp database files
			if err != nil {
				t.Fatalf("read %s: %v", f, err)
			}
			for _, n := range needles {
				if bytes.Contains(data, n) {
					t.Fatalf("%s: setup token found in %s", when, filepath.Base(f))
				}
			}
		}
	}
	check("issued")
	if _, _, err := e.s.CompleteSetup(t.Context(), setupReq(token, "admin")); err != nil {
		t.Fatalf("setup: %v", err)
	}
	check("after setup")
}
