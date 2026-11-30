package auth

import (
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/vault"
)

func TestPurgeExpired(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	mustUser(t, e, "alice", false)

	login := func() string {
		t.Helper()
		token, _, err := e.s.Login(ctx, "alice", pw, "")
		if err != nil {
			t.Fatalf("login: %v", err)
		}
		return token
	}
	count := func() int {
		t.Helper()
		var n int
		if err := e.db.QueryRowContext(ctx, "SELECT count(*) FROM sessions").Scan(&n); err != nil {
			t.Fatalf("count: %v", err)
		}
		return n
	}

	login() // goes idle
	e.clock.advance(DefaultSessionPolicy.Idle - time.Minute)
	active := login()
	e.clock.advance(2 * time.Minute) // idle session is now past the idle limit

	if err := e.s.PurgeExpired(ctx); err != nil {
		t.Fatalf("purge: %v", err)
	}
	if n := count(); n != 1 {
		t.Fatalf("sessions after idle purge = %d, want 1", n)
	}
	if _, err := e.s.Authenticate(ctx, active); err != nil {
		t.Fatalf("active session purged: %v", err)
	}

	// Past the absolute maximum, even with activity.
	step := DefaultSessionPolicy.Idle - time.Minute
	for range int(DefaultSessionPolicy.Max/step) + 1 {
		e.clock.advance(step)
		_, _ = e.s.Authenticate(ctx, active)
	}
	if err := e.s.PurgeExpired(ctx); err != nil {
		t.Fatalf("purge: %v", err)
	}
	if n := count(); n != 0 {
		t.Fatalf("sessions after max purge = %d, want 0", n)
	}
}

func TestTimeFormatSortsAsString(t *testing.T) {
	t.Parallel()
	base := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	earlier, later := formatTime(base), formatTime(base.Add(500*time.Millisecond))
	if earlier >= later {
		t.Fatalf("%q does not sort before %q", earlier, later)
	}
	if got, err := parseTime(earlier); err != nil || !got.Equal(base) {
		t.Fatalf("round trip = %v, %v", got, err)
	}
}

// Two setups with different vault passphrases race against a real vault:
// exactly one admin exists afterwards and the vault stays unsealed with the
// winner's passphrase.
func TestConcurrentSetupRealVault(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	v := vault.New(e.db.DB)
	e.s.vaultSetup = v.SetupWithPassphrase

	path := filepath.Join(e.dir, "setup-token")
	if err := e.s.WriteSetupToken(ctx, path); err != nil {
		t.Fatalf("write token: %v", err)
	}
	token := readToken(t, path)

	passphrases := [][]byte{[]byte("first vault passphrase"), []byte("second vault passphrase")}
	errs := make([]error, len(passphrases))
	var wg sync.WaitGroup
	for i, p := range passphrases {
		wg.Go(func() {
			_, _, errs[i] = e.s.CompleteSetup(ctx, SetupRequest{
				Token: token, Username: fmt.Sprintf("admin%d", i), Password: pw, VaultPassphrase: p,
			})
		})
	}
	wg.Wait()

	var winner []byte
	for i, err := range errs {
		switch {
		case err == nil:
			if winner != nil {
				t.Fatalf("two setups succeeded: %v", errs)
			}
			winner = passphrases[i]
		case !errors.Is(err, ErrSetupDone):
			t.Fatalf("setup %d: err = %v, want ErrSetupDone", i, err)
		}
	}
	if winner == nil {
		t.Fatalf("no setup succeeded: %v", errs)
	}

	st, err := v.Status(ctx)
	if err != nil || st.State != vault.StateUnsealed {
		t.Fatalf("vault state = %v, %v; want unsealed", st.State, err)
	}
	v.Seal()
	if err := v.UnsealWithPassphrase(ctx, winner); err != nil {
		t.Fatalf("winner's passphrase does not unseal: %v", err)
	}
}
