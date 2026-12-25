package vault

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

const rekeyPass = "correct horse battery staple"

type rekeyEnv struct {
	db  *sql.DB
	s   *Service
	key []byte
}

func newRekeyEnv(t *testing.T) *rekeyEnv {
	t.Helper()
	s, db := newTestVault(t)
	e := &rekeyEnv{db: db.DB, s: s, key: bytes.Repeat([]byte{9}, 32)}
	if err := e.s.Initialize(t.Context(), InitOptions{Passphrase: []byte(rekeyPass), Key: e.key}); err != nil {
		t.Fatal(err)
	}
	return e
}

// again is another process on the same database.
func (e *rekeyEnv) again() *Service {
	s := New(e.db)
	s.cost, s.floor, s.backupGap = testCost, testCost, 0
	return s
}

func (e *rekeyEnv) put(t *testing.T, text string) string {
	t.Helper()
	tx, err := e.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := e.s.PutBoundSecretTx(t.Context(), tx, []byte("owner"), []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	return ref
}

// all claims every row, bound to "owner".
func all(ctx context.Context, q SecretQuerier) ([]SecretRef, error) {
	return ListSecrets(ctx, q, `SELECT id FROM secrets`, 0, func([]string) []byte { return []byte("owner") })
}

func (e *rekeyEnv) read(t *testing.T, s *Service, ref string) string {
	t.Helper()
	b, err := s.BoundSecret(t.Context(), e.db, ref, []byte("owner"))
	if err != nil {
		t.Fatalf("reading %s: %v", ref, err)
	}
	return string(b)
}

func (e *rekeyEnv) snapshot(t *testing.T) string {
	t.Helper()
	var out strings.Builder
	for _, q := range []string{`SELECT group_concat(id || hex(wrapped_dek)) FROM vault_keys`, `SELECT group_concat(id || hex(ciphertext) || hex(nonce)) FROM secrets`,
		`SELECT count(*) FROM vault_rekeys`} {
		var v sql.NullString
		if err := e.db.QueryRowContext(t.Context(), q).Scan(&v); err != nil {
			t.Fatal(err)
		}
		out.WriteString(v.String + "\n")
	}
	return out.String()
}

// TestRekey: everything stays readable, the same passphrase and key file open
// the vault, and what opened it before does not open what is stored now (T212).
func TestRekey(t *testing.T) {
	t.Parallel()
	e := newRekeyEnv(t)
	ctx := t.Context()
	first := e.put(t, "one")
	unbound, err := e.s.PutSecret(ctx, []byte("written before secrets were bound"))
	if err != nil {
		t.Fatal(err)
	}
	oldKey, err := e.s.CreateRecoveryKey(ctx, []byte(rekeyPass), nil)
	if err != nil {
		t.Fatal(err)
	}
	oldDEK := bytes.Clone(e.s.dek)
	before := e.snapshot(t)
	var rotated sql.NullString
	noted := 0
	res, key, err := e.s.Rekey(ctx, RekeyOptions{Passphrase: []byte(rekeyPass), Key: e.key, Owners: []SecretOwner{all},
		Record: func(r RekeyResult) TxHook {
			return func(context.Context, *sql.Tx) error { noted = r.Secrets; return nil }
		}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Secrets != 2 || res.Unreadable != 0 || !res.KeySlot || !res.New || res.Epoch != 1 || noted != 2 || len(key.Text()) == 0 || bytes.Equal(key.Text(), oldKey.Text()) {
		t.Errorf("%+v, recorded %d", res, noted)
	}
	if bytes.Equal(oldDEK, e.s.dek) || e.snapshot(t) == before {
		t.Fatal("nothing changed")
	}
	if e.read(t, e.s, first) != "one" {
		t.Error("a secret changed")
	}
	if b, err := e.s.GetSecret(ctx, unbound); err != nil || string(b) != "written before secrets were bound" {
		t.Errorf("an unbound one: %q, %v", b, err)
	}
	if err := e.db.QueryRowContext(ctx, `SELECT max(rotated_at) FROM secrets`).Scan(&rotated); err != nil || rotated.Valid {
		t.Error("the secrets look newer than they are")
	}
	// What is on disk opens with the passphrase, the key and the new recovery
	// key, not with the old one nor the old data key.
	for name, unseal := range map[string]func(*Service) error{
		"passphrase": func(s *Service) error { return s.UnsealWithPassphrase(ctx, []byte(rekeyPass)) },
		"key":        func(s *Service) error { return s.UnsealWithKey(ctx, e.key) },
		"recovery key": func(s *Service) error {
			p, err := s.PrepareUnsealWithRecoveryKey(ctx, key.Text())
			if err != nil {
				return err
			}
			return p.Commit()
		},
	} {
		s := e.again()
		if err := unseal(s); err != nil {
			t.Errorf("%s: %v", name, err)
		} else if e.read(t, s, first) != "one" {
			t.Errorf("%s: another text", name)
		}
	}
	if _, err := e.again().PrepareUnsealWithRecoveryKey(ctx, oldKey.Text()); !errors.Is(err, ErrUnsealFailed) {
		t.Errorf("the old recovery key: %v", err)
	}
	old := e.again()
	old.setDEK(oldDEK, 0)
	if _, err := old.BoundSecret(ctx, e.db, first, []byte("owner")); !errors.Is(err, ErrCorrupt) {
		t.Errorf("the old data key: %v", err)
	}
	// Another process with the old key makes no backup that could not be opened.
	if _, err := old.WriteBackup(ctx, io.Discard, strings.NewReader("x"), BackupMeta{AppVersion: "1.0.0", SchemaVersion: 1}, []byte("another long passphrase")); !errors.Is(err, ErrStaleKey) {
		t.Errorf("a backup with the old data key: %v", err)
	}
}

// TestRekeyAllOrNothing: whatever goes wrong, the vault is as it was.
func TestRekeyAllOrNothing(t *testing.T) {
	t.Parallel()
	pass := []byte(rekeyPass)
	boom := errors.New("boom")
	for name, tc := range map[string]struct {
		opts func(*rekeyEnv) RekeyOptions
		want error
	}{
		"a wrong passphrase": {func(e *rekeyEnv) RekeyOptions {
			return RekeyOptions{Passphrase: []byte("not the passphrase"), Key: e.key, Owners: []SecretOwner{all}}
		}, ErrUnsealFailed},
		"no key file": {func(*rekeyEnv) RekeyOptions { return RekeyOptions{Passphrase: pass, Owners: []SecretOwner{all}} }, ErrKeyNeeded},
		"another key file": {func(*rekeyEnv) RekeyOptions {
			return RekeyOptions{Passphrase: pass, Key: make([]byte, 32), Owners: []SecretOwner{all}}
		}, ErrKeyNeeded},
		"an unknown secret": {func(e *rekeyEnv) RekeyOptions { return RekeyOptions{Passphrase: pass, Key: e.key} }, ErrUnclaimed},
		"two owners": {func(e *rekeyEnv) RekeyOptions {
			return RekeyOptions{Passphrase: pass, Key: e.key, Owners: []SecretOwner{all, all}}
		}, ErrUnclaimed},
		"no event": {func(e *rekeyEnv) RekeyOptions {
			return RekeyOptions{Passphrase: pass, Key: e.key, Owners: []SecretOwner{all}, Record: func(RekeyResult) TxHook { return func(context.Context, *sql.Tx) error { return boom } }}
		}, boom},
		"sealed at the end": {func(e *rekeyEnv) RekeyOptions {
			return RekeyOptions{Passphrase: pass, Key: e.key, Owners: []SecretOwner{all}, Record: func(RekeyResult) TxHook { return func(context.Context, *sql.Tx) error { e.s.Seal(); return nil } }}
		}, ErrSealed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newRekeyEnv(t)
			ref := e.put(t, "one")
			before := e.snapshot(t)
			if _, _, err := e.s.Rekey(t.Context(), tc.opts(e)); !errors.Is(err, tc.want) {
				t.Fatalf("%v, want %v", err, tc.want)
			}
			if e.snapshot(t) != before {
				t.Error("the database changed")
			}
			s := e.again()
			if err := s.UnsealWithKey(t.Context(), e.key); err != nil || e.read(t, s, ref) != "one" {
				t.Errorf("afterwards: %v", err)
			}
		})
	}
}

func TestRekeyDropsKeyAndCountsUnreadable(t *testing.T) {
	t.Parallel()
	e := newRekeyEnv(t)
	good, bad := e.put(t, "good"), e.put(t, "bad")
	if _, err := e.db.ExecContext(t.Context(), `UPDATE secrets SET ciphertext = x'0011223344556677889900112233445566' WHERE id = ?`, bad); err != nil {
		t.Fatal(err)
	}
	res, key, err := e.s.Rekey(t.Context(), RekeyOptions{Passphrase: []byte(rekeyPass), DropKey: true, Owners: []SecretOwner{all}})
	if err != nil || !res.DroppedKey || res.Unreadable != 1 || res.Secrets != 1 || res.New || len(key.Text()) != 0 {
		t.Fatalf("%+v, %v", res, err)
	}
	if e.read(t, e.s, good) != "good" {
		t.Error("the readable one is lost")
	}
	if err := e.again().UnsealWithKey(t.Context(), e.key); !errors.Is(err, ErrModeNotEnabled) {
		t.Errorf("the key still opens it: %v", err)
	}
}

// TestRekeyWhileInUse: secrets are written and read all the time, and none is
// lost or unreadable afterwards.
func TestRekeyWhileInUse(t *testing.T) {
	t.Parallel()
	e := newRekeyEnv(t)
	ctx := t.Context()
	fixed := e.put(t, "fixed")
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	written := map[string]string{}
	wrote := make(chan struct{}, 1)
	for i := range 3 {
		wg.Go(func() {
			for n := 0; ; n++ {
				select {
				case <-stop:
					return
				default:
				}
				text := fmt.Sprintf("%d-%d", i, n)
				tx, err := e.db.BeginTx(ctx, nil)
				if err != nil {
					t.Error(err)
					return
				}
				ref, err := e.s.PutBoundSecretTx(ctx, tx, []byte("owner"), []byte(text))
				if err == nil {
					err = tx.Commit()
				}
				if err != nil {
					_ = tx.Rollback()
					t.Error(err)
					return
				}
				mu.Lock()
				written[ref] = text
				mu.Unlock()
				select {
				case wrote <- struct{}{}:
				default:
				}
				if b, err := e.s.BoundSecret(ctx, e.db, fixed, []byte("owner")); err != nil || string(b) != "fixed" {
					t.Errorf("reading beside it: %q, %v", b, err)
					return
				}
			}
		})
	}
	for range 3 {
		// Three rekeys can be over before a writer got its first turn.
		select {
		case <-wrote:
		case <-time.After(30 * time.Second):
			t.Error("nothing was written beside it")
		}
		if _, _, err := e.s.Rekey(ctx, RekeyOptions{Passphrase: []byte(rekeyPass), Key: e.key, Owners: []SecretOwner{all}}); err != nil {
			t.Error(err)
		}
	}
	close(stop)
	wg.Wait()
	s := e.again()
	if err := s.UnsealWithKey(ctx, e.key); err != nil {
		t.Fatal(err)
	}
	for ref, text := range written {
		if e.read(t, s, ref) != text {
			t.Errorf("%s is another text", ref)
		}
	}
}
