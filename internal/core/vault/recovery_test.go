package vault

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestRecoveryKeyText(t *testing.T) {
	t.Parallel()
	key := make([]byte, keySize)
	for i := range key {
		key[i] = byte(i * 7) // #nosec G115 -- test
	}
	text := formatRecoveryKey(key)
	if !bytes.HasPrefix(text, []byte("LRK1-")) || len(text) != 4+14*5 {
		t.Fatalf("text = %s", text)
	}
	s := string(text)
	for name, typed := range map[string]string{
		"as shown": s, "lower case": strings.ToLower(s), "no dashes": strings.ReplaceAll(s, "-", ""),
		"spaces and lines": " " + strings.ReplaceAll(s, "-", " \r\n ") + "\n", "no prefix": s[5:],
		"O for 0": strings.ReplaceAll(s[5:], "0", "O"), "l for 1": strings.ReplaceAll(s[5:], "1", "l"),
	} {
		got, err := ParseRecoveryKey([]byte(typed))
		if err != nil || !bytes.Equal(got, key) {
			t.Errorf("%s: %x, %v", name, got, err)
		}
	}
	// Every single wrong character, and every two neighbours swapped, is noticed.
	body := []byte(strings.ReplaceAll(s[5:], "-", ""))
	for i := range body {
		wrong := bytes.Clone(body)
		wrong[i] = recoveryAlphabet[(bytes.IndexByte([]byte(recoveryAlphabet), body[i])+1)%32]
		if _, err := ParseRecoveryKey(wrong); !errors.Is(err, ErrInvalidRecoveryKey) {
			t.Errorf("a wrong character at %d was accepted", i)
		}
		if i > 0 && body[i] != body[i-1] {
			swapped := bytes.Clone(body)
			swapped[i], swapped[i-1] = swapped[i-1], swapped[i]
			if _, err := ParseRecoveryKey(swapped); !errors.Is(err, ErrInvalidRecoveryKey) {
				t.Errorf("swapped characters at %d were accepted", i)
			}
		}
	}
	for _, bad := range []string{"", "LRK1", s[:len(s)-1], s + "0", "LRK2" + s[4:], strings.Repeat("U", 56),
		strings.Repeat("0", 4096), strings.Repeat("é", 28)} {
		if _, err := ParseRecoveryKey([]byte(bad)); !errors.Is(err, ErrInvalidRecoveryKey) {
			t.Errorf("%.20q was accepted", bad)
		}
	}
}

func FuzzParseRecoveryKey(f *testing.F) {
	f.Add([]byte("LRK1-0000"))
	f.Add(formatRecoveryKey(make([]byte, keySize)))
	f.Fuzz(func(t *testing.T, text []byte) {
		key, err := ParseRecoveryKey(text)
		if err != nil {
			return
		}
		again, err := ParseRecoveryKey(formatRecoveryKey(key))
		if len(key) != keySize || err != nil || !bytes.Equal(again, key) {
			t.Fatalf("%q does not survive a round trip", text)
		}
	})
}

func TestRecoveryKey(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, _ := newTestVault(t)
	if _, err := s.CreateRecoveryKey(ctx, pass, nil); !errors.Is(err, ErrSealed) {
		t.Fatalf("uninitialized: %v", err)
	}
	if err := s.Initialize(ctx, InitOptions{Passphrase: pass, Key: key}); err != nil {
		t.Fatal(err)
	}
	secretID, _ := s.PutSecret(ctx, []byte("kept"))
	if _, err := s.CreateRecoveryKey(ctx, []byte("a wrong passphrase"), nil); !errors.Is(err, ErrUnsealFailed) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	noAudit := errors.New("no audit")
	refuse := func(bool) TxHook { return func(context.Context, *sql.Tx) error { return noAudit } }
	if _, err := s.CreateRecoveryKey(ctx, pass, refuse); !errors.Is(err, noAudit) {
		t.Fatalf("without its event: %v", err)
	}
	if st, _ := s.Status(ctx); len(st.Modes) != 2 {
		t.Fatalf("a refused key left modes %v", st.Modes)
	}
	var replaced []bool
	note := func(r bool) TxHook {
		replaced = append(replaced, r)
		return func(context.Context, *sql.Tx) error { return nil }
	}
	first, err := s.CreateRecoveryKey(ctx, pass, note)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.CreateRecoveryKey(ctx, pass, note)
	if err != nil || len(replaced) != 2 || replaced[0] || !replaced[1] {
		t.Fatalf("second key: %v, replaced %v", err, replaced)
	}

	s.Seal()
	if _, err := s.PrepareUnsealWithRecoveryKey(ctx, first.Text()); !errors.Is(err, ErrUnsealFailed) {
		t.Fatalf("the replaced key: %v", err)
	}
	if _, err := s.PrepareUnsealWithRecoveryKey(ctx, []byte("LRK1-nope")); !errors.Is(err, ErrInvalidRecoveryKey) {
		t.Fatalf("a typing error: %v", err)
	}
	if err := s.SetPassphraseWithRecoveryKey(ctx, second.Text(), []byte("a new passphrase"), nil); !errors.Is(err, ErrSealed) {
		t.Fatalf("new passphrase while sealed: %v", err)
	}
	p, err := s.PrepareUnsealWithRecoveryKey(ctx, second.Text())
	if err != nil || s.unsealed() {
		t.Fatalf("prepare: %v", err)
	}
	if err := p.Commit(); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetSecret(ctx, secretID); err != nil || string(got) != "kept" {
		t.Fatalf("secret: %q, %v", got, err)
	}
	next := []byte("a new passphrase")
	if err := s.SetPassphraseWithRecoveryKey(ctx, first.Text(), next, nil); !errors.Is(err, ErrUnsealFailed) {
		t.Fatalf("new passphrase with the replaced key: %v", err)
	}
	if err := s.SetPassphraseWithRecoveryKey(ctx, second.Text(), []byte("short"), nil); !errors.Is(err, ErrWeakPassphrase) {
		t.Fatalf("weak passphrase: %v", err)
	}
	if err := s.SetPassphraseWithRecoveryKey(ctx, second.Text(), next, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.CheckPassphrase(ctx, pass); !errors.Is(err, ErrUnsealFailed) {
		t.Fatalf("the lost passphrase still works: %v", err)
	}
	// The keychain's slot was not touched, and the key still unseals.
	s.Seal()
	if err := s.UnsealWithKey(ctx, key); err != nil {
		t.Fatalf("key slot: %v", err)
	}
	if err := s.RemoveRecoveryKey(ctx, pass, nil); !errors.Is(err, ErrUnsealFailed) {
		t.Fatalf("remove with a wrong passphrase: %v", err)
	}
	if err := s.RemoveRecoveryKey(ctx, next, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveRecoveryKey(ctx, next, nil); !errors.Is(err, ErrModeNotEnabled) {
		t.Fatalf("second remove: %v", err)
	}
	s.Seal()
	if _, err := s.PrepareUnsealWithRecoveryKey(ctx, second.Text()); !errors.Is(err, ErrModeNotEnabled) {
		t.Fatalf("a revoked key: %v", err)
	}
}

// TestRecoverySlotIsBound: the wrapped copy of one slot opens in no other.
func TestRecoverySlotIsBound(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, db := newTestVault(t)
	if err := s.Initialize(ctx, InitOptions{Passphrase: pass, Key: key}); err != nil {
		t.Fatal(err)
	}
	k, err := s.CreateRecoveryKey(ctx, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := ParseRecoveryKey(k.Text())
	if _, err := db.ExecContext(ctx, `UPDATE vault_keys SET wrapped_dek = (SELECT wrapped_dek FROM vault_keys WHERE mode = 'recovery')
		WHERE mode = 'key'`); err != nil {
		t.Fatal(err)
	}
	s.Seal()
	if err := s.UnsealWithKey(ctx, raw); !errors.Is(err, ErrUnsealFailed) {
		t.Fatalf("a recovery copy opened as a key slot: %v", err)
	}
}

func TestRecoveryKeyRedacts(t *testing.T) {
	t.Parallel()
	k := RecoveryKey{text: formatRecoveryKey(make([]byte, keySize))}
	js, _ := json.Marshal(k)
	for _, out := range []string{fmt.Sprint(k), fmt.Sprintf("%#v %x %d %s", k, k, k, k), string(js), k.LogValue().String()} {
		if strings.Contains(out, "LRK1") || !strings.Contains(out, "REDACTED") {
			t.Errorf("printed as %s", out)
		}
	}
	k.Clear()
	if bytes.Contains(k.Text(), []byte("LRK1")) {
		t.Error("Clear left the key")
	}
}

// TestBackupRefusesRecoveryKey: a backup must not be sealed under it.
func TestBackupRefusesRecoveryKey(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, _ := newTestVault(t)
	s.backupGap = 0
	if err := s.Initialize(ctx, InitOptions{Passphrase: pass}); err != nil {
		t.Fatal(err)
	}
	k, err := s.CreateRecoveryKey(ctx, pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.WriteBackup(ctx, &bytes.Buffer{}, strings.NewReader("db"), BackupMeta{AppVersion: "1", SchemaVersion: 1}, k.Text())
	if !errors.Is(err, ErrExportPassphraseReused) {
		t.Fatalf("got %v", err)
	}
}

// TestRevokedProof: a secret that is revoked or changed while something it
// allowed is under way allows it no more.
func TestRevokedProof(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, db := newTestVault(t)
	if err := s.Initialize(ctx, InitOptions{Passphrase: pass}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateRecoveryKey(ctx, pass, nil); err != nil {
		t.Fatal(err)
	}
	recovery, err := s.slot(ctx, ModeRecovery)
	if err != nil {
		t.Fatal(err)
	}
	pw, err := s.slot(ctx, ModePassphrase)
	if err != nil {
		t.Fatal(err)
	}
	other := recovery
	other.WrappedDEK = append([]byte{1}, recovery.WrappedDEK...)
	newKey := keySlot{ID: "x", Mode: ModeKey, WrappedDEK: []byte{1}, KDFParams: []byte("{}")}
	for name, do := range map[string]func(proof keySlot) error{
		"reset":  func(p keySlot) error { return s.repo.replaceSlot(ctx, p, pw, pw, nil) },
		"create": func(p keySlot) error { return s.repo.putSlot(ctx, p, recovery, nil) },
		"revoke": func(p keySlot) error { return s.repo.deleteSlot(ctx, &p, ModeRecovery, nil) },
		"add":    func(p keySlot) error { return s.repo.insertSlot(ctx, p, newKey, nil) },
	} {
		if err := do(other); !errors.Is(err, ErrSlotChanged) {
			t.Errorf("%s with a secret that is gone: %v", name, err)
		}
	}
	var n int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM vault_keys`).Scan(&n); err != nil || n != 2 {
		t.Errorf("%d slots, %v", n, err)
	}
}
