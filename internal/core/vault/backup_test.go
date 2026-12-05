package vault

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var exportPass = []byte("a separate export passphrase")

// testOpen opens backups written with testCost.
var testOpen = backupOpen{floor: testCost, cost: testCost, derive: kdfParams.deriveKEK}

var testMeta = BackupMeta{AppVersion: "v1.0.0-test", SchemaVersion: 11}

func newBackupVault(t testing.TB) *Service {
	t.Helper()
	s, _ := newTestVault(t)
	if err := s.Initialize(t.Context(), InitOptions{Passphrase: pass}); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	return s
}

func makeBackup(t testing.TB, s *Service, snapshot []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	if _, err := s.WriteBackup(t.Context(), &out, bytes.NewReader(snapshot), testMeta, exportPass); err != nil {
		t.Fatalf("write backup: %v", err)
	}
	return out.Bytes()
}

// readBackup opens and reads a whole backup. The reader is closed by the
// test's cleanup.
func readBackup(t testing.TB, file, passphrase []byte) ([]byte, *BackupReader, error) {
	t.Helper()
	br, err := openBackup(t.Context(), bytes.NewReader(file), passphrase, testOpen)
	if err != nil {
		return nil, nil, err
	}
	t.Cleanup(func() { _ = br.Close() })
	plain, err := io.ReadAll(br)
	return plain, br, err
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// layout returns where the keys blob and the chunks start.
func layout(file []byte) (keysAt, chunksAt int) {
	hlen := int(binary.BigEndian.Uint32(file[len(backupMagic):]))
	keysAt = len(backupMagic) + 4 + hlen
	return keysAt, keysAt + backupKeysSize
}

const sealedChunk = backupChunkSize + backupTagSize

func TestBackupRoundTrip(t *testing.T) {
	t.Parallel()
	s := newBackupVault(t)
	secretID, err := s.PutSecret(t.Context(), []byte("bmc password"))
	if err != nil {
		t.Fatalf("put secret: %v", err)
	}
	for _, n := range []int{0, 1, backupChunkSize - 1, backupChunkSize, backupChunkSize + 1, 2*backupChunkSize + 5} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			snapshot := randomBytes(n)
			var out bytes.Buffer
			created := time.Date(2026, 12, 5, 10, 11, 12, 999, time.FixedZone("x", 3600))
			meta := testMeta
			meta.CreatedAt = created
			written, err := s.WriteBackup(t.Context(), &out, bytes.NewReader(snapshot), meta, exportPass)
			if err != nil {
				t.Fatalf("write: %v", err)
			}
			chunks := max(1, (n+backupChunkSize-1)/backupChunkSize)
			_, at := layout(out.Bytes())
			if want := at + n + chunks*backupTagSize; out.Len() != want {
				t.Errorf("file is %d bytes, want %d", out.Len(), want)
			}
			plain, br, err := readBackup(t, out.Bytes(), exportPass)
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			if !bytes.Equal(plain, snapshot) {
				t.Fatal("plaintext differs")
			}
			got := br.Meta()
			if got != written || !validBackupID(got.ID) || !got.CreatedAt.Equal(created.Truncate(time.Second)) ||
				got.AppVersion != testMeta.AppVersion || got.SchemaVersion != testMeta.SchemaVersion {
				t.Errorf("meta = %+v, written %+v", got, written)
			}
			// The DEK inside opens the vault's secrets.
			v, err := br.Vault(s.repo.(sqlRepository).db)
			if err != nil {
				t.Fatalf("vault: %v", err)
			}
			defer v.Seal()
			if p, err := v.GetSecret(t.Context(), secretID); err != nil || string(p) != "bmc password" {
				t.Errorf("secret through restored DEK = %q, %v", p, err)
			}
		})
	}
}

func TestBackupWrongPassphrase(t *testing.T) {
	t.Parallel()
	s := newBackupVault(t)
	file := makeBackup(t, s, []byte("snapshot"))
	for _, p := range [][]byte{[]byte("a separate export passphrasE"), pass, nil, bytes.Repeat([]byte("x"), MaxPassphraseLen+1)} {
		if _, _, err := readBackup(t, file, p); !errors.Is(err, ErrBackupUnreadable) {
			t.Errorf("passphrase %d bytes: %v, want ErrBackupUnreadable", len(p), err)
		}
	}
	if ErrBackupUnreadable.Error() != "wrong passphrase or damaged file" {
		t.Errorf("error text = %q", ErrBackupUnreadable)
	}
}

func TestBackupTampering(t *testing.T) {
	t.Parallel()
	s := newBackupVault(t)
	snapshot := randomBytes(2*backupChunkSize + 1000) // chunks 0 and 1 full, chunk 2 short
	file := makeBackup(t, s, snapshot)
	other := makeBackup(t, s, snapshot) // same passphrase, same contents
	keysAt, c0 := layout(file)
	chunk := func(f []byte, i int) []byte { return f[c0+i*sealedChunk : min(len(f), c0+(i+1)*sealedChunk)] }

	flip := func(at int) []byte {
		f := bytes.Clone(file)
		f[at] ^= 0x01
		return f
	}
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	// A header that still parses: one space inside the JSON object.
	hlen := keysAt - len(backupMagic) - 4
	spaced := cat([]byte(backupMagic), binary.BigEndian.AppendUint32(nil, uint32(hlen+1)), //nolint:gosec // test
		[]byte("{ "), file[len(backupMagic)+4+1:])
	// The same header with another app version.
	edited := bytes.Replace(file, []byte(`"v1.0.0-test"`), []byte(`"v1.0.1-test"`), 1)

	cases := map[string][]byte{
		"header whitespace":         spaced,
		"header value":              edited,
		"keys blob":                 flip(keysAt + 20),
		"keys nonce":                flip(keysAt),
		"first chunk":               flip(c0 + 7),
		"middle chunk":              flip(c0 + sealedChunk + 100),
		"last chunk":                flip(len(file) - 1),
		"cut after first chunk":     file[:c0+sealedChunk],
		"cut inside chunk":          file[:c0+sealedChunk+500],
		"cut inside last chunk":     file[:len(file)-3],
		"cut inside keys":           file[:keysAt+10],
		"no chunks":                 file[:c0],
		"appended byte":             cat(file, []byte{0}),
		"appended chunk":            cat(file, chunk(file, 2)),
		"chunks swapped":            cat(file[:c0], chunk(file, 1), chunk(file, 0), chunk(file, 2)),
		"chunk from other backup":   cat(file[:c0], chunk(other, 0), chunk(file, 1), chunk(file, 2)),
		"keys from other backup":    cat(file[:keysAt], other[keysAt:c0], file[c0:]),
		"last chunk dropped":        file[:c0+2*sealedChunk],
		"chunk repeated":            cat(file[:c0], chunk(file, 0), chunk(file, 0), chunk(file, 1), chunk(file, 2)),
		"header of other backup":    cat(other[:keysAt], file[keysAt:]),
		"other backup's last chunk": cat(file[:c0+2*sealedChunk], chunk(other, 2)),
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, _, err := readBackup(t, f, exportPass); !errors.Is(err, ErrBackupUnreadable) {
				t.Errorf("err = %v, want ErrBackupUnreadable", err)
			}
		})
	}
	if _, _, err := readBackup(t, file, exportPass); err != nil {
		t.Fatalf("untouched file: %v", err)
	}
}

// TestBackupReadStopsAtBadChunk checks that plaintext of a chunk is never
// returned unless it authenticated, and that the error stays.
func TestBackupReadStopsAtBadChunk(t *testing.T) {
	t.Parallel()
	s := newBackupVault(t)
	snapshot := randomBytes(backupChunkSize + 10)
	file := makeBackup(t, s, snapshot)
	_, c0 := layout(file)
	file[c0+sealedChunk+2] ^= 1
	br, err := openBackup(t.Context(), bytes.NewReader(file), exportPass, testOpen)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = br.Close() }()
	plain, err := io.ReadAll(br)
	if !errors.Is(err, ErrBackupUnreadable) || !bytes.Equal(plain, snapshot[:backupChunkSize]) {
		t.Fatalf("read %d bytes, %v", len(plain), err)
	}
	if _, err := br.Read(make([]byte, 1)); !errors.Is(err, ErrBackupUnreadable) {
		t.Errorf("second read: %v", err)
	}
	if _, err := br.Vault(nil); !errors.Is(err, ErrBackupIncomplete) {
		t.Errorf("vault after failure: %v", err)
	}
}

// rebuild replaces a backup's header with edit applied to its JSON.
func rebuild(t *testing.T, file []byte, edit func(map[string]any)) []byte {
	t.Helper()
	keysAt, _ := layout(file)
	var h map[string]any
	if err := json.Unmarshal(file[len(backupMagic)+4:keysAt], &h); err != nil {
		t.Fatalf("header: %v", err)
	}
	edit(h)
	raw, err := json.Marshal(h)
	if err != nil {
		t.Fatalf("header: %v", err)
	}
	return append(backupPrefix(raw), file[keysAt:]...)
}

func TestBackupHeaderBounds(t *testing.T) {
	t.Parallel()
	s := newBackupVault(t)
	file := makeBackup(t, s, []byte("snapshot"))
	set := func(k string, v any) func(map[string]any) { return func(h map[string]any) { h[k] = v } }
	kdf := func(k string, v any) func(map[string]any) {
		return func(h map[string]any) {
			params := h["kdf"].(map[string]any)
			// Real costs, so only the changed field is out of bounds.
			params["t"], params["m"], params["p"] = minCost.Time, minCost.MemoryKiB, minCost.Threads
			params[k] = v
		}
	}
	long := cat2(backupPrefix(bytes.Repeat([]byte(" "), maxBackupHeader+1)), file[len(backupPrefix(nil)):])

	cases := []struct {
		name  string
		file  []byte
		floor kdfCost
	}{
		{"header 4097 bytes", long, testCost},
		{"header length 0", append([]byte(backupMagic), 0, 0, 0, 0), testCost},
		{"header length huge", append([]byte(backupMagic), 0xff, 0xff, 0xff, 0xff), testCost},
		{"wrong magic", append([]byte("LUMARACK-BACKUQ\n"), file[len(backupMagic):]...), testCost},
		{"empty file", nil, testCost},
		{"short header", file[:30], testCost},
		{"version 2", rebuild(t, file, set("v", 2)), testCost},
		{"version missing", rebuild(t, file, func(h map[string]any) { delete(h, "v") }), testCost},
		{"chunk size 2 MiB", rebuild(t, file, set("chunk_size", 2<<20)), testCost},
		{"unknown field", rebuild(t, file, set("keys", "AAAA")), testCost},
		{"schema version 0", rebuild(t, file, set("schema_version", 0)), testCost},
		{"schema version huge", rebuild(t, file, set("schema_version", 1e6)), testCost},
		{"bad backup id", rebuild(t, file, set("backup_id", "../../etc")), testCost},
		{"bad created_at", rebuild(t, file, set("created_at", "yesterday")), testCost},
		{"control char in app version", rebuild(t, file, set("app_version", "v1\n")), testCost},
		{"long app version", rebuild(t, file, set("app_version", strings.Repeat("v", 65))), testCost},
		{"kdf t under floor", rebuild(t, file, kdf("t", 1)), minCost},
		{"kdf m over ceiling", rebuild(t, file, kdf("m", 2<<20)), minCost},
		{"kdf t over ceiling", rebuild(t, file, kdf("t", 11)), minCost},
		{"kdf p over uint8", rebuild(t, file, kdf("p", 300)), minCost},
		{"kdf algorithm", rebuild(t, file, kdf("alg", "argon2i")), minCost},
		{"kdf short salt", rebuild(t, file, kdf("salt", "AAAA")), minCost},
		{"kdf missing", rebuild(t, file, func(h map[string]any) { delete(h, "kdf") }), testCost},
		{"trailing JSON", append(backupPrefix([]byte(`{"v":1}{}`)), file[layoutKeys(file):]...), testCost},
		{"JSON array", append(backupPrefix([]byte(`[1]`)), file[layoutKeys(file):]...), testCost},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var runs atomic.Int32
			o := backupOpen{floor: c.floor, cost: testCost, derive: func(p kdfParams, b []byte) []byte {
				runs.Add(1)
				return p.deriveKEK(b)
			}}
			br, err := openBackup(t.Context(), bytes.NewReader(c.file), exportPass, o)
			if br != nil {
				_ = br.Close()
			}
			if !errors.Is(err, ErrBackupFormat) {
				t.Errorf("err = %v, want ErrBackupFormat", err)
			}
			if runs.Load() != 0 {
				t.Errorf("Argon2id ran %d times before the header was refused", runs.Load())
			}
		})
	}
	// A rebuilt but unchanged header parses, and then fails only on
	// authentication if its bytes differ.
	same := rebuild(t, file, func(map[string]any) {})
	if _, _, err := readBackup(t, same, exportPass); err != nil && !errors.Is(err, ErrBackupUnreadable) {
		t.Errorf("rebuilt header: %v", err)
	}
}

func cat2(a, b []byte) []byte { return append(bytes.Clone(a), b...) }

func layoutKeys(file []byte) int { k, _ := layout(file); return k }

func TestBackupPassphraseRules(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s := newBackupVault(t)
	write := func(s *Service, p []byte, meta BackupMeta) error {
		_, err := s.WriteBackup(ctx, io.Discard, bytes.NewReader([]byte("x")), meta, p)
		return err
	}
	cases := []struct {
		name string
		p    []byte
		want error
	}{
		{"empty", nil, ErrEmptyPassphrase},
		{"15 bytes", []byte("fifteen bytes!!"), ErrWeakPassphrase},
		{"too long", bytes.Repeat([]byte("x"), MaxPassphraseLen+1), ErrPassphraseTooLong},
		{"the unseal passphrase", pass, ErrExportPassphraseReused},
		{"16 bytes", []byte("sixteen bytes!!!"), nil},
		{"1024 bytes", bytes.Repeat([]byte("y"), MaxPassphraseLen), nil},
	}
	for _, c := range cases {
		if err := write(s, c.p, testMeta); !errors.Is(err, c.want) || (c.want == nil && err != nil) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	if MinExportPassphraseLen != 16 {
		t.Errorf("MinExportPassphraseLen = %d", MinExportPassphraseLen)
	}
	for _, m := range []BackupMeta{{SchemaVersion: 0}, {SchemaVersion: 10000}, {SchemaVersion: 1, AppVersion: "a b"}} {
		if err := write(s, exportPass, m); !errors.Is(err, ErrInvalidBackupMeta) {
			t.Errorf("meta %+v: %v", m, err)
		}
	}

	// A key-only vault has no passphrase to compare.
	k, _ := newTestVault(t)
	if err := k.Initialize(ctx, InitOptions{Key: key}); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	if err := write(k, pass, testMeta); err != nil {
		t.Errorf("key-only vault: %v", err)
	}

	s.Seal()
	if err := write(s, exportPass, testMeta); !errors.Is(err, ErrSealed) {
		t.Errorf("sealed: %v", err)
	}
}

func TestBackupRefusesKeyFileAsPassphrase(t *testing.T) {
	t.Parallel()
	s, _ := newTestVault(t)
	if err := s.Initialize(t.Context(), InitOptions{Key: key}); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	encoded := []byte(base64.StdEncoding.EncodeToString(key) + "\n")
	for _, p := range [][]byte{encoded, bytes.TrimSpace(encoded)} {
		_, err := s.WriteBackup(t.Context(), io.Discard, bytes.NewReader(nil), testMeta, p)
		if !errors.Is(err, ErrExportPassphraseReused) {
			t.Errorf("key file contents as export passphrase: %v", err)
		}
	}
	other := []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, keySize)))
	if _, err := s.WriteBackup(t.Context(), io.Discard, bytes.NewReader(nil), testMeta, other); err != nil {
		t.Errorf("another key's encoding: %v", err)
	}
}

// TestBackupAttemptLimit checks that the unseal-secret comparison is not a
// fast oracle: one attempt a minute, refusals included.
func TestBackupAttemptLimit(t *testing.T) {
	t.Parallel()
	s := newBackupVault(t)
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	s.backupGap = time.Minute
	write := func(p []byte) error {
		_, err := s.WriteBackup(t.Context(), io.Discard, bytes.NewReader(nil), testMeta, p)
		return err
	}
	if err := write(pass); !errors.Is(err, ErrExportPassphraseReused) {
		t.Fatalf("first guess: %v", err)
	}
	now = now.Add(59 * time.Second)
	for _, p := range [][]byte{pass, exportPass} {
		if err := write(p); !errors.Is(err, ErrBackupTooSoon) {
			t.Errorf("within a minute: %v", err)
		}
	}
	// Refused before the comparison: a short passphrase does not count.
	if err := write([]byte("short")); !errors.Is(err, ErrWeakPassphrase) {
		t.Errorf("short: %v", err)
	}
	now = now.Add(time.Second)
	if err := write(exportPass); err != nil {
		t.Errorf("after a minute: %v", err)
	}
}

// TestBackupHoldsNoPlaintext checks G2: neither the snapshot, the DEK nor
// any passphrase appears in the file.
func TestBackupHoldsNoPlaintext(t *testing.T) {
	t.Parallel()
	s := newBackupVault(t)
	var dek []byte
	_ = s.withDEK(func(d []byte) error { dek = bytes.Clone(d); return nil })
	marker := []byte("PLAINTEXT-SECRET-MARKER")
	snapshot := append(bytes.Repeat(marker, 1000), dek...)
	file := makeBackup(t, s, snapshot)
	for name, needle := range map[string][]byte{
		"marker": marker[:12], "dek": dek[:12], "export passphrase": exportPass[:12], "unseal passphrase": pass[:12],
	} {
		if bytes.Contains(file, needle) {
			t.Errorf("backup contains the %s", name)
		}
	}
}

func TestBackupRestoreSlots(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, db := newTestVault(t)
	if err := s.Initialize(ctx, InitOptions{Passphrase: pass}); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	secretID, err := s.PutSecret(ctx, []byte("ipmi secret"))
	if err != nil {
		t.Fatalf("put: %v", err)
	}
	file := makeBackup(t, s, []byte("snapshot"))
	newPass := []byte("the restored unseal passphrase")

	br, err := openBackup(ctx, bytes.NewReader(file), exportPass, testOpen)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = br.Close() }()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := br.RestoreSlotsTx(ctx, tx, InitOptions{Passphrase: newPass}); !errors.Is(err, ErrBackupIncomplete) {
		t.Fatalf("slots before EOF: %v", err)
	}
	if _, err := br.Vault(db.DB); !errors.Is(err, ErrBackupIncomplete) {
		t.Fatalf("vault before EOF: %v", err)
	}
	if _, err := io.Copy(io.Discard, br); err != nil {
		t.Fatalf("read: %v", err)
	}
	for _, bad := range []struct {
		opts InitOptions
		want error
	}{
		{InitOptions{}, ErrNoUnsealMethod},
		{InitOptions{Passphrase: []byte("short")}, ErrWeakPassphrase},
		{InitOptions{Key: []byte("short")}, ErrInvalidKey},
	} {
		if err := br.RestoreSlotsTx(ctx, tx, bad.opts); !errors.Is(err, bad.want) {
			t.Errorf("slots %v: %v, want %v", bad.opts, err, bad.want)
		}
	}
	newKey := bytes.Repeat([]byte{7}, keySize)
	if err := br.RestoreSlotsTx(ctx, tx, InitOptions{Passphrase: newPass, Key: newKey}); err != nil {
		t.Fatalf("slots: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	_ = br.Close()
	if _, err := br.Vault(db.DB); !errors.Is(err, ErrBackupIncomplete) {
		t.Errorf("vault after close: %v", err)
	}

	restored := New(db.DB)
	restored.cost, restored.floor = testCost, testCost
	if err := restored.UnsealWithPassphrase(ctx, pass); !errors.Is(err, ErrUnsealFailed) {
		t.Errorf("old passphrase: %v", err)
	}
	if err := restored.UnsealWithPassphrase(ctx, newPass); err != nil {
		t.Fatalf("new passphrase: %v", err)
	}
	if p, err := restored.GetSecret(ctx, secretID); err != nil || string(p) != "ipmi secret" {
		t.Errorf("secret = %q, %v", p, err)
	}
	restored.Seal()
	if err := restored.UnsealWithKey(ctx, newKey); err != nil {
		t.Errorf("new key: %v", err)
	}
	st, _ := restored.Status(ctx)
	if len(st.Modes) != 2 {
		t.Errorf("modes = %v", st.Modes)
	}
}

func TestBackupReaderRedact(t *testing.T) {
	t.Parallel()
	s := newBackupVault(t)
	br, err := openBackup(t.Context(), bytes.NewReader(makeBackup(t, s, []byte("x"))), exportPass, testOpen)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = br.Close() }()
	var out []string
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
		out = append(out, fmt.Sprintf(f, br))
	}
	b, _ := json.Marshal(br)
	var text bytes.Buffer
	slog.New(slog.NewTextHandler(&text, nil)).Info("r", "reader", br)
	out = append(out, string(b), text.String())
	for _, o := range out {
		if !strings.Contains(o, "vault.BackupReader") || strings.Contains(o, "dek") {
			t.Errorf("not redacted: %s", o)
		}
	}
}

// FuzzOpenBackup checks that no input panics, that errors are only the
// constant ones, and that plaintext is returned only from a valid file.
func FuzzOpenBackup(f *testing.F) {
	s := newBackupVault(f)
	valid := makeBackup(f, s, []byte("fuzz snapshot"))
	f.Add(valid)
	f.Add(valid[:len(valid)-1])
	f.Add(valid[:40])
	f.Add([]byte(backupMagic))
	f.Fuzz(func(t *testing.T, data []byte) {
		br, err := openBackup(t.Context(), bytes.NewReader(data), exportPass, testOpen)
		if err != nil {
			if !errors.Is(err, ErrBackupFormat) && !errors.Is(err, ErrBackupUnreadable) {
				t.Fatalf("open: unexpected error %v", err)
			}
			return
		}
		defer func() { _ = br.Close() }()
		plain, err := io.ReadAll(io.LimitReader(br, 4*backupChunkSize))
		// Workers build their own seed, so compare contents, not bytes:
		// only an untouched backup reads without error.
		if err == nil && string(plain) != "fuzz snapshot" {
			t.Fatalf("a changed file read without error: %q", plain)
		}
		if err != nil && !errors.Is(err, ErrBackupUnreadable) {
			t.Fatalf("read: unexpected error %v", err)
		}
	})
}
