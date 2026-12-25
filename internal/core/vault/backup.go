package vault

import (
	"bufio"
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"time"

	"github.com/lumarack/lumarack/internal/id"
)

// Encrypted backup file (.lrbk), T6.1 Decision 5 (G2, T7, T52):
//
//	magic    "LUMARACK-BACKUP\n"                          16 bytes
//	hdr_len  uint32 big-endian, 1 to 4096
//	header   JSON {"v":1, "created_at", "backup_id", "app_version",
//	              "schema_version", "kdf":{alg,v,salt,t,m,p}, "chunk_size"}
//	keys     nonce ‖ GCM(KEK, DEK ‖ CEK)                  92 bytes
//	chunks   GCM(CEK, nonce = 11-byte counter ‖ last flag, aad = chunkAAD)
//
// KEK is Argon2id of the export passphrase with the header's parameters,
// which must lie between the vault's floor and ceiling. The keys blob binds
// the SHA-256 of magic ‖ hdr_len ‖ header; every chunk binds the SHA-256 of
// all of those and the keys blob. So any change to any byte before the
// chunks fails authentication, with no canonical JSON needed. The body is
// the STREAM construction: a fresh random CEK per file, a counter nonce and
// a final-chunk flag, so truncation, reordering, appending and chunks from
// another file all fail. The DEK never encrypts the stream.

const (
	backupMagic      = "LUMARACK-BACKUP\n"
	backupVersion    = 1
	backupChunkSize  = 1 << 20
	maxBackupHeader  = 4096
	backupKeysPlain  = 2 * keySize
	backupKeysSize   = nonceSize + backupKeysPlain + 16 // GCM tag
	backupTagSize    = 16
	maxAppVersionLen = 64
	maxSchemaVersion = 9999
	backupKeysAAD    = "lumarack/backup/v1/keys"
	backupChunkAAD   = "lumarack/backup/v1/chunk"
)

// backupAttemptGap is the least time between encrypted backups of one
// vault; see Service.backupGap.
const backupAttemptGap = time.Minute

// BackupMagic starts every encrypted backup file.
const BackupMagic = backupMagic

// MinExportPassphraseLen is the shortest export passphrase. It is stricter
// than the unseal passphrase, because a backup file may be copied anywhere
// and attacked offline with no rate limit. MaxPassphraseLen bounds it too.
const MinExportPassphraseLen = 16

// Backup errors. Their texts are constant and carry no detail.
var (
	// ErrBackupFormat means the file is not a Lumarack backup, or its
	// header is out of bounds or of a version this build cannot read. It
	// is the only distinct error before the passphrase is tried.
	ErrBackupFormat = errors.New("not a Lumarack backup, or a backup format this version cannot read")
	// ErrBackupUnreadable is every failure after the header checks: a
	// wrong passphrase, tampering, truncation or any other damage, with no
	// hint which.
	ErrBackupUnreadable = errors.New("wrong passphrase or damaged file")
	// ErrExportPassphraseReused means the export passphrase also unwraps
	// the vault's unseal passphrase slot; a backup must not depend on it.
	ErrExportPassphraseReused = errors.New("the export passphrase must differ from the unseal passphrase")
	// ErrBackupIncomplete means the backup was not read and authenticated
	// to its end, or the reader was closed.
	ErrBackupIncomplete = errors.New("the backup has not been read to its authenticated end")
	// ErrBackupTooSoon means an encrypted backup of this vault was tried
	// less than a minute ago. Every attempt that reaches the comparison
	// with the unseal secrets counts, refused or not, so the comparison
	// cannot be used to guess the unseal passphrase quickly.
	ErrBackupTooSoon = errors.New("an encrypted backup was tried less than a minute ago")
	// ErrInvalidBackupMeta is a programming error: metadata out of bounds.
	ErrInvalidBackupMeta = errors.New("backup metadata is invalid")
)

// BackupMeta is the clear-text metadata in a backup's header. It holds no
// secret; it is authenticated, but readable without the passphrase.
type BackupMeta struct {
	// ID is a UUIDv7 that WriteBackup chooses.
	ID            string
	CreatedAt     time.Time
	AppVersion    string
	SchemaVersion int
}

// backupHeader is the header JSON.
type backupHeader struct {
	Version       int             `json:"v"`
	CreatedAt     string          `json:"created_at"`
	BackupID      string          `json:"backup_id"`
	AppVersion    string          `json:"app_version"`
	SchemaVersion int             `json:"schema_version"`
	KDF           json.RawMessage `json:"kdf"`
	ChunkSize     int             `json:"chunk_size"`
}

func checkExportPassphrase(p []byte) error {
	switch {
	case len(p) == 0:
		return ErrEmptyPassphrase
	case len(p) < MinExportPassphraseLen:
		return ErrWeakPassphrase
	case len(p) > MaxPassphraseLen:
		return ErrPassphraseTooLong
	}
	return nil
}

func validAppVersion(v string) bool {
	if len(v) > maxAppVersionLen {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x21 || v[i] > 0x7e {
			return false
		}
	}
	return true
}

// validBackupID accepts the form id.New produces: lowercase hex UUID.
func validBackupID(v string) bool {
	if len(v) != 36 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

// WriteBackup writes snapshot (a database copy) to w as an encrypted
// backup under exportPassphrase, with the vault's DEK inside so that the
// backup restores without the unseal passphrase or key. The vault must be
// unsealed. The export passphrase must be MinExportPassphraseLen to
// MaxPassphraseLen bytes and must not unwrap the vault's passphrase slot
// (one Argon2id run), nor be a key that unwraps its key slot
// (ErrExportPassphraseReused). That answer tells the caller whether a
// candidate is an unseal secret, so attempts that reach it are limited to
// one a minute per vault (ErrBackupTooSoon); callers audit refusals too.
// meta's ID is ignored and chosen here; a zero CreatedAt means now. It
// returns the metadata written. On error, w holds a partial file the
// caller deletes.
func (s *Service) WriteBackup(ctx context.Context, w io.Writer, snapshot io.Reader, meta BackupMeta, exportPassphrase []byte) (BackupMeta, error) {
	if err := checkExportPassphrase(exportPassphrase); err != nil {
		return BackupMeta{}, err
	}
	if !validAppVersion(meta.AppVersion) || meta.SchemaVersion < 1 || meta.SchemaVersion > maxSchemaVersion {
		return BackupMeta{}, ErrInvalidBackupMeta
	}
	if !s.unsealed() {
		return BackupMeta{}, ErrSealed
	}
	if err := s.takeBackupTurn(); err != nil {
		return BackupMeta{}, err
	}
	if err := s.refuseUnsealSecret(ctx, exportPassphrase); err != nil {
		return BackupMeta{}, err
	}

	keys := make([]byte, backupKeysPlain) // DEK ‖ CEK
	defer zero(keys)
	if err := s.withDEK(func(dek []byte) error { copy(keys, dek); return nil }); err != nil {
		return BackupMeta{}, err
	}
	// The snapshot and the key must belong together. A copy made here is one of
	// after or before a new data key, never of both: Backups makes none while
	// one is made, and this finds one that another process made.
	if err := s.current(ctx); err != nil {
		return BackupMeta{}, err
	}
	_, _ = rand.Read(keys[keySize:])

	meta.ID = id.New()
	if meta.CreatedAt.IsZero() {
		meta.CreatedAt = s.now()
	}
	meta.CreatedAt = meta.CreatedAt.UTC().Truncate(time.Second)
	params := newKDFParams(s.cost)
	rawKDF, err := json.Marshal(params)
	if err != nil {
		return BackupMeta{}, fmt.Errorf("encoding kdf params: %w", err)
	}
	header, err := json.Marshal(backupHeader{
		Version: backupVersion, CreatedAt: meta.CreatedAt.Format(time.RFC3339), BackupID: meta.ID,
		AppVersion: meta.AppVersion, SchemaVersion: meta.SchemaVersion, KDF: rawKDF, ChunkSize: backupChunkSize,
	})
	if err != nil {
		return BackupMeta{}, fmt.Errorf("encoding backup header: %w", err)
	}
	if len(header) > maxBackupHeader {
		return BackupMeta{}, ErrInvalidBackupMeta
	}
	prefix := backupPrefix(header)

	kek, err := s.deriveKEK(ctx, params, exportPassphrase)
	if err != nil {
		return BackupMeta{}, err
	}
	nonce, sealed, err := encrypt(kek, keys, keysAAD(prefix))
	zero(kek)
	if err != nil {
		return BackupMeta{}, fmt.Errorf("sealing backup keys: %w", err)
	}
	blob := append(nonce, sealed...)
	gcm, err := newGCM(keys[keySize:])
	if err != nil {
		return BackupMeta{}, err
	}
	if _, err := w.Write(prefix); err != nil {
		return BackupMeta{}, fmt.Errorf("writing backup: %w", err)
	}
	if _, err := w.Write(blob); err != nil {
		return BackupMeta{}, fmt.Errorf("writing backup: %w", err)
	}
	if err := writeChunks(ctx, w, snapshot, gcm, chunkAAD(prefix, blob)); err != nil {
		return BackupMeta{}, err
	}
	if err := s.current(ctx); err != nil {
		return BackupMeta{}, err
	}
	return meta, nil
}

// takeBackupTurn allows one encrypted backup attempt per backupGap.
func (s *Service) takeBackupTurn() error {
	s.backupMu.Lock()
	defer s.backupMu.Unlock()
	now := s.now()
	if d := now.Sub(s.lastCheck); !s.lastCheck.IsZero() && d >= 0 && d < s.backupGap {
		return ErrBackupTooSoon
	}
	s.lastCheck = now
	return nil
}

// refuseUnsealSecret returns ErrExportPassphraseReused if p unwraps the
// passphrase slot, or is a key (as in a key file, or a recovery key) that
// unwraps the key or the recovery slot. A mode that is not enabled has nothing to compare.
func (s *Service) refuseUnsealSecret(ctx context.Context, p []byte) error {
	slots, err := s.repo.keySlots(ctx)
	if err != nil {
		return err
	}
	for _, slot := range slots {
		switch slot.Mode {
		case ModeKey:
			k, err := ParseKeyBytes(p)
			if err != nil {
				continue
			}
			dek, err := unwrapDEK(k, slot.WrappedDEK, ModeKey)
			zero(k)
			if err == nil {
				zero(dek)
				return ErrExportPassphraseReused
			}
		case ModeRecovery:
			k, err := ParseRecoveryKey(p)
			if err != nil {
				continue
			}
			dek, err := unwrapDEK(k, slot.WrappedDEK, ModeRecovery)
			zero(k)
			if err == nil {
				zero(dek)
				return ErrExportPassphraseReused
			}
		case ModePassphrase:
			dek, err := s.unwrapPassphrase(ctx, slot, p)
			switch {
			case err == nil:
				zero(dek)
				return ErrExportPassphraseReused
			case !errors.Is(err, ErrUnsealFailed):
				return err
			}
		}
	}
	return nil
}

// backupPrefix is magic ‖ hdr_len ‖ header.
func backupPrefix(header []byte) []byte {
	p := make([]byte, 0, len(backupMagic)+4+len(header))
	p = append(p, backupMagic...)
	p = binary.BigEndian.AppendUint32(p, uint32(len(header))) // #nosec G115 -- at most maxBackupHeader
	return append(p, header...)
}

func keysAAD(prefix []byte) []byte {
	h := sha256.Sum256(prefix)
	return append([]byte(backupKeysAAD), h[:]...)
}

func chunkAAD(prefix, keys []byte) []byte {
	h := sha256.New()
	h.Write(prefix)
	h.Write(keys)
	return h.Sum([]byte(backupChunkAAD))
}

// chunkNonce is the 11-byte big-endian counter and the final-chunk flag.
func chunkNonce(counter uint64, last bool) []byte {
	n := make([]byte, nonceSize)
	binary.BigEndian.PutUint64(n[3:11], counter)
	if last {
		n[11] = 1
	}
	return n
}

// nextChunk reads up to len(buf) bytes from r and reports whether they are
// the last: a short read, or a full one with nothing after it.
func nextChunk(r *bufio.Reader, buf []byte) (n int, last bool, err error) {
	n, err = io.ReadFull(r, buf)
	switch {
	case err == nil:
		if _, perr := r.Peek(1); errors.Is(perr, io.EOF) {
			return n, true, nil
		} else if perr != nil {
			return n, false, perr
		}
		return n, false, nil
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return n, true, nil
	}
	return n, false, err
}

func writeChunks(ctx context.Context, w io.Writer, snapshot io.Reader, gcm cipher.AEAD, aad []byte) error {
	src := bufio.NewReader(snapshot)
	plain := make([]byte, backupChunkSize)
	defer zero(plain)
	out := make([]byte, 0, backupChunkSize+backupTagSize)
	for counter := uint64(0); ; counter++ {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("writing backup: %w", err)
		}
		n, last, err := nextChunk(src, plain)
		if err != nil {
			return fmt.Errorf("reading snapshot: %w", err)
		}
		out = gcm.Seal(out[:0], chunkNonce(counter, last), plain[:n], aad)
		if _, err := w.Write(out); err != nil {
			return fmt.Errorf("writing backup: %w", err)
		}
		if last {
			return nil
		}
	}
}

// backupOpen tunes OpenBackup for tests.
type backupOpen struct {
	floor  kdfCost // minimum accepted KDF cost
	cost   kdfCost // for slots written by RestoreSlotsTx
	derive func(kdfParams, []byte) []byte
}

var defaultBackupOpen = backupOpen{floor: minCost, cost: defaultCost, derive: kdfParams.deriveKEK}

// OpenBackup reads a backup's header and keys from r and returns a reader
// of its plaintext. The header is checked within its bounds, and the KDF
// parameters against the vault's floor and ceiling, before any Argon2id
// run (ErrBackupFormat); every later failure is ErrBackupUnreadable. The
// caller must Close the reader.
//
// It is for the offline restore CLI: its Argon2id run takes up to the
// vault's ceiling (1 GiB) and is not limited by the vault's concurrency
// semaphore, so a server path must not call it.
func OpenBackup(ctx context.Context, r io.Reader, exportPassphrase []byte) (*BackupReader, error) {
	return openBackup(ctx, r, exportPassphrase, defaultBackupOpen)
}

func openBackup(ctx context.Context, r io.Reader, exportPassphrase []byte, o backupOpen) (*BackupReader, error) {
	src := bufio.NewReaderSize(r, 64<<10)
	head := make([]byte, len(backupMagic)+4)
	if _, err := io.ReadFull(src, head); err != nil || string(head[:len(backupMagic)]) != backupMagic {
		return nil, ErrBackupFormat
	}
	hlen := binary.BigEndian.Uint32(head[len(backupMagic):])
	if hlen == 0 || hlen > maxBackupHeader {
		return nil, ErrBackupFormat
	}
	header := make([]byte, hlen)
	if _, err := io.ReadFull(src, header); err != nil {
		return nil, ErrBackupFormat
	}
	meta, params, err := parseBackupHeader(header, o.floor)
	if err != nil {
		return nil, err
	}
	blob := make([]byte, backupKeysSize)
	if _, err := io.ReadFull(src, blob); err != nil {
		return nil, ErrBackupUnreadable
	}
	if len(exportPassphrase) == 0 || len(exportPassphrase) > MaxPassphraseLen {
		return nil, ErrBackupUnreadable
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("opening backup: %w", err)
	}

	prefix := backupPrefix(header)
	kek := o.derive(params, exportPassphrase)
	keys, err := decrypt(kek, blob[:nonceSize], blob[nonceSize:], keysAAD(prefix))
	zero(kek)
	if err != nil || len(keys) != backupKeysPlain {
		zero(keys)
		return nil, ErrBackupUnreadable
	}
	gcm, err := newGCM(keys[keySize:])
	zero(keys[keySize:])
	if err != nil {
		zero(keys)
		return nil, ErrBackupUnreadable
	}
	return &BackupReader{
		meta: meta, src: src, gcm: gcm, aad: chunkAAD(prefix, blob), cost: o.cost,
		dek:     keys[:keySize:keySize],
		buf:     make([]byte, backupChunkSize+backupTagSize),
		backing: make([]byte, backupChunkSize),
	}, nil
}

// parseBackupHeader checks the header strictly: known fields only, one
// JSON object, version 1, the fixed chunk size, and KDF parameters within
// the floor and the vault's ceiling.
func parseBackupHeader(raw []byte, floor kdfCost) (BackupMeta, kdfParams, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var h backupHeader
	if err := dec.Decode(&h); err != nil {
		return BackupMeta{}, kdfParams{}, ErrBackupFormat
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return BackupMeta{}, kdfParams{}, ErrBackupFormat
	}
	created, err := time.Parse(time.RFC3339, h.CreatedAt)
	if err != nil || h.Version != backupVersion || h.ChunkSize != backupChunkSize || !validBackupID(h.BackupID) ||
		!validAppVersion(h.AppVersion) || h.SchemaVersion < 1 || h.SchemaVersion > maxSchemaVersion {
		return BackupMeta{}, kdfParams{}, ErrBackupFormat
	}
	params, err := parseKDFParams(h.KDF, floor)
	if err != nil {
		return BackupMeta{}, kdfParams{}, ErrBackupFormat
	}
	return BackupMeta{ID: h.BackupID, CreatedAt: created.UTC(), AppVersion: h.AppVersion, SchemaVersion: h.SchemaVersion},
		params, nil
}

// BackupReader returns a backup's plaintext chunk by chunk. Each chunk is
// authenticated before it is returned, but only io.EOF proves that the
// whole file is there: a caller writes the plaintext to a temporary file
// and uses it only after Read returned io.EOF. The DEK inside is used only
// by RestoreSlotsTx and Vault, which refuse to run before that. It formats
// and logs redacted. It is not safe for concurrent use: call Close only
// after every other call has returned.
type BackupReader struct {
	meta    BackupMeta
	src     *bufio.Reader
	gcm     cipher.AEAD
	aad     []byte
	cost    kdfCost
	counter uint64
	buf     []byte // one ciphertext chunk
	plain   []byte // the current chunk's plaintext not yet returned
	backing []byte // plain's array, zeroed on Close
	dek     []byte
	done    bool  // the final chunk authenticated
	err     error // sticky
}

// Meta returns the header metadata. It is authenticated only once Read
// has returned io.EOF.
func (b *BackupReader) Meta() BackupMeta { return b.meta }

// Read implements io.Reader. Any authentication failure is
// ErrBackupUnreadable, and stays so.
func (b *BackupReader) Read(p []byte) (int, error) {
	for len(b.plain) == 0 {
		if b.err != nil {
			return 0, b.err
		}
		if b.done {
			return 0, io.EOF
		}
		b.err = b.readChunk()
	}
	n := copy(p, b.plain)
	b.plain = b.plain[n:]
	return n, nil
}

func (b *BackupReader) readChunk() error {
	if b.gcm == nil {
		return ErrBackupIncomplete // closed
	}
	n, last, err := nextChunk(b.src, b.buf)
	if err != nil {
		return fmt.Errorf("reading backup: %w", err)
	}
	if n < backupTagSize {
		return ErrBackupUnreadable
	}
	out, err := b.gcm.Open(b.backing[:0], chunkNonce(b.counter, last), b.buf[:n], b.aad)
	// A final chunk is empty only when the whole backup is.
	if err != nil || (last && len(out) == 0 && b.counter > 0) {
		return ErrBackupUnreadable
	}
	b.counter++
	b.plain, b.done = out, last
	return nil
}

// complete reports whether the whole file authenticated and the reader is
// open.
func (b *BackupReader) complete() bool {
	return b.done && b.err == nil && b.dek != nil
}

// RestoreSlotsTx replaces every vault_keys row, through tx, with fresh
// slots wrapping the backup's DEK for the unseal methods in opts (at least
// one, checked as Initialize does). A restore that keeps the backup's own
// slots does not call it. It refuses before the backup was read to its
// authenticated end (ErrBackupIncomplete).
func (b *BackupReader) RestoreSlotsTx(ctx context.Context, tx *sql.Tx, opts InitOptions) error {
	if !b.complete() {
		return ErrBackupIncomplete
	}
	if opts.Passphrase == nil && opts.Key == nil {
		return ErrNoUnsealMethod
	}
	if opts.Passphrase != nil {
		if err := checkPassphrase(opts.Passphrase); err != nil {
			return err
		}
	}
	if opts.Key != nil && len(opts.Key) != keySize {
		return ErrInvalidKey
	}
	var slots []keySlot
	if opts.Passphrase != nil {
		s := &Service{cost: b.cost, kdf: make(chan struct{}, 1)}
		slot, err := s.passphraseSlot(ctx, id.New(), opts.Passphrase, b.dek)
		if err != nil {
			return err
		}
		slots = append(slots, slot)
	}
	if opts.Key != nil {
		wrapped, err := wrapDEK(opts.Key, b.dek, ModeKey)
		if err != nil {
			return fmt.Errorf("wrapping key: %w", err)
		}
		slots = append(slots, keySlot{ID: id.New(), Mode: ModeKey, WrappedDEK: wrapped, KDFParams: []byte("{}")})
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM vault_keys`); err != nil {
		return fmt.Errorf("replacing vault keys: %w", err)
	}
	for _, s := range slots {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO vault_keys (id, mode, wrapped_dek, kdf_params) VALUES (?, ?, ?, ?)`,
			s.ID, string(s.Mode), s.WrappedDEK, string(s.KDFParams)); err != nil {
			return fmt.Errorf("replacing vault keys: %w", err)
		}
	}
	return nil
}

// Vault returns a vault on the restored database db, unsealed with a copy
// of the backup's DEK, so a restore can check that secrets decrypt before
// it finishes. The caller seals it when done. It refuses before the backup
// was read to its authenticated end.
func (b *BackupReader) Vault(db *sql.DB) (*Service, error) {
	if !b.complete() {
		return nil, ErrBackupIncomplete
	}
	s := New(db)
	s.cost = b.cost
	s.setDEK(bytes.Clone(b.dek), 0) // it only reads
	return s, nil
}

// Close zeroes the DEK and the plaintext buffer. The reader cannot be used
// afterwards.
func (b *BackupReader) Close() error {
	zero(b.dek)
	b.dek = nil
	zero(b.backing)
	b.plain, b.backing, b.gcm = nil, nil, nil
	return nil
}

func (b *BackupReader) String() string { return "vault.BackupReader" }

// GoString implements fmt.GoStringer for %#v.
func (b *BackupReader) GoString() string { return b.String() }

// Format writes the redacted form for every verb.
func (b *BackupReader) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, b.String()) }

// LogValue implements slog.LogValuer.
func (b *BackupReader) LogValue() slog.Value { return slog.StringValue(b.String()) }

// MarshalJSON encodes the redacted form.
func (b *BackupReader) MarshalJSON() ([]byte, error) { return json.Marshal(b.String()) }
