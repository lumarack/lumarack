package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/alerts"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	ie "github.com/lumarack/lumarack/internal/core/importexport"
	"github.com/lumarack/lumarack/internal/core/schedule"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

// restoreTempPattern names the plaintext a restore decrypts into before
// it is checked and put in place.
const restoreTempPattern = ".restore-*.partial"

// adminRestore runs `lumarack admin restore`: it decrypts an encrypted
// backup (.lrbk) into a new, empty data directory, offline (T6.1
// Decision 5; G2, T7, T52). It opens only FILE and the directory: never
// a live database. The plaintext goes to a 0600 temporary file in the
// directory, is used only after the last chunk authenticated, is checked
// (integrity, schema version, one secret decrypting), gets fresh unseal
// slots, empty sessions and a backup.restore event, and only then is
// linked to the database name, which never replaces a file. Any failure
// leaves the directory as it was.
func adminRestore(ctx context.Context, args []string, aio adminIO) int {
	var keyFile string
	var keepUnseal bool
	var flags *flag.FlagSet
	dataDir, rest, code, ok := parseAdminArgs("lumarack admin restore", args, aio, func(fs *flag.FlagSet) {
		flags = fs
		fs.BoolVar(&keepUnseal, "keep-unseal", false, "keep the backup's own unseal passphrase and key slots")
		fs.StringVar(&keyFile, "key-file", "", "add a key slot for this key file")
	})
	if !ok {
		return code
	}
	// --data-dir is required: the default ./data is where a live database
	// usually is.
	dirGiven := false
	flags.Visit(func(f *flag.Flag) { dirGiven = dirGiven || f.Name == "data-dir" })
	if len(rest) != 1 || !dirGiven || (keepUnseal && keyFile != "") {
		_, _ = io.WriteString(aio.stderr, adminUsage)
		return exitUsage
	}
	if strings.ContainsAny(dataDir, "?#%") {
		return failf(aio.stderr, "the restore directory must not contain '?', '#' or '%%'")
	}
	if !aio.console.IsTerminal() {
		return failf(aio.stderr, "restore reads passphrases from a terminal only; run it in an interactive shell (with Docker: docker exec -it)")
	}

	var key []byte
	if keyFile != "" {
		data, err := readFile(keyFile, maxKeyFileBytes, true)
		if err == nil {
			key, err = vault.ParseKeyBytes(data)
			clear(data)
		}
		if err != nil {
			return failf(aio.stderr, "cannot use %s as the vault key file (it must hold a key and be private to the server's user)", keyFile)
		}
		defer clear(key)
	}

	// Refuse a wrong directory before any prompt; it is created and
	// checked again only after them (prepare).
	if exists, err := checkRestoreDir(dataDir); err != nil {
		return failf(aio.stderr, "%v", err)
	} else if exists {
		if err := refuseWidePermissions(dataDir); err != nil {
			return failf(aio.stderr, "%v", err)
		}
	}
	r := &restore{dir: dataDir, aio: aio}
	defer r.cleanup()
	return r.run(ctx, rest[0], keepUnseal, key)
}

// restore is one run of adminRestore; cleanup undoes everything it wrote
// unless it finished.
type restore struct {
	dir     string
	created bool // the directory was created by this run
	tmp     string
	tmpInfo fs.FileInfo // the temporary file as created
	// tmpFile stays open until the file is named or deleted, so that its
	// inode cannot be reused by a file put in its place (sameTemp).
	tmpFile *os.File
	done    bool
	aio     adminIO
}

func (r *restore) cleanup() {
	r.closeTemp()
	if r.done {
		return
	}
	if r.tmp != "" {
		for _, p := range []string{r.tmp, r.tmp + "-journal", r.tmp + "-wal", r.tmp + "-shm"} {
			_ = os.Remove(p)
		}
	}
	if r.created {
		_ = os.Remove(r.dir) // only if still empty
	}
}

// checkRestoreDir reports whether dir exists, and refuses it unless it is
// a real directory (not a link or junction) owned by this user and empty.
func checkRestoreDir(dir string) (exists bool, err error) {
	info, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("checking %s: %w", dir, err)
	}
	if info.Mode().Type() != fs.ModeDir {
		return true, fmt.Errorf("%s is not a directory (or is a link); restore needs a new or empty directory", dir)
	}
	if !ownedBySelf(info) {
		return true, fmt.Errorf("%s belongs to another user; restore into a directory of the server's user", dir)
	}
	f, err := os.Open(dir) // #nosec G304 -- the local admin's --data-dir
	if err != nil {
		return true, fmt.Errorf("checking %s: %w", dir, err)
	}
	names, err := f.Readdirnames(1)
	_ = f.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return true, fmt.Errorf("checking %s: %w", dir, err)
	}
	if len(names) > 0 {
		if strings.HasPrefix(names[0], ".restore-") {
			return true, fmt.Errorf("%s holds %s, left by an interrupted restore; delete it and try again", dir, names[0])
		}
		return true, fmt.Errorf("%s is not empty; restore never replaces data: give a new or empty directory", dir)
	}
	return true, nil
}

// prepare creates the directory (mode 0700; its parent must exist) unless
// it exists, and checks it again: a link put in its place or a directory
// of another user is refused.
func (r *restore) prepare() error {
	err := os.Mkdir(r.dir, 0o700)
	switch {
	case err == nil:
		r.created = true
	case !errors.Is(err, fs.ErrExist):
		return fmt.Errorf("creating %s (its parent directory must exist): %w", r.dir, err)
	}
	if _, err := checkRestoreDir(r.dir); err != nil {
		return err
	}
	return refuseWidePermissions(r.dir)
}

func (r *restore) closeTemp() {
	if r.tmpFile != nil {
		_ = r.tmpFile.Close()
		r.tmpFile = nil
	}
}

// sameTemp checks that the temporary file is still the one created, not
// replaced by another file or a link.
func (r *restore) sameTemp() error {
	now, err := os.Lstat(r.tmp)
	if err != nil || !now.Mode().IsRegular() || !os.SameFile(r.tmpInfo, now) {
		return errors.New("the temporary file was replaced while restoring")
	}
	return nil
}

func (r *restore) fail(format string, a ...any) int { return failf(r.aio.stderr, format, a...) }

// backupError is the operator's message for an OpenBackup or Read error:
// the vault's constant texts, so it tells nothing about which check
// failed.
func backupError(err error) string {
	switch {
	case errors.Is(err, vault.ErrBackupFormat):
		return vault.ErrBackupFormat.Error() + "; nothing was restored"
	case errors.Is(err, context.Canceled):
		return "restore interrupted; nothing was restored"
	}
	return vault.ErrBackupUnreadable.Error() + "; nothing was restored"
}

func (r *restore) run(ctx context.Context, file string, keepUnseal bool, key []byte) int {
	aio := r.aio
	f, err := os.Open(file) // #nosec G304 -- the local admin's backup file
	if err != nil {
		return r.fail("opening %s: %v", file, err)
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return r.fail("%s is not a regular file", file)
	}

	export, err := aio.console.ReadSecret("Export passphrase of the backup: ")
	if err != nil {
		return r.fail("reading the export passphrase: %v", err)
	}
	defer clear(export)
	_, _ = fmt.Fprintln(aio.stderr, "Checking the export passphrase...")
	h := sha256.New()
	src := io.TeeReader(f, h)
	rb, err := vault.OpenBackup(ctx, src, export)
	if err != nil {
		return r.fail("%s", backupError(err))
	}
	defer func() { _ = rb.Close() }()
	latest := store.LatestVersion()
	if v := rb.Meta().SchemaVersion; v > latest {
		return r.fail("the backup was made by a newer Lumarack (schema v%04d; this one knows up to v%04d); "+
			"restore it with that version or later; nothing was restored", v, latest)
	}

	var pass []byte
	if !keepUnseal {
		if pass, err = r.readUnsealPassphrase(key != nil, export); err != nil {
			return r.fail("%v; nothing was restored", err)
		}
		defer clear(pass)
	}

	// From here on Ctrl+C, a stop or a closed terminal cancels ctx, so the
	// plaintext and a directory made here are deleted.
	ctx, stop := signal.NotifyContext(ctx, restoreSignals()...)
	defer stop()
	if err := r.prepare(); err != nil {
		return r.fail("%v; nothing was restored", err)
	}
	_, _ = fmt.Fprintln(aio.stderr, "Decrypting...")
	if err := r.decrypt(ctx, rb); err != nil {
		if errors.Is(err, errRestoreWrite) {
			return r.fail("restore failed, nothing was kept: %v", err)
		}
		return r.fail("%s", backupError(err))
	}
	// Everything the reader used is hashed; anything after the final
	// chunk would have failed it.
	if n, err := io.Copy(io.Discard, src); err != nil || n != 0 {
		return r.fail("%s", backupError(vault.ErrBackupUnreadable))
	}
	sum := hex.EncodeToString(h.Sum(nil))

	if err := r.finish(ctx, rb, sum, keepUnseal, pass, key); err != nil {
		return r.fail("%v; nothing was restored", err)
	}
	if err := r.sameTemp(); err != nil {
		return r.fail("%v; nothing was restored", err)
	}
	final := filepath.Join(r.dir, dbFileName)
	if err := os.Link(r.tmp, final); errors.Is(err, fs.ErrExist) {
		return r.fail("a database appeared at %s while restoring (is a server running on this directory?); nothing was restored", final)
	} else if err != nil {
		return r.fail("naming the restored database: %v; nothing was restored", err)
	}
	r.done = true
	r.closeTemp()
	if err := os.Remove(r.tmp); err != nil {
		_, _ = fmt.Fprintf(aio.stderr, "warning: could not delete %s, a second name of the restored database: %v; delete it\n", r.tmp, err)
	}

	m := rb.Meta()
	_, _ = fmt.Fprintf(aio.stdout, "Backup %s (created %s, schema v%04d) restored into %s\nBackup file SHA-256 %s\n",
		m.ID, m.CreatedAt.Format(time.RFC3339), m.SchemaVersion, dbPath(r.dir), sum)
	unseal := "the new unseal passphrase"
	switch {
	case keepUnseal:
		unseal = "the backup's own unseal passphrase or key file"
	case pass == nil:
		unseal = "the key file"
	case key != nil:
		unseal = "the new unseal passphrase or the key file"
	}
	_, _ = fmt.Fprintf(aio.stderr, "Start the server with --data-dir %s and unseal it with %s. "+
		"An audit anchor from the old server newer than this backup reports truncation; "+
		"the backup.restore event records the backup's audit head (docs/RECOVERY.md).\n", r.dir, unseal)
	return exitOK
}

// readUnsealPassphrase reads the new unseal passphrase twice. With a key
// file it may be empty (nil: the key slot only). It must differ from the
// export passphrase, so the backup stays independent of the unseal secret.
func (r *restore) readUnsealPassphrase(haveKey bool, export []byte) ([]byte, error) {
	label := "New unseal passphrase"
	if haveKey {
		_, _ = fmt.Fprintln(r.aio.stderr, "Leave the new unseal passphrase empty to unseal with the key file only.")
	}
	p, err := readNewSecret(r.aio.console, label)
	if err != nil {
		return nil, err
	}
	switch {
	case len(p) == 0 && haveKey:
		return nil, nil
	case len(p) < vault.MinPassphraseLen || len(p) > vault.MaxPassphraseLen:
		clear(p)
		return nil, fmt.Errorf("the unseal passphrase must be %d to %d bytes", vault.MinPassphraseLen, vault.MaxPassphraseLen)
	case subtle.ConstantTimeCompare(p, export) == 1:
		clear(p)
		return nil, errors.New("the unseal passphrase must differ from the export passphrase")
	}
	return p, nil
}

// errRestoreWrite marks a failure to write the temporary file (disk full),
// as opposed to a backup that does not authenticate.
var errRestoreWrite = errors.New("writing the restored database")

// decrypt writes the backup's plaintext to a new 0600 temporary file in
// the directory, checking ctx between reads. It returns nil only after the
// reader returned io.EOF, so the last chunk authenticated.
func (r *restore) decrypt(ctx context.Context, rb *vault.BackupReader) error {
	out, err := os.CreateTemp(r.dir, restoreTempPattern) // 0600, O_EXCL
	if err != nil {
		return fmt.Errorf("%w: %w", errRestoreWrite, err)
	}
	r.tmp, r.tmpFile = out.Name(), out
	if r.tmpInfo, err = out.Stat(); err != nil {
		return fmt.Errorf("%w: %w", errRestoreWrite, err)
	}
	buf := make([]byte, 64<<10)
	defer clear(buf)
	err = func() error {
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			n, rerr := rb.Read(buf)
			if n > 0 {
				if _, werr := out.Write(buf[:n]); werr != nil {
					return fmt.Errorf("%w: %w", errRestoreWrite, werr)
				}
			}
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			if rerr != nil {
				return rerr
			}
		}
	}()
	if err == nil {
		if serr := out.Sync(); serr != nil {
			err = fmt.Errorf("%w: %w", errRestoreWrite, serr)
		}
	}
	// out stays open (tmpFile) until the file is named or deleted.
	return err
}

// finish checks the decrypted database and prepares it for its new home,
// all on the temporary file in the new directory: integrity, the schema
// version against the header and this binary, one secret decrypting with
// the backup's DEK, then fresh unseal slots (unless kept), no sessions and
// the backup.restore event in one transaction.
func (r *restore) finish(ctx context.Context, rb *vault.BackupReader, sum string, keepUnseal bool, pass, key []byte) error {
	if err := r.sameTemp(); err != nil {
		return err
	}
	db, err := store.OpenRestore(ctx, r.tmp)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	if err := db.IntegrityCheck(ctx); err != nil {
		return errors.New("the restored database failed its integrity check")
	}
	m := rb.Meta()
	version, err := db.SchemaVersion(ctx)
	if err != nil {
		return errors.New("the restored database has no schema version")
	}
	if version != m.SchemaVersion || version > store.LatestVersion() {
		return fmt.Errorf("the restored database's schema v%04d does not match its header (v%04d) or this version of Lumarack",
			version, m.SchemaVersion)
	}
	vlt, err := rb.Vault(db.DB)
	if err != nil {
		return err
	}
	defer vlt.Seal()
	if _, err := credential.CheckOneSecret(ctx, db.DB, vlt); err != nil {
		return errors.New("a credential secret in the backup does not decrypt with its key")
	}
	if keepUnseal {
		if st, err := vlt.Status(ctx); err != nil || len(st.Modes) == 0 {
			return errors.New("the backup has no unseal slot to keep; give a new passphrase or --key-file instead of --keep-unseal")
		}
	}

	log := audit.New(db.DB)
	head, err := log.Head(ctx)
	if err != nil {
		return err
	}
	chain := "ok"
	if rep, err := log.Verify(ctx); err != nil {
		return err
	} else if !rep.OK() {
		chain = "broken"
		_, _ = fmt.Fprintf(r.aio.stderr, "warning: the backup's audit chain is broken at seq %d (%s); it is restored as it is "+
			"and the backup.restore event records this\n", rep.BrokenAt, rep.Reason)
	}
	unseal := "replaced"
	if keepUnseal {
		unseal = "kept"
	}
	ev := audit.Event{Target: "backup:" + m.ID, Action: ie.ActionBackupRestore, Result: "success", Details: map[string]any{
		"actor": "cli", "backup_id": m.ID, "created_at": m.CreatedAt.Format(time.RFC3339), "app_version": m.AppVersion,
		"schema_version": m.SchemaVersion, "backup_head": head.String(), "backup_chain": chain, "sha256": sum,
		"unseal": unseal,
	}}

	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if !keepUnseal {
		if err := rb.RestoreSlotsTx(ctx, tx, vault.InitOptions{Passphrase: pass, Key: key}); err != nil {
			return fmt.Errorf("writing the new unseal slots: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions`); err != nil {
		return fmt.Errorf("clearing sessions: %w", err)
	}
	// Nothing logs in to a host or runs there by itself for two databases.
	if version >= 44 {
		if err := errors.Join(schedule.Restored(ctx, tx), alerts.Restored(ctx, tx)); err != nil {
			return err
		}
	}
	if err := log.AppendTx(ctx, tx, ev); err != nil {
		return fmt.Errorf("recording the restore: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing the restore: %w", err)
	}
	if err := db.Close(); err != nil {
		return fmt.Errorf("closing the restored database: %w", err)
	}
	return nil
}
