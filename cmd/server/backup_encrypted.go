package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	ie "github.com/lumarack/lumarack/internal/core/importexport"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

// appVersion is the module version the binary was built from, for the
// encrypted backup header: at most 64 printable ASCII bytes, else
// "unknown".
func appVersion() string {
	v := "unknown"
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" {
		v = bi.Main.Version
	}
	if len(v) > 64 {
		return "unknown"
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x21 || v[i] > 0x7e {
			return "unknown"
		}
	}
	return v
}

// adminEncryptedBackup runs `lumarack admin backup --encrypted`: a
// snapshot of the database without sessions, sealed under an export
// passphrase typed twice, with the DEK inside so that it restores without
// the unseal secret (T6.1 Decision 5; G2, T7). The vault is unsealed here
// with the unseal passphrase or keyFile, so the server may be stopped.
// Every outcome is audited (actor cli); no passphrase is.
func adminEncryptedBackup(ctx context.Context, dataDir, out, keyFile string, aio adminIO) int {
	if !aio.console.IsTerminal() {
		return failf(aio.stderr, "an encrypted backup reads passphrases from a terminal only; run it in an interactive shell (with Docker: docker exec -it)")
	}
	path := filepath.Join(dataDir, dbFileName)
	if _, err := os.Stat(path); err != nil {
		return failf(aio.stderr, "no database at %s: %v", path, err)
	}
	// Opened without migrating: the copy is of the database as it is.
	db, err := store.Open(ctx, path)
	if err != nil {
		return failf(aio.stderr, "%s", storeError(err))
	}
	defer func() { _ = db.Close() }()
	log := audit.New(db.DB)
	custom := out != ""
	refuse := func(code, format string, a ...any) int {
		d := map[string]any{"kind": ie.BackupKindEncrypted, "reason": ie.BackupReasonManual, "error": code, "actor": "cli"}
		if custom {
			d["location"] = "custom"
		}
		_ = log.Append(ctx, audit.Event{Target: "backup", Action: ie.ActionBackupCreate, Result: "failure", Details: d})
		return failf(aio.stderr, format, a...)
	}

	vlt := vault.New(db.DB)
	defer vlt.Seal()
	if st, err := vlt.Status(ctx); err != nil {
		return refuse("error", "%s", storeError(err))
	} else if st.State == vault.StateUninitialized {
		return refuse("uninitialized", "the vault of %s is not set up; there is nothing to back up yet", dbPath(dataDir))
	}
	_, _ = fmt.Fprintf(aio.stderr, "Database: %s\n", dbPath(dataDir))
	_, _ = fmt.Fprintf(aio.stderr, "The export passphrase protects this backup on its own: without it the backup cannot be restored. "+
		"It must be %d to %d bytes and differ from the unseal passphrase.\n", vault.MinExportPassphraseLen, vault.MaxPassphraseLen)
	export, err := readNewSecret(aio.console, "Export passphrase")
	if err != nil {
		return refuse("invalid", "%v", err)
	}
	defer clear(export)
	if len(export) < vault.MinExportPassphraseLen || len(export) > vault.MaxPassphraseLen {
		return refuse("weak_passphrase", "the export passphrase must be %d to %d bytes; nothing was written",
			vault.MinExportPassphraseLen, vault.MaxPassphraseLen)
	}
	if code := cliUnseal(ctx, vlt, keyFile, aio); code != "" {
		return refuse(code, "%s; nothing was written", cliUnsealMessage(code, keyFile))
	}

	version, err := db.SchemaVersion(ctx)
	if err != nil {
		return refuse("error", "%s", storeError(err))
	}
	if !custom {
		dir, err := db.EnsureBackupDir()
		if err != nil {
			return refuse("error", "%v", err)
		}
		out = filepath.Join(dir, ie.EncryptedBackupName(time.Now(), version))
	}
	var meta vault.BackupMeta
	info, err := db.SealedBackup(ctx, out, func(ctx context.Context, w io.Writer, snapshot io.Reader) error {
		m, err := vlt.WriteBackup(ctx, w, snapshot, vault.BackupMeta{AppVersion: appVersion(), SchemaVersion: version}, export)
		meta = m
		return err
	})
	switch {
	case errors.Is(err, store.ErrBackupExists):
		return refuse("exists", "%s already exists; choose a new file, nothing was written", out)
	case errors.Is(err, vault.ErrExportPassphraseReused):
		return refuse("passphrase_reused", "the export passphrase must differ from the unseal passphrase; nothing was written")
	case err != nil:
		return refuse("error", "encrypted backup failed, nothing was kept: %s", storeError(err))
	}
	details := map[string]any{"actor": "cli", "backup_id": meta.ID}
	if custom {
		details["location"] = "custom"
	}
	f := ie.BackupFile{Name: info.Name, Size: info.Size, SHA256: info.SHA256}
	if err := log.Append(ctx, ie.BackupEvent("", ie.BackupKindEncrypted, ie.BackupReasonManual, f, details)); err != nil {
		_ = os.Remove(info.Path)
		return failf(aio.stderr, "recording the backup in the audit log failed, so it was deleted: %s", storeError(err))
	}
	_, _ = fmt.Fprintf(aio.stdout, "Encrypted backup written: %s\n%d bytes, SHA-256 %s, backup ID %s\n",
		info.Path, info.Size, info.SHA256, meta.ID)
	_, _ = fmt.Fprintln(aio.stderr, "It restores without the unseal passphrase or key file, with the export passphrase alone. "+
		"Keep the passphrase apart from the file (docs/RECOVERY.md).")
	return exitOK
}

// cliUnseal unseals vlt with the key in keyFile, or else with an unseal
// passphrase read from the console. It returns "" on success, or an audit
// error code.
func cliUnseal(ctx context.Context, vlt *vault.Service, keyFile string, aio adminIO) string {
	var err error
	if keyFile != "" {
		data, rerr := readFile(keyFile, maxKeyFileBytes, true)
		if rerr != nil {
			return "key_file"
		}
		key, perr := vault.ParseKeyBytes(data)
		clear(data)
		if perr != nil {
			return "key_file"
		}
		err = vlt.UnsealWithKey(ctx, key)
		clear(key)
	} else {
		p, rerr := aio.console.ReadSecret("Vault unseal passphrase: ")
		if rerr != nil {
			return "error"
		}
		err = vlt.UnsealWithPassphrase(ctx, p)
		clear(p)
	}
	switch {
	case err == nil:
		return ""
	case errors.Is(err, vault.ErrUnsealFailed), errors.Is(err, vault.ErrModeNotEnabled):
		return "unseal_failed"
	}
	return "error"
}

func cliUnsealMessage(code, keyFile string) string {
	switch {
	case code == "key_file":
		return fmt.Sprintf("cannot use %s as the vault key file (it must hold the key and be private to the server's user)", keyFile)
	case code == "unseal_failed" && keyFile != "":
		return fmt.Sprintf("%s does not unseal this vault", keyFile)
	case code == "unseal_failed":
		return "the unseal passphrase is wrong, or this vault has no passphrase slot (use --key-file)"
	}
	return "unsealing the vault failed"
}
