package importexport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// CreateEncrypted writes an encrypted backup (T6.1 Decision 5; G2, T7,
// T53) under a name the server chooses, lumarack-<UTC>-v<schema>.lrbk,
// sealed by the vault under exportPassphrase, which stays owned by the
// caller (who clears it). The vault must be unsealed. Every outcome is
// audited, a passphrase that is an unseal secret as passphrase_reused; no
// passphrase is ever recorded.
//
// The file holds every stored credential under a passphrase the caller
// chose, so it needs what a reveal needs (T189): confirmedBy is how the user
// just proved again who they are, for the event. With none, a user who may
// make the backup gets ErrBackupUnconfirmed: the question, not a refusal, so
// it is no event.
func (b *Backups) CreateEncrypted(ctx context.Context, actorID string, exportPassphrase []byte, confirmedBy string) (BackupEntry, error) {
	ev := audit.Event{UserID: actorID, Target: "backup", Action: ActionBackupCreate, Result: "failure",
		Details: map[string]any{"kind": BackupKindEncrypted, "reason": BackupReasonManual}}
	if err := b.cfg.Authz.Authorize(ctx, actorID, rbac.PermManageVault, ""); err != nil {
		return BackupEntry{}, b.failed(ctx, ev, "forbidden", err)
	}
	if confirmedBy != "" {
		ev.Details["confirmed_by"] = confirmedBy
	}
	if len(exportPassphrase) < vault.MinExportPassphraseLen || len(exportPassphrase) > vault.MaxPassphraseLen {
		return BackupEntry{}, b.failed(ctx, ev, "weak_passphrase", ErrBackupPassphrase)
	}
	if confirmedBy == "" {
		return BackupEntry{}, ErrBackupUnconfirmed
	}
	if b.cfg.Vault == nil {
		return BackupEntry{}, b.failed(ctx, ev, "error", errors.New("no vault configured for encrypted backups"))
	}
	if !b.mu.TryLock() {
		return BackupEntry{}, b.failed(ctx, ev, "busy", ErrBackupBusy)
	}
	defer b.mu.Unlock()
	now := b.cfg.Now()
	if (!b.last.IsZero() && now.Sub(b.last) < backupGap) || (!b.lastSeal.IsZero() && now.Sub(b.lastSeal) < backupGap) {
		return BackupEntry{}, b.failed(ctx, ev, "too_soon", ErrBackupTooSoon)
	}
	// Refuse a sealed vault before taking a snapshot it cannot seal.
	if st, err := b.cfg.Vault.Status(ctx); err != nil {
		return BackupEntry{}, b.failed(ctx, ev, "error", err)
	} else if st.State != vault.StateUnsealed {
		return BackupEntry{}, b.failed(ctx, ev, "sealed", vault.ErrSealed)
	}
	// Every attempt from here on takes a snapshot and may reach the
	// vault's comparison with the unseal secrets, so one a minute, refused
	// or not, before any snapshot is taken.
	b.lastSeal = now

	// Detached, as for plain backups.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), backupTimeout)
	defer cancel()
	version, err := b.cfg.Store.SchemaVersion(ctx)
	if err != nil {
		return BackupEntry{}, b.failed(ctx, ev, "error", err)
	}
	created := b.cfg.Now().UTC().Truncate(time.Second)
	name := EncryptedBackupName(created, version)
	var meta vault.BackupMeta
	f, err := b.cfg.Store.SealedBackupNamed(ctx, name, func(ctx context.Context, w io.Writer, snapshot io.Reader) error {
		m, err := b.cfg.Vault.WriteBackup(ctx, w, snapshot,
			vault.BackupMeta{CreatedAt: created, AppVersion: b.cfg.AppVersion, SchemaVersion: version}, exportPassphrase)
		meta = m
		return err
	})
	if err != nil {
		code, err := sealRefusal(err)
		if code == "error" {
			ev.Details["file"] = name
		}
		return BackupEntry{}, b.failed(ctx, ev, code, err)
	}
	if err := b.cfg.Audit.Append(ctx, BackupEvent(actorID, BackupKindEncrypted, BackupReasonManual, f,
		map[string]any{"backup_id": meta.ID, "confirmed_by": confirmedBy})); err != nil {
		_ = b.cfg.Store.RemoveBackup(f.Name)
		return BackupEntry{}, fmt.Errorf("%w: %w", ErrNotAudited, err)
	}
	b.last = b.cfg.Now()
	return BackupEntry{Name: f.Name, Kind: BackupKindEncrypted, Reason: BackupReasonManual, Size: f.Size, Created: created}, nil
}

// sealRefusal maps a failed sealed backup to its audit code and the error
// to return.
func sealRefusal(err error) (string, error) {
	switch {
	case errors.Is(err, ErrBackupExists):
		return "busy", fmt.Errorf("%w: %w", ErrBackupBusy, err)
	case errors.Is(err, vault.ErrSealed):
		return "sealed", err
	case errors.Is(err, vault.ErrExportPassphraseReused):
		return "passphrase_reused", err
	case errors.Is(err, vault.ErrBackupTooSoon):
		return "too_soon", fmt.Errorf("%w: %w", ErrBackupTooSoon, err)
	case errors.Is(err, vault.ErrWeakPassphrase), errors.Is(err, vault.ErrPassphraseTooLong),
		errors.Is(err, vault.ErrEmptyPassphrase):
		return "weak_passphrase", fmt.Errorf("%w: %w", ErrBackupPassphrase, err)
	}
	return "error", err
}

// Open opens the encrypted backup name for download and audits it as
// backup.download. Only a .lrbk file whose name matches the server's
// pattern and is in the listing is served; a plain .db never is (T53). The
// name is never joined to a path here. The caller closes the reader.
func (b *Backups) Open(ctx context.Context, actorID, name string) (io.ReadCloser, BackupEntry, error) {
	ev := audit.Event{UserID: actorID, Target: "backup", Action: ActionBackupDownload, Result: "failure",
		Details: map[string]any{}}
	if err := b.cfg.Authz.Authorize(ctx, actorID, rbac.PermManageVault, ""); err != nil {
		return nil, BackupEntry{}, b.failed(ctx, ev, "forbidden", err)
	}
	if !encryptedName.MatchString(name) {
		return nil, BackupEntry{}, b.failed(ctx, ev, "not_found", ErrBackupNotFound)
	}
	ev.Target, ev.Details["file"] = "backup:"+name, name
	entries, err := b.list()
	if err != nil {
		return nil, BackupEntry{}, b.failed(ctx, ev, "error", err)
	}
	var entry BackupEntry
	for _, e := range entries {
		if e.Name == name && e.Kind == BackupKindEncrypted {
			entry = e
		}
	}
	if entry.Name == "" {
		return nil, BackupEntry{}, b.failed(ctx, ev, "not_found", ErrBackupNotFound)
	}
	rc, f, err := b.cfg.Store.OpenBackupFile(entry.Name)
	if errors.Is(err, ErrBackupNotFound) {
		return nil, BackupEntry{}, b.failed(ctx, ev, "not_found", err)
	}
	if err != nil {
		return nil, BackupEntry{}, b.failed(ctx, ev, "error", err)
	}
	// A file named like a backup but not one (a plain copy put there by
	// hand) is never served.
	head := make([]byte, len(vault.BackupMagic))
	if _, err := io.ReadFull(rc, head); err != nil || string(head) != vault.BackupMagic {
		_ = rc.Close()
		return nil, BackupEntry{}, b.failed(ctx, ev, "not_a_backup", ErrBackupNotFound)
	}
	rc = readCloser{io.MultiReader(bytes.NewReader(head), rc), rc}
	entry.Size = f.Size
	ev.Result, ev.Details["size"] = "success", f.Size
	if err := b.cfg.Audit.Append(ctx, ev); err != nil {
		_ = rc.Close()
		return nil, BackupEntry{}, fmt.Errorf("%w: %w", ErrNotAudited, err)
	}
	return rc, entry, nil
}

// EncryptedBackupName is the name of an encrypted backup taken at t of a
// database at schema version.
func EncryptedBackupName(t time.Time, version int) string {
	return fmt.Sprintf("lumarack-%s-v%04d.lrbk", t.UTC().Format(backupTimeLayout), version)
}

// readCloser reads from one reader and closes another.
type readCloser struct {
	io.Reader
	io.Closer
}
