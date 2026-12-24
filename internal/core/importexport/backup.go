package importexport

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Backup audit actions, kinds and reasons (T6.1 Decisions 5 to 8).
const (
	ActionBackupCreate   = "backup.create"
	ActionBackupDownload = "backup.download"
	// ActionBackupRestore is written by the offline restore CLI into the
	// restored database.
	ActionBackupRestore = "backup.restore"

	BackupKindDB        = "db"
	BackupKindEncrypted = "encrypted"

	BackupReasonManual = "manual"
	// BackupReasonRekey: before the vault got a new data key.
	BackupReasonRekey        = "before_new_data_key"
	BackupReasonPreMigration = "pre_migration"
)

// backupTimeLayout is the UTC time in backup names; store.BackupTimeLayout
// is the same.
const backupTimeLayout = "20060102T150405Z"

// Backup service errors. Their texts are constant.
var (
	ErrBackupBusy = errors.New("another backup is running")
	// ErrBackupFirst: the backup before a change failed, so nothing changed.
	ErrBackupFirst   = errors.New("the backup before the change failed")
	ErrBackupKind    = errors.New("backup kind is not supported")
	ErrBackupTooSoon = errors.New("a backup was taken less than a minute ago")
	// ErrBackupExists is what a Snapshotter returns for a name in use.
	ErrBackupExists = errors.New("backup file already exists")
	// ErrBackupPassphrase means the export passphrase is shorter than
	// vault.MinExportPassphraseLen or longer than vault.MaxPassphraseLen.
	ErrBackupPassphrase = errors.New("the export passphrase must be 16 to 1024 bytes")
	// ErrBackupUnconfirmed means the user may make an encrypted backup but
	// has not proved again who they are.
	ErrBackupUnconfirmed = errors.New("the encrypted backup needs a fresh confirmation")
	// ErrBackupNotFound means no downloadable backup has that name.
	ErrBackupNotFound = errors.New("no such encrypted backup")
)

// Backup bounds: how long one backup may run, detached from the request
// so that a timed-out request never leaves it half audited, and how many
// files a listing returns.
const (
	backupTimeout  = 10 * time.Minute
	maxBackupFiles = 1000
	// backupGap is the least time between manual backups, which are never
	// pruned, so a script or stolen session fills the disk only slowly.
	backupGap = time.Minute
)

// Backup file names the server writes. A listing shows only files that
// match one of them, so a name never comes from input.
var (
	manualBackupName = regexp.MustCompile(`^lumarack-(\d{8}T\d{6}Z)-v\d{4}\.db$`)
	preMigrationName = regexp.MustCompile(`^pre-migrate-v\d{4}-to-v\d{4}-(\d{8}T\d{6}Z)\.db$`)
	encryptedName    = regexp.MustCompile(`^lumarack-(\d{8}T\d{6}Z)-v\d{4}\.lrbk$`)
)

// BackupFile is a backup file. *store.DB's BackupInfo maps onto it.
// SHA256 is set only for a file just written.
type BackupFile struct {
	Name   string
	Size   int64
	SHA256 string
}

// Snapshotter takes plain SQLite backups into the backup directory and
// does all file access, so this package opens no file (T36). cmd/server
// adapts *store.DB.
type Snapshotter interface {
	SchemaVersion(ctx context.Context) (int, error)
	// BackupNamed writes a copy of the database as the new file name in
	// the backup directory (0600, never an existing file: then the error
	// matches ErrBackupExists) and deletes it on failure.
	BackupNamed(ctx context.Context, name string) (BackupFile, error)
	// BackupFiles lists the regular files in the backup directory.
	BackupFiles() ([]BackupFile, error)
	// RemoveBackup deletes a file from the backup directory.
	RemoveBackup(name string) error
	// SealedBackupNamed writes an encrypted backup as the new file name in
	// the backup directory (0600, never an existing file), from a
	// plaintext snapshot without sessions that seal encrypts and that is
	// deleted afterwards. It deletes the file on failure.
	SealedBackupNamed(ctx context.Context, name string, seal func(ctx context.Context, w io.Writer, snapshot io.Reader) error) (BackupFile, error)
	// OpenBackupFile opens the regular file name in the backup directory
	// for reading; a missing file or a link matches ErrBackupNotFound.
	OpenBackupFile(name string) (io.ReadCloser, BackupFile, error)
}

// Sealer encrypts a snapshot into a backup file; *vault.Service is one.
// WriteBackup refuses while sealed, and refuses an export passphrase that
// is an unseal secret, with one such comparison a minute per vault.
type Sealer interface {
	Status(ctx context.Context) (vault.Status, error)
	WriteBackup(ctx context.Context, w io.Writer, snapshot io.Reader, meta vault.BackupMeta, exportPassphrase []byte) (vault.BackupMeta, error)
}

// BackupConfig wires the backup service.
type BackupConfig struct {
	Store Snapshotter
	Audit *audit.Log
	Authz Authorizer
	// Vault seals encrypted backups; nil refuses them.
	Vault Sealer
	// AppVersion goes into an encrypted backup's header: at most 64
	// printable ASCII bytes.
	AppVersion string
	// Now is the clock for file names; nil means time.Now.
	Now func() time.Time
}

// Backups creates and lists plain database backups for instance admins
// (manage_vault). One backup runs at a time per process.
type Backups struct {
	cfg  BackupConfig
	mu   sync.Mutex
	last time.Time // end of the last successful backup; guarded by mu
	// lastSeal is the last encrypted backup attempt that got past the
	// sealed check; guarded by mu.
	lastSeal time.Time
}

// NewBackups returns the backup service.
func NewBackups(cfg BackupConfig) *Backups {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Backups{cfg: cfg}
}

// BackupEntry is one listed backup. It carries no path.
type BackupEntry struct {
	Name    string
	Kind    string
	Reason  string
	Size    int64
	Created time.Time
}

// BackupName is the name of a manual backup taken at t of a database at
// schema version.
func BackupName(t time.Time, version int) string {
	return fmt.Sprintf("lumarack-%s-v%04d.db", t.UTC().Format(backupTimeLayout), version)
}

// BackupEvent is the backup.create event for a written file. extra adds
// details such as the migration versions or "via".
func BackupEvent(userID, kind, reason string, f BackupFile, extra map[string]any) audit.Event {
	d := map[string]any{"kind": kind, "reason": reason, "file": f.Name, "size": f.Size, "sha256": f.SHA256}
	for k, v := range extra {
		d[k] = v
	}
	return audit.Event{UserID: userID, Target: "backup:" + f.Name, Action: ActionBackupCreate, Result: "success", Details: d}
}

// Create writes a backup of kind (only "db" until T6.1d) under a name the
// server chooses, lumarack-<UTC>-v<schema>.db, and audits every outcome.
func (b *Backups) Create(ctx context.Context, actorID, kind string) (BackupEntry, error) {
	ev := audit.Event{UserID: actorID, Target: "backup", Action: ActionBackupCreate, Result: "failure",
		Details: map[string]any{"reason": BackupReasonManual}}
	if err := b.cfg.Authz.Authorize(ctx, actorID, rbac.PermManageVault, ""); err != nil {
		return BackupEntry{}, b.failed(ctx, ev, "forbidden", err)
	}
	if kind != BackupKindDB {
		return BackupEntry{}, b.failed(ctx, ev, "invalid_kind", ErrBackupKind)
	}
	ev.Details["kind"] = kind
	if !b.mu.TryLock() {
		return BackupEntry{}, b.failed(ctx, ev, "busy", ErrBackupBusy)
	}
	defer b.mu.Unlock()
	if !b.last.IsZero() && b.cfg.Now().Sub(b.last) < backupGap {
		return BackupEntry{}, b.failed(ctx, ev, "too_soon", ErrBackupTooSoon)
	}

	// Detached, so a client that goes away does not cut the copy short
	// and the outcome is always audited.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), backupTimeout)
	defer cancel()
	version, err := b.cfg.Store.SchemaVersion(ctx)
	if err != nil {
		return BackupEntry{}, b.failed(ctx, ev, "error", err)
	}
	created := b.cfg.Now().UTC().Truncate(time.Second)
	name := BackupName(created, version)
	f, err := b.cfg.Store.BackupNamed(ctx, name)
	if errors.Is(err, ErrBackupExists) {
		// Another backup this second, from the CLI or another process.
		return BackupEntry{}, b.failed(ctx, ev, "busy", fmt.Errorf("%w: %w", ErrBackupBusy, err))
	}
	if err != nil {
		ev.Details["file"] = name
		return BackupEntry{}, b.failed(ctx, ev, "error", err)
	}
	if err := b.cfg.Audit.Append(ctx, BackupEvent(actorID, kind, BackupReasonManual, f, nil)); err != nil {
		// An unaudited backup is not kept (G4).
		_ = b.cfg.Store.RemoveBackup(f.Name)
		return BackupEntry{}, fmt.Errorf("%w: %w", ErrNotAudited, err)
	}
	b.last = b.cfg.Now()
	return BackupEntry{Name: f.Name, Kind: kind, Reason: BackupReasonManual, Size: f.Size, Created: created}, nil
}

// Before takes a plain backup and then runs fn, for a change that an older copy
// must be able to undo (T212). No other backup is taken meanwhile, so none can
// mix the state before fn with the one after. If the backup fails, fn does not
// run. The caller has authorized actorID.
func (b *Backups) Before(ctx context.Context, actorID string, fn func(context.Context) error) (BackupEntry, error) {
	ev := audit.Event{UserID: actorID, Target: "backup", Action: ActionBackupCreate, Result: "failure",
		Details: map[string]any{"reason": BackupReasonRekey, "kind": BackupKindDB}}
	if err := b.cfg.Authz.Authorize(ctx, actorID, rbac.PermManageVault, ""); err != nil {
		return BackupEntry{}, b.failed(ctx, ev, "forbidden", err)
	}
	if !b.mu.TryLock() {
		return BackupEntry{}, b.failed(ctx, ev, "busy", ErrBackupBusy)
	}
	defer b.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), backupTimeout)
	defer cancel()
	version, err := b.cfg.Store.SchemaVersion(ctx)
	if err != nil {
		return BackupEntry{}, errors.Join(ErrBackupFirst, b.failed(ctx, ev, "error", err))
	}
	created := b.cfg.Now().UTC().Truncate(time.Second)
	name := BackupName(created, version)
	f, err := b.cfg.Store.BackupNamed(ctx, name)
	if errors.Is(err, ErrBackupExists) {
		return BackupEntry{}, b.failed(ctx, ev, "busy", fmt.Errorf("%w: %w", ErrBackupBusy, err))
	}
	if err != nil {
		return BackupEntry{}, errors.Join(ErrBackupFirst, b.failed(ctx, ev, "error", err))
	}
	if err := b.cfg.Audit.Append(ctx, BackupEvent(actorID, BackupKindDB, BackupReasonRekey, f, nil)); err != nil {
		_ = b.cfg.Store.RemoveBackup(f.Name)
		return BackupEntry{}, errors.Join(ErrBackupFirst, ErrNotAudited, err)
	}
	return BackupEntry{Name: f.Name, Kind: BackupKindDB, Reason: BackupReasonManual, Size: f.Size, Created: created}, fn(ctx)
}

func (b *Backups) failed(ctx context.Context, ev audit.Event, code string, err error) error {
	ev.Details["error"] = code
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	if aerr := b.cfg.Audit.Append(actx, ev); aerr != nil {
		return fmt.Errorf("%w (%w: %w)", err, ErrNotAudited, aerr)
	}
	return err
}

// List returns the backups in the backup directory, newest first. Only
// regular files whose names match the server's patterns are listed.
func (b *Backups) List(ctx context.Context, actorID string) ([]BackupEntry, error) {
	if err := b.cfg.Authz.Authorize(ctx, actorID, rbac.PermManageVault, ""); err != nil {
		return nil, err
	}
	return b.list()
}

func (b *Backups) list() ([]BackupEntry, error) {
	files, err := b.cfg.Store.BackupFiles()
	if err != nil {
		return nil, err
	}
	out := []BackupEntry{}
	for _, f := range files {
		kind, reason, ts := BackupKindDB, BackupReasonManual, manualBackupName.FindStringSubmatch(f.Name)
		if ts == nil {
			reason, ts = BackupReasonPreMigration, preMigrationName.FindStringSubmatch(f.Name)
		}
		if ts == nil {
			kind, reason, ts = BackupKindEncrypted, BackupReasonManual, encryptedName.FindStringSubmatch(f.Name)
		}
		if ts == nil {
			continue
		}
		created, err := time.Parse(backupTimeLayout, ts[1])
		if err != nil {
			continue
		}
		out = append(out, BackupEntry{Name: f.Name, Kind: kind, Reason: reason, Size: f.Size, Created: created})
	}
	slices.SortFunc(out, func(x, y BackupEntry) int {
		return cmp.Or(y.Created.Compare(x.Created), cmp.Compare(y.Name, x.Name))
	})
	if len(out) > maxBackupFiles {
		out = out[:maxBackupFiles]
	}
	return out, nil
}
