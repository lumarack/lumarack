package recording

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"

	"github.com/lumarack/lumarack/internal/core/vault"
)

// PurgeInterval is how often expired recordings are deleted.
const PurgeInterval = time.Hour

// Recover closes the recordings a previous process left running: each
// becomes incomplete, with an end event (reason interrupted) that hashes
// the file as found, so it can still be played with its end
// unauthenticated (T8.D3 Decision 6). Call it once at startup, before any
// terminal opens. It returns how many it closed.
func (s *Service) Recover(ctx context.Context) (int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+infoColumns+` FROM recordings
		WHERE status = 'recording' AND audit_seq IS NULL AND ended_at IS NULL`)
	if err != nil {
		return 0, fmt.Errorf("listing interrupted recordings: %w", err)
	}
	var open []Info
	for rows.Next() {
		i, err := scanInfo(rows)
		if err != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("listing interrupted recordings: %w", err)
		}
		open = append(open, i)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, fmt.Errorf("listing interrupted recordings: %w", err)
	}
	closed := 0
	for _, i := range open {
		// A recording that already has an end event was closed before:
		// a row set back to recording is tampering, and recovering it
		// would re-seal a cut file as merely incomplete (T67).
		ended, err := s.audit.HasEvent(ctx, ActionRecording, map[string]string{"recording": i.ID, "phase": "end"})
		if err != nil {
			return closed, err
		}
		if ended {
			s.cfg.Logger.Error("recording row was reset after it ended; not recovered, it reads as tampered",
				"recording", i.ID)
			continue
		}
		size, sum, err := s.fileHash(i.ID)
		if err != nil {
			return closed, err
		}
		ev := newEvent(ActionRecording, i.UserID, i.WorkspaceID, "recording:"+i.ID)
		ev.Details["phase"], ev.Details["recording"], ev.Details["connection"] = "end", i.ID, auditID(i.Connection)
		ev.Details["host"], ev.Details["endpoint"] = auditID(i.HostID), auditID(i.EndpointID)
		ev.Details["status"], ev.Details["reason"] = "incomplete", "interrupted"
		ev.Details["size_bytes"], ev.Details["sha256"] = size, sum
		if err := s.closeRow(ctx, i.ID, "incomplete", "interrupted", size, sum, ev); err != nil {
			return closed, err
		}
		closed++
	}
	return closed, nil
}

// fileHash returns a recording file's size and SHA-256; a missing file is
// 0 and "".
func (s *Service) fileHash(recID string) (int64, string, error) {
	f, err := os.Open(s.path(recID))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, "", nil
	}
	if err != nil {
		return 0, "", fmt.Errorf("opening recording: %w", err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", fmt.Errorf("hashing recording: %w", err)
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// Purge deletes the recordings older than their workspace's retention: the
// row and its key in one transaction with one recording.purge event per
// workspace (count and bytes), then the files. Running recordings are
// kept. Nothing is purged while the vault is sealed, since the keys are
// deleted through it. It returns how many it deleted.
func (s *Service) Purge(ctx context.Context) (int, error) {
	st, err := s.cfg.Vault.Status(ctx)
	if err != nil {
		return 0, fmt.Errorf("reading vault status: %w", err)
	}
	if st.State != vault.StateUnsealed {
		return 0, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT r.workspace_id, COALESCE(p.retention_days, ?)
		FROM recordings r LEFT JOIN recording_policies p ON p.workspace_id = r.workspace_id`, DefaultRetentionDays)
	if err != nil {
		return 0, fmt.Errorf("listing recordings to purge: %w", err)
	}
	type ws struct {
		id   string
		days int
	}
	var all []ws
	for rows.Next() {
		var w ws
		if err := rows.Scan(&w.id, &w.days); err != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("listing recordings to purge: %w", err)
		}
		all = append(all, w)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, fmt.Errorf("listing recordings to purge: %w", err)
	}
	total := 0
	for _, w := range all {
		cutoff := s.cfg.Now().Add(-time.Duration(w.days) * 24 * time.Hour).UTC().Format(timeFormat)
		n, err := s.purgeWorkspace(ctx, w.id, w.days, cutoff)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func (s *Service) purgeWorkspace(ctx context.Context, workspaceID string, days int, cutoff string) (int, error) {
	var ids []string
	err := s.write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, key_secret, size_bytes FROM recordings
			WHERE workspace_id = ? AND status <> 'recording' AND started_at < ? ORDER BY started_at LIMIT ?`,
			workspaceID, cutoff, purgeBatch)
		if err != nil {
			return fmt.Errorf("listing recordings to purge: %w", err)
		}
		var keys []string
		var bytes int64
		for rows.Next() {
			var recID, key string
			var size int64
			if err := rows.Scan(&recID, &key, &size); err != nil {
				_ = rows.Close()
				return fmt.Errorf("listing recordings to purge: %w", err)
			}
			ids, keys, bytes = append(ids, recID), append(keys, key), bytes+size
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return fmt.Errorf("listing recordings to purge: %w", err)
		}
		if len(ids) == 0 {
			return nil
		}
		for i, recID := range ids {
			if _, err := tx.ExecContext(ctx, `DELETE FROM recordings WHERE id = ?`, recID); err != nil {
				return fmt.Errorf("deleting recording: %w", err)
			}
			if err := s.cfg.Vault.DeleteSecretTx(ctx, tx, keys[i]); err != nil && !errors.Is(err, vault.ErrNotFound) {
				return fmt.Errorf("deleting recording key: %w", err)
			}
		}
		ev := newEvent(ActionPurge, "", workspaceID, "workspace:"+auditID(workspaceID))
		ev.Details["count"], ev.Details["bytes"], ev.Details["retention_days"] = len(ids), bytes, days
		return s.audit.AppendTx(ctx, tx, ev)
	})
	if err != nil {
		return 0, err
	}
	for _, recID := range ids {
		// The key is gone, so a file left behind can no longer be read.
		if err := os.Remove(s.path(recID)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			s.cfg.Logger.Warn("removing purged recording file", "recording", recID, "err", err)
		}
	}
	return len(ids), nil
}
