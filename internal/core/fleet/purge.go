package fleet

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/lumarack/lumarack/internal/core/vault"
)

// Purge deletes, in every workspace, the runs older than its retention and
// the oldest beyond MaxRunsPerWorkspace (T9.3 Decision 6): the rows and the
// run keys in one transaction with one fleet.run.purge event per workspace
// (count and bytes), then the output files. Running runs are kept. Nothing
// is purged while the vault is sealed, since the keys are deleted through
// it. It returns how many runs it deleted.
func (s *Service) Purge(ctx context.Context) (int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT workspace_id FROM fleet_runs`)
	if err != nil {
		return 0, fmt.Errorf("listing runs to purge: %w", err)
	}
	var all []string
	for rows.Next() {
		var ws string
		if err := rows.Scan(&ws); err != nil {
			_ = rows.Close()
			return 0, fmt.Errorf("listing runs to purge: %w", err)
		}
		all = append(all, ws)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, fmt.Errorf("listing runs to purge: %w", err)
	}
	total := 0
	for _, ws := range all {
		n, err := s.purgeWorkspaceIfUnsealed(ctx, ws)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func (s *Service) purgeWorkspaceIfUnsealed(ctx context.Context, workspaceID string) (int, error) {
	if err := s.unsealed(ctx); err != nil {
		if errors.Is(err, vault.ErrSealed) {
			return 0, nil
		}
		return 0, err
	}
	p, err := s.Policy(ctx, workspaceID)
	if err != nil {
		return 0, err
	}
	cutoff := s.cfg.Now().Add(-time.Duration(p.RetentionDays) * 24 * time.Hour).UTC().Format(timeFormat)
	var ids []string
	err = s.write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT id, command_secret, output_bytes FROM fleet_runs
			WHERE workspace_id = ?1 AND status <> 'running' AND (started_at < ?2
			OR schedule_id IS NULL AND id NOT IN (SELECT id FROM fleet_runs WHERE workspace_id = ?1 AND schedule_id IS NULL ORDER BY started_at DESC, id DESC LIMIT ?3)
			OR schedule_id IS NOT NULL AND id NOT IN (SELECT id FROM (SELECT id, row_number() OVER (PARTITION BY schedule_id ORDER BY started_at DESC, id DESC) n
				FROM fleet_runs WHERE workspace_id = ?1 AND schedule_id IS NOT NULL) WHERE n <= ?5)
			OR schedule_id IS NOT NULL AND id IN (SELECT id FROM (SELECT id, sum(output_bytes) OVER (ORDER BY started_at DESC, id DESC) kept
				FROM fleet_runs WHERE workspace_id = ?1 AND schedule_id IS NOT NULL) WHERE kept > ?6))
			ORDER BY started_at LIMIT ?4`, workspaceID, cutoff, MaxRunsPerWorkspace, purgeBatch, MaxRunsPerSchedule, MaxScheduledBytes)
		if err != nil {
			return fmt.Errorf("listing runs to purge: %w", err)
		}
		var keys []string
		var bytes int64
		for rows.Next() {
			var runID, key string
			var size int64
			if err := rows.Scan(&runID, &key, &size); err != nil {
				_ = rows.Close()
				return fmt.Errorf("listing runs to purge: %w", err)
			}
			ids, keys, bytes = append(ids, runID), append(keys, key), bytes+size
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return fmt.Errorf("listing runs to purge: %w", err)
		}
		if len(ids) == 0 {
			return nil
		}
		for i, runID := range ids {
			secrets, err := hostSecrets(ctx, tx, runID)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM fleet_runs WHERE id = ? AND workspace_id = ?`,
				runID, workspaceID); err != nil {
				return fmt.Errorf("deleting run: %w", err)
			}
			for _, sec := range append(secrets, keys[i]) {
				if err := s.cfg.Vault.DeleteSecretTx(ctx, tx, sec); err != nil && !errors.Is(err, vault.ErrNotFound) {
					return fmt.Errorf("deleting run secret: %w", err)
				}
			}
		}
		ev := newEvent(ActionPurge, "", workspaceID, "workspace:"+auditID(workspaceID))
		ev.Details["count"], ev.Details["bytes"], ev.Details["retention_days"] = len(ids), bytes, p.RetentionDays
		return s.audit.AppendTx(ctx, tx, ev)
	})
	if err != nil {
		ids = nil
		return 0, err
	}
	for _, runID := range ids {
		// The key is gone, so files left behind can no longer be read.
		if err := os.RemoveAll(s.runDir(runID)); err != nil {
			s.cfg.Logger.Warn("removing purged run output", "run", runID, "err", err)
		}
	}
	return len(ids), nil
}

// spaceProblem returns why no run may start now, or "": the stored output
// with MaxRunOutput reserved for every running run (this one included)
// would pass MaxTotal, or the disk has less than MinFree.
func (s *Service) spaceProblem(ctx context.Context) string {
	var total int64
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(output_bytes), 0) FROM fleet_runs
		WHERE status <> 'running'`).Scan(&total); err != nil {
		s.cfg.Logger.Error("reading runs size", "err", err)
		return "storage_error"
	}
	s.mu.Lock()
	reserved := int64(len(s.running)) * s.cfg.MaxRunOutput
	s.mu.Unlock()
	if total+reserved > s.cfg.MaxTotal {
		s.cfg.Logger.Warn("run output quota reached; runs are refused", "total_bytes", total,
			"quota_bytes", s.cfg.MaxTotal)
		return "quota"
	}
	if s.cfg.FreeSpace == nil {
		return ""
	}
	free, err := s.cfg.FreeSpace(s.cfg.Dir)
	if err != nil {
		s.cfg.Logger.Error("reading free disk space", "err", err)
		return "storage_error"
	}
	if free < s.cfg.MinFree {
		s.cfg.Logger.Warn("disk too full for runs; runs are refused", "free_bytes", free)
		return "disk_space"
	}
	return ""
}

// lowDisk reports whether a host starting now must keep no output: the
// disk has less than half of MinFree, or its free space cannot be read.
func (s *Service) lowDisk() bool {
	if s.cfg.FreeSpace == nil {
		return false
	}
	free, err := s.cfg.FreeSpace(s.cfg.Dir)
	return err != nil || free < s.cfg.MinFree/2
}

// hostSecrets returns the output keys and heads of a run's hosts and steps,
// and a runbook run's spec.
func hostSecrets(ctx context.Context, tx *sql.Tx, runID string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT key_secret FROM fleet_run_hosts WHERE run_id = ?1 AND key_secret IS NOT NULL
		UNION ALL SELECT head_secret FROM fleet_run_hosts WHERE run_id = ?1 AND head_secret IS NOT NULL
		UNION ALL SELECT key_secret FROM fleet_runbook_steps WHERE run_id = ?1 AND key_secret IS NOT NULL
		UNION ALL SELECT head_secret FROM fleet_runbook_steps WHERE run_id = ?1 AND head_secret IS NOT NULL
		UNION ALL SELECT spec_secret FROM fleet_runbook_runs WHERE run_id = ?1`, runID)
	if err != nil {
		return nil, fmt.Errorf("listing run secrets: %w", err)
	}
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("listing run secrets: %w", err)
		}
		out = append(out, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("listing run secrets: %w", err)
	}
	return out, nil
}
