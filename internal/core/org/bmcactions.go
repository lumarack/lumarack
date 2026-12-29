package org

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// ActionBMCActions is the audit action of turning BMC power actions and
// virtual media on or off for a workspace.
const ActionBMCActions = "workspace.bmc_actions"

// BMCActions reports whether BMC power actions and virtual media are on for
// the workspace: what its hosts have where neither they nor a folder say
// otherwise.
func (s *Service) BMCActions(ctx context.Context, workspaceID string) (bool, error) {
	return bmcActions(ctx, s.db, workspaceID)
}

// SetBMCActions turns them on or off for the workspace, on behalf of
// actorID, whom the caller has authorized as its admin (T219).
func (s *Service) SetBMCActions(ctx context.Context, actorID, workspaceID string, on bool) error {
	ev := newEvent(ActionBMCActions, actorID, workspaceID, "workspace:"+auditID(workspaceID))
	ev.Details["on"] = on
	return s.write(ctx, &ev, func(tx *sql.Tx) error {
		previous, err := bmcActions(ctx, tx, workspaceID)
		if err != nil {
			return err
		}
		ev.Details["previous"] = previous
		value := 0
		if on {
			value = 1
		}
		if _, err := tx.ExecContext(ctx, `UPDATE workspaces SET bmc_actions = ? WHERE id = ?`, value, workspaceID); err != nil {
			return fmt.Errorf("storing the BMC actions setting: %w", err)
		}
		return nil
	})
}

func bmcActions(ctx context.Context, q queryRower, workspaceID string) (bool, error) {
	var on int
	err := q.QueryRowContext(ctx, `SELECT bmc_actions FROM workspaces WHERE id = ?`, workspaceID).Scan(&on)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, fmt.Errorf("reading the BMC actions setting: %w", err)
	}
	return on == 1, nil
}

// withWorkspace fills in what the workspace itself sets, where no folder or
// host does.
func (r ResolvedSettings) withWorkspace(ctx context.Context, q queryRower, workspaceID string) (ResolvedSettings, error) {
	if r.BMCActions.Value != nil {
		return r, nil
	}
	on, err := bmcActions(ctx, q, workspaceID)
	if errors.Is(err, ErrNotFound) {
		return r, nil // nothing is set, so it is off
	}
	if err != nil {
		return ResolvedSettings{}, err
	}
	if on {
		r.BMCActions = Resolved[bool]{Value: &on, Source: Source{Kind: SourceWorkspace}}
	}
	return r, nil
}

// BMCActionsOn reports whether BMC power actions and virtual media are on.
// Unset is off.
func (r ResolvedSettings) BMCActionsOn() bool {
	return r.BMCActions.Value != nil && *r.BMCActions.Value
}
