package fleet

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// RunInfo describes a run. It holds no key, command or output.
type RunInfo struct {
	ID, WorkspaceID, UserID, Username string
	HostCount, Concurrency            int
	Timeout                           time.Duration
	ConfirmedEnvironment              bool
	ConfirmedDestructive              bool
	RerunOf                           string
	StartedAt                         time.Time
	EndedAt                           *time.Time
	Status                            string
	OutputBytes                       int64
	CommandSHA256, TargetsSHA256      string
	commandSecret                     string
}

// HostInfo is one host of a run. Head is the start of its output, filled
// in by Get only.
type HostInfo struct {
	Seq                           int
	HostID, HostName, Environment string
	EndpointID, ConnectionID      string
	Status, Reason                string
	ExitCode                      *int
	StartedAt, EndedAt            *time.Time
	OutputBytes                   int64
	OutputTruncated               bool
	OutputSHA256                  string
	Head                          []byte
	keySecret, headSecret         string
}

// Run is a run with its command and hosts.
type Run struct {
	RunInfo
	Command string
	Hosts   []HostInfo
}

const runColumns = `id, workspace_id, user_id, username, host_count, concurrency, timeout_ms, confirmed_environment,
	confirmed_destructive, COALESCE(rerun_of, ''), started_at, ended_at, status, output_bytes, command_sha256,
	targets_sha256, command_secret`

func scanRun(sc interface{ Scan(...any) error }) (RunInfo, error) {
	var i RunInfo
	var started string
	var ended sql.NullString
	var timeoutMS int64
	err := sc.Scan(&i.ID, &i.WorkspaceID, &i.UserID, &i.Username, &i.HostCount, &i.Concurrency, &timeoutMS,
		&i.ConfirmedEnvironment, &i.ConfirmedDestructive, &i.RerunOf, &started, &ended, &i.Status, &i.OutputBytes,
		&i.CommandSHA256, &i.TargetsSHA256, &i.commandSecret)
	if err != nil {
		return RunInfo{}, err
	}
	i.Timeout = time.Duration(timeoutMS) * time.Millisecond
	if i.StartedAt, err = time.Parse(timeFormat, started); err != nil {
		return RunInfo{}, fmt.Errorf("reading run time: %w", err)
	}
	if ended.Valid {
		t, err := time.Parse(timeFormat, ended.String)
		if err != nil {
			return RunInfo{}, fmt.Errorf("reading run time: %w", err)
		}
		i.EndedAt = &t
	}
	return i, nil
}

// readAll reports whether actorID reads every run of the workspace
// (view_recordings, the admin role), after checking view. A folder-scoped
// member passes the view check and reads only their own runs: their
// view_recordings check refuses (T10.1b2c, Decision 6).
func (s *Service) readAll(ctx context.Context, actorID, workspaceID string) (bool, error) {
	if err := rbac.AuthorizePerHost(ctx, s.cfg.Authz, actorID, rbac.PermView, workspaceID); err != nil {
		return false, err
	}
	return s.cfg.Authz.Authorize(ctx, actorID, rbac.PermViewRecordings, workspaceID) == nil, nil
}

// List returns the runs of the workspace that actorID may read, newest
// first, at most MaxRunsPerWorkspace: every one with view_recordings, else
// the actor's own (view).
func (s *Service) List(ctx context.Context, actorID, workspaceID string) ([]RunInfo, error) {
	all, err := s.readAll(ctx, actorID, workspaceID)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT `+runColumns+` FROM fleet_runs WHERE workspace_id = ?1
		AND (?2 OR user_id = ?3) ORDER BY started_at DESC, id DESC LIMIT ?4`, workspaceID, all, actorID,
		MaxRunsPerWorkspace)
	if err != nil {
		return nil, fmt.Errorf("listing runs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []RunInfo{}
	for rows.Next() {
		i, err := scanRun(rows)
		if err != nil {
			return nil, fmt.Errorf("listing runs: %w", err)
		}
		out = append(out, i)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing runs: %w", err)
	}
	return out, nil
}

// readable returns a run of workspaceID that actorID may read: their own
// (view), or any with view_recordings. Anyone else gets ErrNotFound.
func (s *Service) readable(ctx context.Context, actorID, workspaceID, runID string) (RunInfo, error) {
	all, err := s.readAll(ctx, actorID, workspaceID)
	if err != nil {
		return RunInfo{}, err
	}
	if !validID(runID) {
		return RunInfo{}, ErrNotFound
	}
	i, err := scanRun(s.db.QueryRowContext(ctx, `SELECT `+runColumns+` FROM fleet_runs WHERE id = ? AND workspace_id = ?`,
		runID, workspaceID))
	if errors.Is(err, sql.ErrNoRows) || err == nil && !all && i.UserID != actorID {
		return RunInfo{}, ErrNotFound
	}
	if err != nil {
		return RunInfo{}, fmt.Errorf("reading run: %w", err)
	}
	return i, nil
}

// secret returns a bound secret of a run: ErrSealed while sealed, and
// ErrTampered for one that does not open under its binding.
func (s *Service) secret(ctx context.Context, id string, binding []byte) ([]byte, error) {
	v, err := s.cfg.Vault.BoundSecret(ctx, s.db, id, binding)
	if errors.Is(err, vault.ErrSealed) {
		return nil, err
	}
	if err != nil {
		return nil, ErrTampered
	}
	return v, nil
}

// Get returns a run with its command and every host with the start of its
// output, for the run's own user or a view_recordings holder (T9.3
// Decision 6). It needs the vault unsealed. It reads only and is not
// audited: the full output is read through Output, which is.
func (s *Service) Get(ctx context.Context, actorID, workspaceID, runID string) (Run, error) {
	i, err := s.readable(ctx, actorID, workspaceID, runID)
	if err != nil {
		return Run{}, err
	}
	cmd, err := s.secret(ctx, i.commandSecret, commandBinding(i.WorkspaceID, i.ID))
	if err != nil {
		return Run{}, err
	}
	sum := sha256.Sum256(cmd)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(i.CommandSHA256)) != 1 {
		return Run{}, ErrTampered
	}
	hosts, err := s.hosts(ctx, i.ID)
	if err != nil {
		return Run{}, err
	}
	for n := range hosts {
		h := &hosts[n]
		if h.headSecret != "" {
			if h.Head, err = s.secret(ctx, h.headSecret, headBinding(i.WorkspaceID, i.ID, h.HostID)); err != nil {
				return Run{}, err
			}
		}
		h.headSecret, h.keySecret = "", ""
	}
	return Run{RunInfo: i, Command: string(cmd), Hosts: hosts}, nil
}

func (s *Service) hosts(ctx context.Context, runID string) ([]HostInfo, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT seq, host_id, host_name, environment, endpoint_id, connection_id,
		status, reason, exit_code, started_at, ended_at, output_bytes, output_truncated, output_sha256,
		COALESCE(key_secret, ''), COALESCE(head_secret, '')
		FROM fleet_run_hosts WHERE run_id = ? ORDER BY seq`, runID)
	if err != nil {
		return nil, fmt.Errorf("reading run hosts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []HostInfo{}
	for rows.Next() {
		var h HostInfo
		var exit sql.NullInt64
		var started, ended sql.NullString
		if err := rows.Scan(&h.Seq, &h.HostID, &h.HostName, &h.Environment, &h.EndpointID, &h.ConnectionID,
			&h.Status, &h.Reason, &exit, &started, &ended, &h.OutputBytes, &h.OutputTruncated, &h.OutputSHA256,
			&h.keySecret, &h.headSecret); err != nil {
			return nil, fmt.Errorf("reading run hosts: %w", err)
		}
		if exit.Valid {
			v := int(exit.Int64)
			h.ExitCode = &v
		}
		if h.StartedAt, err = parseTime(started); err != nil {
			return nil, err
		}
		if h.EndedAt, err = parseTime(ended); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading run hosts: %w", err)
	}
	return out, nil
}

func parseTime(v sql.NullString) (*time.Time, error) {
	if !v.Valid {
		return nil, nil
	}
	t, err := time.Parse(timeFormat, v.String)
	if err != nil {
		return nil, fmt.Errorf("reading run time: %w", err)
	}
	return &t, nil
}

// Output returns one host's whole output, checked before it is returned:
// every frame authenticates under the run's key, the final frame is there,
// and its SHA-256 matches the row (which the fleet.run.host event holds
// too); otherwise ErrTampered. Readers are the run's own user and
// view_recordings holders; anyone else gets ErrNotFound. Every read,
// refused or not, writes fleet.run.output.
func (s *Service) Output(ctx context.Context, actorID, workspaceID, runID, hostID string) (HostInfo, []byte, error) {
	ev := newEvent(ActionOutput, actorID, workspaceID, "run:"+auditID(runID))
	ev.Details["run"], ev.Details["host"] = auditID(runID), auditID(hostID)
	// Refusals go through the gate; every read that returns output is
	// audited.
	i, err := s.readable(ctx, actorID, workspaceID, runID)
	if err != nil {
		return HostInfo{}, nil, s.refuse(ctx, ev, readReason(err), err)
	}
	if !validID(hostID) {
		return HostInfo{}, nil, s.refuse(ctx, ev, "not_found", ErrNotFound)
	}
	select {
	case s.reads <- struct{}{}:
		defer func() { <-s.reads }()
	default:
		return HostInfo{}, nil, s.refuse(ctx, ev, "busy", ErrBusy)
	}
	// A runbook run's output is per step; reading it is T10.2c's.
	var steps int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM fleet_runbook_runs WHERE run_id = ? AND workspace_id = ?`,
		i.ID, workspaceID).Scan(&steps); err != nil {
		return HostInfo{}, nil, s.failure(ctx, ev, "storage_error", err)
	}
	if steps > 0 {
		return HostInfo{}, nil, s.refuse(ctx, ev, "runbook_run", ErrNotFound)
	}
	hosts, err := s.hosts(ctx, i.ID)
	if err != nil {
		return HostInfo{}, nil, s.failure(ctx, ev, "storage_error", err)
	}
	var h *HostInfo
	for n := range hosts {
		if hosts[n].HostID == hostID {
			h = &hosts[n]
		}
	}
	switch {
	case h == nil:
		return HostInfo{}, nil, s.refuse(ctx, ev, "not_found", ErrNotFound)
	case h.Status == HostPending || h.Status == HostConnecting || h.Status == HostRunning:
		return HostInfo{}, nil, s.refuse(ctx, ev, "in_progress", ErrInProgress)
	}
	data, err := s.readOutput(ctx, i, h)
	h.headSecret, h.keySecret = "", ""
	if err != nil {
		return HostInfo{}, nil, s.failure(ctx, ev, readReason(err), err)
	}
	ev.Details["output_bytes"] = len(data)
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	if err := s.audit.Append(actx, ev); err != nil {
		clear(data)
		return HostInfo{}, nil, fmt.Errorf("%w: %w", ErrNotAudited, err)
	}
	return *h, data, nil
}

// readOutput decrypts and checks one host's output file.
func (s *Service) readOutput(ctx context.Context, i RunInfo, h *HostInfo) ([]byte, error) {
	f, err := os.Open(s.outputPath(i.ID, h.Seq))
	if errors.Is(err, fs.ErrNotExist) && h.OutputBytes == 0 && h.OutputSHA256 == "" {
		return []byte{}, nil // the host never started
	}
	if err != nil {
		return nil, ErrTampered
	}
	defer func() { _ = f.Close() }()
	if h.keySecret == "" {
		return nil, ErrTampered
	}
	key, err := s.secret(ctx, h.keySecret, outputKeyBinding(i.WorkspaceID, i.ID, h.HostID))
	if err != nil {
		return nil, err
	}
	defer clear(key)
	data, finished, err := vault.OpenStream(f, key, outputAAD(i.WorkspaceID, i.ID, h.HostID),
		int(s.cfg.MaxHostOutput)+len(cutMarker))
	if err != nil || !finished {
		clear(data)
		return nil, ErrTampered
	}
	sum := sha256.Sum256(data)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(h.OutputSHA256)) != 1 {
		clear(data)
		return nil, ErrTampered
	}
	return data, nil
}

func readReason(err error) string {
	switch {
	case errors.Is(err, ErrNotFound):
		return "not_found"
	case errors.Is(err, ErrTampered):
		return "tampered"
	case errors.Is(err, vault.ErrSealed):
		return "sealed"
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
		return "forbidden"
	}
	return "storage_error"
}
