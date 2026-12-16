package fleet

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/lumarack/lumarack/internal/core/vault"
)

// RunbookInfo is what a runbook run's reader sees of the runbook (T10.2c):
// the pinned revision and each step's name and kind. It holds no parameter
// value and no step text.
type RunbookInfo struct {
	RunbookID      string
	Name           string
	Revision       int
	BatchSize      int
	MaxFailPercent int
	Steps          []RunbookStep
}

// RunbookStep names one step of a runbook run.
type RunbookStep struct {
	Index      int
	Name, Kind string // Kind is "run" or "copy"
}

// StepInfo is one step of one host of a runbook run. While the host runs,
// only the steps that started have a row, each "running"; when it finishes
// every step's result is written, skipped ones included. Head is the start of the output,
// filled in by HostSteps only.
type StepInfo struct {
	Index                    int
	Status, Reason           string
	ExitCode                 *int
	StartedAt, EndedAt       *time.Time
	Duration                 time.Duration
	OutputBytes              int64
	OutputTruncated          bool
	OutputSHA256, FileSHA256 string
	Head                     []byte
	keySecret, headSecret    string
}

// stepRunning is the status of a step's row while it runs.
const stepRunning = "running"

// runbookInfo returns the runbook of run i, or nil for a Run Command run.
// Step names come from the run's spec secret, checked against the salted
// hash its row and start event hold; the row's runbook, name and revision
// must match the spec's.
func (s *Service) runbookInfo(ctx context.Context, i RunInfo) (*RunbookInfo, error) {
	var rb RunbookInfo
	var specSHA, specSecret string
	var stepCount int
	err := s.db.QueryRowContext(ctx, `SELECT runbook_id, runbook_name, revision, batch_size, max_fail_percent,
		spec_sha256, spec_secret, step_count FROM fleet_runbook_runs WHERE run_id = ? AND workspace_id = ?`,
		i.ID, i.WorkspaceID).Scan(&rb.RunbookID, &rb.Name, &rb.Revision, &rb.BatchSize, &rb.MaxFailPercent, &specSHA,
		&specSecret, &stepCount)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading runbook run: %w", err)
	}
	spec, err := s.secret(ctx, specSecret, runbookBinding(i.WorkspaceID, i.ID))
	if err != nil {
		return nil, err
	}
	defer clear(spec)
	var doc specDoc
	if err := json.Unmarshal(spec, &doc); err != nil {
		return nil, ErrTampered
	}
	salt, err := hex.DecodeString(doc.Salt)
	if err != nil || len(salt) == 0 ||
		subtle.ConstantTimeCompare([]byte(saltedHash(salt, spec)), []byte(specSHA)) != 1 || len(doc.Steps) != stepCount ||
		doc.Runbook != rb.RunbookID || doc.Revision != rb.Revision || clip(doc.Name, 64) != rb.Name {
		return nil, ErrTampered
	}
	rb.Steps = make([]RunbookStep, 0, len(doc.Steps))
	for k, st := range doc.Steps {
		rb.Steps = append(rb.Steps, RunbookStep{Index: k, Name: st.Name, Kind: st.Kind})
	}
	return &rb, nil
}

// steps returns the step rows of a runbook run by host sequence; seq < 0
// reads every host's.
func (s *Service) steps(ctx context.Context, runID string, seq int) (map[int][]StepInfo, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT host_seq, step, status, reason, exit_code, started_at, ended_at,
		duration_ms, output_bytes, output_truncated, output_sha256, file_sha256, COALESCE(key_secret, ''),
		COALESCE(head_secret, '') FROM fleet_runbook_steps WHERE run_id = ?1 AND (?2 < 0 OR host_seq = ?2)
		ORDER BY host_seq, step`, runID, seq)
	if err != nil {
		return nil, fmt.Errorf("reading run steps: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[int][]StepInfo{}
	for rows.Next() {
		var st StepInfo
		var hostSeq int
		var exit sql.NullInt64
		var started, ended sql.NullString
		var ms int64
		if err := rows.Scan(&hostSeq, &st.Index, &st.Status, &st.Reason, &exit, &started, &ended, &ms, &st.OutputBytes,
			&st.OutputTruncated, &st.OutputSHA256, &st.FileSHA256, &st.keySecret, &st.headSecret); err != nil {
			return nil, fmt.Errorf("reading run steps: %w", err)
		}
		if exit.Valid {
			v := int(exit.Int64)
			st.ExitCode = &v
		}
		st.Duration = time.Duration(ms) * time.Millisecond
		if st.StartedAt, err = parseTime(started); err != nil {
			return nil, err
		}
		if st.EndedAt, err = parseTime(ended); err != nil {
			return nil, err
		}
		out[hostSeq] = append(out[hostSeq], st)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading run steps: %w", err)
	}
	return out, nil
}

// addSteps fills in the runbook and every host's steps, without heads, for
// Get.
func (s *Service) addSteps(ctx context.Context, run *Run) error {
	rb, err := s.runbookInfo(ctx, run.RunInfo)
	if err != nil || rb == nil {
		return err
	}
	run.Runbook = rb
	steps, err := s.steps(ctx, run.ID, -1)
	if err != nil {
		return err
	}
	for n := range run.Hosts {
		h := &run.Hosts[n]
		h.Steps = steps[h.Seq]
		if h.Steps == nil {
			h.Steps = []StepInfo{}
		}
		for k := range h.Steps {
			h.Steps[k].keySecret, h.Steps[k].headSecret = "", ""
		}
	}
	return nil
}

// runbookHost returns host hostID of runbook run i with its step rows (key
// and head secrets included); ErrNotFound for a Run Command run or a host
// the run does not have.
func (s *Service) runbookHost(ctx context.Context, i RunInfo, hostID string) (*HostInfo, error) {
	if !validID(hostID) {
		return nil, ErrNotFound
	}
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM fleet_runbook_runs WHERE run_id = ? AND workspace_id = ?`,
		i.ID, i.WorkspaceID).Scan(&n); err != nil {
		return nil, fmt.Errorf("reading runbook run: %w", err)
	}
	if n == 0 {
		return nil, ErrNotFound
	}
	hosts, err := s.hosts(ctx, i.ID)
	if err != nil {
		return nil, err
	}
	for k := range hosts {
		if hosts[k].HostID != hostID {
			continue
		}
		h := hosts[k]
		h.keySecret, h.headSecret = "", ""
		steps, err := s.steps(ctx, i.ID, h.Seq)
		if err != nil {
			return nil, err
		}
		h.Steps = steps[h.Seq]
		if h.Steps == nil {
			h.Steps = []StepInfo{}
		}
		return &h, nil
	}
	return nil, ErrNotFound
}

// HostSteps returns one host of a runbook run with every step that started
// and the start of each step's output (T10.2c), for the run's own user or a
// view_recordings holder; anyone else gets ErrNotFound, as does a Run
// Command run. Like Get it reads only and is not audited: a step's full
// output is read through StepOutput, which is.
func (s *Service) HostSteps(ctx context.Context, actorID, workspaceID, runID, hostID string) (HostInfo, error) {
	i, err := s.readable(ctx, actorID, workspaceID, runID)
	if err != nil {
		return HostInfo{}, err
	}
	h, err := s.runbookHost(ctx, i, hostID)
	if err != nil {
		return HostInfo{}, err
	}
	for k := range h.Steps {
		st := &h.Steps[k]
		if st.headSecret != "" {
			head, err := s.secret(ctx, st.headSecret, stepHeadBinding(i.WorkspaceID, i.ID, h.HostID, st.Index))
			if err != nil {
				for j := range h.Steps {
					clear(h.Steps[j].Head)
				}
				return HostInfo{}, err
			}
			st.Head = head
		}
		st.keySecret, st.headSecret = "", ""
	}
	return *h, nil
}

// StepOutput returns one step's whole output on one host of a runbook run,
// checked as Output checks a host's: every frame authenticates under the
// step's key, the final frame is there and the SHA-256 matches the row,
// otherwise ErrTampered. A copy step has none and returns no bytes. Readers
// are the run's own user and view_recordings holders; anyone else gets
// ErrNotFound. Until the host finishes, ErrInProgress. Every read, refused or
// not, writes fleet.run.output.
func (s *Service) StepOutput(ctx context.Context, actorID, workspaceID, runID, hostID string, step int) (StepInfo, []byte, error) {
	ev := newEvent(ActionOutput, actorID, workspaceID, "run:"+auditID(runID))
	ev.Details["run"], ev.Details["host"], ev.Details["step"] = auditID(runID), auditID(hostID), step
	i, err := s.readable(ctx, actorID, workspaceID, runID)
	if err != nil {
		return StepInfo{}, nil, s.refuse(ctx, ev, readReason(err), err)
	}
	if step < 0 || step > 49 {
		ev.Details["step"] = -1
		return StepInfo{}, nil, s.refuse(ctx, ev, "not_found", ErrNotFound)
	}
	select {
	case s.reads <- struct{}{}:
		defer func() { <-s.reads }()
	default:
		return StepInfo{}, nil, s.refuse(ctx, ev, "busy", ErrBusy)
	}
	h, err := s.runbookHost(ctx, i, hostID)
	if errors.Is(err, ErrNotFound) {
		return StepInfo{}, nil, s.refuse(ctx, ev, "not_found", err)
	}
	if err != nil {
		return StepInfo{}, nil, s.failure(ctx, ev, "storage_error", err)
	}
	var st *StepInfo
	for k := range h.Steps {
		if h.Steps[k].Index == step {
			st = &h.Steps[k]
		}
	}
	switch {
	case st == nil:
		return StepInfo{}, nil, s.refuse(ctx, ev, "not_found", ErrNotFound)
	case h.Status == HostPending || h.Status == HostConnecting || h.Status == HostRunning || st.Status == stepRunning:
		return StepInfo{}, nil, s.refuse(ctx, ev, "in_progress", ErrInProgress)
	}
	// A run step that got an output key has a file, unless creating it
	// failed (storage_error); a missing one is tampering, not "no output".
	missingOK := st.keySecret == "" || st.Reason == "storage_error"
	data, err := s.openOutput(ctx, s.stepPath(i.ID, h.Seq, step), st.keySecret,
		stepKeyBinding(i.WorkspaceID, i.ID, h.HostID, step), stepAAD(i.WorkspaceID, i.ID, h.HostID, step),
		st.OutputBytes, st.OutputSHA256, missingOK)
	st.keySecret, st.headSecret = "", ""
	if err != nil {
		return StepInfo{}, nil, s.failure(ctx, ev, readReason(err), err)
	}
	ev.Details["output_bytes"] = len(data)
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	if err := s.audit.Append(actx, ev); err != nil {
		clear(data)
		return StepInfo{}, nil, fmt.Errorf("%w: %w", ErrNotAudited, err)
	}
	return *st, data, nil
}

// openOutput decrypts and checks one output file: a host's of a Run Command
// run or a step's of a runbook run. A file that was never written (the host
// or step never started, or a copy step) is no bytes when missingOK and the
// row says so.
func (s *Service) openOutput(ctx context.Context, path, keySecret string, keyBinding, aad []byte, size int64,
	sha string, missingOK bool) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- built by outputPath or stepPath from the run's ID and sequence numbers
	if errors.Is(err, fs.ErrNotExist) && missingOK && size == 0 && sha == "" {
		return []byte{}, nil
	}
	if err != nil {
		return nil, ErrTampered
	}
	defer func() { _ = f.Close() }()
	if keySecret == "" {
		return nil, ErrTampered
	}
	key, err := s.secret(ctx, keySecret, keyBinding)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	data, finished, err := vault.OpenStream(f, key, aad, int(s.cfg.MaxHostOutput)+len(cutMarker))
	if err != nil || !finished {
		clear(data)
		return nil, ErrTampered
	}
	sum := sha256.Sum256(data)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(sum[:])), []byte(sha)) != 1 {
		clear(data)
		return nil, ErrTampered
	}
	return data, nil
}
