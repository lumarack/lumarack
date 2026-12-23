package recording

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/id"
)

// Audit actions.
const (
	ActionPolicy = "recording.policy"
	// ActionRecording is a recording's start and end; both carry the
	// connection ID of the terminal's ssh.connect and ssh.session events.
	ActionRecording = "ssh.recording"
	ActionRead      = "ssh.recording.read"
	ActionPurge     = "recording.purge"
)

// Bounds (T8.D3 Decision 5). Config can lower them in tests.
const (
	// MaxBytes is the most .cast data one recording holds.
	MaxBytes = 32 << 20
	// MaxDuration is the longest recording.
	MaxDuration = 24 * time.Hour
	// MaxTotal is the most disk all recordings may take.
	MaxTotal = 16 << 30
	// MinFree is the least free disk space a recording needs.
	MinFree = 1 << 30
	// MaxList is the most recordings one list returns.
	MaxList = 500
	// DefaultRetentionDays applies when a workspace set no policy.
	DefaultRetentionDays = 90
	// MaxRetentionDays bounds a policy's retention.
	MaxRetentionDays = 3650
	// flushSize and FlushInterval decide when a chunk is sealed: at 64 KiB
	// of pending data or after 5 s, so a crash loses at most 5 s.
	flushSize     = 64 << 10
	FlushInterval = 5 * time.Second
	// freeCheckEvery is how much a recording writes between disk checks.
	freeCheckEvery = 4 << 20
	// maxReads is how many recordings are decrypted for reading at once.
	maxReads = 4
	// purgeBatch bounds the recordings one purge run deletes per workspace.
	purgeBatch = 1000
	// auditTimeout bounds an audit write after the caller is gone.
	auditTimeout = 5 * time.Second
	fileSuffix   = ".lrrec"
	timeFormat   = "2006-01-02T15:04:05.000000000Z"
)

// Errors callers branch on. Their texts are constant.
var (
	ErrInvalidPolicy = errors.New("the recording policy is invalid")
	// ErrUnavailable: the policy requires a recording that cannot start
	// (the quota, free disk space, or a storage error). The terminal must
	// not open.
	ErrUnavailable = errors.New("the terminal must be recorded, but recording is unavailable")
	// ErrLimit: a running recording reached its size or duration bound.
	ErrLimit = errors.New("the recording reached its size or duration limit")
	// ErrNoSpace: the disk ran low while recording.
	ErrNoSpace = errors.New("the disk is too full to keep recording")
	// ErrFailed: writing the recording failed.
	ErrFailed = errors.New("writing the recording failed")
	// ErrNotFound: no such recording that the caller may read.
	ErrNotFound = errors.New("recording not found")
	// ErrInProgress: the recording is still running.
	ErrInProgress = errors.New("the recording is still running")
	// ErrTampered: the stored file does not match the hash in its row and
	// the audit chain, or fails authentication.
	ErrTampered = errors.New("the recording failed its integrity check")
	// ErrMissing: the recording's file is gone (for example after a
	// restore without the recordings directory).
	ErrMissing = errors.New("the recording's file is missing")
	// ErrBusy: too many recordings are being read at once.
	ErrBusy = errors.New("too many recordings are being read; try again")
	// ErrNotAudited is joined to a returned error when its failure event
	// could not be written; callers log it.
	ErrNotAudited = errors.New("failure event not written")
)

// Mode is a workspace's recording policy.
type Mode string

// Modes.
const (
	ModeOff  Mode = "off"
	ModeProd Mode = "prod"
	ModeAll  Mode = "all"
)

// envProd is the environment ModeProd records (org.Environments).
const envProd = "prod"

// Policy is a workspace's recording policy.
type Policy struct {
	Mode          Mode
	RetentionDays int
}

// Valid reports whether p is within bounds.
func (p Policy) Valid() bool {
	switch p.Mode {
	case ModeOff, ModeProd, ModeAll:
	default:
		return false
	}
	return p.RetentionDays >= 1 && p.RetentionDays <= MaxRetentionDays
}

// Size is a terminal's size in character cells.
type Size struct{ Cols, Rows int }

// Authorizer is the rbac.Authorize check.
type Authorizer interface {
	Authorize(ctx context.Context, userID string, perm rbac.Permission, workspaceID string) error
}

// Inventory reads a host in its workspace.
type Inventory interface {
	Host(ctx context.Context, workspaceID, hostID string) (inventory.HostView, []inventory.Endpoint, error)
}

// Vault keeps the per-recording keys.
type Vault interface {
	NewBoundKeyTx(ctx context.Context, tx *sql.Tx, binding []byte) (string, []byte, error)
	BoundSecret(ctx context.Context, q vault.Querier, secretID string, binding []byte) ([]byte, error)
	DeleteSecretTx(ctx context.Context, tx *sql.Tx, secretID string) error
	Status(ctx context.Context) (vault.Status, error)
}

// Config holds the service's dependencies. The bounds default to the
// package constants; tests lower them.
type Config struct {
	DB        *sql.DB
	Audit     *audit.Log
	Authz     Authorizer
	Inventory Inventory
	Vault     Vault
	// Dir holds the recording files; New creates it 0700.
	Dir    string
	Logger *slog.Logger
	Now    func() time.Time
	// FreeSpace returns the free bytes on Dir's disk; nil reads the disk.
	FreeSpace func(dir string) (uint64, error)

	MaxBytes      int64
	MaxDuration   time.Duration
	MaxTotal      int64
	MinFree       uint64
	FlushInterval time.Duration
}

// Service records terminals and reads recordings back.
type Service struct {
	cfg   Config
	db    *sql.DB
	audit *audit.Log
	reads chan struct{}
	// readsMu guards readers, the reads in progress per user.
	readsMu sync.Mutex
	readers map[string]int
	// reserved is MaxBytes for every running recording, whose row holds
	// no size yet, so that recordings started together fit the quota.
	reserved atomic.Int64
	wg       sync.WaitGroup
}

// New returns the service and creates its directory.
func New(cfg Config) (*Service, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.FreeSpace == nil {
		cfg.FreeSpace = DiskFree
	}
	if cfg.MaxBytes == 0 {
		cfg.MaxBytes = MaxBytes
	}
	if cfg.MaxDuration == 0 {
		cfg.MaxDuration = MaxDuration
	}
	if cfg.MaxTotal == 0 {
		cfg.MaxTotal = MaxTotal
	}
	if cfg.MinFree == 0 {
		cfg.MinFree = MinFree
	}
	if cfg.FlushInterval == 0 {
		cfg.FlushInterval = FlushInterval
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating recordings directory: %w", err)
	}
	return &Service{cfg: cfg, db: cfg.DB, audit: cfg.Audit, reads: make(chan struct{}, maxReads),
		readers: map[string]int{}}, nil
}

// Policy returns the workspace's policy, or off with the default retention.
func (s *Service) Policy(ctx context.Context, workspaceID string) (Policy, error) {
	return policy(ctx, s.db, workspaceID)
}

func policy(ctx context.Context, q vault.Querier, workspaceID string) (Policy, error) {
	p := Policy{Mode: ModeOff, RetentionDays: DefaultRetentionDays}
	err := q.QueryRowContext(ctx, `SELECT mode, retention_days FROM recording_policies WHERE workspace_id = ?`,
		workspaceID).Scan(&p.Mode, &p.RetentionDays)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Policy{}, fmt.Errorf("reading recording policy: %w", err)
	}
	return p, nil
}

// SetPolicy replaces the workspace's policy (manage_workspace) and writes
// recording.policy with the old and the new values in the same
// transaction. Refusals are audited as failures. It applies to terminals
// opened afterwards.
func (s *Service) SetPolicy(ctx context.Context, actorID, workspaceID string, p Policy) (Policy, error) {
	ev := newEvent(ActionPolicy, actorID, workspaceID, "workspace:"+auditID(workspaceID))
	if err := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermManageWorkspace, workspaceID); err != nil {
		return Policy{}, s.failure(ctx, ev, "forbidden", err)
	}
	if !p.Valid() {
		return Policy{}, s.failure(ctx, ev, "invalid", ErrInvalidPolicy)
	}
	err := s.write(ctx, func(tx *sql.Tx) error {
		old, err := policy(ctx, tx, workspaceID)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO recording_policies
			(workspace_id, mode, retention_days, updated_at, updated_by) VALUES (?, ?, ?, ?, ?)
			ON CONFLICT (workspace_id) DO UPDATE SET mode = excluded.mode,
			retention_days = excluded.retention_days, updated_at = excluded.updated_at,
			updated_by = excluded.updated_by`,
			workspaceID, string(p.Mode), p.RetentionDays, s.now(), actorID); err != nil {
			return fmt.Errorf("writing recording policy: %w", err)
		}
		ev.Details["mode"], ev.Details["retention_days"] = string(p.Mode), p.RetentionDays
		ev.Details["old_mode"], ev.Details["old_retention_days"] = string(old.Mode), old.RetentionDays
		return s.audit.AppendTx(ctx, tx, ev)
	})
	if err != nil {
		return Policy{}, err
	}
	return p, nil
}

// Plan is the decision for one terminal, taken before it connects.
type Plan struct {
	record                         bool
	mode                           Mode
	workspaceID, actorID, username string
	hostID, hostName, environment  string
}

// Record reports whether the terminal must be recorded.
func (p Plan) Record() bool { return p.record }

// Plan decides whether a terminal that actorID opens on hostID must be
// recorded, from the workspace's policy and the host's resolved
// environment now. If it must and cannot (the quota or free disk space),
// it returns ErrUnavailable, audited as a failure, and the terminal must
// not open. A host that does not exist is left to the terminal's own
// refusal.
func (s *Service) Plan(ctx context.Context, actorID, username, workspaceID, hostID string) (Plan, error) {
	pol, err := s.Policy(ctx, workspaceID)
	if err != nil || pol.Mode == ModeOff {
		return Plan{}, err
	}
	hv, _, err := s.cfg.Inventory.Host(ctx, workspaceID, hostID)
	if errors.Is(err, inventory.ErrNotFound) {
		return Plan{}, nil
	}
	if err != nil {
		return Plan{}, fmt.Errorf("reading host: %w", err)
	}
	env := ""
	if hv.Environment.Value != nil {
		env = *hv.Environment.Value
	}
	if pol.Mode == ModeProd && env != envProd {
		return Plan{}, nil
	}
	p := Plan{record: true, mode: pol.Mode, workspaceID: workspaceID, actorID: actorID, username: username,
		hostID: hostID, hostName: hv.Name, environment: env}
	if reason := s.spaceProblem(ctx); reason != "" {
		ev := newEvent(ActionRecording, actorID, workspaceID, "host:"+auditID(hostID))
		ev.Details["phase"], ev.Details["mode"] = "start", string(pol.Mode)
		return Plan{}, s.failure(ctx, ev, reason, ErrUnavailable)
	}
	return p, nil
}

// PlanSerial is Plan for a serial console (T10.5b). With a host it is
// Plan's decision (the host's environment under the prod policy). Without
// one, only the policy all records: a port alone has no environment, so the
// prod policy does not apply. The recording's host name is the port's
// label, which the caller has already cleaned.
func (s *Service) PlanSerial(ctx context.Context, actorID, username, workspaceID, hostID, portLabel string) (Plan, error) {
	if hostID != "" {
		return s.Plan(ctx, actorID, username, workspaceID, hostID)
	}
	return s.planUnhosted(ctx, actorID, username, workspaceID, "serial: "+portLabel, "serial:"+auditID(portLabel))
}

// PlanLocal is Plan for a shell of this computer (R0.11), which is tied to
// no host: recorded only when the workspace records all sessions.
func (s *Service) PlanLocal(ctx context.Context, actorID, username, workspaceID, shellLabel string) (Plan, error) {
	return s.planUnhosted(ctx, actorID, username, workspaceID, "local: "+shellLabel, "local:"+auditID(shellLabel))
}

func (s *Service) planUnhosted(ctx context.Context, actorID, username, workspaceID, name, target string) (Plan, error) {
	pol, err := s.Policy(ctx, workspaceID)
	if err != nil || pol.Mode != ModeAll {
		return Plan{}, err
	}
	p := Plan{record: true, mode: pol.Mode, workspaceID: workspaceID, actorID: actorID, username: username,
		hostName: name}
	if reason := s.spaceProblem(ctx); reason != "" {
		ev := newEvent(ActionRecording, actorID, workspaceID, target)
		ev.Details["phase"], ev.Details["mode"] = "start", string(pol.Mode)
		return Plan{}, s.failure(ctx, ev, reason, ErrUnavailable)
	}
	return p, nil
}

// spaceProblem returns why no recording may start now, or "".
func (s *Service) spaceProblem(ctx context.Context) string {
	var total int64
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(size_bytes), 0) FROM recordings`).Scan(&total); err != nil {
		s.cfg.Logger.Error("reading recordings size", "err", err)
		return "storage_error"
	}
	if total+s.reserved.Load()+s.cfg.MaxBytes > s.cfg.MaxTotal {
		s.cfg.Logger.Warn("recordings quota reached; recorded terminals are refused", "total_bytes", total,
			"quota_bytes", s.cfg.MaxTotal)
		return "quota"
	}
	free, err := s.cfg.FreeSpace(s.cfg.Dir)
	if err != nil {
		s.cfg.Logger.Error("reading free disk space", "err", err)
		return "storage_error"
	}
	if free < s.cfg.MinFree {
		s.cfg.Logger.Warn("disk too full to record; recorded terminals are refused", "free_bytes", free)
		return "disk_space"
	}
	return ""
}

// Start begins the recording a Plan asked for, for the terminal whose
// ssh.connect connection is connectionID: the key, the row and the start
// event commit together, then the file gets its header. Without a plan to
// record it returns nil and no error. An error is ErrUnavailable: the
// terminal must end.
func (s *Service) Start(ctx context.Context, p Plan, endpointID, connectionID string, size Size) (*Recorder, error) {
	if !p.record {
		return nil, nil
	}
	recID := id.New()
	ev := newEvent(ActionRecording, p.actorID, p.workspaceID, "recording:"+recID)
	ev.Details["phase"], ev.Details["mode"] = "start", string(p.mode)
	ev.Details["recording"], ev.Details["connection"] = recID, auditID(connectionID)
	ev.Details["host"], ev.Details["endpoint"] = auditID(p.hostID), auditID(endpointID)

	path := s.path(recID)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- our own ID under our directory
	if err != nil {
		s.cfg.Logger.Error("creating recording file", "err", err)
		return nil, s.failure(ctx, ev, "storage_error", ErrUnavailable)
	}
	started := s.cfg.Now()
	var key []byte
	err = s.write(ctx, func(tx *sql.Tx) error {
		var keyID string
		var err error
		if keyID, key, err = s.cfg.Vault.NewBoundKeyTx(ctx, tx, binding(p.workspaceID, recID)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO recordings (id, workspace_id, user_id, username, host_id,
			host_name, environment, endpoint_id, connection_id, key_secret, started_at, status)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'recording')`,
			recID, p.workspaceID, p.actorID, clip(p.username, 64), p.hostID, clip(p.hostName, 255), p.environment,
			endpointID, connectionID, keyID, started.UTC().Format(timeFormat)); err != nil {
			return fmt.Errorf("writing recording: %w", err)
		}
		return s.audit.AppendTx(ctx, tx, ev)
	})
	if err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		zero(key)
		s.cfg.Logger.Error("starting recording", "err", err)
		return nil, s.failure(ctx, ev, reasonOf(err), ErrUnavailable)
	}
	r := &Recorder{s: s, id: recID, workspaceID: p.workspaceID, actorID: p.actorID, hostID: p.hostID,
		endpointID: endpointID, connection: connectionID, started: started, file: f, stop: make(chan struct{}),
		flushed: make(chan struct{})}
	r.out = &countingWriter{w: f, h: newHash()}
	stream, err := vault.NewSealedStream(r.out, key, streamAAD(p.workspaceID, recID))
	zero(key)
	if err == nil {
		r.stream = stream
		r.pending = append(r.pending, headerLine(size, started)...)
		r.size = int64(len(r.pending))
	} else {
		r.err = ErrFailed
	}
	s.reserved.Add(s.cfg.MaxBytes) // released by Close
	s.wg.Add(1)
	go r.flushLoop(s.cfg.FlushInterval)
	if r.err != nil {
		_ = r.Close("recording_failed")
		return nil, ErrUnavailable
	}
	return r, nil
}

// Wait returns once every recording's flush loop has stopped.
func (s *Service) Wait() { s.wg.Wait() }

// Recorder writes one running recording. Output and Resize may be called
// from different goroutines; Close ends it once.
type Recorder struct {
	s                              *Service
	id, workspaceID, actorID       string
	hostID, endpointID, connection string
	started                        time.Time
	file                           *os.File
	out                            *countingWriter
	stop, flushed                  chan struct{}

	mu        sync.Mutex
	stream    *vault.SealedStream
	pending   []byte
	carry     []byte
	size      int64 // .cast bytes accepted
	nextCheck int64 // file bytes at the next free-space check
	err       error // sticky
	closed    bool
}

// ID returns the recording's ID.
func (r *Recorder) ID() string { return r.id }

// Output records p as an output event. It returns ErrLimit, ErrNoSpace or
// ErrFailed once the recording cannot go on; the caller must then not send
// p and must end the terminal.
func (r *Recorder) Output(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	data, rest := splitUTF8(append(r.carry, p...))
	r.carry = append([]byte(nil), rest...)
	if len(data) == 0 {
		return r.err
	}
	return r.add(eventLine(r.elapsed(), "o", string(data)))
}

// Resize records a resize event.
func (r *Recorder) Resize(size Size) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.add(eventLine(r.elapsed(), "r", fmt.Sprintf("%dx%d", size.Cols, size.Rows)))
}

func (r *Recorder) elapsed() time.Duration { return r.s.cfg.Now().Sub(r.started) }

// add appends one line; r.mu is held.
func (r *Recorder) add(line []byte) error {
	switch {
	case r.err != nil:
		return r.err
	case r.closed:
		return ErrFailed
	case r.size+int64(len(line)) > r.s.cfg.MaxBytes, r.elapsed() > r.s.cfg.MaxDuration:
		r.err = ErrLimit
		return r.err
	}
	r.pending = append(r.pending, line...)
	r.size += int64(len(line))
	if len(r.pending) >= flushSize {
		r.flush()
	}
	return r.err
}

// flush seals the pending data as a chunk; r.mu is held.
func (r *Recorder) flush() {
	if r.err != nil || len(r.pending) == 0 {
		return
	}
	if err := r.stream.Write(r.pending); err != nil {
		r.s.cfg.Logger.Error("writing recording", "recording", r.id, "err", err)
		r.err = ErrFailed
		return
	}
	r.pending = r.pending[:0]
	if r.out.n >= r.nextCheck {
		r.nextCheck = r.out.n + freeCheckEvery
		if free, err := r.s.cfg.FreeSpace(r.s.cfg.Dir); err != nil || free < r.s.cfg.MinFree/2 {
			r.s.cfg.Logger.Warn("disk too full to keep recording", "recording", r.id)
			r.err = ErrNoSpace
		}
	}
}

func (r *Recorder) flushLoop(every time.Duration) {
	defer r.s.wg.Done()
	defer close(r.flushed)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-r.stop:
			return
		case <-t.C:
			r.mu.Lock()
			r.flush()
			r.mu.Unlock()
		}
	}
}

// Close seals the final chunk, closes the file and writes the end event
// with the file's SHA-256 in the transaction that closes the row (T67).
// reason is the terminal's end reason. Only the first call does anything;
// it returns an error only if the row or event could not be written.
func (r *Recorder) Close(reason string) error {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	close(r.stop)
	r.mu.Unlock()
	<-r.flushed

	r.mu.Lock()
	failure := r.err
	if len(r.carry) > 0 && failure == nil {
		// An incomplete sequence at the very end: kept, as U+FFFD.
		if line := eventLine(r.elapsed(), "o", string(r.carry)); r.size+int64(len(line)) <= r.s.cfg.MaxBytes {
			r.pending = append(r.pending, line...)
		}
	}
	// After a limit or a full disk, the pending data was accepted before
	// it, so it is still sealed; after a write error nothing more is.
	if r.stream != nil && !errors.Is(failure, ErrFailed) {
		if err := r.stream.Finish(r.pending); err != nil {
			r.s.cfg.Logger.Error("finishing recording", "recording", r.id, "err", err)
			failure = ErrFailed
		}
	}
	if err := r.file.Sync(); err != nil && failure == nil {
		failure = ErrFailed
	}
	if err := r.file.Close(); err != nil && failure == nil {
		failure = ErrFailed
	}
	r.s.reserved.Add(-r.s.cfg.MaxBytes) // the row holds the size now
	// No decrypted output stays in memory after the recording (A8).
	clear(r.pending[:cap(r.pending)])
	clear(r.carry)
	r.pending, r.carry = nil, nil
	r.mu.Unlock()

	status := "complete"
	if failure != nil {
		status = "failed"
	}
	sum, size := r.out.sum(), r.out.n
	ev := newEvent(ActionRecording, r.actorID, r.workspaceID, "recording:"+r.id)
	ev.Details["phase"], ev.Details["recording"], ev.Details["connection"] = "end", r.id, auditID(r.connection)
	ev.Details["host"], ev.Details["endpoint"] = auditID(r.hostID), auditID(r.endpointID)
	ev.Details["status"], ev.Details["reason"] = status, auditID(reason)
	ev.Details["size_bytes"], ev.Details["sha256"] = size, sum
	ev.Details["duration_ms"] = r.elapsed().Milliseconds()
	if failure != nil {
		ev.Details["failure"] = failureName(failure)
	}
	ctx, cancel := context.WithTimeout(context.Background(), auditTimeout)
	defer cancel()
	return r.s.closeRow(ctx, r.id, status, reason, size, sum, ev)
}

// closeRow marks a recording closed and writes its end event, keeping the
// event's seq in the row.
func (s *Service) closeRow(ctx context.Context, recID, status, reason string, size int64, sum string, ev audit.Event) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		seq, err := s.audit.AppendTxSeq(ctx, tx, ev)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE recordings SET ended_at = ?, status = ?, end_reason = ?,
			size_bytes = ?, sha256 = ?, audit_seq = ? WHERE id = ?`,
			s.now(), status, clip(reason, 64), size, sum, seq, recID); err != nil {
			return fmt.Errorf("closing recording: %w", err)
		}
		return nil
	})
}

func failureName(err error) string {
	switch {
	case errors.Is(err, ErrLimit):
		return "limit"
	case errors.Is(err, ErrNoSpace):
		return "disk_space"
	}
	return "storage_error"
}

// write runs fn in one transaction.
func (s *Service) write(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("starting transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing: %w", err)
	}
	return nil
}

// failure writes ev as a failure with reason and returns err, joined with
// ErrNotAudited if the event could not be written.
func (s *Service) failure(ctx context.Context, ev audit.Event, reason string, err error) error {
	ev.Result = "failure"
	ev.Details["reason"] = reason
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	if aerr := s.audit.Append(actx, ev); aerr != nil {
		return errors.Join(err, ErrNotAudited)
	}
	return err
}

func (s *Service) now() string { return s.cfg.Now().UTC().Format(timeFormat) }

// path is the file of a recording; IDs are UUIDs, checked by validID on
// every path from outside.
func (s *Service) path(recID string) string { return filepath.Join(s.cfg.Dir, recID+fileSuffix) }

// binding is the vault binding of a recording's key.
func binding(workspaceID, recID string) []byte {
	return []byte("recording\x00" + workspaceID + "\x00" + recID)
}

// streamAAD is the associated data of a recording's chunks.
func streamAAD(workspaceID, recID string) []byte {
	return []byte("lumarack/recording/v1\x00" + workspaceID + "\x00" + recID)
}

func newEvent(action, actorID, workspaceID, target string) audit.Event {
	return audit.Event{UserID: auditID(actorID), WorkspaceID: auditID(workspaceID), Target: target,
		Action: action, Result: "success", Details: map[string]any{}}
}

// auditID returns v, or "invalid" if the audit log would reject it or a log
// viewer could render it as something else.
func auditID(v string) string {
	if len(v) > 64 || !utf8.ValidString(v) {
		return "invalid"
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return "invalid"
		}
	}
	return v
}

// reasonOf names a storage failure for an audit event.
func reasonOf(err error) string {
	if errors.Is(err, vault.ErrSealed) {
		return "sealed"
	}
	return "storage_error"
}

// clip cuts s to at most n bytes on a rune boundary.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// countingWriter writes to w, counting the bytes and hashing them.
type countingWriter struct {
	w io.Writer
	h hash.Hash
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.h.Write(p[:n])
	c.n += int64(n)
	return n, err
}

func (c *countingWriter) sum() string { return hex.EncodeToString(c.h.Sum(nil)) }

func newHash() hash.Hash { return sha256.New() }
