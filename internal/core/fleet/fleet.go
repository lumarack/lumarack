// Package fleet runs one command on many hosts (T9.3b, Run Command): a
// server-stored, single-use preview of the resolved targets, a run engine
// that connects to each host as the user through sshx, encrypted output at
// rest, and retention. It is the only caller of sshx.RunCommand (G11, T73).
package fleet

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Audit actions.
const (
	// ActionRun is a run's start and end (phase), and every refused
	// preview or run.
	ActionRun = "fleet.run"
	// ActionRunHost is one host's result.
	ActionRunHost = "fleet.run.host"
	ActionCancel  = "fleet.run.cancel"
	ActionOutput  = "fleet.run.output"
	ActionPolicy  = "fleet.policy"
	ActionPurge   = "fleet.run.purge"
)

// Bounds (T9.3 Decision 5). Config can lower the time and size bounds in
// tests.
const (
	// MaxHosts is the most hosts one preview resolves and one run reaches.
	MaxHosts = 500
	// DefaultConcurrency and MaxConcurrency bound the hosts run at once.
	DefaultConcurrency = 8
	MaxConcurrency     = 32
	// DefaultTimeout is a host's time bound when the options set none;
	// sshx.MinRunTimeout and sshx.MaxRunTimeout bound it.
	DefaultTimeout = 60 * time.Second
	// PreviewTTL is how long a preview can be run.
	PreviewTTL = 10 * time.Minute
	// MaxPreviewsPerUser is how many previews one user holds; a new one
	// drops the oldest.
	MaxPreviewsPerUser = 8
	// Running runs per user, per workspace and on the server.
	MaxRunningPerUser      = 1
	MaxRunningPerWorkspace = 3
	MaxRunningTotal        = 6
	// MaxRunsPerHour is how many runs one user starts an hour.
	MaxRunsPerHour = 20
	// MaxHostOutput and MaxRunOutput bound the output kept.
	MaxHostOutput = 1 << 20
	MaxRunOutput  = 64 << 20
	// HeadBytes is how much of each host's output the results grid shows.
	HeadBytes = 4 << 10
	// MaxRunsPerWorkspace is how many runs a workspace keeps; the purge
	// deletes the oldest beyond it.
	MaxRunsPerWorkspace = 100
	// MaxRunsPerSchedule is how many of a schedule's runs are kept, beside
	// those that users started.
	MaxRunsPerSchedule = 20
	// MaxScheduledBytes is how much output of schedules one workspace keeps.
	MaxScheduledBytes = 2 << 30
	// DefaultRetentionDays and MaxRetentionDays bound a policy.
	DefaultRetentionDays = 30
	MaxRetentionDays     = 365
	// PurgeInterval is how often expired runs are deleted.
	PurgeInterval = time.Hour
	// CloseTimeout bounds the wait for running runs at shutdown.
	CloseTimeout = 30 * time.Second
	// RecheckInterval is how often a run checks its user's rights again
	// while hosts run, as terminals do.
	RecheckInterval = 15 * time.Second
	// MaxTotal is the most disk all stored runs may take, MaxRunOutput
	// reserved for every running run.
	MaxTotal = 16 << 30
	// MinFree is the least free disk space a run needs to start; a host
	// starting below half of it keeps no output.
	MinFree = 1 << 30
	// maxReads is how many outputs are decrypted for reading at once.
	maxReads = 4
	// maxCommandHead is the most command text a fleet.run event carries.
	maxCommandHead = 1 << 10
	// auditTimeout bounds an audit write after the caller is gone.
	auditTimeout = 5 * time.Second
	// purgeBatch bounds the runs one purge deletes per workspace.
	purgeBatch = 1000
	// maxID bounds IDs from requests; real IDs are UUIDs.
	maxID      = 64
	fileSuffix = ".lrout"
	timeFormat = "2006-01-02T15:04:05.000000000Z"
)

// Errors callers branch on. Their texts are constant.
var (
	ErrInvalidCommand  = errors.New("the command must be 1 to 8192 bytes of text without NUL")
	ErrInvalidTargets  = errors.New("name exactly one of host IDs, a smart folder or a filter")
	ErrTooManyTargets  = errors.New("the targets match more than 500 hosts")
	ErrInvalidOptions  = errors.New("concurrency must be 1 to 32 and the timeout 5 to 1800 seconds")
	ErrNoRunnableHosts = errors.New("none of the targets can run the command")
	ErrPreviewNotFound = errors.New("the preview is unknown, used up or expired; preview again")
	ErrTargetsChanged  = errors.New("the targets changed since the preview; preview again")
	ErrConfirmProd     = errors.New("a target is in prod; type prod to confirm")
	ErrConfirmDestruct = errors.New("the command looks destructive; confirm it")
	ErrRunning         = errors.New("too many runs are running; wait for one to end")
	ErrRateLimited     = errors.New("too many runs this hour; try again later")
	ErrNotFound        = errors.New("run not found")
	ErrNotRunning      = errors.New("the run is not running")
	ErrInProgress      = errors.New("the host has not finished yet")
	ErrTampered        = errors.New("the stored output failed its integrity check")
	ErrInvalidPolicy   = errors.New("the retention must be 1 to 365 days")
	ErrClosing         = errors.New("the server is shutting down")
	ErrNoSpace         = errors.New("the server has no room to store more run output")
	ErrBusy            = errors.New("too many outputs are being read; try again")
	ErrStorage         = errors.New("the run could not be stored")
	ErrNotAudited      = errors.New("failure event not written")
	errSessionEnded    = errors.New("the session ended")
	errCancelled       = errors.New("cancelled")
	errRevoked         = errors.New("revoked")
	errShutdown        = errors.New("shutdown")
	ErrInvalidRerunOf  = errors.New("rerun_of is not a run of this workspace")
)

// Authorizer is the rbac.Authorize check, and rbac.Visible for resolving
// targets through what the caller may list (T10.1).
type Authorizer interface {
	Authorize(ctx context.Context, userID string, perm rbac.Permission, workspaceID string) error
	Visible(ctx context.Context, userID, workspaceID string) (rbac.VisibleSet, error)
}

// Inventory reads hosts in their workspace. Every method filters on it
// (T12).
type Inventory interface {
	Host(ctx context.Context, workspaceID, hostID string) (inventory.HostView, []inventory.Endpoint, error)
	HostSettings(ctx context.Context, workspaceID, hostID string) (org.Settings, org.ResolvedSettings, error)
	FilterHosts(ctx context.Context, vis rbac.VisibleSet, f inventory.Filter, q inventory.HostQuery) (inventory.HostPage, error)
	SmartFolderHosts(ctx context.Context, vis rbac.VisibleSet, smartID string, q inventory.HostQuery) (inventory.HostPage, error)
}

// Vault keeps each run's key.
type Vault interface {
	NewBoundKeyTx(ctx context.Context, tx *sql.Tx, binding []byte) (string, []byte, error)
	PutBoundSecretTx(ctx context.Context, tx *sql.Tx, binding, plaintext []byte) (string, error)
	BoundSecret(ctx context.Context, q vault.Querier, secretID string, binding []byte) ([]byte, error)
	DeleteSecretTx(ctx context.Context, tx *sql.Tx, secretID string) error
	Status(ctx context.Context) (vault.Status, error)
}

// SSH is what fleet uses of sshx.
type SSH interface {
	Connect(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (*sshx.Client, error)
	RunCommand(ctx context.Context, actorID, workspaceID string, c *sshx.Client, command string, timeout time.Duration,
		out io.Writer) (sshx.RunResult, error)
	// CopyFile sends a runbook's file (T10.2b); only fleet may call it.
	CopyFile(ctx context.Context, actorID, workspaceID string, c *sshx.Client, dest, mode string, sudo bool, size int64,
		r io.Reader, timeout time.Duration) error
	HostKeyPinned(ctx context.Context, workspaceID, endpointID string) (bool, error)
	// Way names how a host is reached now, for a schedule.
	Way(ctx context.Context, workspaceID, hostID, endpointID string) (string, error)
}

// Config holds the service's dependencies.
type Config struct {
	DB        *sql.DB
	Audit     *audit.Log
	Authz     Authorizer
	Inventory Inventory
	Vault     Vault
	SSH       SSH
	// Runbooks and Folders serve runbook runs (T10.2b); without Runbooks a
	// runbook preview is refused.
	Runbooks Runbooks
	Folders  Folders
	// Dir holds the output files; New creates it 0700.
	Dir    string
	Logger *slog.Logger
	Now    func() time.Time

	// MaxHostOutput and MaxRunOutput default to the package bounds; tests
	// lower them.
	MaxHostOutput, MaxRunOutput int64
	// MinTimeout lowers sshx.MinRunTimeout in tests; the default is it.
	MinTimeout time.Duration
	// MaxTotal, MinFree and RecheckInterval default to the package
	// bounds. FreeSpace returns the free bytes on Dir's disk; nil skips
	// the free-space checks (tests).
	MaxTotal        int64
	MinFree         uint64
	RecheckInterval time.Duration
	FreeSpace       func(dir string) (uint64, error)

	// execute replaces connecting and running in tests of the engine, and
	// connect connecting to a host for a runbook run.
	execute executeFunc
	connect connectFunc
	// runTimeout replaces a runbook's run timeout in tests.
	runTimeout time.Duration
}

// executeFunc connects to one host and runs the command, writing its
// output to out. connected is called with the ssh.connect connection ID
// once the connection is up.
type executeFunc func(ctx context.Context, actorID, workspaceID, hostID, endpointID, command string,
	timeout time.Duration, out io.Writer, connected func(connectionID string)) (int, error)

// Service previews and runs commands on many hosts.
type Service struct {
	cfg   Config
	db    *sql.DB
	audit *audit.Log

	mu       sync.Mutex
	previews map[[32]byte]*preview
	// previewSeq numbers stored previews so eviction of the oldest is exact.
	previewSeq uint64
	running    map[string]*run
	started    map[string][]time.Time // run starts per user, last hour
	refusals   map[string]*refusal
	closing    bool
	wg         sync.WaitGroup
	reads      chan struct{}
	onEnd      func(context.Context, Ended)
}

// New returns the service and creates its directory.
func New(cfg Config) (*Service, error) {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.MaxHostOutput == 0 {
		cfg.MaxHostOutput = MaxHostOutput
	}
	if cfg.MaxRunOutput == 0 {
		cfg.MaxRunOutput = MaxRunOutput
	}
	if cfg.MinTimeout == 0 {
		cfg.MinTimeout = sshx.MinRunTimeout
	}
	if cfg.MaxTotal == 0 {
		cfg.MaxTotal = MaxTotal
	}
	if cfg.MinFree == 0 {
		cfg.MinFree = MinFree
	}
	if cfg.RecheckInterval == 0 {
		cfg.RecheckInterval = RecheckInterval
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating runs directory: %w", err)
	}
	s := &Service{cfg: cfg, db: cfg.DB, audit: cfg.Audit, previews: map[[32]byte]*preview{},
		running: map[string]*run{}, started: map[string][]time.Time{}, refusals: map[string]*refusal{},
		reads: make(chan struct{}, maxReads)}
	if s.cfg.execute == nil {
		s.cfg.execute = s.executeSSH
	}
	if s.cfg.connect == nil {
		s.cfg.connect = s.connectSSH
	}
	return s, nil
}

// executeSSH is the real executeFunc: sshx.Connect as the user, then one
// sshx.RunCommand on that connection, which is closed afterwards.
func (s *Service) executeSSH(ctx context.Context, actorID, workspaceID, hostID, endpointID, command string,
	timeout time.Duration, out io.Writer, connected func(string)) (int, error) {
	c, err := s.cfg.SSH.Connect(ctx, actorID, workspaceID, hostID, endpointID)
	if err != nil {
		return 0, err
	}
	defer func() { _ = c.Close() }()
	connected(c.ID)
	res, err := s.cfg.SSH.RunCommand(ctx, actorID, workspaceID, c, command, timeout, out)
	if err != nil {
		return 0, err
	}
	return res.Exit, nil
}

// hostConn is one host's connection for the steps of a runbook run: every
// step of the host goes over it (T10.2 Decision 7).
type hostConn interface {
	// Run runs a command, writing its output to out; the exit status is
	// returned, or an error for a command that did not end.
	Run(ctx context.Context, command string, timeout time.Duration, out io.Writer) (int, error)
	// Copy sends data to dest with mode, through sudo when set.
	Copy(ctx context.Context, dest, mode string, sudo bool, data []byte, timeout time.Duration) error
	Close()
}

// connectFunc connects to a host as the user; id is the ssh.connect
// connection ID.
type connectFunc func(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (hostConn, string, error)

type sshConn struct {
	s         *Service
	actor, ws string
	client    *sshx.Client
}

func (c *sshConn) Run(ctx context.Context, command string, timeout time.Duration, out io.Writer) (int, error) {
	res, err := c.s.cfg.SSH.RunCommand(ctx, c.actor, c.ws, c.client, command, timeout, out)
	if err != nil {
		return 0, err
	}
	return res.Exit, nil
}

func (c *sshConn) Copy(ctx context.Context, dest, mode string, sudo bool, data []byte, timeout time.Duration) error {
	return c.s.cfg.SSH.CopyFile(ctx, c.actor, c.ws, c.client, dest, mode, sudo, int64(len(data)), bytes.NewReader(data), timeout)
}

func (c *sshConn) Close() { _ = c.client.Close() }

// connectSSH is the real connectFunc: sshx.Connect as the user.
func (s *Service) connectSSH(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (hostConn, string, error) {
	c, err := s.cfg.SSH.Connect(ctx, actorID, workspaceID, hostID, endpointID)
	if err != nil {
		return nil, "", err
	}
	return &sshConn{s: s, actor: actorID, ws: workspaceID, client: c}, c.ID, nil
}

// Policy is a workspace's retention for runs.
type Policy struct {
	RetentionDays int
}

// Valid reports whether p is within bounds.
func (p Policy) Valid() bool { return p.RetentionDays >= 1 && p.RetentionDays <= MaxRetentionDays }

// Policy returns the workspace's policy, or the default.
func (s *Service) Policy(ctx context.Context, workspaceID string) (Policy, error) {
	return policy(ctx, s.db, workspaceID)
}

func policy(ctx context.Context, q vault.Querier, workspaceID string) (Policy, error) {
	p := Policy{RetentionDays: DefaultRetentionDays}
	err := q.QueryRowContext(ctx, `SELECT retention_days FROM fleet_policies WHERE workspace_id = ?`,
		workspaceID).Scan(&p.RetentionDays)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Policy{}, fmt.Errorf("reading fleet policy: %w", err)
	}
	return p, nil
}

// SetPolicy replaces the workspace's policy (manage_workspace) and writes
// fleet.policy with the old and new values in the same transaction.
// Refusals are audited as failures.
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
		if _, err := tx.ExecContext(ctx, `INSERT INTO fleet_policies (workspace_id, retention_days, updated_at,
			updated_by) VALUES (?, ?, ?, ?) ON CONFLICT (workspace_id) DO UPDATE SET
			retention_days = excluded.retention_days, updated_at = excluded.updated_at,
			updated_by = excluded.updated_by`, workspaceID, p.RetentionDays, s.now(), actorID); err != nil {
			return fmt.Errorf("writing fleet policy: %w", err)
		}
		ev.Details["retention_days"], ev.Details["old_retention_days"] = p.RetentionDays, old.RetentionDays
		return s.audit.AppendTx(ctx, tx, ev)
	})
	if err != nil {
		return Policy{}, err
	}
	return p, nil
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
		s.cfg.Logger.Error("writing fleet failure event", "action", ev.Action, "err", aerr)
		return errors.Join(err, ErrNotAudited)
	}
	return err
}

func (s *Service) now() string { return s.cfg.Now().UTC().Format(timeFormat) }

func newEvent(action, actorID, workspaceID, target string) audit.Event {
	return audit.Event{UserID: auditID(actorID), WorkspaceID: auditID(workspaceID), Target: target,
		Action: action, Result: "success", Details: map[string]any{}}
}

// auditID returns v, or "invalid" if the audit log would reject it or a log
// viewer could render it as something else.
func auditID(v string) string {
	if !validID(v) {
		return "invalid"
	}
	return v
}

// validID reports whether v can be an ID: at most 64 bytes of UTF-8
// without control characters. Real IDs are UUIDs.
func validID(v string) bool {
	if v == "" || len(v) > maxID || !utf8.ValidString(v) {
		return false
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' || r == '.' {
			return false
		}
	}
	return true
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

// reasonOf names a storage failure for an audit event.
func reasonOf(err error) string {
	if errors.Is(err, vault.ErrSealed) {
		return "sealed"
	}
	return "storage_error"
}
