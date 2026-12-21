package serialx

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Audit actions.
const (
	ActionOpen    = "serial.open"
	ActionSession = "serial.session"
	ActionBreak   = "serial.break"
)

// Bounds.
const (
	// MaxSessions is how many serial sessions the app holds at once.
	MaxSessions = 4
	// MaxChunk is the most a single Read returns.
	MaxChunk = 32 << 10
	// MaxWrite is the most a single Write accepts (the terminal's
	// message bound).
	MaxWrite = 64 << 10
	// BreakDuration is how long BREAK is held.
	BreakDuration = 250 * time.Millisecond
	// MaxIdle is the longest idle limit a session may ask for.
	MaxIdle = 24 * time.Hour
	// MaxPorts bounds one enumeration.
	MaxPorts = 256
	// MaxLabel bounds a port's label.
	MaxLabel = 128

	refusalWindow       = time.Minute
	maxRefusalKeys      = 4096
	failureAuditTimeout = 5 * time.Second
	closeTimeout        = 5 * time.Second
)

// Errors callers branch on. Each has a constant code (Code).
var (
	ErrUnknownPort    = errors.New("serial port not in the last enumeration")
	ErrBusy           = errors.New("serial port is in use")
	ErrPermission     = errors.New("serial port cannot be opened by this user")
	ErrGone           = errors.New("serial port is no longer there")
	ErrUnsupported    = errors.New("serial ports are not supported on this platform")
	ErrTooManySession = errors.New("too many serial sessions are open")
	ErrInvalid        = errors.New("invalid serial settings")
	ErrInvalidIdle    = errors.New("invalid idle limit")
	ErrTooLarge       = errors.New("write is larger than the limit")
	ErrBreakUnconfirm = errors.New("BREAK needs confirmation")
	ErrClosed         = errors.New("serial session is closed")
	ErrNotAudited     = errors.New("failure event not written")
)

var codes = []struct {
	err  error
	code string
}{
	{ErrUnknownPort, "unknown_port"},
	{ErrBusy, "busy"},
	{ErrPermission, "permission_denied"},
	{ErrGone, "gone"},
	{ErrUnsupported, "unsupported"},
	{ErrTooManySession, "too_many_sessions"},
	{ErrInvalid, "invalid_settings"},
	{ErrInvalidIdle, "invalid_idle"},
	{ErrTooLarge, "too_large"},
	{ErrBreakUnconfirm, "break_unconfirmed"},
	{ErrClosed, "closed"},
	{rbac.ErrForbidden, "forbidden"},
	{rbac.ErrNotMember, "forbidden"},
	{rbac.ErrNotVisible, "forbidden"},
}

// limitedCodes are refused before the device is touched or are
// attacker-repeatable; they are audited once a minute per user, workspace
// and code. Other outcomes are always audited.
var limitedCodes = map[string]bool{"unknown_port": true, "busy": true, "permission_denied": true, "gone": true,
	"forbidden": true, "not_found": true, "too_many_sessions": true, "break_unconfirmed": true, "unsupported": true, "prod_unconfirmed": true,
	"recording_unavailable": true}

// Code is the constant reason for err, or "internal".
func Code(err error) string {
	for _, c := range codes {
		if errors.Is(err, c.err) {
			return c.code
		}
	}
	return "internal"
}

// Settings are the fixed line settings of a session.
type Settings struct {
	Baud     int    `json:"baud"`
	DataBits int    `json:"data_bits"`
	Parity   string `json:"parity"`
	StopBits int    `json:"stop_bits"`
	Flow     string `json:"flow"`
}

// Parity values.
const (
	ParityNone = "none"
	ParityEven = "even"
	ParityOdd  = "odd"
)

// Flow control values.
const (
	FlowNone    = "none"
	FlowRTSCTS  = "rtscts"
	FlowXonXoff = "xonxoff"
)

// Bauds are the standard rates a session may use.
var Bauds = []int{300, 600, 1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600}

// Default is 9600 8N1 without flow control, the usual console setting.
func Default() Settings {
	return Settings{Baud: 9600, DataBits: 8, Parity: ParityNone, StopBits: 1, Flow: FlowNone}
}

// Validate checks every field against its fixed list.
func (s Settings) Validate() error {
	switch {
	case !slices.Contains(Bauds, s.Baud):
		return fmt.Errorf("%w: baud rate", ErrInvalid)
	case s.DataBits != 7 && s.DataBits != 8:
		return fmt.Errorf("%w: data bits", ErrInvalid)
	case s.Parity != ParityNone && s.Parity != ParityEven && s.Parity != ParityOdd:
		return fmt.Errorf("%w: parity", ErrInvalid)
	case s.StopBits != 1 && s.StopBits != 2:
		return fmt.Errorf("%w: stop bits", ErrInvalid)
	case s.Flow != FlowNone && s.Flow != FlowRTSCTS && s.Flow != FlowXonXoff:
		return fmt.Errorf("%w: flow control", ErrInvalid)
	}
	return nil
}

// Found is one port of a Backend's enumeration. Label is shown to the user
// and audited; Ref is the Backend's own handle (a device path), which the
// Backend checks again at Open and which never leaves this process.
type Found struct {
	Label string
	// Detail is shown beside the label (a by-id link's target, say); it
	// may change between plugs, so a saved tie keys on Label alone.
	Detail string
	Ref    string
}

// Backend is the per-OS serial implementation (internal/desktop).
type Backend interface {
	// Enumerate lists the ports of the OS, at most MaxPorts.
	Enumerate(ctx context.Context) ([]Found, error)
	// Open opens f exclusively with the settings. It returns ErrBusy,
	// ErrPermission, ErrGone or ErrUnsupported for those conditions, and
	// refuses a Ref its enumeration would not produce.
	Open(ctx context.Context, f Found, s Settings) (Device, error)
}

// Device is an open port. Close unblocks a blocked Read.
type Device interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	// Apply changes the line settings of the open port.
	Apply(s Settings) error
	// Break holds BREAK for d, then clears it, even if ctx ends.
	Break(ctx context.Context, d time.Duration) error
	Close() error
}

// Port is what the page sees of an enumerated port.
type Port struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Detail string `json:"detail,omitempty"`
}

// Authorizer is the rbac.Authorize check, used through rbac.CheckHost.
type Authorizer interface {
	Authorize(ctx context.Context, userID string, perm rbac.Permission, workspaceID string) error
}

// Config holds a Service's dependencies.
type Config struct {
	Backend Backend
	Audit   *audit.Log
	Authz   Authorizer
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Service enumerates and opens serial ports.
type Service struct {
	cfg Config

	mu       sync.Mutex
	ports    map[string]Found // the last enumeration, by id
	sessions map[*Session]struct{}
	pending  int                 // opens in progress, which hold a slot
	gen      uint64              // bumped by CloseAll; an open that spans it is undone
	inUse    map[string]struct{} // Refs of open sessions
	refusals map[refusalKey]time.Time
}

type refusalKey struct{ user, workspace, reason string }

// New returns a Service.
func New(cfg Config) (*Service, error) {
	if cfg.Backend == nil || cfg.Audit == nil || cfg.Authz == nil {
		return nil, errors.New("serialx: backend, audit and authorizer are required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Service{cfg: cfg, ports: map[string]Found{}, sessions: map[*Session]struct{}{},
		inUse: map[string]struct{}{}, refusals: map[refusalKey]time.Time{}}, nil
}

// Ports enumerates the computer's ports anew and returns them with fresh
// ids; ids of earlier enumerations stop working.
func (s *Service) Ports(ctx context.Context, actorID, workspaceID string) ([]Port, error) {
	if err := s.authorize(ctx, actorID, workspaceID, ""); err != nil {
		return nil, err
	}
	found, err := s.cfg.Backend.Enumerate(ctx)
	if err != nil {
		return nil, fmt.Errorf("enumerating serial ports: %w", err)
	}
	if len(found) > MaxPorts {
		found = found[:MaxPorts]
	}
	m := make(map[string]Found, len(found))
	out := make([]Port, 0, len(found))
	for _, f := range found {
		label := cleanLabel(f.Label)
		if label == "" || f.Ref == "" {
			continue
		}
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return nil, fmt.Errorf("generating port id: %w", err)
		}
		id := hex.EncodeToString(b[:])
		detail := cleanLabel(f.Detail) // "" when empty or unprintable
		m[id] = Found{Label: label, Detail: detail, Ref: f.Ref}
		out = append(out, Port{ID: id, Label: label, Detail: detail})
	}
	s.mu.Lock()
	s.ports = m
	s.mu.Unlock()
	return out, nil
}

// Label returns the label of an enumerated port, so that a caller can decide
// what depends on it (the recording) before Open touches the device. An id of
// an earlier enumeration is unknown, as it is to Open.
func (s *Service) Label(portID string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.ports[portID]
	return f.Label, ok
}

// OpenRequest asks to open an enumerated port.
type OpenRequest struct {
	ActorID, WorkspaceID string
	// HostID optionally ties the session to a host of the workspace; the
	// caller has checked the tie (T10.5b), Open checks connect on it.
	HostID   string
	PortID   string
	Settings Settings
	// Idle ends a session without traffic either way; 0 means no limit.
	Idle time.Duration
}

// Open opens the port named by req.PortID.
func (s *Service) Open(ctx context.Context, req OpenRequest) (*Session, error) {
	ev := newEvent(ActionOpen, req.ActorID, req.WorkspaceID, "serial")
	ev.Details["host"] = auditID(req.HostID)
	sess, err := s.open(ctx, req, &ev)
	if err != nil {
		code := Code(err)
		if limitedCodes[code] && s.limited(auditID(req.ActorID), auditID(req.WorkspaceID), code) {
			return nil, err
		}
		return nil, s.failure(ctx, ev, err)
	}
	return sess, nil
}

// Refuse audits a refusal the caller decided on, such as prod_unconfirmed
// (T10.5b), once a minute per user, workspace and reason.
func (s *Service) Refuse(ctx context.Context, actorID, workspaceID, reason string) {
	if !limitedCodes[reason] || s.limited(auditID(actorID), auditID(workspaceID), reason) {
		return
	}
	ev := newEvent(ActionOpen, actorID, workspaceID, "serial")
	ev.Result = "failure"
	ev.Details["error"] = reason
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	_ = s.cfg.Audit.Append(actx, ev)
}

func (s *Service) open(ctx context.Context, req OpenRequest, ev *audit.Event) (*Session, error) {
	if err := s.authorize(ctx, req.ActorID, req.WorkspaceID, req.HostID); err != nil {
		return nil, err
	}
	if err := req.Settings.Validate(); err != nil {
		return nil, err
	}
	if req.Idle < 0 || req.Idle > MaxIdle {
		return nil, ErrInvalidIdle
	}
	s.mu.Lock()
	f, ok := s.ports[req.PortID]
	if !ok {
		s.mu.Unlock()
		return nil, ErrUnknownPort
	}
	ev.Details["port"] = f.Label
	if _, held := s.inUse[f.Ref]; held {
		s.mu.Unlock()
		return nil, ErrBusy
	}
	if len(s.sessions)+s.pending >= MaxSessions {
		s.mu.Unlock()
		return nil, ErrTooManySession
	}
	// Reserve the port and the slot while the device opens.
	s.inUse[f.Ref] = struct{}{}
	s.pending++
	gen := s.gen
	sess := &Session{s: s, ID: newID(), actorID: req.ActorID, workspaceID: req.WorkspaceID, hostID: req.HostID,
		Label: f.Label, ref: f.Ref, settings: req.Settings, Started: s.cfg.Now(), idle: req.Idle,
		stop: make(chan struct{}), lastActive: s.cfg.Now()}
	s.mu.Unlock()

	dev, err := s.cfg.Backend.Open(ctx, f, req.Settings)
	if err != nil {
		s.unreserve(sess)
		return nil, err
	}
	sess.dev = dev
	// The session becomes visible to CloseAll only now, with its device
	// set. A Lock (CloseAll) that ran while the port was opening undoes
	// this open, so no port outlives it.
	s.mu.Lock()
	if s.gen != gen {
		s.mu.Unlock()
		_ = dev.Close()
		s.unreserve(sess)
		return nil, ErrClosed
	}
	s.pending--
	s.sessions[sess] = struct{}{}
	s.mu.Unlock()
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if err := s.cfg.Audit.Append(wctx, sess.event("start")); err != nil {
		_ = sess.Close(EndError) // closes, releases, writes the end event
		return nil, fmt.Errorf("writing audit event: %w", err)
	}
	if sess.idle > 0 {
		go sess.watch()
	}
	return sess, nil
}

// unreserve drops the reservation of an open that did not complete.
func (s *Service) unreserve(x *Session) {
	s.mu.Lock()
	s.pending--
	delete(s.inUse, x.ref)
	s.mu.Unlock()
}

func (s *Service) release(x *Session) {
	s.mu.Lock()
	delete(s.sessions, x)
	delete(s.inUse, x.ref)
	s.mu.Unlock()
}

// CloseAll ends every open session with reason (Lock, logout and quit).
// It returns the first audit error, after closing all.
func (s *Service) CloseAll(reason EndReason) error {
	s.mu.Lock()
	s.gen++
	all := make([]*Session, 0, len(s.sessions))
	for x := range s.sessions {
		all = append(all, x)
	}
	s.mu.Unlock()
	var first error
	for _, x := range all {
		if err := x.Close(reason); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// Count reports how many sessions are open.
func (s *Service) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

func (s *Service) failure(ctx context.Context, ev audit.Event, cause error) error {
	ev.Result = "failure"
	ev.Details["error"] = Code(cause)
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if err := s.cfg.Audit.Append(actx, ev); err != nil {
		return fmt.Errorf("%w (%w: %w)", cause, ErrNotAudited, err)
	}
	return cause
}

func (s *Service) limited(user, workspace, reason string) bool {
	now := s.cfg.Now()
	k := refusalKey{user, workspace, reason}
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.refusals[k]; ok && now.Sub(t) < refusalWindow {
		return true
	}
	if len(s.refusals) >= maxRefusalKeys {
		for key, t := range s.refusals {
			if now.Sub(t) >= refusalWindow {
				delete(s.refusals, key)
			}
		}
		if len(s.refusals) >= maxRefusalKeys {
			clear(s.refusals)
		}
	}
	s.refusals[k] = now
	return false
}

func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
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
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return "invalid"
		}
	}
	return v
}

// cleanLabel returns a printable label of at most MaxLabel bytes, or "" if
// l has anything else in it: a label comes from device names, which a
// USB device chooses.
func cleanLabel(l string) string {
	if l == "" || len(l) > MaxLabel || !utf8.ValidString(l) {
		return ""
	}
	for _, r := range l {
		if !unicode.IsPrint(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ""
		}
	}
	return l
}

// authorize checks connect in the workspace, or on the host when the
// session is tied to one (which also keeps folder-scoped members to their
// grants, T10.1b2). A port alone has no folder, so it needs the whole
// workspace.
func (s *Service) authorize(ctx context.Context, userID, workspaceID, hostID string) error {
	if hostID == "" {
		return s.cfg.Authz.Authorize(ctx, userID, rbac.PermConnect, workspaceID)
	}
	return rbac.CheckHost(ctx, s.cfg.Authz, userID, rbac.PermConnect, workspaceID, hostID)
}
