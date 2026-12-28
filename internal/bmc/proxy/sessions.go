package proxy

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

const (
	// checkInterval is how often sessions are checked again.
	checkInterval = 30 * time.Second
	// sessionIdle and sessionMax bound a proxy session; it never outlives
	// the app session it came from.
	sessionIdle = 30 * time.Minute
	sessionMax  = 8 * time.Hour
	// maxSessionsPerUser and maxSessions bound the proxy sessions.
	maxSessionsPerUser = 16
	maxSessions        = 1024
)

// End reasons of a proxy session, and refusal reasons of a redemption.
const (
	endLogout         = "logout"
	endSessionEnded   = "session_ended"
	endPasswordChange = "password_change"
	endForbidden      = "forbidden"
	endSealed         = "sealed"
	endPin            = "pin"
	endEndpoint       = "endpoint"
	endIdle           = "idle"
	endExpired        = "expired"
	endReplaced       = "replaced"
	endShutdown       = "shutdown"
	endError          = "error"
)

// errTooManySessions refuses a session beyond the per-user or global
// limit.
var errTooManySessions = errors.New("too many BMC proxy sessions")

// session is a proxy session: one browser's access to one endpoint's
// panel, bound to its user, app session and endpoint (T27). Only the
// SHA-256 of its cookie value is kept.
type session struct {
	// id links the session's audit events; it is not the cookie.
	id                            string
	hash                          [sha256.Size]byte
	userID, appRef                string
	workspaceID, hostID, endpoint string
	check                         SessionCheck
	ready                         tlslegacy.Ready
	created                       time.Time

	// dialed is the IP address the panel's connections go to.
	dialed atomic.Pointer[string]

	// bytesUp and bytesDown count body bytes to and from the BMC.
	bytesUp, bytesDown atomic.Int64
	// relays counts the WebSocket relays started (T4.2c).
	relays atomic.Int64

	// ctx ends when the session ends, aborting its exchanges in flight.
	ctx    context.Context
	cancel context.CancelFunc

	// upMu guards up, the BMC side, opened on the first request, and
	// opening, closed when an opening in progress finished.
	upMu    sync.Mutex
	up      Upstream
	opening chan struct{}

	mu sync.Mutex
	// hidden: reserved until its start event is written; rechecks, logout
	// and lookups skip it.
	hidden bool
	// manual: the user chose the card's own login form after the automatic
	// login failed.
	manual bool
	// bounces are the latest times the panel came back to its first page.
	bounces  []time.Time
	lastUsed time.Time
	requests int64
	inflight int
	ended    bool
	// endReason is why the session ended, for its relays.
	endReason string
	// openRelays counts the session's relays running now.
	openRelays int
	// bmcSessions are the shared BMC sessions its upstreams used (T4.3).
	bmcSessions []string
}

// public describes ps to its upstream.
func (ps *session) public() Session {
	return Session{ID: ps.id, UserID: ps.userID, WorkspaceID: ps.workspaceID, HostID: ps.hostID,
		EndpointID: ps.endpoint, Ready: ps.ready}
}

// touch records a request; it reports false once the session ended.
func (ps *session) touch(now time.Time) bool {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if ps.ended {
		return false
	}
	ps.lastUsed = now
	ps.requests++
	return true
}

// active records relay traffic: it keeps the session from going idle,
// but is not a request.
func (ps *session) active(now time.Time) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if !ps.ended {
		ps.lastUsed = now
	}
}

// addRelay counts a relay in the session's end event; it reports false
// once the session ended, so the count and the end event agree.
func (ps *session) addRelay() bool {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if ps.ended {
		return false
	}
	ps.relays.Add(1)
	return true
}

// reason returns why the session ended, or "".
func (ps *session) reason() string {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return ps.endReason
}

// expiry returns endIdle or endExpired once the session is past its idle
// or absolute limit, else "".
func (ps *session) expiry(now time.Time) string {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	switch {
	case now.Sub(ps.created) >= sessionMax:
		return endExpired
	case now.Sub(ps.lastUsed) >= sessionIdle:
		return endIdle
	}
	return ""
}

// sessions holds the proxy sessions in memory; a restart ends them.
type sessions struct {
	mu   sync.Mutex
	open map[[sha256.Size]byte]*session
	// endedApps are app sessions logged out recently, so that a session
	// still hidden at logout is ended instead of published.
	endedApps map[string]time.Time
	// closed: the service shut down and publishes nothing more.
	closed bool
	now    func() time.Time
	// inflight counts each user's requests in flight.
	inflight map[string]int
	// relaysUser and relaysEndpoint count the relays running per user
	// and per endpoint, relays all of them.
	relaysUser, relaysEndpoint map[string]int
	relays                     int
}

// endedAppMemory is how long a logout is remembered: longer than any
// redemption takes.
const endedAppMemory = time.Minute

func newSessions(now func() time.Time) *sessions {
	return &sessions{open: map[[sha256.Size]byte]*session{}, endedApps: map[string]time.Time{}, now: now,
		inflight: map[string]int{}, relaysUser: map[string]int{}, relaysEndpoint: map[string]int{}}
}

// enterRelay counts a relay, unless its session, user or endpoint is at
// the limit (T30). The endpoint limit is shared by all users and does not
// count console streams, which the console lock bounds (T4.3b2).
func (ss *sessions) enterRelay(ps *session, console bool) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if ps.ended || ps.openRelays >= maxRelaysSession || ss.relaysUser[ps.userID] >= maxRelaysUser ||
		(!console && ss.relaysEndpoint[ps.endpoint] >= maxRelaysEndpoint) || ss.relays >= maxRelays {
		return false
	}
	ss.relays++
	ps.openRelays++
	ss.relaysUser[ps.userID]++
	if !console {
		ss.relaysEndpoint[ps.endpoint]++
	}
	return true
}

// leaveRelay ends a relay enterRelay counted.
func (ss *sessions) leaveRelay(ps *session, console bool) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ps.openRelays--
	ss.relays--
	if ss.relaysUser[ps.userID]--; ss.relaysUser[ps.userID] <= 0 {
		delete(ss.relaysUser, ps.userID)
	}
	if console {
		return
	}
	if ss.relaysEndpoint[ps.endpoint]--; ss.relaysEndpoint[ps.endpoint] <= 0 {
		delete(ss.relaysEndpoint, ps.endpoint)
	}
}

// enter counts a request in flight, unless its session or user is at the
// limit (T30).
func (ss *sessions) enter(ps *session) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if ps.inflight >= maxInflightSession || ss.inflight[ps.userID] >= maxInflightUser {
		return false
	}
	ps.inflight++
	ss.inflight[ps.userID]++
	return true
}

// leave ends a request enter counted.
func (ss *sessions) leave(ps *session) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ps.inflight--
	if ss.inflight[ps.userID]--; ss.inflight[ps.userID] <= 0 {
		delete(ss.inflight, ps.userID)
	}
}

// add reserves ps, hidden, under a new cookie value and returns the
// value.
func (ss *sessions) add(ps *session) (string, error) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	mine := 0
	for _, o := range ss.open {
		if o.userID == ps.userID {
			mine++
		}
	}
	if mine >= maxSessionsPerUser || len(ss.open) >= maxSessions {
		return "", errTooManySessions
	}
	v, h, err := newSecret()
	if err != nil {
		return "", err
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return "", fmt.Errorf("generating session id: %w", err)
	}
	ps.id, ps.hash, ps.hidden = hex.EncodeToString(id), h, true
	ps.ctx, ps.cancel = context.WithCancel(context.Background())
	ss.open[h] = ps
	return v, nil
}

// publish makes a reserved session visible. It returns why the session
// must end at once instead: its app session logged out, or the service
// closed, while it was hidden.
func (ss *sessions) publish(ps *session) string {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	ps.mu.Lock()
	ps.hidden = false
	ps.mu.Unlock()
	switch {
	case ss.closed:
		return endShutdown
	case !ss.endedApps[ps.appRef].IsZero():
		return endLogout
	}
	return ""
}

// endApp remembers a logout and returns the app session's visible
// sessions.
func (ss *sessions) endApp(appRef string) []*session {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	now := ss.now()
	for k, at := range ss.endedApps {
		if now.Sub(at) >= endedAppMemory {
			delete(ss.endedApps, k)
		}
	}
	if len(ss.endedApps) < 4*maxSessions {
		ss.endedApps[appRef] = now
	}
	var out []*session
	for _, ps := range ss.open {
		if ps.appRef == appRef && !ps.isHidden() {
			out = append(out, ps)
		}
	}
	return out
}

// close stops publishing and returns the visible sessions.
func (ss *sessions) close() []*session {
	ss.mu.Lock()
	ss.closed = true
	ss.mu.Unlock()
	return ss.all()
}

func (ps *session) isHidden() bool {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return ps.hidden
}

// get returns the visible session of a cookie value, or nil.
func (ss *sessions) get(value string) *session {
	if len(value) != base64.RawURLEncoding.EncodedLen(secretBytes) {
		return nil
	}
	h := sha256.Sum256([]byte(value))
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if ps := ss.open[h]; ps != nil && !ps.isHidden() {
		return ps
	}
	return nil
}

// remove takes ps out of the store for reason; it reports false if
// another call already did.
func (ss *sessions) remove(ps *session, reason string) bool {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	if ss.open[ps.hash] != ps {
		return false
	}
	delete(ss.open, ps.hash)
	ps.mu.Lock()
	ps.ended = true
	ps.endReason = reason
	if ps.cancel != nil {
		ps.cancel()
	}
	ps.mu.Unlock()
	return true
}

func (ss *sessions) all() []*session {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	out := make([]*session, 0, len(ss.open))
	for _, ps := range ss.open {
		if !ps.isHidden() {
			out = append(out, ps)
		}
	}
	return out
}

// end removes ps, closes its upstream and writes its end event, once.
func (s *Service) end(ctx context.Context, ps *session, reason string) {
	if !s.sessions.remove(ps, reason) {
		return
	}
	ps.upMu.Lock()
	up := ps.up
	ps.up = nil
	ps.upMu.Unlock()
	if up != nil {
		up.Close(reason)
	}
	// A console held in its grace ends with the session.
	if h := s.consoles.sessionEnded(ps, reason); h != nil {
		s.auditConsoleEnd(ctx, h)
	}
	s.auditEnd(ctx, ps, reason)
}

// recheckAll checks every session and ends those that may no longer run.
func (s *Service) recheckAll(ctx context.Context) {
	s.tickets.mu.Lock()
	s.tickets.sweep(s.cfg.Now())
	s.tickets.mu.Unlock()
	for _, ps := range s.sessions.all() {
		if ctx.Err() != nil {
			return
		}
		if reason := s.recheck(ctx, ps); reason != "" {
			s.end(ctx, ps, reason)
		}
	}
}

// recheck returns why ps must end, or "": its limits, the app session
// (expired, logged out, revoked or waiting for a password change),
// connect, the vault, and the endpoint and its pin.
func (s *Service) recheck(ctx context.Context, ps *session) string {
	if reason := ps.expiry(s.cfg.Now()); reason != "" {
		return reason
	}
	cctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	uid, err := ps.check(cctx, false)
	if reason := sessionReason(err); reason != "" {
		if reason == endError {
			s.cfg.Logger.Error("checking app session of BMC proxy session", "session", ps.id, "err", err)
		}
		return reason
	}
	if uid != ps.userID {
		return endSessionEnded
	}
	ready, err := s.cfg.Pins.Ready(cctx, ps.userID, ps.workspaceID, ps.hostID, ps.endpoint)
	if reason := readyReason(err); reason != "" {
		if reason == endError {
			s.cfg.Logger.Error("checking BMC proxy session", "session", ps.id, "err", err)
		}
		return reason
	}
	// The pin was confirmed again with another key, or the endpoint was
	// edited back and forth: the session was opened for something else.
	if ready.Fingerprint != ps.ready.Fingerprint || ready.Address != ps.ready.Address || ready.Port != ps.ready.Port {
		return endPin
	}
	return ""
}

// checkTimeout bounds one session's recheck.
const checkTimeout = 10 * time.Second

// sessionReason maps a SessionCheck error to an end reason.
func sessionReason(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrSessionEnded):
		return endSessionEnded
	case errors.Is(err, ErrPasswordChange):
		return endPasswordChange
	default:
		return endError
	}
}

// readyReason maps a Pins.Ready error to an end reason.
func readyReason(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
		return endForbidden
	case errors.Is(err, vault.ErrSealed):
		return endSealed
	case errors.Is(err, tlslegacy.ErrNotFound):
		return endEndpoint
	case errors.Is(err, tlslegacy.ErrPinUnconfirmed), errors.Is(err, tlslegacy.ErrPinChanged):
		return endPin
	default:
		return endError
	}
}
