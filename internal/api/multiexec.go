package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/fleet"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// MultiExec (T9.4): a user groups open terminals of one app session and one
// workspace and types once to reach them all. Each terminal joins over its
// own WebSocket with {"type":"group","group":"<id>","confirm":"prod"?} and
// leaves with {"type":"group","group":null}. Line mode goes through
// POST …/multiexec/lines, which writes the line to every member and audits
// it once. Live mode, {"type":"live","on":true}, lets the group's terminals
// take mirror frames (binary frames tagged 0x01) that the client fans out;
// it is audited by byte counts only, never keystroke text.
const (
	// ActionMultiExec is the audit action of every MultiExec event.
	ActionMultiExec = "ssh.multiexec"
	// groupIDBytes is the random length of a client's group ID.
	groupIDBytes = 16
	// maxGroupMembers is the most terminals in one group: the per-user
	// terminal cap.
	maxGroupMembers = maxTerminalsPerUser
	// maxGroupsPerUser bounds the groups one user has, across sessions.
	maxGroupsPerUser = 4
	// maxLineBytes bounds a line sent through the lines route.
	maxLineBytes = 4 << 10
	// lineHeadBytes is how much of a line the audit event keeps, and
	// lineHeadEscaped how long that may be once JSON-escaped, so the
	// largest event stays under the audit log's 4 KiB details limit.
	lineHeadBytes   = 1 << 10
	lineHeadEscaped = 1536
	// linesPerGroup and linesPerUser are a minute's lines.
	linesPerGroup = 60
	linesPerUser  = 120
	lineWindow    = time.Minute
	// lineWriteWait bounds waiting for one member's write; a member whose
	// shell does not read its input is reported as stalled.
	lineWriteWait = 5 * time.Second
	// joinsPerUser bounds a minute's joins, each of which writes an event.
	joinsPerUser = 64
	// liveTogglesPerUser bounds a minute's live mode switches, each of
	// which writes an event (security review M2).
	liveTogglesPerUser = 30
	// liveIdle turns live mode off after this long without mirrored input.
	liveIdle = 10 * time.Minute
	// maxLinesBody bounds the lines route's body: a 4 KiB line, escaped.
	maxLinesBody = 32 << 10
)

// errNotMember: the terminal left the group before its line was written.
var errNotMember = errors.New("no longer a member")

// Input frame tags: every binary frame from the browser starts with one.
const (
	frameTyped  = 0x00
	frameMirror = 0x01
)

// envProd is the environment that needs a typed confirmation.
const envProd = "prod"

// Member results of a line.
const (
	lineSent    = "sent"
	lineEnded   = "ended"
	lineRefused = "refused"
	lineStalled = "stalled"
)

// Why a terminal left its group.
const (
	leaveUser         = "left"
	leaveSwitched     = "switched"
	leaveEnded        = "ended"
	leaveMoved        = "moved"
	leaveRevoked      = "revoked"
	leaveEnvironment  = "environment_changed"
	leaveRecheckError = "error"
)

// hostEnvironments reads a host's resolved environment in its workspace.
type hostEnvironments interface {
	Host(ctx context.Context, workspaceID, hostID string) (inventory.HostView, []inventory.Endpoint, error)
}

// groupKey names a group: its user, app session and the client's ID.
type groupKey struct{ user, session, id string }

// groupMember is one terminal in a group.
type groupMember struct {
	t             *heldTerminal
	prodConfirmed bool
	// mirrored counts the bytes of mirror frames written while live.
	mirrored int64
}

// multiGroup is one group: terminals of one user, app session and
// workspace.
type multiGroup struct {
	key       groupKey
	ws        string
	members   []*groupMember // in join order
	live      bool
	lastInput time.Time
}

func (g *multiGroup) member(t *heldTerminal) *groupMember {
	for _, m := range g.members {
		if m.t == t {
			return m
		}
	}
	return nil
}

// groupRegistry holds every group. A terminal is in one group at most.
type groupRegistry struct {
	mu      sync.Mutex
	groups  map[groupKey]*multiGroup
	byTerm  map[*heldTerminal]*multiGroup
	perUser map[string]int
}

func newGroupRegistry() *groupRegistry {
	return &groupRegistry{groups: map[groupKey]*multiGroup{}, byTerm: map[*heldTerminal]*multiGroup{},
		perUser: map[string]int{}}
}

// memberSnap is what an event or a message needs of a member, taken under
// the registry's lock.
type memberSnap struct {
	t                *heldTerminal
	connection, host string
	prodConfirmed    bool
	mirrored         int64
}

func snapMembers(g *multiGroup) []memberSnap {
	out := make([]memberSnap, 0, len(g.members))
	for _, m := range g.members {
		out = append(out, memberSnap{t: m.t, connection: m.t.term.Connection, host: m.t.host,
			prodConfirmed: m.prodConfirmed, mirrored: m.mirrored})
	}
	return out
}

// multiExec serves MultiExec: the group control messages on the terminal
// sockets, mirror frames and the lines route.
type multiExec struct {
	reg    *groupRegistry
	authz  Authorizer       // nil refuses every join
	hosts  hostEnvironments // nil refuses every join
	audit  AuditLog
	macros Macros // nil refuses a line that names a macro
	logger *slog.Logger
	now    func() time.Time

	joins      *limiter
	toggles    *limiter
	groupLines *limiter
	userLines  *limiter
	refusals   *refusalGate
}

func newMultiExec(logger *slog.Logger, now func() time.Time) *multiExec {
	return &multiExec{reg: newGroupRegistry(), logger: logger, now: now,
		joins:      newLimiter(joinsPerUser, time.Minute, limiterKeys, now),
		toggles:    newLimiter(liveTogglesPerUser, time.Minute, limiterKeys, now),
		groupLines: newLimiter(linesPerGroup, lineWindow, limiterKeys, now),
		userLines:  newLimiter(linesPerUser, lineWindow, limiterKeys, now),
		refusals:   newRefusalGate(refusalEventWindow, limiterKeys, now)}
}

// validGroupID reports whether id is 16 bytes in unpadded base64url.
func validGroupID(id string) bool {
	if len(id) != base64.RawURLEncoding.EncodedLen(groupIDBytes) {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(id)
	return err == nil && len(b) == groupIDBytes
}

// groupMessage tells a pane about its membership. Code and reason are
// constant words.
type groupMessage struct {
	Type   string  `json:"type"` // "group"
	State  string  `json:"state"`
	Group  *string `json:"group"`
	Live   bool    `json:"live"`
	Code   string  `json:"code,omitempty"`
	Reason string  `json:"reason,omitempty"`
}

// liveMessage tells a pane its group's live mode changed.
type liveMessage struct {
	Type   string `json:"type"` // "live"
	Group  string `json:"group"`
	On     bool   `json:"on"`
	Reason string `json:"reason,omitempty"`
}

// tell sends v on t's attached socket, if it has one, within the write
// bound. It never blocks on the registry.
func tell(t *heldTerminal, v any) {
	s := t.sock.Load()
	if s == nil {
		return
	}
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(t.ctx), terminalWriteTimeout)
	defer cancel()
	_ = s.conn.Write(ctx, websocket.MessageText, b)
}

func ptr(s string) *string { return &s }

// event writes a MultiExec event in the group's workspace.
func (mx *multiExec) event(ctx context.Context, user, ws, group, result string, details map[string]any) {
	if mx.audit == nil {
		return
	}
	details["group"] = group
	actx, cancel := detach(ctx)
	defer cancel()
	if err := mx.audit.Append(actx, audit.Event{UserID: user, WorkspaceID: ws, Target: "multiexec:" + group,
		Action: ActionMultiExec, Result: result, Details: details}); err != nil {
		mx.logger.Error("writing audit event", "action", ActionMultiExec, "err", err)
	}
}

// refused audits a refusal at most once a minute per user, workspace and
// reason, with the number suppressed in between.
func (mx *multiExec) refused(ctx context.Context, user, ws, group, phase, reason string) {
	ok, suppressed := mx.refusals.pass(user + "\x00" + ws + "\x00" + phase + "\x00" + reason)
	if !ok {
		return
	}
	// Logged only with the event, so a loop of refusals floods neither.
	mx.logger.Info("multiexec refused", "user_id", user, "phase", phase, "reason", reason, "suppressed", suppressed)
	d := map[string]any{"phase": phase, "reason": reason}
	if suppressed > 0 {
		d["suppressed"] = suppressed
	}
	if !validGroupID(group) {
		group = "invalid"
	}
	mx.event(ctx, user, ws, group, "denied", d)
}

// environment returns the host's resolved environment.
func (mx *multiExec) environment(ctx context.Context, ws, host string) (string, error) {
	hv, _, err := mx.hosts.Host(ctx, ws, host)
	if err != nil {
		return "", err
	}
	if hv.Environment.Value == nil {
		return "", nil
	}
	return *hv.Environment.Value, nil
}

// control handles a group or live message from t's socket.
func (mx *multiExec) control(ctx context.Context, t *heldTerminal, m controlMessage) {
	switch m.Type {
	case "group":
		if string(m.Group) == "null" {
			if m.Confirm == "" {
				mx.leave(ctx, t, leaveUser)
			}
			return
		}
		var id string
		if json.Unmarshal(m.Group, &id) != nil || !validGroupID(id) || (m.Confirm != "" && m.Confirm != envProd) {
			tell(t, groupMessage{Type: "group", State: "refused", Group: nil, Code: "invalid"})
			return
		}
		mx.join(ctx, t, id, m.Confirm == envProd)
	case "live":
		mx.setLive(ctx, t, *m.On, "user")
	}
}

// join adds t to the group id of its user and app session (T9.4
// Decision 1). The message came on t's own socket, which only t's user and
// app session can hold (attach checks both), so a group never holds
// another user's or session's terminal.
func (mx *multiExec) join(ctx context.Context, t *heldTerminal, id string, confirmProd bool) {
	refuse := func(code string) {
		mx.refused(ctx, t.user, t.ws, id, "join", code)
		tell(t, groupMessage{Type: "group", State: "refused", Group: ptr(id), Code: code})
	}
	if mx.authz == nil || mx.hosts == nil {
		refuse("forbidden")
		return
	}
	// Before any lookup: refused joins count too (security review L6).
	if ok, _ := mx.joins.take(t.user); !ok {
		refuse("rate")
		return
	}
	cctx, cancel := context.WithTimeout(ctx, terminalWriteTimeout)
	defer cancel()
	// run_fleet on the terminal's host: a folder-scoped member's grant
	// decides per host (T10.1b2c).
	switch err := rbac.CheckHost(cctx, mx.authz, t.user, rbac.PermRunFleet, t.ws, t.host); {
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
		refuse("forbidden")
		return
	case err != nil:
		mx.logger.Error("checking run_fleet", "connection", t.term, "err", err)
		refuse("error")
		return
	}
	env, err := mx.environment(cctx, t.ws, t.host)
	if err != nil {
		refuse("not_found")
		return
	}
	prod := env == envProd
	if prod && !confirmProd {
		refuse("confirm_prod")
		return
	}
	key := groupKey{user: t.user, session: t.live.key, id: id}
	r := mx.reg
	r.mu.Lock()
	if isDone(t.ending) || t.sock.Load() == nil {
		r.mu.Unlock()
		return
	}
	var left *leaveNote
	if old := r.byTerm[t]; old != nil {
		if old.key == key {
			old.member(t).prodConfirmed = confirmProd
			live := old.live
			r.mu.Unlock()
			tell(t, groupMessage{Type: "group", State: "joined", Group: ptr(id), Live: live})
			return
		}
		left = r.removeLocked(t, leaveSwitched)
	}
	g := r.groups[key]
	code := ""
	switch {
	case g != nil && g.ws != t.ws:
		code = "workspace"
	case g != nil && len(g.members) >= maxGroupMembers:
		code = "full"
	case g == nil && r.perUser[t.user] >= maxGroupsPerUser:
		code = "groups"
	}
	if code != "" {
		r.mu.Unlock()
		mx.left(ctx, left)
		refuse(code)
		return
	}
	if g == nil {
		g = &multiGroup{key: key, ws: t.ws}
		r.groups[key] = g
		r.perUser[t.user]++
	}
	g.members = append(g.members, &groupMember{t: t, prodConfirmed: confirmProd})
	r.byTerm[t] = g
	live := g.live
	r.mu.Unlock()
	mx.left(ctx, left)
	mx.event(ctx, t.user, t.ws, id, "success", map[string]any{"phase": "join", "connection": t.term.Connection,
		"host": t.host, "prod": prod, "confirmed_prod": confirmProd, "live": live})
	tell(t, groupMessage{Type: "group", State: "joined", Group: ptr(id), Live: live})
}

// leaveNote is what removing a member leaves to do outside the lock: its
// event, the pane's message and, when the group ended live, live_off.
type leaveNote struct {
	t       *heldTerminal
	key     groupKey
	ws      string
	reason  string
	liveOff []memberSnap // set when the group was live and is now empty
	// live and mirrored: the group was live, and the member's mirrored
	// bytes (security review L7).
	live     bool
	mirrored int64
}

// removeLocked takes t out of its group; the caller holds r.mu.
func (r *groupRegistry) removeLocked(t *heldTerminal, reason string) *leaveNote {
	g := r.byTerm[t]
	if g == nil {
		return nil
	}
	delete(r.byTerm, t)
	n := &leaveNote{t: t, key: g.key, ws: g.ws, reason: reason}
	var gone *groupMember
	g.members = slices.DeleteFunc(g.members, func(m *groupMember) bool {
		if m.t == t {
			gone = m
			return true
		}
		return false
	})
	n.live, n.mirrored = g.live, gone.mirrored
	if len(g.members) == 0 {
		if g.live {
			// The last member's count goes into the group's live_off.
			n.liveOff = []memberSnap{{t: t, connection: t.term.Connection, host: t.host, mirrored: gone.mirrored}}
		}
		delete(r.groups, g.key)
		if r.perUser[g.key.user]--; r.perUser[g.key.user] <= 0 {
			delete(r.perUser, g.key.user)
		}
	}
	return n
}

// left writes a removal's events and tells the pane, if it still has a
// socket.
func (mx *multiExec) left(ctx context.Context, n *leaveNote) {
	if n == nil {
		return
	}
	d := map[string]any{"phase": "leave", "connection": n.t.term.Connection, "reason": n.reason}
	if n.live {
		d["live"], d["mirrored_bytes"] = true, n.mirrored
	}
	mx.event(ctx, n.key.user, n.ws, n.key.id, "success", d)
	if n.liveOff != nil {
		mx.event(ctx, n.key.user, n.ws, n.key.id, "success", liveDetails("live_off", "empty", n.liveOff))
	}
	if n.reason != leaveEnded && n.reason != leaveMoved {
		tell(n.t, groupMessage{Type: "group", State: "left", Group: ptr(n.key.id), Reason: n.reason})
	}
}

// leave takes t out of its group, if it is in one.
func (mx *multiExec) leave(ctx context.Context, t *heldTerminal, reason string) {
	mx.reg.mu.Lock()
	n := mx.reg.removeLocked(t, reason)
	mx.reg.mu.Unlock()
	mx.left(ctx, n)
}

// liveDetails are a live_on or live_off event's details: the members'
// connections and, for live_off, their mirrored byte counts. Keystroke
// text is never audited (T9.4 Decision 4).
func liveDetails(phase, reason string, ms []memberSnap) map[string]any {
	members := make([]map[string]any, 0, len(ms))
	for _, m := range ms {
		e := map[string]any{"connection": m.connection}
		if phase == "live_off" {
			e["mirrored_bytes"] = m.mirrored
		}
		members = append(members, e)
	}
	d := map[string]any{"phase": phase, "members": members}
	if reason != "" {
		d["reason"] = reason
	}
	return d
}

// setLive turns live mode of t's group on or off. Turning it on needs
// run_fleet.
func (mx *multiExec) setLive(ctx context.Context, t *heldTerminal, on bool, reason string) {
	r := mx.reg
	r.mu.Lock()
	g := r.byTerm[t]
	if g == nil {
		r.mu.Unlock()
		tell(t, liveMessage{Type: "live", On: false, Reason: "not_member"})
		return
	}
	key, ws := g.key, g.ws
	r.mu.Unlock()
	if ok, _ := mx.toggles.take(t.user); !ok {
		mx.refused(ctx, t.user, ws, key.id, "live", "rate")
		tell(t, liveMessage{Type: "live", Group: key.id, On: !on, Reason: "rate"})
		return
	}
	if on {
		cctx, cancel := context.WithTimeout(ctx, terminalWriteTimeout)
		err := errors.New("no authorizer")
		if mx.authz != nil {
			err = rbac.CheckHost(cctx, mx.authz, t.user, rbac.PermRunFleet, ws, t.host)
		}
		cancel()
		if err != nil {
			mx.refused(ctx, t.user, ws, key.id, "live_on", "forbidden")
			mx.leave(ctx, t, leaveRevoked)
			return
		}
	}
	mx.switchLive(ctx, key, on, reason)
}

// switchLive sets the live mode of the group key and tells its members.
func (mx *multiExec) switchLive(ctx context.Context, key groupKey, on bool, reason string) {
	r := mx.reg
	r.mu.Lock()
	g := r.groups[key]
	if g == nil || g.live == on {
		var ms []memberSnap
		if g != nil {
			ms = snapMembers(g)
		}
		r.mu.Unlock()
		for _, m := range ms {
			tell(m.t, liveMessage{Type: "live", Group: key.id, On: on})
		}
		return
	}
	ms := snapMembers(g)
	g.live = on
	g.lastInput = mx.now()
	for _, m := range g.members {
		m.mirrored = 0
	}
	ws := g.ws
	r.mu.Unlock()
	if on {
		mx.event(ctx, key.user, ws, key.id, "success", liveDetails("live_on", "", ms))
		reason = ""
	} else {
		mx.event(ctx, key.user, ws, key.id, "success", liveDetails("live_off", reason, ms))
	}
	for _, m := range ms {
		tell(m.t, liveMessage{Type: "live", Group: key.id, On: on, Reason: reason})
	}
}

// mirror reports whether t takes a mirror frame of n bytes: only a
// member of a group with live mode on does. The bytes are counted.
func (mx *multiExec) mirror(t *heldTerminal, n int) bool {
	r := mx.reg
	r.mu.Lock()
	defer r.mu.Unlock()
	g := r.byTerm[t]
	if g == nil || !g.live {
		return false
	}
	g.member(t).mirrored += int64(n)
	g.lastInput = mx.now()
	return true
}

// recheck runs with each terminal's 15 s recheck: a member that lost
// run_fleet, or whose host became prod without a confirmation, leaves its
// group; a live group idle for liveIdle turns live off.
func (mx *multiExec) recheck(ctx context.Context, t *heldTerminal) {
	if mx.authz == nil || mx.hosts == nil {
		return // nothing can join
	}
	r := mx.reg
	r.mu.Lock()
	g := r.byTerm[t]
	if g == nil {
		r.mu.Unlock()
		return
	}
	key, ws, confirmed := g.key, g.ws, g.member(t).prodConfirmed
	idle := g.live && mx.now().Sub(g.lastInput) >= liveIdle
	r.mu.Unlock()
	cctx, cancel := context.WithTimeout(ctx, terminalWriteTimeout)
	defer cancel()
	switch err := rbac.CheckHost(cctx, mx.authz, t.user, rbac.PermRunFleet, ws, t.host); {
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
		mx.leave(ctx, t, leaveRevoked)
		return
	case err != nil:
		if ctx.Err() == nil {
			mx.logger.Error("checking run_fleet", "connection", t.term, "err", err)
			mx.leave(ctx, t, leaveRecheckError)
		}
		return
	}
	if !confirmed {
		env, err := mx.environment(cctx, ws, t.host)
		if err != nil || env == envProd {
			mx.leave(ctx, t, leaveEnvironment)
			return
		}
	}
	if idle {
		mx.switchLive(ctx, key, false, "idle")
	}
}

// lineRequest is the lines route's body.
type lineRequest struct {
	Group              string `json:"group"`
	Line               string `json:"line"`
	Secret             bool   `json:"secret"`
	ConfirmDestructive bool   `json:"confirmDestructive"`
	// Macro is the macro the line was expanded from (T9.5), audited next
	// to the line. A secret line names none.
	Macro *macroRefJSON `json:"macro"`
}

// validLine reports whether s is one line of 1 to 4 KiB of UTF-8 with no
// control character but TAB: no CR, LF or NUL, and none a line editor acts
// on (Ctrl-O runs the line, Ctrl-A and ESC move the cursor, Ctrl-U erases),
// so the destructive check and the audited text see what the shell runs
// (security review M3).
func validLine(s string) bool {
	if len(s) < 1 || len(s) > maxLineBytes || !utf8.ValidString(s) {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool {
		return (r < 0x20 && r != '\t') || (r >= 0x7f && r <= 0x9f)
	})
}

// lineHead is the start of line for the audit event: at most
// lineHeadBytes, whole runes, and at most lineHeadEscaped once
// JSON-escaped. It reports whether it is shorter than the line.
func lineHead(line string) (string, bool) {
	n, escaped := 0, 0
	for i, c := range line {
		w := utf8.RuneLen(c)
		e := w
		switch {
		case c < 0x20 || c == '<' || c == '>' || c == '&' || c == 0x2028 || c == 0x2029:
			e = 6
		case c == '"' || c == '\\':
			e = 2
		}
		if i+w > lineHeadBytes || escaped+e > lineHeadEscaped {
			break
		}
		n, escaped = i+w, escaped+e
	}
	return line[:n], n < len(line)
}

// lineResult is one member's result.
type lineResult struct {
	Connection string `json:"connection"`
	HostID     string `json:"hostId"`
	Result     string `json:"result"`
}

// lines serves POST …/multiexec/lines: the router checked run_fleet
// through rbac.Authorize for this request (T14), the session, CSRF and the
// Origin. The line goes to exactly the members of the caller's group in
// this workspace, each once, and is audited once.
func (mx *multiExec) lines(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	sess, _ := sessionFrom(r.Context())
	live, _ := liveFrom(r.Context())
	user := sess.User.ID
	var in lineRequest
	if !decodeJSONMax(w, r, &in, maxLinesBody) {
		return
	}
	refuse := func(status int, reason, msg string) {
		mx.refused(r.Context(), user, ws, in.Group, "line", reason)
		writeCode(w, status, reason, msg)
	}
	if !validGroupID(in.Group) {
		refuse(http.StatusBadRequest, "invalid_group", "The group is not valid.")
		return
	}
	if !validLine(in.Line) {
		refuse(http.StatusBadRequest, "invalid_line", "The line must be 1 to 4096 bytes of text on one line, without control characters.")
		return
	}
	if in.Macro != nil && in.Secret {
		refuse(http.StatusBadRequest, "invalid_macro", "A secret line is never sent from a macro.")
		return
	}
	if code := checkMacroRef(w, r, mx.macros, mx.logger, in.Macro); code != "" {
		mx.refused(r.Context(), user, ws, in.Group, "line", code)
		return
	}
	key := groupKey{user: user, session: live.key, id: in.Group}
	reg := mx.reg
	reg.mu.Lock()
	g := reg.groups[key]
	found := g != nil && g.ws == ws
	reg.mu.Unlock()
	if !found {
		refuse(http.StatusNotFound, "no_group", "No such broadcast group. Its panes may have closed.")
		return
	}
	destructive := fleet.Destructive(in.Line)
	if destructive && !in.ConfirmDestructive {
		refuse(http.StatusPreconditionRequired, "confirm_destructive",
			"The line matches a destructive pattern and needs a confirmation.")
		return
	}
	if ok, _ := mx.userLines.take(user); !ok {
		refuse(http.StatusTooManyRequests, "rate", "Too many lines sent. Wait and try again.")
		return
	}
	if ok, _ := mx.groupLines.take(user + "\x00" + in.Group); !ok {
		mx.userLines.refund(user)
		refuse(http.StatusTooManyRequests, "rate", "Too many lines sent to this group. Wait and try again.")
		return
	}
	results := mx.deliver(r.Context(), key, ws, in.Line)
	if len(results) == 0 {
		refuse(http.StatusNotFound, "no_group", "No such broadcast group. Its panes may have closed.")
		return
	}
	d := lineDetails(results, in.Line, in.Secret, destructive && in.ConfirmDestructive)
	if in.Macro != nil {
		d["macro"], d["macro_revision"] = in.Macro.ID, in.Macro.Revision
	}
	mx.event(r.Context(), user, ws, in.Group, "success", d)
	writeJSON(w, http.StatusOK, map[string]any{"members": results})
}

// lineDetails are a line event's details: the members' connections and
// results and, unless the line is secret, its SHA-256 and first 1 KiB. A
// secret line is audited by its length only: an unsalted hash of a short
// password could be guessed offline (T9.4 Decision 3).
func lineDetails(results []lineResult, line string, secret, confirmedDestructive bool) map[string]any {
	members := make([]map[string]any, 0, len(results))
	for _, x := range results {
		members = append(members, map[string]any{"connection": x.Connection, "result": x.Result})
	}
	d := map[string]any{"phase": "line", "members": members, "secret": secret, "length": len(line)}
	if !secret {
		sum := sha256.Sum256([]byte(line))
		head, truncated := lineHead(line)
		d["sha256"], d["text"], d["text_truncated"] = hex.EncodeToString(sum[:]), head, truncated
		d["confirmed_destructive"] = confirmedDestructive
	}
	return d
}

// deliver writes line and a CR to every member of the group key, each
// once and at the same time, and returns each member's result. A member
// whose host became prod without a confirmation is refused and leaves.
func (mx *multiExec) deliver(ctx context.Context, key groupKey, ws, line string) []lineResult {
	reg := mx.reg
	reg.mu.Lock()
	g := reg.groups[key]
	if g == nil || g.ws != ws {
		reg.mu.Unlock()
		return nil
	}
	ms := snapMembers(g)
	reg.mu.Unlock()
	data := []byte(line + "\r")
	results := make([]lineResult, len(ms))
	var wg sync.WaitGroup
	for i, m := range ms {
		results[i] = lineResult{Connection: m.connection, HostID: m.host}
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i].Result = mx.deliverOne(ctx, key, m, data)
		}()
	}
	// data is not cleared: a stalled member's write may still hold it.
	wg.Wait()
	return results
}

// isMember reports whether t is still in the group key.
func (mx *multiExec) isMember(t *heldTerminal, key groupKey) bool {
	mx.reg.mu.Lock()
	defer mx.reg.mu.Unlock()
	g := mx.reg.byTerm[t]
	return g != nil && g.key == key
}

func (mx *multiExec) deliverOne(ctx context.Context, key groupKey, m memberSnap, data []byte) string {
	t := m.t
	if isDone(t.ending) {
		return lineEnded
	}
	// Each line checks run_fleet on the member's host again (T10.1b2c): a
	// revoked grant on one host removes that member, as a revoked role does.
	cctx, cancel := context.WithTimeout(ctx, terminalWriteTimeout)
	err := rbac.CheckHost(cctx, mx.authz, t.user, rbac.PermRunFleet, t.ws, t.host)
	cancel()
	if err != nil {
		mx.leave(ctx, t, leaveRevoked)
		return lineRefused
	}
	if !m.prodConfirmed {
		cctx, cancel := context.WithTimeout(ctx, terminalWriteTimeout)
		env, err := mx.environment(cctx, t.ws, t.host)
		cancel()
		if err != nil || env == envProd {
			mx.leave(ctx, t, leaveEnvironment)
			return lineRefused
		}
	}
	// One line in flight per member: a member whose shell does not read
	// is stalled at once rather than queuing lines that would run later,
	// in any order (security review M1).
	if !t.lineBusy.CompareAndSwap(false, true) {
		return lineStalled
	}
	done := make(chan error, 1)
	go func() {
		defer t.lineBusy.Store(false)
		done <- t.writeIf(data, func() bool { return mx.isMember(t, key) })
	}()
	timer := time.NewTimer(lineWriteWait)
	defer timer.Stop()
	select {
	case err := <-done:
		switch {
		case errors.Is(err, errNotMember):
			return lineRefused
		case err != nil:
			return lineEnded
		}
		return lineSent
	case <-timer.C:
		return lineStalled
	}
}
