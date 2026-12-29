package audit

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"
)

// Bounds on Search (T178).
const (
	// DefaultPage and MaxPage bound one page of events.
	DefaultPage = 100
	MaxPage     = 500
	// MaxExport is how many events one export may hold.
	MaxExport = 100_000
	// maxFilterLen bounds a user or host in a filter.
	maxFilterLen = 128
	// maxFilterHosts bounds the hosts one name may stand for.
	maxFilterHosts = 100
	// searchTimeout bounds one query: a filter that matches little reads
	// much of the log.
	searchTimeout = 15 * time.Second
)

// ErrInvalidFilter refuses a filter outside the bounds.
var ErrInvalidFilter = errors.New("invalid audit filter")

// View says whose events a caller may see. The zero View shows nothing, so
// that a forgotten workspace never reads as "every workspace" (T177). The
// caller has authorized it: Instance needs rbac.PermViewInstanceAudit,
// Workspace rbac.PermViewAudit in that workspace.
type View struct {
	workspace string
	instance  bool
}

// InstanceView shows every event, those without a workspace included.
func InstanceView() View { return View{instance: true} }

// WorkspaceView shows the events of one workspace only.
func WorkspaceView(workspaceID string) View { return View{workspace: workspaceID} }

// Filter narrows a View. Every field is optional.
type Filter struct {
	// From and To bound the time: From <= t < To.
	From, To time.Time
	// User is a user's ID or exact name, Host a host's.
	User, Host string
	// Action is an action or the start of one, such as "ssh.".
	Action string
	Result string
	// Workspace narrows an instance view to one workspace, by ID.
	Workspace string
}

// Found is an event with the names its IDs have now; empty for a user, a
// host or a workspace that is gone.
type Found struct {
	Record
	Username  string
	Workspace string
	HostID    string
	Host      string
	// Intact says that the event's hash matches its content. Verify checks
	// the whole chain.
	Intact bool
}

// Validate checks the filter's bounds.
func (f Filter) Validate() error {
	text := func(v string, n int) bool { return len(v) <= n && utf8.ValidString(v) && !strings.ContainsRune(v, 0) }
	switch {
	case !text(f.User, maxFilterLen), !text(f.Host, maxFilterLen), !text(f.Workspace, maxIDLen):
		return ErrInvalidFilter
	case f.Action != "" && (len(f.Action) > maxActionLen || !namePattern.MatchString(f.Action)):
		return ErrInvalidFilter
	case f.Result != "" && (len(f.Result) > maxResultLen || !namePattern.MatchString(f.Result)):
		return ErrInvalidFilter
	case !f.From.IsZero() && !f.To.IsZero() && !f.From.Before(f.To):
		return ErrInvalidFilter
	}
	return nil
}

// where returns the conditions of v and f on audit_events.
func (l *Log) where(ctx context.Context, v View, f Filter) (string, []any, error) {
	if err := f.Validate(); err != nil {
		return "", nil, err
	}
	var cond []string
	var args []any
	add := func(c string, a ...any) {
		cond = append(cond, c)
		args = append(args, a...)
	}
	switch {
	case v.instance:
		if f.Workspace != "" {
			add(`workspace_id = ?`, f.Workspace)
		}
	case v.workspace != "":
		add(`workspace_id = ?`, v.workspace)
		if f.Workspace != "" && f.Workspace != v.workspace {
			return "", nil, ErrInvalidFilter
		}
	default:
		add(`0`)
	}
	if !f.From.IsZero() {
		add(`ts >= ?`, f.From.UTC().Format(timeFormat))
	}
	if !f.To.IsZero() {
		add(`ts < ?`, f.To.UTC().Format(timeFormat))
	}
	if f.User != "" {
		add(`user_id IN (SELECT id FROM users WHERE id = ? OR username = ?)`, f.User, f.User)
	}
	if f.Action != "" {
		// A range, which the index serves: "~" sorts after every character
		// an action may have.
		add(`action >= ? AND action < ?`, f.Action, f.Action+"~")
	}
	if f.Result != "" {
		add(`result = ?`, f.Result)
	}
	if f.Host != "" {
		ids, err := l.hostIDs(ctx, v, f)
		if err != nil {
			return "", nil, err
		}
		marks := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
		hosts, targets := make([]any, len(ids)), make([]any, len(ids))
		for i, h := range ids {
			hosts[i], targets[i] = h, "host:"+h
		}
		add(`(json_extract(details, '$.host') IN (`+marks+`) OR target IN (`+marks+`))`, append(hosts, targets...)...)
	}
	if len(cond) == 0 {
		return `1`, args, nil
	}
	return strings.Join(cond, ` AND `), args, nil
}

// hostIDs are the hosts f.Host stands for: itself, as the ID of a host that
// may be deleted by now, and every host of that name the view covers.
func (l *Log) hostIDs(ctx context.Context, v View, f Filter) ([]string, error) {
	ws := v.workspace
	if v.instance {
		ws = f.Workspace
	}
	ids := []string{f.Host}
	rows, err := l.db.QueryContext(ctx, `SELECT id FROM hosts WHERE name = ?1 COLLATE NOCASE AND (?2 = '' OR workspace_id = ?2)
		ORDER BY id LIMIT ?3`, f.Host, ws, maxFilterHosts)
	if err != nil {
		return nil, fmt.Errorf("reading hosts of a filter: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("reading hosts of a filter: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading hosts of a filter: %w", err)
	}
	return ids, nil
}

// Search returns up to limit events of v that match f, newest first, with a
// seq below before (0 for the newest).
func (l *Log) Search(ctx context.Context, v View, f Filter, before int64, limit int) ([]Found, error) {
	if limit <= 0 {
		limit = DefaultPage
	}
	if before <= 0 {
		before = math.MaxInt64
	}
	return l.search(ctx, v, f, 0, before, "DESC", min(limit, MaxPage))
}

// search returns events with after < seq < before, in the given order.
func (l *Log) search(ctx context.Context, v View, f Filter, after, before int64, order string, limit int) ([]Found, error) {
	ctx, cancel := context.WithTimeout(ctx, searchTimeout)
	defer cancel()
	cond, args, err := l.where(ctx, v, f)
	if err != nil {
		return nil, err
	}
	cond += ` AND seq > ? AND seq < ?`
	args = append(args, after, before)
	// The names are looked up for the rows of the page only. A host's name
	// is given only when the host is in the event's own workspace.
	rows, err := l.db.QueryContext(ctx, `
		SELECT e.seq, e.id, e.ts, coalesce(e.user_id, ''), coalesce(e.workspace_id, ''), e.target, e.action, e.result,
			e.details, e.prev_hash, e.hash, coalesce(u.username, ''), coalesce(w.name, ''), e.host, coalesce(h.name, '')
		FROM (SELECT *, CASE WHEN target LIKE 'host:%' THEN substr(target, 6)
				ELSE CAST(coalesce(json_extract(details, '$.host'), '') AS TEXT) END AS host
			FROM audit_events WHERE `+cond+` ORDER BY seq `+order+` LIMIT ?) e
		LEFT JOIN users u ON u.id = e.user_id
		LEFT JOIN workspaces w ON w.id = e.workspace_id
		LEFT JOIN hosts h ON h.id = e.host AND h.workspace_id = e.workspace_id
		ORDER BY e.seq `+order, append(args, limit)...) // #nosec G202 -- cond and order hold constants and placeholders only
	if err != nil {
		return nil, fmt.Errorf("searching audit events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Found{}
	for rows.Next() {
		var e Found
		if err := rows.Scan(&e.Seq, &e.ID, &e.TS, &e.UserID, &e.WorkspaceID, &e.Target, &e.Action, &e.Result,
			&e.Details, &e.PrevHash, &e.Hash, &e.Username, &e.Workspace, &e.HostID, &e.Host); err != nil {
			return nil, fmt.Errorf("searching audit events: %w", err)
		}
		e.Intact = e.HashOK()
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("searching audit events: %w", err)
	}
	return out, nil
}

// CountUpTo counts the events of v that match f, and stops after limit+1.
func (l *Log) CountUpTo(ctx context.Context, v View, f Filter, limit int) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, searchTimeout)
	defer cancel()
	cond, args, err := l.where(ctx, v, f)
	if err != nil {
		return 0, err
	}
	var n int
	if err := l.db.QueryRowContext(ctx, `SELECT count(*) FROM (SELECT 1 FROM audit_events WHERE `+cond+` LIMIT ?)`,
		append(args, limit+1)...).Scan(&n); err != nil { // #nosec G202 -- cond holds constants and placeholders only
		return 0, fmt.Errorf("counting audit events: %w", err)
	}
	return n, nil
}

// Each calls fn for every event of v that matches f and has a seq up to
// last, oldest first as VerifyPartialExport wants them, reading a page at a time so that no statement stays
// open while fn waits for a slow reader. It stops after MaxExport events.
func (l *Log) Each(ctx context.Context, v View, f Filter, last int64, fn func(Found) error) error {
	after := int64(0)
	for left := MaxExport; left > 0; {
		page, err := l.search(ctx, v, f, after, last+1, "ASC", min(left, MaxRecords))
		if err != nil {
			return err
		}
		for _, e := range page {
			if err := fn(e); err != nil {
				return err
			}
			after = e.Seq
		}
		if len(page) < min(left, MaxRecords) {
			return nil
		}
		left -= len(page)
	}
	return nil
}

// connected is the condition on audit_events of a user reaching a host: an
// SSH or Telnet connection, the start of a VNC, RDP, BMC panel or serial session,
// and a Remote Desktop file or start.
const connected = `result = 'success' AND (action IN ('ssh.connect', 'telnet.connect', 'rdp.launch', 'rdp.download') OR
	(action IN ('vnc.session', 'rdp.session', 'bmc.proxy', 'serial.session') AND json_extract(details, '$.phase') = 'start'))`

// ConnectionKinds name the actions of a Connection.
var ConnectionKinds = map[string]string{"ssh.connect": "SSH", "telnet.connect": "Telnet", "rdp.launch": "Remote Desktop",
	"rdp.download": "Remote Desktop file", "rdp.session": "Remote Desktop", "vnc.session": "VNC", "bmc.proxy": "BMC panel", "serial.session": "Serial"}

// Connection is one successful connection to a host.
type Connection struct {
	Seq              int64
	At               time.Time
	UserID, Username string
	HostID, Host     string
	Action           string
	// Address is where it went, when the event has it.
	Address string
}

// Connections returns the workspace's connections in from <= t < to, newest
// first, and at most limit. The caller has authorized
// rbac.PermViewAudit in the workspace.
func (l *Log) Connections(ctx context.Context, workspaceID string, from, to time.Time, limit int) ([]Connection, error) {
	ctx, cancel := context.WithTimeout(ctx, searchTimeout)
	defer cancel()
	rows, err := l.db.QueryContext(ctx, `
		SELECT e.seq, e.ts, coalesce(e.user_id, ''), coalesce(u.username, ''), e.host, coalesce(h.name, ''), e.action, e.address
		FROM (SELECT seq, ts, user_id, action, CAST(coalesce(json_extract(details, '$.host'), '') AS TEXT) AS host,
				CAST(coalesce(json_extract(details, '$.address'), '') AS TEXT) AS address
			FROM audit_events WHERE workspace_id = ?1 AND ts >= ?2 AND ts < ?3 AND json_extract(details, '$.host') IS NOT NULL
				AND `+connected+` ORDER BY seq DESC LIMIT ?4) e
		LEFT JOIN users u ON u.id = e.user_id
		LEFT JOIN hosts h ON h.id = e.host AND h.workspace_id = ?1
		ORDER BY e.seq DESC`, workspaceID, from.UTC().Format(timeFormat), to.UTC().Format(timeFormat), limit)
	if err != nil {
		return nil, fmt.Errorf("reading connections: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Connection{}
	for rows.Next() {
		var c Connection
		var ts string
		if err := rows.Scan(&c.Seq, &ts, &c.UserID, &c.Username, &c.HostID, &c.Host, &c.Action, &c.Address); err != nil {
			return nil, fmt.Errorf("reading connections: %w", err)
		}
		if c.At, err = time.Parse(timeFormat, ts); err != nil {
			return nil, fmt.Errorf("reading connections: %w", err)
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading connections: %w", err)
	}
	return out, nil
}

// QuietHost is a host nobody connected to for a while.
type QuietHost struct {
	ID, Name string
	// Last is the newest connection the log has; nil for none.
	Last *time.Time
}

// QuietHosts returns the workspace's hosts without a connection since since,
// the longest quiet first, never connected ones before them, at most limit.
// The caller has authorized rbac.PermViewAudit in the workspace.
func (l *Log) QuietHosts(ctx context.Context, workspaceID string, since time.Time, limit int) ([]QuietHost, error) {
	ctx, cancel := context.WithTimeout(ctx, searchTimeout)
	defer cancel()
	// "+workspace_id" keeps SQLite on the host index: the workspace's would
	// read the whole workspace once for each host.
	rows, err := l.db.QueryContext(ctx, `
		SELECT id, name, last FROM (SELECT h.id, h.name, (SELECT ts FROM audit_events
				WHERE json_extract(details, '$.host') = h.id AND +workspace_id = ?1 AND `+connected+`
				ORDER BY seq DESC LIMIT 1) AS last
			FROM hosts h WHERE h.workspace_id = ?1)
		WHERE last IS NULL OR last < ?2 ORDER BY last IS NOT NULL, last, name COLLATE NOCASE, id LIMIT ?3`,
		workspaceID, since.UTC().Format(timeFormat), limit)
	if err != nil {
		return nil, fmt.Errorf("reading quiet hosts: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []QuietHost{}
	for rows.Next() {
		var h QuietHost
		var last sql.NullString
		if err := rows.Scan(&h.ID, &h.Name, &last); err != nil {
			return nil, fmt.Errorf("reading quiet hosts: %w", err)
		}
		if last.Valid {
			at, err := time.Parse(timeFormat, last.String)
			if err != nil {
				return nil, fmt.Errorf("reading quiet hosts: %w", err)
			}
			h.Last = &at
		}
		out = append(out, h)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading quiet hosts: %w", err)
	}
	return out, nil
}
