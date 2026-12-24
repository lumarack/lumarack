package audit

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/id"
	"github.com/lumarack/lumarack/internal/store"
)

// Input bounds for an Event.
const (
	maxActionLen  = 64
	maxResultLen  = 32
	maxTargetLen  = 256
	maxIDLen      = 64
	maxDetailsLen = 4096
)

// Sentinel errors.
var (
	// ErrInvalidEvent means an Event failed validation; nothing was written.
	ErrInvalidEvent = errors.New("invalid audit event")
	// ErrConflictingAnchors means Verify got two anchors for one seq.
	ErrConflictingAnchors = errors.New("conflicting anchors")
)

var namePattern = regexp.MustCompile(`^[a-z][a-z0-9_.]*$`)

// Event is one audited action.
//
// Details must never contain a secret: no password, token, key, decrypted
// secret, cookie or raw username typed at a login prompt.
type Event struct {
	// UserID is the acting user; empty when no user is known.
	UserID string
	// WorkspaceID is the workspace acted in; empty for instance actions.
	WorkspaceID string
	// Target names what was acted on, such as "user:<id>".
	Target string
	// Action, such as "auth.login" or "membership.set".
	Action string
	// Result, such as "success", "failure" or "denied".
	Result string
	// Details holds extra non-secret context, stored as a JSON object.
	Details map[string]any
}

// Head identifies the latest event of the chain. The zero Head is an empty
// log.
type Head struct {
	Seq  int64
	Hash string
}

// String formats the head as "SEQ:HASH", the form --anchor accepts.
func (h Head) String() string { return strconv.FormatInt(h.Seq, 10) + ":" + h.Hash }

// Log is the hash-chained audit log.
type Log struct {
	db  *sql.DB
	now func() time.Time
	// slot admits one Append at a time. SQLite's busy handler polls the
	// write lock without queueing, so with many Appends at once (every
	// ending terminal, transfer and fleet run writes events) a waiter can
	// starve past the busy timeout and fail with SQLITE_BUSY, which would
	// lose its event. Waiting here instead is a fair queue that ctx can end.
	slot chan struct{}
	// wt is writeTimeout, shortened in tests.
	wt time.Duration
}

// New returns the audit log stored in db.
func New(db *sql.DB) *Log {
	return &Log{db: db, now: time.Now, slot: make(chan struct{}, 1), wt: writeTimeout}
}

// timeFormat is fixed-width so that timestamps sort as text.
const timeFormat = "2006-01-02T15:04:05.000000000Z"

type row struct {
	seq                                  int64
	id, ts, user, workspace              string
	target, action, result, details, prv string
}

// writeTimeout bounds how long an Append may wait for the slot after its
// caller's deadline, and then how long its transaction may take.
const writeTimeout = 30 * time.Second

// Append writes e in its own transaction. The caller's cancellation ends the
// wait for the slot, but its deadline does not: the event is for an action
// that already happened, and while one Append waits out a busy database the
// ones queued behind it would otherwise run out of their short deadlines
// without ever trying. Once admitted, the transaction runs on a context that
// ignores ctx's end and has its own bound: a deadline that expires while the
// write lock is busy, or mid-transaction, would make database/sql roll the
// transaction back and lose the event.
func (l *Log) Append(ctx context.Context, e Event) error {
	start := time.Now()
	// A free slot is always taken, so an already-ended ctx does not make
	// the outcome depend on which ready case select picks.
	select {
	case l.slot <- struct{}{}:
	default:
		done := ctx.Done()
		var limit <-chan time.Time
		for acquired := false; !acquired; {
			select {
			case l.slot <- struct{}{}:
				acquired = true
			case <-done:
				if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
					return fmt.Errorf("writing audit event: %w", ctx.Err())
				}
				// A deadline is soft: keep queueing until the write bound.
				done = nil
				timer := time.NewTimer(max(l.wt-time.Since(start), 0))
				defer timer.Stop()
				limit = timer.C
			case <-limit:
				return fmt.Errorf("writing audit event: waiting for the slot: %w", context.DeadlineExceeded)
			}
		}
	}
	defer func() { <-l.slot }()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), l.wt)
	defer cancel()
	// SQLite's busy handler gives up after the store's busy timeout when a
	// long writer (a fleet run ending many hosts) holds the lock. The event
	// is for an action that already happened, so wait for the lock again, with
	// a short growing pause, until the write bound ends.
	for attempt := 1; ; attempt++ {
		err := l.appendOnce(ctx, e)
		if err == nil || !store.IsBusy(err) || ctx.Err() != nil {
			return err
		}
		select {
		case <-time.After(min(time.Duration(attempt)*50*time.Millisecond, 500*time.Millisecond)):
		case <-ctx.Done():
			return err
		}
	}
}

// appendOnce writes e in one transaction.
func (l *Log) appendOnce(ctx context.Context, e Event) error {
	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("writing audit event: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := l.AppendTx(ctx, tx, e); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("writing audit event: %w", err)
	}
	return nil
}

// AppendTx writes e inside tx, so the action and its event commit or roll
// back together. tx must hold the write lock from its start, which every
// transaction on a store.DB does (BEGIN IMMEDIATE), so that reading the head
// and inserting the next event cannot interleave with another writer.
func (l *Log) AppendTx(ctx context.Context, tx *sql.Tx, e Event) error {
	_, err := l.AppendTxSeq(ctx, tx, e)
	return err
}

// AppendTxSeq is AppendTx that also returns the event's seq, for a record
// that must point at its event (EventAt).
func (l *Log) AppendTxSeq(ctx context.Context, tx *sql.Tx, e Event) (int64, error) {
	r, err := l.prepare(e)
	if err != nil {
		return 0, err
	}
	var head Head
	err = tx.QueryRowContext(ctx, `SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1`).Scan(&head.Seq, &head.Hash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("reading audit head: %w", err)
	}
	r.seq, r.prv = head.Seq+1, head.Hash
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO audit_events (id, seq, ts, user_id, workspace_id, target, action, result, details, prev_hash, hash)
		VALUES (?, ?, ?, NULLIF(?, ''), NULLIF(?, ''), ?, ?, ?, ?, ?, ?)`,
		r.id, r.seq, r.ts, r.user, r.workspace, r.target, r.action, r.result, r.details, r.prv, r.hash()); err != nil {
		return 0, fmt.Errorf("writing audit event: %w", err)
	}
	return r.seq, nil
}

// ErrNoEvent means EventAt found no event at that seq.
var ErrNoEvent = errors.New("no audit event at that seq")

// ErrEventBroken means the event at that seq does not match its own hash,
// or the next event does not link to it.
var ErrEventBroken = errors.New("the audit event fails its hash or chain link")

// EventAt returns the event at seq, with its details decoded, after
// checking that the row recomputes to its stored hash and that the next
// row, if any, links to it. Rewriting one event then means rewriting the
// whole chain after it, which the published heads and the export catch
// (T17); Verify checks the whole chain.
func (l *Log) EventAt(ctx context.Context, seq int64) (Event, error) {
	var r row
	var user, ws sql.NullString
	var stored string
	err := l.db.QueryRowContext(ctx, `SELECT seq, id, ts, user_id, workspace_id, target, action, result, details,
		prev_hash, hash FROM audit_events WHERE seq = ?`, seq).Scan(&r.seq, &r.id, &r.ts, &user, &ws, &r.target,
		&r.action, &r.result, &r.details, &r.prv, &stored)
	if errors.Is(err, sql.ErrNoRows) {
		return Event{}, ErrNoEvent
	}
	if err != nil {
		return Event{}, fmt.Errorf("reading audit event: %w", err)
	}
	r.user, r.workspace = user.String, ws.String
	if r.hash() != stored {
		return Event{}, ErrEventBroken
	}
	var next string
	err = l.db.QueryRowContext(ctx, `SELECT prev_hash FROM audit_events WHERE seq = ?`, seq+1).Scan(&next)
	switch {
	case errors.Is(err, sql.ErrNoRows):
	case err != nil:
		return Event{}, fmt.Errorf("reading audit event: %w", err)
	case next != stored:
		return Event{}, ErrEventBroken
	}
	e := Event{UserID: r.user, WorkspaceID: r.workspace, Target: r.target, Action: r.action, Result: r.result}
	if err := json.Unmarshal([]byte(r.details), &e.Details); err != nil {
		return Event{}, fmt.Errorf("reading audit event details: %w", err)
	}
	return e, nil
}

// HasEvent reports whether an event with action exists whose details hold
// every key with its string value in match. It scans the log; it is for
// rare checks such as startup recovery, not for request paths.
func (l *Log) HasEvent(ctx context.Context, action string, match map[string]string) (bool, error) {
	q := `SELECT EXISTS (SELECT 1 FROM audit_events WHERE action = ?`
	args := []any{action}
	for k, v := range match {
		q += ` AND json_extract(details, ?) = ?`
		args = append(args, "$."+k, v)
	}
	q += `)`
	var found bool
	if err := l.db.QueryRowContext(ctx, q, args...).Scan(&found); err != nil {
		return false, fmt.Errorf("searching audit events: %w", err)
	}
	return found, nil
}

func (l *Log) prepare(e Event) (row, error) {
	switch {
	case len(e.Action) > maxActionLen || !namePattern.MatchString(e.Action):
		return row{}, fmt.Errorf("%w: action", ErrInvalidEvent)
	case len(e.Result) > maxResultLen || !namePattern.MatchString(e.Result):
		return row{}, fmt.Errorf("%w: result", ErrInvalidEvent)
	case len(e.Target) > maxTargetLen || !utf8.ValidString(e.Target):
		return row{}, fmt.Errorf("%w: target", ErrInvalidEvent)
	case len(e.UserID) > maxIDLen || !utf8.ValidString(e.UserID):
		return row{}, fmt.Errorf("%w: user ID", ErrInvalidEvent)
	case len(e.WorkspaceID) > maxIDLen || !utf8.ValidString(e.WorkspaceID):
		return row{}, fmt.Errorf("%w: workspace ID", ErrInvalidEvent)
	}
	details := []byte("{}")
	if len(e.Details) > 0 {
		var err error
		if details, err = json.Marshal(e.Details); err != nil {
			return row{}, fmt.Errorf("%w: details: %w", ErrInvalidEvent, err)
		}
	}
	if len(details) > maxDetailsLen {
		return row{}, fmt.Errorf("%w: details longer than %d bytes", ErrInvalidEvent, maxDetailsLen)
	}
	return row{
		id: id.New(), ts: l.now().UTC().Format(timeFormat),
		user: e.UserID, workspace: e.WorkspaceID,
		target: e.Target, action: e.Action, result: e.Result, details: string(details),
	}, nil
}

// hashVersion is mixed into every hash, so a future format cannot be
// confused with this one.
const hashVersion = "lumarack-audit-v1"

// hash is hex SHA-256 over every column. Each column is length-prefixed, so
// two different rows never encode to the same bytes.
func (r row) hash() string {
	h := sha256.New()
	_, _ = h.Write([]byte(hashVersion))
	for _, f := range []string{strconv.FormatInt(r.seq, 10), r.id, r.ts, r.user, r.workspace,
		r.target, r.action, r.result, r.details, r.prv} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(f)))
		_, _ = h.Write(n[:])
		_, _ = h.Write([]byte(f))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Head returns the latest event's seq and hash, or the zero Head for an
// empty log.
func (l *Log) Head(ctx context.Context) (Head, error) {
	var h Head
	err := l.db.QueryRowContext(ctx, `SELECT seq, hash FROM audit_events ORDER BY seq DESC LIMIT 1`).Scan(&h.Seq, &h.Hash)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return Head{}, fmt.Errorf("reading audit head: %w", err)
	}
	return h, nil
}

// Report is the result of Verify.
type Report struct {
	// Missing is how many events a partial export leaves out between its
	// first and its last one.
	Missing int64
	// Unseen are the anchors of events that a partial export does not have.
	Unseen []Head
	// Events is the number of events checked before the first break, or
	// all of them.
	Events int64
	// Head is the last intact event.
	Head Head
	// BrokenAt is the seq where the chain first breaks; zero if intact.
	BrokenAt int64
	// Reason describes the break; empty if intact.
	Reason string
}

// OK reports whether the chain is intact and every anchor was found.
func (r Report) OK() bool { return r.Reason == "" }

// Verify checks the whole chain: seq runs from 1 without gaps, the first
// event has an empty prev_hash, every prev_hash is the previous event's
// hash, and every hash recomputes. Each anchor, a head published earlier,
// must still be in the chain with the same hash, which detects truncation
// below it (T17).
//
// The rows are read by one statement, which sees one snapshot of the
// database and takes no write lock.
func (l *Log) Verify(ctx context.Context, anchors ...Head) (Report, error) {
	want := make(map[int64]string, len(anchors))
	for _, a := range anchors {
		if h, dup := want[a.Seq]; dup && h != a.Hash {
			return Report{}, fmt.Errorf("%w: seq %d given with two different hashes", ErrConflictingAnchors, a.Seq)
		}
		want[a.Seq] = a.Hash
	}
	rows, err := l.db.QueryContext(ctx, `
		SELECT seq, id, ts, coalesce(user_id, ''), coalesce(workspace_id, ''),
		       target, action, result, details, prev_hash, hash
		FROM audit_events ORDER BY seq`)
	if err != nil {
		return Report{}, fmt.Errorf("reading audit events: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var rep Report
	for rows.Next() {
		var r row
		var stored string
		if err := rows.Scan(&r.seq, &r.id, &r.ts, &r.user, &r.workspace,
			&r.target, &r.action, &r.result, &r.details, &r.prv, &stored); err != nil {
			return Report{}, fmt.Errorf("reading audit events: %w", err)
		}
		next := rep.Head.Seq + 1
		switch {
		case r.seq != next:
			return rep.broken(next, fmt.Sprintf("expected seq %d, found %d (event missing or reordered)", next, r.seq)), nil
		case r.prv != rep.Head.Hash:
			return rep.broken(r.seq, "prev_hash does not match the previous event's hash"), nil
		case r.hash() != stored:
			return rep.broken(r.seq, "hash does not match the event's contents (event edited)"), nil
		}
		if h, ok := want[r.seq]; ok {
			if h != stored {
				return rep.broken(r.seq, "hash differs from the anchor (chain rewritten)"), nil
			}
			delete(want, r.seq)
		}
		rep.Events++
		rep.Head = Head{Seq: r.seq, Hash: stored}
	}
	if err := rows.Err(); err != nil {
		return Report{}, fmt.Errorf("reading audit events: %w", err)
	}
	if len(want) > 0 {
		var seq int64
		for s := range want {
			if seq == 0 || s < seq {
				seq = s
			}
		}
		return rep.broken(seq, fmt.Sprintf("anchor seq %d is beyond the head (log truncated)", seq)), nil
	}
	return rep, nil
}

func (r Report) broken(seq int64, reason string) Report {
	r.BrokenAt, r.Reason = seq, reason
	return r
}

// usernameKeySetting is the instance_settings key of the username-hash key.
const usernameKeySetting = "audit_username_hmac_key"

// UsernameKey returns the per-install key used to hash submitted usernames
// in auth events, creating it on first use. A stable key lets one username
// be correlated across restarts without storing it.
func (l *Log) UsernameKey(ctx context.Context) ([]byte, error) {
	fresh := make([]byte, 32)
	_, _ = rand.Read(fresh)
	val, err := json.Marshal(hex.EncodeToString(fresh))
	if err != nil {
		return nil, fmt.Errorf("encoding username key: %w", err)
	}
	if _, err := l.db.ExecContext(ctx,
		`INSERT INTO instance_settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO NOTHING`,
		usernameKeySetting, string(val)); err != nil {
		return nil, fmt.Errorf("storing username key: %w", err)
	}
	var raw string
	if err := l.db.QueryRowContext(ctx, `SELECT value FROM instance_settings WHERE key = ?`,
		usernameKeySetting).Scan(&raw); err != nil {
		return nil, fmt.Errorf("reading username key: %w", err)
	}
	var s string
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return nil, errors.New("reading username key: stored value is malformed")
	}
	key, err := hex.DecodeString(s)
	if err != nil || len(key) != 32 {
		return nil, errors.New("reading username key: stored value is malformed")
	}
	return key, nil
}
