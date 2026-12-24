package audit

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
)

// Record is one stored event with its chain fields, exactly as stored. It
// is what audit export sends (T7.1 Decision 9).
type Record struct {
	Seq         int64
	ID          string
	TS          string
	UserID      string
	WorkspaceID string
	Target      string
	Action      string
	Result      string
	// Details is the stored JSON object, byte for byte, so the hash can
	// be recomputed from it.
	Details  string
	PrevHash string
	Hash     string
}

func (r Record) row() row {
	return row{seq: r.Seq, id: r.ID, ts: r.TS, user: r.UserID, workspace: r.WorkspaceID,
		target: r.Target, action: r.Action, result: r.Result, details: r.Details, prv: r.PrevHash}
}

// HashOK reports whether the record's hash recomputes from its fields.
func (r Record) HashOK() bool { return r.row().hash() == r.Hash }

// MaxRecords bounds one Records read.
const MaxRecords = 1000

// Records returns up to limit events with seq greater than after, in seq
// order. It reads in one statement and takes no write lock, so it never
// delays an Append.
func (l *Log) Records(ctx context.Context, after int64, limit int) ([]Record, error) {
	if limit <= 0 || limit > MaxRecords {
		limit = MaxRecords
	}
	rows, err := l.db.QueryContext(ctx, `
		SELECT seq, id, ts, coalesce(user_id, ''), coalesce(workspace_id, ''),
		       target, action, result, details, prev_hash, hash
		FROM audit_events WHERE seq > ? ORDER BY seq LIMIT ?`, after, limit)
	if err != nil {
		return nil, fmt.Errorf("reading audit events: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Record
	for rows.Next() {
		var r Record
		if err := rows.Scan(&r.Seq, &r.ID, &r.TS, &r.UserID, &r.WorkspaceID,
			&r.Target, &r.Action, &r.Result, &r.Details, &r.PrevHash, &r.Hash); err != nil {
			return nil, fmt.Errorf("reading audit events: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading audit events: %w", err)
	}
	return out, nil
}

// exportedLine is the fixed set of keys of an exported event. A fixed
// struct, not the row, so that a future column is never exported by
// accident.
type exportedLine struct {
	Seq         int64           `json:"seq"`
	ID          string          `json:"id"`
	TS          string          `json:"ts"`
	UserID      string          `json:"user_id"`
	WorkspaceID string          `json:"workspace_id"`
	Target      string          `json:"target"`
	Action      string          `json:"action"`
	Result      string          `json:"result"`
	Details     json.RawMessage `json:"details"`
	PrevHash    string          `json:"prev_hash"`
	Hash        string          `json:"hash"`
	HashVersion string          `json:"hash_version"`
}

// JSONLine encodes the record as one JSON object and a newline. Details
// are embedded as stored, with HTML escaping off, so the bytes of the
// "details" value equal the stored string.
//
// Stored details that are not a JSON object (only a database writer can
// cause that) are exported as a JSON string instead of stopping the
// export; the line then fails verification, which is the signal (T17).
func (r Record) JSONLine() ([]byte, error) {
	details := json.RawMessage(r.Details)
	if !json.Valid(details) || !bytes.HasPrefix(details, []byte("{")) {
		quoted, err := json.Marshal(r.Details)
		if err != nil {
			return nil, fmt.Errorf("encoding audit event %d: %w", r.Seq, err)
		}
		details = quoted
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(exportedLine{Seq: r.Seq, ID: r.ID, TS: r.TS, UserID: r.UserID, WorkspaceID: r.WorkspaceID,
		Target: r.Target, Action: r.Action, Result: r.Result, Details: details,
		PrevHash: r.PrevHash, Hash: r.Hash, HashVersion: hashVersion}); err != nil {
		return nil, fmt.Errorf("encoding audit event %d: %w", r.Seq, err)
	}
	return b.Bytes(), nil
}

// ErrBadLine means an exported line could not be parsed.
var ErrBadLine = errors.New("malformed exported audit line")

// maxLineBytes bounds one exported line when reading it back: the stored
// columns are bounded far below this.
const maxLineBytes = 64 << 10

// ParseLine decodes one exported line. Details keep their exact bytes.
func ParseLine(line []byte) (Record, error) {
	var e exportedLine
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return Record{}, fmt.Errorf("%w: %w", ErrBadLine, err)
	}
	if e.HashVersion != hashVersion {
		return Record{}, fmt.Errorf("%w: hash_version %q, want %q", ErrBadLine, e.HashVersion, hashVersion)
	}
	if e.Seq < 1 || len(e.Details) == 0 {
		return Record{}, fmt.Errorf("%w: missing seq or details", ErrBadLine)
	}
	return Record{Seq: e.Seq, ID: e.ID, TS: e.TS, UserID: e.UserID, WorkspaceID: e.WorkspaceID, Target: e.Target,
		Action: e.Action, Result: e.Result, Details: string(e.Details), PrevHash: e.PrevHash, Hash: e.Hash}, nil
}

// VerifyExport checks exported JSON lines read from r: every hash
// recomputes, seq runs on without gaps from the first line (from seq 1 the
// first prev_hash must be empty), every prev_hash is the previous event's
// hash, a line repeated by at-least-once delivery is identical to the
// first copy, and every anchor is in the export with its hash. Blank lines
// are skipped.
func VerifyExport(r io.Reader, anchors ...Head) (Report, error) {
	return verifyExport(r, false, anchors)
}

// VerifyPartialExport checks a file of the audit page, which a filter or a
// workspace may have thinned out: every hash recomputes, the events are in
// order, and neighbours link to each other. Events that are not in the file
// are counted in Report.Missing: it cannot tell left out from deleted.
func VerifyPartialExport(r io.Reader, anchors ...Head) (Report, error) {
	return verifyExport(r, true, anchors)
}

func verifyExport(r io.Reader, partial bool, anchors []Head) (Report, error) {
	want := make(map[int64]string, len(anchors))
	for _, a := range anchors {
		if h, dup := want[a.Seq]; dup && h != a.Hash {
			return Report{}, fmt.Errorf("%w: seq %d given with two different hashes", ErrConflictingAnchors, a.Seq)
		}
		want[a.Seq] = a.Hash
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxLineBytes)
	var rep Report
	seen := map[int64]string{}
	n := 0
	for sc.Scan() {
		n++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		rec, err := ParseLine(line)
		if err != nil {
			return rep.broken(rep.Head.Seq+1, "line "+strconv.Itoa(n)+": "+err.Error()), nil
		}
		if !rec.HashOK() {
			return rep.broken(rec.Seq, "hash does not match the event's contents (event edited)"), nil
		}
		if h, ok := seen[rec.Seq]; ok {
			if h != rec.Hash {
				return rep.broken(rec.Seq, "seq exported twice with different hashes"), nil
			}
			continue
		}
		switch {
		case rep.Events == 0 && rec.Seq == 1 && rec.PrevHash != "":
			return rep.broken(rec.Seq, "first event has a prev_hash"), nil
		case partial && rep.Events > 0 && rec.Seq > rep.Head.Seq+1:
			rep.Missing += rec.Seq - rep.Head.Seq - 1
		case rep.Events > 0 && rec.Seq != rep.Head.Seq+1:
			return rep.broken(rep.Head.Seq+1, fmt.Sprintf("expected seq %d, found %d (event missing or reordered)",
				rep.Head.Seq+1, rec.Seq)), nil
		case rep.Events > 0 && rec.PrevHash != rep.Head.Hash:
			return rep.broken(rec.Seq, "prev_hash does not match the previous event's hash"), nil
		}
		if h, ok := want[rec.Seq]; ok {
			if h != rec.Hash {
				return rep.broken(rec.Seq, "hash differs from the anchor (chain rewritten)"), nil
			}
			delete(want, rec.Seq)
		}
		seen[rec.Seq] = rec.Hash
		rep.Events++
		rep.Head = Head{Seq: rec.Seq, Hash: rec.Hash}
	}
	if err := sc.Err(); err != nil {
		return Report{}, fmt.Errorf("reading export: %w", err)
	}
	if partial {
		for seq, hash := range want {
			rep.Unseen = append(rep.Unseen, Head{Seq: seq, Hash: hash})
		}
		slices.SortFunc(rep.Unseen, func(a, b Head) int { return cmp.Compare(a.Seq, b.Seq) })
		return rep, nil
	}
	if len(want) > 0 {
		var seq int64
		for s := range want {
			if seq == 0 || s < seq {
				seq = s
			}
		}
		return rep.broken(seq, fmt.Sprintf("anchor seq %d is not in the export", seq)), nil
	}
	return rep, nil
}

// cursorKeyPattern bounds export cursor keys in instance_settings.
var cursorKeyPattern = regexp.MustCompile(`^audit_export_cursor\.[a-z]+\.[0-9a-f]{16}$`)

// ExportCursor returns the last exported seq stored under key, 0 if none.
func (l *Log) ExportCursor(ctx context.Context, key string) (int64, error) {
	if !cursorKeyPattern.MatchString(key) {
		return 0, fmt.Errorf("invalid export cursor key %q", key)
	}
	var raw string
	err := l.db.QueryRowContext(ctx, `SELECT value FROM instance_settings WHERE key = ?`, key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("reading export cursor: %w", err)
	}
	seq, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || seq < 0 {
		return 0, fmt.Errorf("reading export cursor: stored value %q is malformed", raw)
	}
	return seq, nil
}

// SetExportCursor stores seq under key. A cursor never moves back.
func (l *Log) SetExportCursor(ctx context.Context, key string, seq int64) error {
	if !cursorKeyPattern.MatchString(key) || seq < 0 {
		return fmt.Errorf("invalid export cursor %q=%d", key, seq)
	}
	if _, err := l.db.ExecContext(ctx, `
		INSERT INTO instance_settings (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value
		WHERE CAST(excluded.value AS INTEGER) > CAST(instance_settings.value AS INTEGER)`,
		key, strconv.FormatInt(seq, 10)); err != nil {
		return fmt.Errorf("storing export cursor: %w", err)
	}
	return nil
}

// settingsKeyPattern bounds RecordSettings keys.
var settingsKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// RecordSettings compares details with the copy stored under key in
// instance_settings. When they differ (or none is stored) it writes an
// event with action, target "instance" and the new details, and stores
// them, in one transaction. It reports whether an event was written.
// details must hold no secret.
func (l *Log) RecordSettings(ctx context.Context, key, action string, details map[string]any) (bool, error) {
	if !settingsKeyPattern.MatchString(key) {
		return false, fmt.Errorf("invalid settings key %q", key)
	}
	val, err := json.Marshal(details)
	if err != nil {
		return false, fmt.Errorf("encoding settings: %w", err)
	}
	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("recording settings: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var stored string
	err = tx.QueryRowContext(ctx, `SELECT value FROM instance_settings WHERE key = ?`, key).Scan(&stored)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("reading stored settings: %w", err)
	}
	if err == nil && jsonEqual(stored, val) {
		return false, nil
	}
	if err := l.AppendTx(ctx, tx, Event{Target: "instance", Action: action, Result: "success", Details: details}); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO instance_settings (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, string(val)); err != nil {
		return false, fmt.Errorf("storing settings: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("recording settings: %w", err)
	}
	return true, nil
}

// jsonEqual compares two JSON documents by value.
func jsonEqual(a string, b []byte) bool {
	var x, y any
	if json.Unmarshal([]byte(a), &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	xa, _ := json.Marshal(x)
	ya, _ := json.Marshal(y)
	return bytes.Equal(xa, ya)
}
