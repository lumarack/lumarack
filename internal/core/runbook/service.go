package runbook

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/id"
)

// Audit actions. Events carry the name, the revision and the SHA-256 of the
// old and new body, never the body (T10.2 Decision 5). A change to an
// attached file is an update.
const (
	ActionCreate = "runbook.create"
	ActionUpdate = "runbook.update"
	ActionDelete = "runbook.delete"
)

// Limits of storage (T10.2 Decisions 4 and 5).
const (
	// MaxPerWorkspace is how many runbooks a workspace keeps.
	MaxPerWorkspace = 200
	// KeepRevisions is how many superseded revisions of a runbook are kept.
	KeepRevisions = 20
	// MaxFiles is how many files a runbook has attached.
	MaxFiles = 16
	// MaxFileBytes bounds one attached file.
	MaxFileBytes = 1 << 20
	// MaxFilesBytes bounds the files of one runbook together.
	MaxFilesBytes = 4 << 20
)

// Errors. Callers branch on them; none carries a stored value.
var (
	// ErrNotFound means no such runbook, revision or file in this workspace.
	ErrNotFound = errors.New("runbook not found")
	// ErrNameTaken means a runbook of that name exists in the workspace.
	ErrNameTaken = errors.New("a runbook of that name exists")
	// ErrTooMany means the workspace holds the most runbooks allowed.
	ErrTooMany = errors.New("too many runbooks")
	// ErrChanged means the runbook's revision is not the one named: someone
	// changed it since it was read.
	ErrChanged = errors.New("the runbook changed")
	// ErrFileInvalid means a refused file name or size.
	ErrFileInvalid = errors.New("the file is not valid")
	// ErrFileLimit means the runbook already has the most files or bytes of
	// files allowed.
	ErrFileLimit = errors.New("too many or too large files")
	// ErrCorrupt means a stored row does not pass validation; the service
	// never writes one.
	ErrCorrupt = errors.New("stored runbook is corrupt")
	// ErrNotAudited is joined to a refusal whose failure event could not
	// be written; callers log it.
	ErrNotAudited = errors.New("failure event not written")
)

// errorCode is the constant word a failure event records for err.
func errorCode(err error) string {
	switch {
	case errors.Is(err, ErrNotFound):
		return "not_found"
	case errors.Is(err, ErrSecret):
		return "secret"
	case errors.Is(err, ErrInvalid):
		return "invalid"
	case errors.Is(err, ErrNameTaken):
		return "name_taken"
	case errors.Is(err, ErrTooMany):
		return "too_many"
	case errors.Is(err, ErrChanged):
		return "changed"
	case errors.Is(err, ErrFileInvalid):
		return "file_invalid"
	case errors.Is(err, ErrFileLimit):
		return "file_limit"
	default:
		return "internal"
	}
}

// File is an attached file's metadata.
type File struct {
	Name   string
	Size   int
	SHA256 string
}

// Runbook is a stored runbook at its current revision.
type Runbook struct {
	ID             string
	WorkspaceID    string
	Name           string
	Revision       int
	Body           string
	BodySHA256     string
	ManifestSHA256 string
	Spec           Spec
	Files          []File
	// Missing names the files the steps copy that are not attached: the
	// runbook cannot be run until they are.
	Missing       []string
	UpdatedBy     string
	UpdatedByName string
	UpdatedAt     time.Time
}

// Summary is a runbook as a list shows it.
type Summary struct {
	ID             string
	Name           string
	Description    string
	Revision       int
	Steps          int
	Params         int
	Files          int
	Missing        int
	ManifestSHA256 string
	UpdatedBy      string
	UpdatedByName  string
	UpdatedAt      time.Time
}

// Revision is a superseded revision.
type Revision struct {
	Revision       int
	Name           string
	Body           string
	BodySHA256     string
	ManifestSHA256 string
	Files          []File
	UpdatedBy      string
	UpdatedByName  string
	UpdatedAt      time.Time
}

// Service reads and writes runbooks. Every write and its audit event commit
// in one transaction; a refused write is audited as a failure. The caller
// (the API's router) has checked the permission and the workspace (T12).
type Service struct {
	db    *sql.DB
	audit *audit.Log
	now   func() time.Time
}

// New returns a service on db that audits to log.
func New(db *sql.DB, log *audit.Log) *Service {
	return &Service{db: db, audit: log, now: time.Now}
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

type scanner interface{ Scan(dest ...any) error }

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// manifest is the SHA-256 that covers a body and every attached file's
// name and SHA-256 (T10.2 Decision 5, review M2).
func manifest(bodySHA string, files []File) string {
	fs := append([]File(nil), files...)
	sort.Slice(fs, func(i, j int) bool { return fs[i].Name < fs[j].Name })
	var b strings.Builder
	b.WriteString("lumarack/runbook/manifest/v1\n")
	b.WriteString(bodySHA)
	b.WriteByte('\n')
	for _, f := range fs {
		b.WriteString(f.Name)
		b.WriteByte(0)
		b.WriteString(f.SHA256)
		b.WriteByte('\n')
	}
	return sum(b.String())
}

// record is a runbook row as stored, before any check.
type record struct {
	id, name, body, bodySHA, manifest string
	revision                          int
	updatedBy, updatedByName, at      string
}

const selectRunbook = `SELECT r.id, r.name, r.revision, r.body, r.body_sha256, r.manifest_sha256,
	COALESCE(r.updated_by, ''), COALESCE(u.username, ''), r.updated_at
	FROM runbooks r LEFT JOIN users u ON u.id = r.updated_by`

func scanRecord(r scanner) (record, error) {
	var rec record
	err := r.Scan(&rec.id, &rec.name, &rec.revision, &rec.body, &rec.bodySHA, &rec.manifest,
		&rec.updatedBy, &rec.updatedByName, &rec.at)
	return rec, err
}

func rawGet(ctx context.Context, q querier, ws, runbookID string) (record, error) {
	rec, err := scanRecord(q.QueryRowContext(ctx, selectRunbook+` WHERE r.workspace_id = ? AND r.id = ?`, ws, runbookID))
	if errors.Is(err, sql.ErrNoRows) {
		return record{}, ErrNotFound
	}
	if err != nil {
		return record{}, fmt.Errorf("reading runbook: %w", err)
	}
	return rec, nil
}

func filesOf(ctx context.Context, q querier, ws, runbookID string, revision int) ([]File, error) {
	rows, err := q.QueryContext(ctx, `SELECT name, size, sha256 FROM runbook_files
		WHERE workspace_id = ? AND runbook_id = ? AND revision = ? ORDER BY name`, ws, runbookID, revision)
	if err != nil {
		return nil, fmt.Errorf("listing runbook files: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []File{}
	for rows.Next() {
		var f File
		if err := rows.Scan(&f.Name, &f.Size, &f.SHA256); err != nil {
			return nil, fmt.Errorf("reading runbook file: %w", err)
		}
		out = append(out, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing runbook files: %w", err)
	}
	return out, nil
}

// check turns a stored row into a Runbook, checking it again as it is
// read: a body the service would refuse, or whose hashes do not match, is
// never handed out.
func check(rec record, files []File) (Runbook, error) {
	at, err := time.Parse(time.RFC3339Nano, rec.at)
	if err != nil || rec.revision < 1 || sum(rec.body) != rec.bodySHA || manifest(rec.bodySHA, files) != rec.manifest {
		return Runbook{}, ErrCorrupt
	}
	spec, err := Parse(rec.body)
	if err != nil || spec.Name != rec.name {
		return Runbook{}, ErrCorrupt
	}
	rb := Runbook{ID: rec.id, Name: rec.name, Revision: rec.revision, Body: rec.body, BodySHA256: rec.bodySHA,
		ManifestSHA256: rec.manifest, Spec: spec, Files: files, UpdatedBy: rec.updatedBy,
		UpdatedByName: rec.updatedByName, UpdatedAt: at}
	have := map[string]bool{}
	for _, f := range files {
		have[f.Name] = true
	}
	rb.Missing = []string{}
	for _, n := range spec.Files() {
		if !have[n] {
			rb.Missing = append(rb.Missing, n)
		}
	}
	return rb, nil
}

func get(ctx context.Context, q querier, ws, runbookID string) (Runbook, error) {
	rec, err := rawGet(ctx, q, ws, runbookID)
	if err != nil {
		return Runbook{}, err
	}
	files, err := filesOf(ctx, q, ws, runbookID, rec.revision)
	if err != nil {
		return Runbook{}, err
	}
	rb, err := check(rec, files)
	if err != nil {
		return Runbook{}, err
	}
	rb.WorkspaceID = ws
	return rb, nil
}

// Get returns one runbook of the workspace at its current revision.
func (s *Service) Get(ctx context.Context, workspaceID, runbookID string) (Runbook, error) {
	return get(ctx, s.db, workspaceID, runbookID)
}

// List returns the workspace's runbooks by name. A row that does not read
// back is left out; it is repaired by replacing or deleting it.
func (s *Service) List(ctx context.Context, workspaceID string) ([]Summary, error) {
	rows, err := s.db.QueryContext(ctx, selectRunbook+` WHERE r.workspace_id = ? ORDER BY r.name COLLATE NOCASE, r.id`, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("listing runbooks: %w", err)
	}
	var recs []record
	for rows.Next() {
		rec, err := scanRecord(rows)
		if err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("reading runbook: %w", err)
		}
		recs = append(recs, rec)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("listing runbooks: %w", err)
	}
	_ = rows.Close()
	out := []Summary{}
	for _, rec := range recs {
		files, err := filesOf(ctx, s.db, workspaceID, rec.id, rec.revision)
		if err != nil {
			return nil, err
		}
		rb, err := check(rec, files)
		if err != nil {
			continue
		}
		out = append(out, Summary{ID: rb.ID, Name: rb.Name, Description: rb.Spec.Description, Revision: rb.Revision,
			Steps: len(rb.Spec.Steps), Params: len(rb.Spec.Params), Files: len(rb.Files), Missing: len(rb.Missing),
			ManifestSHA256: rb.ManifestSHA256, UpdatedBy: rb.UpdatedBy, UpdatedByName: rb.UpdatedByName,
			UpdatedAt: rb.UpdatedAt})
	}
	return out, nil
}

// Revisions returns the kept superseded revisions of a runbook, newest
// first.
func (s *Service) Revisions(ctx context.Context, workspaceID, runbookID string) ([]Revision, error) {
	if _, err := rawGet(ctx, s.db, workspaceID, runbookID); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT r.revision, r.name, r.body, r.body_sha256, r.manifest_sha256,
		COALESCE(r.updated_by, ''), COALESCE(u.username, ''), r.updated_at
		FROM runbook_revisions r LEFT JOIN users u ON u.id = r.updated_by
		WHERE r.workspace_id = ? AND r.runbook_id = ? ORDER BY r.revision DESC LIMIT ?`, workspaceID, runbookID, KeepRevisions)
	if err != nil {
		return nil, fmt.Errorf("listing runbook revisions: %w", err)
	}
	var revs []Revision
	var ats []string
	for rows.Next() {
		var r Revision
		var at string
		if err := rows.Scan(&r.Revision, &r.Name, &r.Body, &r.BodySHA256, &r.ManifestSHA256, &r.UpdatedBy,
			&r.UpdatedByName, &at); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("reading runbook revision: %w", err)
		}
		revs, ats = append(revs, r), append(ats, at)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, fmt.Errorf("listing runbook revisions: %w", err)
	}
	_ = rows.Close()
	out := []Revision{}
	for i, r := range revs {
		t, terr := time.Parse(time.RFC3339Nano, ats[i])
		files, err := filesOf(ctx, s.db, workspaceID, runbookID, r.Revision)
		if err != nil {
			return nil, err
		}
		if terr != nil || sum(r.Body) != r.BodySHA256 || manifest(r.BodySHA256, files) != r.ManifestSHA256 {
			continue // a corrupt revision is skipped, never shown
		}
		if spec, perr := Parse(r.Body); perr != nil || spec.Name != r.Name {
			continue
		}
		r.Files, r.UpdatedAt = files, t
		out = append(out, r)
	}
	return out, nil
}

// FileContent returns an attached file of the runbook's current revision,
// checked against its stored SHA-256. A file of a superseded revision is
// not kept (its name, size and hash are).
func (s *Service) FileContent(ctx context.Context, workspaceID, runbookID string, revision int, name string) ([]byte, error) {
	rec, err := rawGet(ctx, s.db, workspaceID, runbookID)
	if err != nil {
		return nil, err
	}
	if rec.revision != revision {
		return nil, ErrChanged
	}
	var content []byte
	var want string
	err = s.db.QueryRowContext(ctx, `SELECT content, sha256 FROM runbook_files
		WHERE workspace_id = ? AND runbook_id = ? AND revision = ? AND name = ?`, workspaceID, runbookID, revision, name).
		Scan(&content, &want)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && content == nil) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("reading runbook file: %w", err)
	}
	if h := sha256.Sum256(content); hex.EncodeToString(h[:]) != want {
		return nil, ErrCorrupt
	}
	return content, nil
}

// newEvent is a success event for the action on a runbook.
func newEvent(action, actorID, workspaceID, target string) audit.Event {
	return audit.Event{UserID: auditID(actorID), WorkspaceID: auditID(workspaceID), Target: target,
		Action: action, Result: "success", Details: map[string]any{}}
}

// auditID returns v, or "invalid" if the audit log would refuse it or a
// viewer could misread it, so a refused change with bad input is still
// recorded.
func auditID(v string) string {
	if len(v) > 64 || !utf8.ValidString(v) || !cleanLine(v) {
		return "invalid"
	}
	return v
}

// auditText is a name as an event may hold it: valid, cut to 64
// characters, without control or format characters.
func auditText(v string) string {
	v = strings.ToValidUTF8(v, "?")
	v = strings.Map(func(r rune) rune {
		if forbidden(r) {
			return '?'
		}
		return r
	}, v)
	if r := []rune(v); len(r) > MaxNameRunes {
		v = string(r[:MaxNameRunes])
	}
	return v
}

// Create stores a new runbook from its YAML text. The name is the one in
// the text.
func (s *Service) Create(ctx context.Context, actorID, workspaceID, body string) (Runbook, error) {
	runbookID := id.New()
	ev := newEvent(ActionCreate, actorID, workspaceID, "runbook:"+runbookID)
	ev.Details["body_bytes"] = len(body)
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		spec, err := checkBody(body)
		if err != nil {
			return err
		}
		ev.Details["name"], ev.Details["revision"] = spec.Name, 1
		bodySHA := sum(body)
		ev.Details["new_sha256"], ev.Details["manifest_sha256"] = bodySHA, manifest(bodySHA, nil)
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM runbooks WHERE workspace_id = ?`, workspaceID).Scan(&n); err != nil {
			return fmt.Errorf("counting runbooks: %w", err)
		}
		if n >= MaxPerWorkspace {
			return ErrTooMany
		}
		if err := nameFree(ctx, tx, workspaceID, "", spec.Name); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO runbooks (id, workspace_id, name, revision, body, body_sha256,
			manifest_sha256, updated_by, updated_at) VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?)`,
			runbookID, workspaceID, spec.Name, body, bodySHA, manifest(bodySHA, nil), actorID,
			s.now().UTC().Format(time.RFC3339Nano)); err != nil {
			return fmt.Errorf("creating runbook: %w", err)
		}
		return nil
	})
	if err != nil {
		return Runbook{}, err
	}
	return get(ctx, s.db, workspaceID, runbookID)
}

// checkBody checks a runbook's text for saving: the closed schema, then
// the secret-looking guard.
func checkBody(body string) (Spec, error) {
	spec, err := Parse(body)
	if err != nil {
		return Spec{}, err
	}
	if err := CheckBodySecrets(body); err != nil {
		return Spec{}, err
	}
	if err := CheckSpecSecrets(spec); err != nil {
		return Spec{}, err
	}
	return spec, nil
}

// nameFree refuses a name another runbook of the workspace has.
func nameFree(ctx context.Context, tx *sql.Tx, workspaceID, selfID, name string) error {
	var taken bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM runbooks WHERE workspace_id = ?
		AND name = ? COLLATE NOCASE AND id <> ?)`, workspaceID, name, selfID).Scan(&taken); err != nil {
		return fmt.Errorf("checking runbook name: %w", err)
	}
	if taken {
		return ErrNameTaken
	}
	return nil
}

// Update replaces a runbook's YAML text at revision. A different text makes
// a new revision; the one it replaces is kept with the previous ones, at
// most KeepRevisions. The attached files carry over.
func (s *Service) Update(ctx context.Context, actorID, workspaceID, runbookID string, revision int, body string) (Runbook, error) {
	ev := newEvent(ActionUpdate, actorID, workspaceID, "runbook:"+auditID(runbookID))
	ev.Details["body_bytes"] = len(body)
	if cur, err := get(ctx, s.db, workspaceID, runbookID); err == nil && cur.Revision == revision && cur.Body == body {
		return cur, nil // nothing to change, nothing to record
	}
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		old, err := rawGet(ctx, tx, workspaceID, runbookID)
		if err != nil {
			return err
		}
		ev.Details["name"], ev.Details["revision"] = auditText(old.name), old.revision
		if old.revision != revision {
			return ErrChanged
		}
		spec, err := checkBody(body)
		if err != nil {
			return err
		}
		files, err := filesOf(ctx, tx, workspaceID, runbookID, old.revision)
		if err != nil {
			return err
		}
		if err := nameFree(ctx, tx, workspaceID, runbookID, spec.Name); err != nil {
			return err
		}
		if spec.Name != old.name {
			ev.Details["old_name"] = auditText(old.name)
		}
		ev.Details["name"], ev.Details["revision"] = spec.Name, old.revision+1
		bodySHA := sum(body)
		ev.Details["old_sha256"], ev.Details["new_sha256"] = old.bodySHA, bodySHA
		man := manifest(bodySHA, files)
		ev.Details["manifest_sha256"], ev.Details["files"] = man, len(files)
		return s.supersede(ctx, tx, actorID, workspaceID, runbookID, old, spec.Name, body, bodySHA, man, "", nil)
	})
	if err != nil {
		return Runbook{}, err
	}
	return get(ctx, s.db, workspaceID, runbookID)
}

// supersede makes the runbook's next revision: it keeps old as a previous
// revision, moves the files to the new revision (with put added or del
// removed, if given), drops what is past KeepRevisions and rewrites the
// runbook row, only if it is still at old's revision.
func (s *Service) supersede(ctx context.Context, tx *sql.Tx, actorID, ws, runbookID string, old record, name, body, bodySHA, man, del string, put *fileRow) error {
	next := old.revision + 1
	var by any
	if old.updatedBy != "" {
		by = old.updatedBy
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO runbook_revisions (runbook_id, workspace_id, revision, name, body,
		body_sha256, manifest_sha256, updated_by, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		runbookID, ws, old.revision, old.name, old.body, old.bodySHA, old.manifest, by, old.at); err != nil {
		return fmt.Errorf("keeping runbook revision: %w", err)
	}
	// The files move on with their content; the superseded revision keeps
	// name, size and hash only.
	if _, err := tx.ExecContext(ctx, `INSERT INTO runbook_files (runbook_id, workspace_id, revision, name, size, sha256, content)
		SELECT runbook_id, workspace_id, ?, name, size, sha256, content FROM runbook_files
		WHERE workspace_id = ? AND runbook_id = ? AND revision = ? AND name <> ?`, next, ws, runbookID, old.revision, del); err != nil {
		return fmt.Errorf("moving runbook files: %w", err)
	}
	if put != nil {
		if _, err := tx.ExecContext(ctx, `DELETE FROM runbook_files WHERE workspace_id = ? AND runbook_id = ? AND revision = ? AND name = ?`,
			ws, runbookID, next, put.name); err != nil {
			return fmt.Errorf("replacing runbook file: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO runbook_files (runbook_id, workspace_id, revision, name, size, sha256, content)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, runbookID, ws, next, put.name, len(put.content), put.sha, put.content); err != nil {
			return fmt.Errorf("storing runbook file: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE runbook_files SET content = NULL WHERE workspace_id = ? AND runbook_id = ? AND revision = ?`,
		ws, runbookID, old.revision); err != nil {
		return fmt.Errorf("trimming runbook files: %w", err)
	}
	// A revision that a run names (fleet_runbook_runs, T10.2b) is kept as
	// long as that run is, so that what the run executed can still be
	// explained.
	if _, err := tx.ExecContext(ctx, `DELETE FROM runbook_revisions WHERE workspace_id = ? AND runbook_id = ? AND revision NOT IN
		(SELECT revision FROM runbook_revisions WHERE workspace_id = ? AND runbook_id = ? ORDER BY revision DESC LIMIT ?)
		AND revision NOT IN (SELECT revision FROM fleet_runbook_runs WHERE workspace_id = ? AND runbook_id = ?)`,
		ws, runbookID, ws, runbookID, KeepRevisions, ws, runbookID); err != nil {
		return fmt.Errorf("dropping old runbook revisions: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM runbook_files WHERE workspace_id = ? AND runbook_id = ? AND revision < ? AND revision <> ?
		AND revision NOT IN (SELECT revision FROM runbook_revisions WHERE workspace_id = ? AND runbook_id = ?)`,
		ws, runbookID, next, next, ws, runbookID); err != nil {
		return fmt.Errorf("dropping old runbook files: %w", err)
	}
	res, err := tx.ExecContext(ctx, `UPDATE runbooks SET name = ?, revision = ?, body = ?, body_sha256 = ?, manifest_sha256 = ?,
		updated_by = ?, updated_at = ? WHERE workspace_id = ? AND id = ? AND revision = ?`,
		name, next, body, bodySHA, man, actorID, s.now().UTC().Format(time.RFC3339Nano), ws, runbookID, old.revision)
	if err != nil {
		return fmt.Errorf("updating runbook: %w", err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return ErrChanged
	}
	return nil
}

// Delete deletes a runbook with its revisions and files.
func (s *Service) Delete(ctx context.Context, actorID, workspaceID, runbookID string) error {
	ev := newEvent(ActionDelete, actorID, workspaceID, "runbook:"+auditID(runbookID))
	return s.write(ctx, &ev, func(tx *sql.Tx) error {
		old, err := rawGet(ctx, tx, workspaceID, runbookID)
		if err != nil {
			return err
		}
		ev.Details["name"], ev.Details["revision"] = auditText(old.name), old.revision
		ev.Details["old_sha256"], ev.Details["manifest_sha256"] = old.bodySHA, old.manifest
		res, err := tx.ExecContext(ctx, `DELETE FROM runbooks WHERE workspace_id = ? AND id = ?`, workspaceID, runbookID)
		if err != nil {
			return fmt.Errorf("deleting runbook: %w", err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrNotFound
		}
		return nil
	})
}

// fileRow is a file to store.
type fileRow struct {
	name    string
	content []byte
	sha     string
}

// PutFile attaches a file to a runbook at revision, or replaces the file
// of that name, and makes a new revision. The name is [A-Za-z0-9._-]{1,64}
// and the content at most 1 MiB (4 MiB and 16 files per runbook); text
// that looks like it holds a secret is refused.
func (s *Service) PutFile(ctx context.Context, actorID, workspaceID, runbookID string, revision int, fileName string, content []byte) (Runbook, error) {
	ev := newEvent(ActionUpdate, actorID, workspaceID, "runbook:"+auditID(runbookID))
	ev.Details["file"], ev.Details["file_bytes"] = auditText(fileName), len(content)
	if cur, err := get(ctx, s.db, workspaceID, runbookID); err == nil && cur.Revision == revision {
		for _, f := range cur.Files {
			if f.Name == fileName && f.SHA256 == sumBytes(content) {
				return cur, nil // the same file again: nothing to record
			}
		}
	}
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		old, err := rawGet(ctx, tx, workspaceID, runbookID)
		if err != nil {
			return err
		}
		ev.Details["name"], ev.Details["revision"] = auditText(old.name), old.revision
		if old.revision != revision {
			return ErrChanged
		}
		if !ValidFileName(fileName) || len(content) > MaxFileBytes {
			return ErrFileInvalid
		}
		if err := CheckFileSecrets(content); err != nil {
			return err
		}
		files, err := filesOf(ctx, tx, workspaceID, runbookID, old.revision)
		if err != nil {
			return err
		}
		fr := &fileRow{name: fileName, content: content, sha: sumBytes(content)}
		var next []File
		total := len(content)
		replaced := false
		for _, f := range files {
			if f.Name == fileName {
				replaced = true
				ev.Details["old_file_sha256"] = f.SHA256
				continue
			}
			next, total = append(next, f), total+f.Size
		}
		if (!replaced && len(files) >= MaxFiles) || total > MaxFilesBytes {
			return ErrFileLimit
		}
		next = append(next, File{Name: fileName, Size: len(content), SHA256: fr.sha})
		man := manifest(old.bodySHA, next)
		ev.Details["revision"], ev.Details["file_sha256"] = old.revision+1, fr.sha
		ev.Details["old_sha256"], ev.Details["new_sha256"] = old.bodySHA, old.bodySHA
		ev.Details["manifest_sha256"], ev.Details["files"] = man, len(next)
		return s.supersede(ctx, tx, actorID, workspaceID, runbookID, old, old.name, old.body, old.bodySHA, man, "", fr)
	})
	if err != nil {
		return Runbook{}, err
	}
	return get(ctx, s.db, workspaceID, runbookID)
}

// DeleteFile removes an attached file at revision and makes a new revision.
func (s *Service) DeleteFile(ctx context.Context, actorID, workspaceID, runbookID string, revision int, fileName string) (Runbook, error) {
	ev := newEvent(ActionUpdate, actorID, workspaceID, "runbook:"+auditID(runbookID))
	ev.Details["file"], ev.Details["file_deleted"] = auditText(fileName), true
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		old, err := rawGet(ctx, tx, workspaceID, runbookID)
		if err != nil {
			return err
		}
		ev.Details["name"], ev.Details["revision"] = auditText(old.name), old.revision
		if old.revision != revision {
			return ErrChanged
		}
		files, err := filesOf(ctx, tx, workspaceID, runbookID, old.revision)
		if err != nil {
			return err
		}
		var next []File
		found := false
		for _, f := range files {
			if f.Name == fileName {
				found = true
				ev.Details["old_file_sha256"] = f.SHA256
				continue
			}
			next = append(next, f)
		}
		if !found {
			return ErrNotFound
		}
		man := manifest(old.bodySHA, next)
		ev.Details["revision"] = old.revision + 1
		ev.Details["old_sha256"], ev.Details["new_sha256"] = old.bodySHA, old.bodySHA
		ev.Details["manifest_sha256"], ev.Details["files"] = man, len(next)
		return s.supersede(ctx, tx, actorID, workspaceID, runbookID, old, old.name, old.body, old.bodySHA, man, fileName, nil)
	})
	if err != nil {
		return Runbook{}, err
	}
	return get(ctx, s.db, workspaceID, runbookID)
}

func sumBytes(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// write runs fn and appends ev in one transaction. A refused or failed fn
// is audited as a failure with a constant error code.
func (s *Service) write(ctx context.Context, ev *audit.Event, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("starting transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		// Release the write lock before the failure event takes it.
		_ = tx.Rollback()
		return s.auditFailure(ctx, *ev, err)
	}
	if err := s.audit.AppendTx(ctx, tx, *ev); err != nil {
		if !errors.Is(err, audit.ErrInvalidEvent) {
			return err
		}
		_ = tx.Rollback()
		ev.Details = map[string]any{}
		return s.auditFailure(ctx, *ev, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing: %w", err)
	}
	return nil
}

// failureAuditTimeout bounds writing a failure event after the request is
// gone.
const failureAuditTimeout = 5 * time.Second

// auditFailure records a failed change and returns cause, joined with
// ErrNotAudited if the event could not be written. The event is written
// even if the request's context is cancelled.
func (s *Service) auditFailure(ctx context.Context, ev audit.Event, cause error) error {
	ev.Result = "failure"
	ev.Details["error"] = errorCode(cause)
	var pe *ParseError
	if errors.As(cause, &pe) {
		ev.Details["reason"] = pe.Reason
		if pe.Line > 0 {
			ev.Details["line"] = pe.Line
		}
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if err := s.audit.Append(actx, ev); err != nil {
		return fmt.Errorf("%w (%w: %w)", cause, ErrNotAudited, err)
	}
	return cause
}
