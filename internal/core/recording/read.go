package recording

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Info describes one recording. It holds no key or content.
type Info struct {
	ID, WorkspaceID, UserID, Username string
	HostID, HostName, Environment     string
	EndpointID, Connection            string
	StartedAt                         time.Time
	EndedAt                           *time.Time
	Status, EndReason                 string
	SizeBytes                         int64
	sha256, keySecret                 string
	auditSeq                          sql.NullInt64
}

const infoColumns = `id, workspace_id, user_id, username, host_id, host_name, environment, endpoint_id,
	connection_id, started_at, ended_at, status, end_reason, size_bytes, sha256, key_secret, audit_seq`

func scanInfo(sc interface{ Scan(...any) error }) (Info, error) {
	var i Info
	var started string
	var ended sql.NullString
	err := sc.Scan(&i.ID, &i.WorkspaceID, &i.UserID, &i.Username, &i.HostID, &i.HostName, &i.Environment,
		&i.EndpointID, &i.Connection, &started, &ended, &i.Status, &i.EndReason, &i.SizeBytes, &i.sha256,
		&i.keySecret, &i.auditSeq)
	if err != nil {
		return Info{}, err
	}
	if i.StartedAt, err = time.Parse(timeFormat, started); err != nil {
		return Info{}, fmt.Errorf("reading recording time: %w", err)
	}
	if ended.Valid {
		t, err := time.Parse(timeFormat, ended.String)
		if err != nil {
			return Info{}, fmt.Errorf("reading recording time: %w", err)
		}
		i.EndedAt = &t
	}
	return i, nil
}

// List returns the recordings of the workspace that actorID may read,
// newest first, at most MaxList: every one with view_recordings, else the
// actor's own (view).
func (s *Service) List(ctx context.Context, actorID, workspaceID string) ([]Info, error) {
	// A folder-scoped member lists their own recordings only (T10.1b2c).
	if err := rbac.AuthorizePerHost(ctx, s.cfg.Authz, actorID, rbac.PermView, workspaceID); err != nil {
		return nil, err
	}
	all := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermViewRecordings, workspaceID) == nil
	q := `SELECT ` + infoColumns + ` FROM recordings WHERE workspace_id = ?1 AND (?2 OR user_id = ?3)
		ORDER BY started_at DESC, id DESC LIMIT ?4`
	rows, err := s.db.QueryContext(ctx, q, workspaceID, all, actorID, MaxList)
	if err != nil {
		return nil, fmt.Errorf("listing recordings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Info{}
	for rows.Next() {
		i, err := scanInfo(rows)
		if err != nil {
			return nil, fmt.Errorf("listing recordings: %w", err)
		}
		out = append(out, i)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing recordings: %w", err)
	}
	return out, nil
}

// Use is what a recording is read for, as its event says.
type Use string

// Uses. A download as text is made from the same checked data.
const (
	UsePlay         Use = "play"
	UseDownload     Use = "download"
	UseDownloadText Use = "download_text"
)

// Read returns a recording's .cast data, or its text for UseDownloadText, for actorID to play or download:
// the recording's own user (view) or a member with view_recordings; anyone
// else gets ErrNotFound. The file's SHA-256 must match the row and the
// ssh.recording end event at the row's audit seq, and every chunk must
// authenticate, with the final one present unless the recording is
// incomplete; otherwise ErrTampered. Nothing is returned before the whole
// file is checked. Every read, refused or not, writes ssh.recording.read
// (T66, T67); a success that cannot be audited returns no data.
func (s *Service) Read(ctx context.Context, actorID, workspaceID, recID string, use Use) (Info, []byte, error) {
	ev := newEvent(ActionRead, actorID, workspaceID, "recording:"+auditID(recID))
	ev.Details["recording"], ev.Details["mode"] = auditID(recID), string(use)
	if err := rbac.AuthorizePerHost(ctx, s.cfg.Authz, actorID, rbac.PermView, workspaceID); err != nil {
		return Info{}, nil, s.failure(ctx, ev, "forbidden", err)
	}
	if !s.takeRead(actorID) {
		return Info{}, nil, s.failure(ctx, ev, "busy", ErrBusy)
	}
	defer s.releaseRead(actorID)
	if !validID(recID) {
		return Info{}, nil, s.failure(ctx, ev, "not_found", ErrNotFound)
	}
	info, err := scanInfo(s.db.QueryRowContext(ctx, `SELECT `+infoColumns+` FROM recordings
		WHERE id = ? AND workspace_id = ?`, recID, workspaceID))
	if errors.Is(err, sql.ErrNoRows) {
		return Info{}, nil, s.failure(ctx, ev, "not_found", ErrNotFound)
	}
	if err != nil {
		return Info{}, nil, s.failure(ctx, ev, "storage_error", fmt.Errorf("reading recording: %w", err))
	}
	ev.Details["connection"] = auditID(info.Connection)
	if info.UserID != actorID && s.cfg.Authz.Authorize(ctx, actorID, rbac.PermViewRecordings, workspaceID) != nil {
		// Not confirmed to exist (T12).
		return Info{}, nil, s.failure(ctx, ev, "forbidden", ErrNotFound)
	}
	if info.Status == "recording" {
		return Info{}, nil, s.failure(ctx, ev, "in_progress", ErrInProgress)
	}
	data, reason, err := s.open(ctx, info)
	if err != nil {
		return Info{}, nil, s.failure(ctx, ev, reason, err)
	}
	if use == UseDownloadText {
		// While the read's place is held, since it takes memory too.
		plain, err := Text(ctx, data)
		zero(data)
		if err != nil {
			return Info{}, nil, s.failure(ctx, ev, "not_converted", err)
		}
		data = plain
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	if err := s.audit.Append(actx, ev); err != nil {
		zero(data)
		return Info{}, nil, fmt.Errorf("writing audit event: %w", err)
	}
	return info, data, nil
}

// open checks and decrypts a recording's file, returning a constant
// reason with every error.
func (s *Service) open(ctx context.Context, info Info) ([]byte, string, error) {
	f, err := os.Open(s.path(info.ID))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "missing", ErrMissing
	}
	if err != nil {
		return nil, "storage_error", fmt.Errorf("opening recording: %w", err)
	}
	defer func() { _ = f.Close() }()
	// The file is at most the .cast bound plus framing: 4+16 bytes per
	// chunk of at least one line, so twice the bound is generous.
	raw, err := io.ReadAll(io.LimitReader(f, 2*s.cfg.MaxBytes+1<<20))
	if err != nil {
		return nil, "storage_error", fmt.Errorf("reading recording: %w", err)
	}
	sum := sha256.Sum256(raw)
	got := hex.EncodeToString(sum[:])
	end, ok := s.endEvent(ctx, info, got)
	if !info.auditSeq.Valid || info.sha256 != got || !ok {
		return nil, "tampered", ErrTampered
	}
	key, err := s.cfg.Vault.BoundSecret(ctx, s.db, info.keySecret, binding(info.WorkspaceID, info.ID))
	switch {
	case errors.Is(err, vault.ErrSealed):
		return nil, "sealed", err
	case errors.Is(err, vault.ErrCorrupt), errors.Is(err, vault.ErrNotFound):
		return nil, "tampered", ErrTampered
	case err != nil:
		return nil, "storage_error", fmt.Errorf("reading recording key: %w", err)
	}
	defer zero(key)
	plain, finished, err := vault.OpenStream(bytes.NewReader(raw), key, streamAAD(info.WorkspaceID, info.ID), int(s.cfg.MaxBytes))
	// A missing final chunk is allowed only where the authenticated end
	// event says the end was lost: a crash, or a write error.
	endLost := info.Status == "incomplete" || (info.Status == "failed" && end["failure"] == "storage_error")
	if err != nil || (!finished && !endLost) {
		zero(plain)
		return nil, "tampered", ErrTampered
	}
	return plain, "", nil
}

// endEvent returns the details of the ssh.recording end event at the
// recording's seq if it is intact (audit.EventAt) and names this
// recording, its workspace, its status and sum; the row alone never decides
// how a recording is read.
func (s *Service) endEvent(ctx context.Context, info Info, sum string) (map[string]any, bool) {
	if !info.auditSeq.Valid {
		return nil, false
	}
	e, err := s.audit.EventAt(ctx, info.auditSeq.Int64)
	if err != nil {
		return nil, false
	}
	d := e.Details
	ok := e.Action == ActionRecording && e.WorkspaceID == info.WorkspaceID && d["phase"] == "end" &&
		d["recording"] == info.ID && d["sha256"] == sum && d["status"] == info.Status
	return d, ok
}

// maxReadsPerUser bounds one user's reads at once, so nobody holds every
// slot.
const maxReadsPerUser = 2

func (s *Service) takeRead(user string) bool {
	s.readsMu.Lock()
	defer s.readsMu.Unlock()
	if s.readers[user] >= maxReadsPerUser {
		return false
	}
	select {
	case s.reads <- struct{}{}:
	default:
		return false
	}
	s.readers[user]++
	return true
}

func (s *Service) releaseRead(user string) {
	s.readsMu.Lock()
	defer s.readsMu.Unlock()
	<-s.reads
	if s.readers[user]--; s.readers[user] <= 0 {
		delete(s.readers, user)
	}
}

// validID reports whether v has the form of the UUIDs New gives.
func validID(v string) bool {
	if len(v) != 36 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}
