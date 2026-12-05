package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	ie "github.com/lumarack/lumarack/internal/core/importexport"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Backups is what the HTTP layer needs from the backup service (T6.1c).
// The service checks manage_vault through rbac.Authorize and audits every
// backup.create outcome.
type Backups interface {
	Create(ctx context.Context, actorID, kind string) (ie.BackupEntry, error)
	List(ctx context.Context, actorID string) ([]ie.BackupEntry, error)
}

// maxBackupBody bounds the create request (T6.1 Decision 8).
const maxBackupBody = 4 << 10

type backupHandlers struct {
	s      Backups
	logger *slog.Logger
}

// register declares the backup routes. There is no route that serves a
// .db file and no input that names a path: the server picks every name
// (T53).
func (h *backupHandlers) register(rt *router) {
	rt.handle("GET /api/admin/backups", instance(rbac.PermManageVault), h.with(h.list))
	rt.handle("POST /api/admin/backups", instance(rbac.PermManageVault), h.with(h.create))
}

func (h *backupHandlers) with(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if h.s == nil {
			h.fail(w, "serving backups", errors.New("no backup service configured"))
			return
		}
		fn(w, r)
	}
}

type backupJSON struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Reason    string `json:"reason"`
	Size      int64  `json:"size"`
	CreatedAt string `json:"created_at"`
}

func toBackupJSON(e ie.BackupEntry) backupJSON {
	return backupJSON{Name: e.Name, Kind: e.Kind, Reason: e.Reason, Size: e.Size,
		CreatedAt: e.Created.UTC().Format(time.RFC3339)}
}

func (h *backupHandlers) list(w http.ResponseWriter, r *http.Request) {
	entries, err := h.s.List(r.Context(), actor(r))
	if err != nil {
		h.fail(w, "listing backups", err)
		return
	}
	out := make([]backupJSON, 0, len(entries))
	for _, e := range entries {
		out = append(out, toBackupJSON(e))
	}
	writeJSON(w, http.StatusOK, map[string]any{"backups": out})
}

func (h *backupHandlers) create(w http.ResponseWriter, r *http.Request) {
	// Unknown fields, such as a path or a name, are refused.
	var body struct {
		Kind string `json:"kind"`
	}
	if !decodeJSONMax(w, r, &body, maxBackupBody) {
		return
	}
	if body.Kind != ie.BackupKindDB {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Only the db kind is supported.", "code": "invalid"})
		return
	}
	e, err := h.s.Create(r.Context(), actor(r), body.Kind)
	if err != nil {
		h.fail(w, "creating backup", err)
		return
	}
	writeJSON(w, http.StatusCreated, toBackupJSON(e))
}

func (h *backupHandlers) fail(w http.ResponseWriter, doing string, err error) {
	var status int
	var code, msg string
	switch {
	case errors.Is(err, ie.ErrNotAudited):
	case errors.Is(err, rbac.ErrForbidden):
		status, code, msg = http.StatusForbidden, "forbidden", "You do not have permission to do this."
	case errors.Is(err, ie.ErrBackupKind):
		status, code, msg = http.StatusBadRequest, "invalid", "Only the db kind is supported."
	case errors.Is(err, ie.ErrBackupTooSoon):
		status, code, msg = http.StatusTooManyRequests, "too_soon", "A backup was taken less than a minute ago. Try again shortly."
	case errors.Is(err, ie.ErrBackupBusy):
		status, code, msg = http.StatusConflict, "busy", "Another backup is running. Try again shortly."
	}
	if status == 0 {
		h.logger.Error(doing, "err", err)
		writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
		return
	}
	writeJSON(w, status, map[string]string{"error": msg, "code": code})
}
