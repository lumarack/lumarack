//go:build desktop

package api

import (
	"log/slog"
	"net/http"

	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// registerLocalFiles adds this computer's side of the file view in desktop
// mode.
func (s *Server) registerLocalFiles(rt *router, fh *fileHandlers) {
	if s.cfg.Desktop == nil || s.cfg.LocalFiles == nil {
		return
	}
	fh.local = s.cfg.LocalFiles
	h := &localFileHandlers{f: s.cfg.LocalFiles, d: s.cfg.Desktop, logger: s.logger}
	rt.handle("GET /api/desktop/files/folders", instance(rbac.PermManageVault), h.open(h.folders))
	// The dialog waits for the user, longer than a request may.
	rt.stream("POST /api/desktop/files/folders", instance(rbac.PermManageVault), h.open(h.choose))
	rt.handle("DELETE /api/desktop/files/folders/{folder}", instance(rbac.PermManageVault), h.open(h.remove))
	rt.handle("POST /api/desktop/files/list", instance(rbac.PermManageVault), h.open(h.list))
	rt.handle("POST /api/desktop/files/mkdir", instance(rbac.PermManageVault), h.open(h.mkdir))
	rt.handle("POST /api/desktop/files/rename", instance(rbac.PermManageVault), h.open(h.rename))
	rt.handle("POST /api/desktop/files/delete", instance(rbac.PermManageVault), h.open(h.delete))
}

type localFileHandlers struct {
	f      LocalFiles
	d      Desktop
	logger *slog.Logger
}

// open refuses everything while the vault is locked.
func (h *localFileHandlers) open(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st, err := h.d.Status(r.Context())
		if err != nil || st.Vault != vault.StateUnsealed {
			writeError(w, http.StatusLocked, "Unseal the vault first.")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		next(w, r)
	}
}

func (h *localFileHandlers) fail(w http.ResponseWriter, doing string, err error) {
	status, msg := http.StatusConflict, "That could not be done with the file."
	code := h.f.Code(err)
	switch code {
	case "":
		h.logger.Error(doing, "err", err)
		status, code, msg = http.StatusInternalServerError, "internal", "Something went wrong. Check the app's log."
	case "bad_name":
		status, msg = http.StatusBadRequest, "That name is not allowed on this computer."
	case "no_folder", "no_such_file":
		status, msg = http.StatusNotFound, "No such file or folder."
	case "permission_denied":
		status, msg = http.StatusForbidden, "This computer denied access to that file."
	case "protected":
		status, msg = http.StatusForbidden, "Lumarack's own folder cannot be opened or changed here."
	case "exists":
		msg = "A file with that name exists."
	case "not_empty":
		msg = "The folder is not empty."
	case "limit":
		msg = "Too many folders are open. Close one."
	}
	writeJSON(w, status, map[string]string{"error": msg, "code": code})
}

func (h *localFileHandlers) folders(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"folders": h.f.Folders()})
}

// choose waits for the folder dialog. Cancelling answers 204.
func (h *localFileHandlers) choose(w http.ResponseWriter, r *http.Request) {
	folder, ok, err := h.f.Choose(r.Context(), actor(r))
	switch {
	case err != nil:
		h.fail(w, "opening a folder", err)
	case !ok || r.Context().Err() != nil:
		w.WriteHeader(http.StatusNoContent)
	default:
		writeJSON(w, http.StatusCreated, folder)
	}
}

func (h *localFileHandlers) remove(w http.ResponseWriter, r *http.Request) {
	h.f.Remove(r.PathValue("folder"))
	w.WriteHeader(http.StatusNoContent)
}

type localPath struct {
	Folder string `json:"folder"`
	Dir    string `json:"dir"`
	Name   string `json:"name"`
}

func (h *localFileHandlers) list(w http.ResponseWriter, r *http.Request) {
	var req localPath
	if !decodeJSONMax(w, r, &req, maxListBody) {
		return
	}
	entries, truncated, err := h.f.Entries(req.Folder, req.Dir)
	if err != nil {
		h.fail(w, "listing a folder", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries, "truncated": truncated})
}

func (h *localFileHandlers) done(w http.ResponseWriter, doing string, err error) {
	if err != nil {
		h.fail(w, doing, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *localFileHandlers) mkdir(w http.ResponseWriter, r *http.Request) {
	var req localPath
	if decodeJSONMax(w, r, &req, maxListBody) {
		h.done(w, "making a folder", h.f.Mkdir(r.Context(), req.Folder, req.Dir, req.Name))
	}
}

func (h *localFileHandlers) rename(w http.ResponseWriter, r *http.Request) {
	var req struct {
		localPath
		To string `json:"to"`
	}
	if decodeJSONMax(w, r, &req, maxListBody) {
		h.done(w, "renaming a file", h.f.Rename(req.Folder, req.Dir, req.Name, req.To))
	}
}

func (h *localFileHandlers) delete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		localPath
		Recursive bool `json:"recursive"`
	}
	if decodeJSONMax(w, r, &req, maxListBody) {
		h.done(w, "deleting a file", h.f.Delete(r.Context(), actor(r), req.Folder, req.Dir, req.Name, req.Recursive))
	}
}
