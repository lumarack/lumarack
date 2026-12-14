package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/lumarack/lumarack/internal/core/inventory"
)

const msgNoSmartFolder = "No such smart folder."

// smartFolderJSON is a saved filter. Filter is null and corrupt true when
// the stored filter no longer parses; it can then be replaced or deleted.
// Filter is null and filterHidden true for a folder-scoped member, who
// sees the names and each one's hosts but never a definition (T10.1).
type smartFolderJSON struct {
	ID           string           `json:"id"`
	Name         string           `json:"name"`
	Filter       inventory.Filter `json:"filter"`
	Corrupt      bool             `json:"corrupt,omitempty"`
	FilterHidden bool             `json:"filterHidden,omitempty"`
}

func toSmartFolderJSON(sf inventory.SmartFolder) smartFolderJSON {
	return smartFolderJSON{ID: sf.ID, Name: sf.Name, Filter: sf.Filter, Corrupt: sf.Corrupt, FilterHidden: sf.FilterHidden}
}

// parseFilter parses a filter from a request body, or answers 400 with a
// constant reason that never quotes the filter.
func parseFilter(w http.ResponseWriter, raw json.RawMessage) (inventory.Filter, bool) {
	f, err := inventory.ParseFilter(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, "The "+err.Error()+".")
		return inventory.Filter{}, false
	}
	return f, true
}

// smartPath returns the workspace and smart folder IDs of the request, or
// answers 404 for an ID too long to exist.
func smartPath(w http.ResponseWriter, r *http.Request) (ws, smartID string, ok bool) {
	ws, _ = workspaceFrom(r.Context())
	smartID = r.PathValue("smart")
	if smartID == "" || len(smartID) > maxPathID {
		writeError(w, http.StatusNotFound, msgNoSmartFolder)
		return "", "", false
	}
	return ws, smartID, true
}

func (h *inventoryHandlers) smartFolders(w http.ResponseWriter, r *http.Request) {
	list, err := h.inv.SmartFolders(r.Context(), visibleFrom(r.Context()))
	if err != nil {
		h.internalError(w, "listing smart folders", err)
		return
	}
	out := make([]smartFolderJSON, 0, len(list))
	for _, sf := range list {
		out = append(out, toSmartFolderJSON(sf))
	}
	writeJSON(w, http.StatusOK, map[string]any{"smartFolders": out})
}

func (h *inventoryHandlers) createSmartFolder(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	var body struct {
		Name   string          `json:"name"`
		Filter json.RawMessage `json:"filter"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if len(body.Filter) == 0 {
		writeError(w, http.StatusBadRequest, "Give name and filter: a filter object.")
		return
	}
	f, ok := parseFilter(w, body.Filter)
	if !ok {
		return
	}
	sf, err := h.inv.CreateSmartFolder(r.Context(), actor(r), ws, body.Name, f)
	if err != nil {
		h.inventoryError(w, "creating smart folder", err)
		return
	}
	writeJSON(w, http.StatusCreated, toSmartFolderJSON(sf))
}

func (h *inventoryHandlers) updateSmartFolder(w http.ResponseWriter, r *http.Request) {
	ws, id, ok := smartPath(w, r)
	if !ok {
		return
	}
	var body struct {
		Name   *string         `json:"name"`
		Filter json.RawMessage `json:"filter"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.Name == nil && len(body.Filter) == 0 {
		writeError(w, http.StatusBadRequest, "Give name or filter.")
		return
	}
	u := inventory.SmartFolderUpdate{Name: body.Name}
	if len(body.Filter) > 0 {
		f, ok := parseFilter(w, body.Filter)
		if !ok {
			return
		}
		u.Filter = &f
	}
	sf, err := h.inv.UpdateSmartFolder(r.Context(), actor(r), ws, id, u)
	if err != nil {
		h.inventoryError(w, "updating smart folder", err)
		return
	}
	writeJSON(w, http.StatusOK, toSmartFolderJSON(sf))
}

func (h *inventoryHandlers) deleteSmartFolder(w http.ResponseWriter, r *http.Request) {
	ws, id, ok := smartPath(w, r)
	if !ok {
		return
	}
	if err := h.inv.DeleteSmartFolder(r.Context(), actor(r), ws, id); err != nil {
		h.inventoryError(w, "deleting smart folder", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// smartFolderHosts answers a page of the hosts the caller may list that
// match a smart folder, with the folder, cursor and limit parameters of GET
// /hosts.
func (h *inventoryHandlers) smartFolderHosts(w http.ResponseWriter, r *http.Request) {
	_, id, ok := smartPath(w, r)
	if !ok {
		return
	}
	q, ok := hostQuery(w, r)
	if !ok {
		return
	}
	page, err := h.inv.SmartFolderHosts(r.Context(), visibleFrom(r.Context()), id, q)
	if errors.Is(err, inventory.ErrSmartFolderNotFound) {
		writeError(w, http.StatusNotFound, msgNoSmartFolder)
		return
	}
	h.writeHostPage(w, r, page, err)
}
