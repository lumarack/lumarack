package api

import (
	"errors"
	"net/http"

	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// maxBulkBody bounds a bulk edit: MaxBulkHosts IDs and a few tags.
const maxBulkBody = 64 << 10

type bulkBody struct {
	Hosts    []string `json:"hosts"`
	Action   string   `json:"action"`
	FolderID *string  `json:"folderId"`
	Add      []string `json:"addTags"`
	Remove   []string `json:"removeTags"`
	Value    string   `json:"value"`
	Confirm  string   `json:"confirm"`
	Prod     []string `json:"prod"`
}

type bulkHostJSON struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Environment string `json:"environment,omitempty"`
	Error       string `json:"error,omitempty"`
}

// bulk previews or applies an edit of several hosts.
func (h *inventoryHandlers) bulk(apply bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ws, _ := workspaceFrom(r.Context())
		var body bulkBody
		if !decodeJSONMax(w, r, &body, maxBulkBody) {
			return
		}
		e := inventory.BulkEdit{Action: body.Action, Add: body.Add, Remove: body.Remove, Value: body.Value, Confirm: body.Confirm, Prod: body.Prod}
		if body.Action == inventory.BulkMove {
			folder, ok := folderRef(w, body.FolderID)
			if !ok {
				return
			}
			e.Folder = folder
		}
		do := h.inv.BulkPreview
		if apply {
			do = h.inv.BulkApply
		}
		hosts, err := do(r.Context(), actor(r), ws, body.Hosts, e)
		switch {
		case errors.Is(err, inventory.ErrInvalidBulk):
			writeError(w, http.StatusBadRequest, "Choose one change and 1 to 500 hosts.")
			return
		case errors.Is(err, inventory.ErrBulkConfirm):
			writeError(w, http.StatusConflict, "Prod hosts are among them that were not confirmed. Look at the list again and type prod.")
			return
		case err != nil:
			h.inventoryError(w, "editing hosts", err)
			return
		}
		out := make([]bulkHostJSON, len(hosts))
		for i, b := range hosts {
			out[i] = bulkHostJSON{ID: b.ID, Name: b.Name, Environment: b.Environment}
			if b.Error != nil {
				out[i].Error = h.bulkRefusal(b.Error)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"hosts": out})
	}
}

// bulkRefusal is the constant message for why one host was left as it is.
func (h *inventoryHandlers) bulkRefusal(err error) string {
	if errors.Is(err, inventory.ErrNotAudited) {
		h.logger.Error("writing audit event", "doing", "editing hosts", "err", err)
	}
	switch {
	case errors.Is(err, inventory.ErrNotFound):
		return "No such host or folder."
	case errors.Is(err, org.ErrProfileAssignment):
		return "Only admins may change which credential profile a host uses."
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember),
		errors.Is(err, org.ErrFolderPermission), errors.Is(err, org.ErrJumpHostPermission):
		return "Your role does not allow this change."
	case errors.Is(err, inventory.ErrInUse):
		return "It is the jump host of other hosts or folders."
	case errors.Is(err, org.ErrUnknownRef):
		return "That credential profile does not exist or is of the wrong kind."
	case errors.Is(err, inventory.ErrTooManyTags), errors.Is(err, inventory.ErrInvalidTags):
		return "The tags are not valid, or there are too many."
	}
	h.logger.Error("editing hosts", "err", err)
	return "Something went wrong on the server. Check the server log."
}
