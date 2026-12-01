package api

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/lumarack/lumarack/internal/core/org"
)

// resolvedJSON is one resolved setting with its source. FolderID and Path
// are set for source "folder"; Path is the list of folder names from the
// top level down, never a joined string.
type resolvedJSON struct {
	Value    any      `json:"value"`
	Source   string   `json:"source"`
	FolderID string   `json:"folderId,omitempty"`
	Path     []string `json:"path,omitempty"`
}

func toResolvedJSON[T any](r org.Resolved[T]) resolvedJSON {
	out := resolvedJSON{Source: string(r.Source.Kind), FolderID: r.Source.FolderID, Path: r.Source.Path}
	if r.Value != nil {
		out.Value = *r.Value
	}
	return out
}

func resolvedSettingsJSON(r org.ResolvedSettings) map[string]resolvedJSON {
	return map[string]resolvedJSON{
		"environment":            toResolvedJSON(r.Environment),
		"ssh_credential_profile": toResolvedJSON(r.SSHCredentialProfile),
		"bmc_credential_profile": toResolvedJSON(r.BMCCredentialProfile),
		"jump_host":              toResolvedJSON(r.JumpHost),
		"ssh_user":               toResolvedJSON(r.SSHUser),
		"ssh_port":               toResolvedJSON(r.SSHPort),
		"default_tags":           toResolvedJSON(r.DefaultTags),
	}
}

// folderSettings answers the folder's own settings and the resolved
// settings with their sources.
func (h *orgHandlers) folderSettings(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	id, ok := pathID(w, r, "folder")
	if !ok {
		return
	}
	own, resolved, err := h.org.FolderSettings(r.Context(), ws, id)
	if err != nil {
		h.orgError(w, "reading folder settings", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": own, "resolved": resolvedSettingsJSON(resolved)})
}

// setFolderSettings replaces the folder's own settings with the body, a
// settings object; an absent key inherits.
func (h *orgHandlers) setFolderSettings(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	id, ok := pathID(w, r, "folder")
	if !ok {
		return
	}
	var raw json.RawMessage
	if !decodeJSON(w, r, &raw) {
		return
	}
	st, err := org.DecodeSettings(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Send a settings object with known keys only.")
		return
	}
	if err := h.org.SetFolderSettings(r.Context(), actor(r), ws, id, st); err != nil {
		h.orgError(w, "setting folder settings", err)
		return
	}
	own, resolved, err := h.org.FolderSettings(r.Context(), ws, id)
	if err != nil {
		h.orgError(w, "reading folder settings", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": own, "resolved": resolvedSettingsJSON(resolved)})
}

// settingKey returns the key of a refused setting, a fixed name.
func settingKey(err error) string {
	if se, ok := errors.AsType[*org.SettingError](err); ok {
		return se.Key
	}
	return "settings"
}
