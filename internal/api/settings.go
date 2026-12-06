package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// resolvedProfileJSON is a resolved profile setting with the profile's
// name, null when unset or when no such profile is in the workspace.
type resolvedProfileJSON struct {
	resolvedJSON
	Name *string `json:"name"`
}

func resolvedSettingsJSON(r org.ResolvedSettings, names map[string]string) map[string]any {
	return map[string]any{
		"environment":            toResolvedJSON(r.Environment),
		"ssh_credential_profile": resolvedProfile(r.SSHCredentialProfile, names),
		"bmc_credential_profile": resolvedProfile(r.BMCCredentialProfile, names),
		"jump_host":              toResolvedJSON(r.JumpHost),
		"ssh_user":               toResolvedJSON(r.SSHUser),
		"ssh_port":               toResolvedJSON(r.SSHPort),
		"default_tags":           toResolvedJSON(r.DefaultTags),
		"terminal_font_size":     toResolvedJSON(r.TerminalFontSize),
		"host_stats":             toResolvedJSON(r.HostStats),
	}
}

func resolvedProfile(r org.Resolved[string], names map[string]string) resolvedProfileJSON {
	out := resolvedProfileJSON{resolvedJSON: toResolvedJSON(r)}
	if r.Value != nil {
		if name, ok := names[*r.Value]; ok {
			out.Name = &name
		}
	}
	return out
}

// ProfileNamer names credential profiles for settings responses.
type ProfileNamer interface {
	ProfileNames(ctx context.Context, workspaceID string, ids ...string) (map[string]string, error)
}

// settingsBody is a folder's or host's own settings and its resolved
// settings, with the names of the resolved profiles read in the workspace
// (T12). Own settings name the same profiles as the resolved ones.
func settingsBody(ctx context.Context, names ProfileNamer, ws string, own org.Settings,
	resolved org.ResolvedSettings) (map[string]any, error) {
	var ids []string
	for _, v := range []*string{resolved.SSHCredentialProfile.Value, resolved.BMCCredentialProfile.Value} {
		if v != nil {
			ids = append(ids, *v)
		}
	}
	found := map[string]string{}
	if names != nil && len(ids) > 0 {
		var err error
		if found, err = names.ProfileNames(ctx, ws, ids...); err != nil {
			return nil, fmt.Errorf("naming profiles: %w", err)
		}
	}
	return map[string]any{"settings": own, "resolved": resolvedSettingsJSON(resolved, found)}, nil
}

// folderSettings answers the folder's own settings and the resolved
// settings with their sources, and the names of the referenced profiles.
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
	out, err := settingsBody(r.Context(), h.names, ws, own, resolved)
	if err != nil {
		h.orgError(w, "reading folder settings", err)
		return
	}
	writeJSON(w, http.StatusOK, out)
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
	out, err := settingsBody(r.Context(), h.names, ws, own, resolved)
	if err != nil {
		h.orgError(w, "reading folder settings", err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// settingKey returns the key of a refused setting, a fixed name.
func settingKey(err error) string {
	if se, ok := errors.AsType[*org.SettingError](err); ok {
		return se.Key
	}
	return "settings"
}
