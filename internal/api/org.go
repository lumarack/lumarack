package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Org is what the HTTP layer needs from the org service.
type Org interface {
	CreateWorkspace(ctx context.Context, actorID, name, color string) (org.Workspace, error)
	UpdateWorkspace(ctx context.Context, actorID, workspaceID string, u org.WorkspaceUpdate) (org.Workspace, error)
	DeleteWorkspace(ctx context.Context, actorID, workspaceID string, seen *org.SeenWorkspace) error
	AllWorkspaces(ctx context.Context) ([]org.Workspace, error)
	WorkspaceContents(ctx context.Context, workspaceID string) (org.WorkspaceContents, error)
	WorkspacesOf(ctx context.Context, userID string) ([]org.MemberWorkspace, error)
	CreateFolder(ctx context.Context, actorID, workspaceID string, in org.NewFolder) (org.Folder, error)
	UpdateFolder(ctx context.Context, actorID, workspaceID, folderID string, u org.FolderUpdate) (org.Folder, error)
	MoveFolder(ctx context.Context, actorID, workspaceID, folderID, parentID string, sortOrder *int) (org.Folder, error)
	DeleteFolder(ctx context.Context, actorID, workspaceID, folderID string) error
	Folders(ctx context.Context, vis rbac.VisibleSet) ([]org.Folder, error)
	BMCActions(ctx context.Context, workspaceID string) (bool, error)
	SetBMCActions(ctx context.Context, actorID, workspaceID string, on bool) error
	SetFolderSettings(ctx context.Context, actorID, workspaceID, folderID string, st org.Settings) error
	FolderSettings(ctx context.Context, workspaceID, folderID string) (org.Settings, org.ResolvedSettings, error)
}

// orgHandlers serves workspaces and the folder tree.
type orgHandlers struct {
	org   Org
	names ProfileNamer // nil: settings show no profile names
	// authz answers whether the caller may run commands on many hosts in
	// each of their workspaces (T9.3c); nil lists no grant.
	authz Authorizer
	// objects checks single hosts for a folder-scoped member (T10.1); nil
	// hides every jump host from them.
	objects objectAuthorizer
	// join makes the desktop's user a member of a workspace they created; nil
	// on a server, where the page asks for it.
	join   func(ctx context.Context) error
	logger *slog.Logger
}

func newOrgHandlers(o Org, logger *slog.Logger) *orgHandlers {
	return &orgHandlers{org: o, logger: logger}
}

func (h *orgHandlers) register(rt *router) {
	// The caller's own memberships only.
	rt.handle("GET /api/workspaces", authenticated(), h.with(h.myWorkspaces))

	manage := instance(rbac.PermManageWorkspaces)
	rt.handle("GET /api/admin/workspaces", manage, h.with(h.allWorkspaces))
	rt.handle("POST /api/admin/workspaces", manage, h.with(h.createWorkspace))
	rt.handle("PATCH /api/admin/workspaces/{id}", manage, h.with(h.updateWorkspace))
	rt.handle("DELETE /api/admin/workspaces/{id}", manage, h.with(h.deleteWorkspace))
	rt.handle("GET /api/admin/workspaces/{id}/contents", manage, h.with(h.workspaceContents))

	rt.handle("GET /api/workspaces/{workspace}/folders", workspace(rbac.PermView).scopedList(), h.with(h.folders))
	rt.handle("GET /api/workspaces/{workspace}/bmc-actions", workspace(rbac.PermView), h.with(h.bmcActions))
	rt.handle("PUT /api/workspaces/{workspace}/bmc-actions", workspace(rbac.PermManageWorkspace), h.with(h.setBMCActions))
	edit := workspace(rbac.PermEdit)
	editFolder := edit.scopedFolder("folder")
	rt.handle("POST /api/workspaces/{workspace}/folders", edit.scopedCreate(), h.with(h.createFolder))
	rt.handle("PATCH /api/workspaces/{workspace}/folders/{folder}", editFolder, h.with(h.updateFolder))
	rt.handle("DELETE /api/workspaces/{workspace}/folders/{folder}", editFolder, h.with(h.deleteFolder))
	rt.handle("POST /api/workspaces/{workspace}/folders/{folder}/move", editFolder, h.with(h.moveFolder))
	rt.handle("GET /api/workspaces/{workspace}/folders/{folder}/settings", workspace(rbac.PermView).scopedFolder("folder"),
		h.with(h.folderSettings))
	rt.handle("PUT /api/workspaces/{workspace}/folders/{folder}/settings", editFolder, h.with(h.setFolderSettings))
}

// with answers 500 when the server was built without an org service
// (tests).
func (h *orgHandlers) with(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.org == nil {
			h.internalError(w, "serving organization", errors.New("no org service configured"))
			return
		}
		fn(w, r)
	}
}

// bmcActionsJSON says whether BMC power actions and virtual media are on for
// the workspace (T219).
type bmcActionsJSON struct {
	On bool `json:"on"`
}

func (h *orgHandlers) bmcActions(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	on, err := h.org.BMCActions(r.Context(), ws)
	if err != nil {
		h.orgError(w, "reading BMC actions", err)
		return
	}
	writeJSON(w, http.StatusOK, bmcActionsJSON{On: on})
}

func (h *orgHandlers) setBMCActions(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	var in struct {
		On *bool `json:"on"`
	}
	if !decodeJSONMax(w, r, &in, 1<<10) {
		return
	}
	if in.On == nil {
		writeError(w, http.StatusBadRequest, "Say whether they are on.")
		return
	}
	if err := h.org.SetBMCActions(r.Context(), actor(r), ws, *in.On); err != nil {
		h.orgError(w, "setting BMC actions", err)
		return
	}
	writeJSON(w, http.StatusOK, bmcActionsJSON{On: *in.On})
}

type workspaceJSON struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Color string `json:"color"`
	Role  string `json:"role,omitempty"`
	// Scope is "folders" for a folder-scoped member (their Role is the base
	// role, and the UI shows "Limited access"); omitted for a workspace-wide
	// member, as in the members listing (T10.1c).
	Scope string `json:"scope,omitempty"`
	// RunFleet tells the caller whether rbac grants them run_fleet in the
	// workspace, so the UI offers Run Command; the server decides each run.
	RunFleet bool `json:"runFleet,omitempty"`
}

// folderJSON is a folder of the tree. AncestorOnly marks, for a
// folder-scoped member, a folder above their grants that they cannot open:
// it gives the tree its shape (T10.1).
type folderJSON struct {
	ID           string  `json:"id"`
	ParentID     *string `json:"parentId"`
	Name         string  `json:"name"`
	SortOrder    int     `json:"sortOrder"`
	AncestorOnly bool    `json:"ancestorOnly,omitempty"`
}

func toWorkspaceJSON(w org.Workspace) workspaceJSON {
	return workspaceJSON{ID: w.ID, Name: w.Name, Color: w.Color}
}

func toFolderJSON(f org.Folder) folderJSON {
	out := folderJSON{ID: f.ID, Name: f.Name, SortOrder: f.SortOrder, AncestorOnly: f.AncestorOnly}
	if f.ParentID != "" {
		p := f.ParentID
		out.ParentID = &p
	}
	return out
}

// actor returns the ID of the user the router authenticated.
func actor(r *http.Request) string {
	sess, _ := sessionFrom(r.Context())
	return sess.User.ID
}

// maxPathID bounds IDs taken from the path; longer ones cannot exist.
const maxPathID = 64

// pathID returns the path value name, or answers 404 if it is too long to
// be an ID.
func pathID(w http.ResponseWriter, r *http.Request, name string) (string, bool) {
	v := r.PathValue(name)
	if v == "" || len(v) > maxPathID {
		writeError(w, http.StatusNotFound, "No such workspace or folder.")
		return "", false
	}
	return v, true
}

func (h *orgHandlers) myWorkspaces(w http.ResponseWriter, r *http.Request) {
	list, err := h.org.WorkspacesOf(r.Context(), actor(r))
	if err != nil {
		h.internalError(w, "listing workspaces", err)
		return
	}
	out := make([]workspaceJSON, 0, len(list))
	for _, m := range list {
		j := toWorkspaceJSON(m.Workspace)
		j.Role = m.Role
		if m.Scope == string(rbac.ScopeFolders) {
			j.Scope = m.Scope
		}
		if h.authz != nil {
			err := h.authz.Authorize(r.Context(), actor(r), rbac.PermRunFleet, m.ID)
			if err != nil && !errors.Is(err, rbac.ErrForbidden) && !errors.Is(err, rbac.ErrNotMember) {
				h.internalError(w, "listing workspaces", err)
				return
			}
			j.RunFleet = err == nil
		}
		out = append(out, j)
	}
	writeJSON(w, http.StatusOK, map[string]any{"workspaces": out})
}

func (h *orgHandlers) allWorkspaces(w http.ResponseWriter, r *http.Request) {
	list, err := h.org.AllWorkspaces(r.Context())
	if err != nil {
		h.internalError(w, "listing workspaces", err)
		return
	}
	out := make([]workspaceJSON, 0, len(list))
	for _, ws := range list {
		out = append(out, toWorkspaceJSON(ws))
	}
	writeJSON(w, http.StatusOK, map[string]any{"workspaces": out})
}

func (h *orgHandlers) createWorkspace(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name  string `json:"name"`
		Color string `json:"color"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	ws, err := h.org.CreateWorkspace(r.Context(), actor(r), body.Name, body.Color)
	if err != nil {
		h.orgError(w, "creating workspace", err)
		return
	}
	if h.join != nil {
		if err := h.join(r.Context()); err != nil {
			h.logger.Error("joining a new workspace", "err", err)
			writeError(w, http.StatusInternalServerError,
				"The workspace was created, but it cannot be opened yet. Start Lumarack again.")
			return
		}
	}
	writeJSON(w, http.StatusCreated, toWorkspaceJSON(ws))
}

func (h *orgHandlers) updateWorkspace(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	var body struct {
		Name  *string `json:"name"`
		Color *string `json:"color"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	ws, err := h.org.UpdateWorkspace(r.Context(), actor(r), id, org.WorkspaceUpdate{Name: body.Name, Color: body.Color})
	if err != nil {
		h.orgError(w, "updating workspace", err)
		return
	}
	writeJSON(w, http.StatusOK, toWorkspaceJSON(ws))
}

func (h *orgHandlers) deleteWorkspace(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	// What the admin confirmed: the name they typed and the list they saw.
	var body struct {
		Name string              `json:"name"`
		Lost []workspaceItemJSON `json:"lost"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	seen := org.SeenWorkspace{Name: body.Name}
	for _, i := range body.Lost {
		seen.Lost = append(seen.Lost, org.WorkspaceItem(i))
	}
	if err := h.org.DeleteWorkspace(r.Context(), actor(r), id, &seen); err != nil {
		h.orgError(w, "deleting workspace", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type workspaceItemJSON struct {
	Kind  string `json:"kind"`
	Count int    `json:"count"`
}

// workspaceContents answers what stands in the way of deleting a workspace
// and what would go with it (R0.14, T182): kinds and counts, no names.
func (h *orgHandlers) workspaceContents(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "id")
	if !ok {
		return
	}
	c, err := h.org.WorkspaceContents(r.Context(), id)
	if err != nil {
		h.orgError(w, "counting a workspace's contents", err)
		return
	}
	items := func(in []org.WorkspaceItem) []workspaceItemJSON {
		out := make([]workspaceItemJSON, 0, len(in))
		for _, i := range in {
			out = append(out, workspaceItemJSON(i))
		}
		return out
	}
	writeJSON(w, http.StatusOK, map[string]any{"blocking": items(c.Blocking), "lost": items(c.Lost)})
}

func (h *orgHandlers) folders(w http.ResponseWriter, r *http.Request) {
	list, err := h.org.Folders(r.Context(), visibleFrom(r.Context()))
	if err != nil {
		h.internalError(w, "listing folders", err)
		return
	}
	out := make([]folderJSON, 0, len(list))
	for _, f := range list {
		out = append(out, toFolderJSON(f))
	}
	writeJSON(w, http.StatusOK, map[string]any{"folders": out})
}

func (h *orgHandlers) createFolder(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	var body struct {
		ParentID  *string `json:"parentId"`
		Name      string  `json:"name"`
		SortOrder int     `json:"sortOrder"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	in := org.NewFolder{Name: body.Name, SortOrder: body.SortOrder}
	if body.ParentID != nil {
		if *body.ParentID == "" || len(*body.ParentID) > maxPathID {
			writeError(w, http.StatusNotFound, "No such workspace or folder.")
			return
		}
		in.ParentID = *body.ParentID
	}
	f, err := h.org.CreateFolder(r.Context(), actor(r), ws, in)
	if err != nil {
		h.orgError(w, "creating folder", err)
		return
	}
	writeJSON(w, http.StatusCreated, toFolderJSON(f))
}

func (h *orgHandlers) updateFolder(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	id, ok := pathID(w, r, "folder")
	if !ok {
		return
	}
	var body struct {
		Name      *string `json:"name"`
		SortOrder *int    `json:"sortOrder"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	f, err := h.org.UpdateFolder(r.Context(), actor(r), ws, id, org.FolderUpdate{Name: body.Name, SortOrder: body.SortOrder})
	if err != nil {
		h.orgError(w, "updating folder", err)
		return
	}
	writeJSON(w, http.StatusOK, toFolderJSON(f))
}

func (h *orgHandlers) moveFolder(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	id, ok := pathID(w, r, "folder")
	if !ok {
		return
	}
	// parentId is required, null for the top level, so that a body
	// without it cannot move a folder to the top level by accident.
	var body struct {
		ParentID  json.RawMessage `json:"parentId"`
		SortOrder *int            `json:"sortOrder"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	var parent *string
	if len(body.ParentID) == 0 || json.Unmarshal(body.ParentID, &parent) != nil {
		writeError(w, http.StatusBadRequest, "Give parentId: a folder ID, or null for the top level.")
		return
	}
	parentID := ""
	if parent != nil {
		if *parent == "" || len(*parent) > maxPathID {
			writeError(w, http.StatusNotFound, "No such workspace or folder.")
			return
		}
		parentID = *parent
	}
	f, err := h.org.MoveFolder(r.Context(), actor(r), ws, id, parentID, body.SortOrder)
	if err != nil {
		h.orgError(w, "moving folder", err)
		return
	}
	writeJSON(w, http.StatusOK, toFolderJSON(f))
}

func (h *orgHandlers) deleteFolder(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	id, ok := pathID(w, r, "folder")
	if !ok {
		return
	}
	if err := h.org.DeleteFolder(r.Context(), actor(r), ws, id); err != nil {
		h.orgError(w, "deleting folder", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// msgProfileAssignment answers a refused profile assignment (T45).
const msgProfileAssignment = "Only workspace admins can change which credential profile a host uses, or whether its BMC may be switched."

// Refusals of folder-scoped writes (T10.1).
const (
	msgFolderPermission   = "You need the edit permission on every folder this change touches."
	msgJumpHostPermission = "You need the connect permission on a host to choose it as jump host."
)

// orgError answers a refused change with its status and message, and
// anything else with 500.
func (h *orgHandlers) orgError(w http.ResponseWriter, doing string, err error) {
	if errors.Is(err, org.ErrNotAudited) {
		h.logger.Error("writing audit event", "doing", doing, "err", err)
	}
	switch {
	case errors.Is(err, org.ErrNotFound):
		writeError(w, http.StatusNotFound, "No such workspace or folder.")
	case errors.Is(err, org.ErrInvalidName):
		writeError(w, http.StatusBadRequest, "Names are 1 to 128 characters, without control characters.")
	case errors.Is(err, org.ErrInvalidColor):
		writeError(w, http.StatusBadRequest, "Pick one of the workspace colors.")
	case errors.Is(err, org.ErrInvalidSortOrder):
		writeError(w, http.StatusBadRequest, "The sort order must be between 0 and 1000000.")
	case errors.Is(err, org.ErrNameTaken):
		writeError(w, http.StatusConflict, "That name is already in use here.")
	case errors.Is(err, org.ErrCycle):
		writeError(w, http.StatusConflict, "A folder cannot move into itself or one of its subfolders.")
	case errors.Is(err, org.ErrTooDeep):
		writeError(w, http.StatusConflict, "Folders nest at most 32 levels deep.")
	case errors.Is(err, org.ErrTooMany):
		writeError(w, http.StatusConflict, "This workspace already holds the maximum number of folders.")
	case errors.Is(err, org.ErrNotEmpty):
		writeError(w, http.StatusConflict, "Only empty folders and workspaces can be deleted.")
	case errors.Is(err, org.ErrWorkspaceChanged):
		writeError(w, http.StatusConflict, "The workspace changed since you opened this. Look at the list again.")
	case errors.Is(err, org.ErrInvalidSettings):
		writeError(w, http.StatusBadRequest, "A setting is not valid: "+settingKey(err)+".")
	case errors.Is(err, org.ErrUnknownRef):
		writeError(w, http.StatusBadRequest, "No such credential profile or jump host of the right kind in this workspace: "+settingKey(err)+".")
	case errors.Is(err, org.ErrProfileAssignment):
		writeError(w, http.StatusForbidden, msgProfileAssignment)
	case errors.Is(err, org.ErrFolderPermission):
		writeError(w, http.StatusForbidden, msgFolderPermission)
	case errors.Is(err, org.ErrJumpHostPermission):
		writeError(w, http.StatusForbidden, msgJumpHostPermission)
	default:
		h.internalError(w, doing, err)
	}
}

func (h *orgHandlers) internalError(w http.ResponseWriter, doing string, err error) {
	h.logger.Error(doing, "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}
