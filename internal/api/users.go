package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Users is what the HTTP layer needs for user management (T2.1c).
type Users interface {
	Users(ctx context.Context) ([]auth.User, error)
	AdminCreateUser(ctx context.Context, actorID, username string) (string, auth.User, error)
	AdminResetPassword(ctx context.Context, actorID, userID string) (string, auth.User, error)
	SetInstanceAdmin(ctx context.Context, actorID, userID string, admin bool) error
}

// Members is what the HTTP layer needs to manage workspace memberships.
type Members interface {
	Members(ctx context.Context, workspaceID string) ([]rbac.Membership, error)
	// SetMember sets the role and, when fleet is not nil, the run_fleet
	// grant (T9.3a).
	SetMember(ctx context.Context, actorID, workspaceID, username string, role rbac.Role, fleet *bool) error
	RemoveMember(ctx context.Context, actorID, workspaceID, username string) error
}

// userHandlers serves user management and workspace memberships.
type userHandlers struct {
	users   Users
	members Members
	logger  *slog.Logger
}

func newUserHandlers(u Users, m Members, logger *slog.Logger) *userHandlers {
	return &userHandlers{users: u, members: m, logger: logger}
}

func (h *userHandlers) register(rt *router) {
	users := instance(rbac.PermManageUsers)
	rt.handle("GET /api/admin/users", users, h.withUsers(h.list))
	rt.handle("POST /api/admin/users", users, h.withUsers(h.create))
	rt.handle("POST /api/admin/users/{id}/reset-password", users, h.withUsers(h.resetPassword))
	rt.handle("PUT /api/admin/users/{id}/instance-admin", users, h.withUsers(h.setInstanceAdmin))

	// Two route sets, one declaration each: workspace admins in their own
	// workspace, and instance admins in any, without a membership (T1.3).
	ws := workspace(rbac.PermManageWorkspace)
	rt.handle("GET /api/workspaces/{workspace}/members", ws, h.withMembers(h.listMembers(fromWorkspace)))
	rt.handle("PUT /api/workspaces/{workspace}/members/{user}", ws, h.withMembers(h.setMember(fromWorkspace)))
	rt.handle("DELETE /api/workspaces/{workspace}/members/{user}", ws, h.withMembers(h.removeMember(fromWorkspace)))
	inst := instance(rbac.PermManageWorkspaces)
	rt.handle("GET /api/admin/workspaces/{id}/members", inst, h.withMembers(h.listMembers(fromAdminPath)))
	rt.handle("PUT /api/admin/workspaces/{id}/members/{user}", inst, h.withMembers(h.setMember(fromAdminPath)))
	rt.handle("DELETE /api/admin/workspaces/{id}/members/{user}", inst, h.withMembers(h.removeMember(fromAdminPath)))
}

// withUsers and withMembers answer 500 when the server was built without
// the service (tests).
func (h *userHandlers) withUsers(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.users == nil {
			h.internalError(w, "serving users", errors.New("no user service configured"))
			return
		}
		fn(w, r)
	}
}

func (h *userHandlers) withMembers(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.members == nil {
			h.internalError(w, "serving members", errors.New("no membership service configured"))
			return
		}
		fn(w, r)
	}
}

type adminUserJSON struct {
	ID                     string `json:"id"`
	Username               string `json:"username"`
	InstanceAdmin          bool   `json:"instanceAdmin"`
	PasswordChangeRequired bool   `json:"passwordChangeRequired"`
}

func toAdminUserJSON(u auth.User) adminUserJSON {
	return adminUserJSON{ID: u.ID, Username: u.Username, InstanceAdmin: u.InstanceAdmin,
		PasswordChangeRequired: u.PasswordChangeRequired}
}

// oneTimeJSON carries a one-time password, shown once.
type oneTimeJSON struct {
	User     adminUserJSON `json:"user"`
	Password string        `json:"password"`
}

// writeOneTime answers with a one-time password that no cache may keep.
func writeOneTime(w http.ResponseWriter, status int, otp string, u auth.User) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, status, oneTimeJSON{User: toAdminUserJSON(u), Password: otp})
}

func (h *userHandlers) list(w http.ResponseWriter, r *http.Request) {
	list, err := h.users.Users(r.Context())
	if err != nil {
		h.internalError(w, "listing users", err)
		return
	}
	out := make([]adminUserJSON, 0, len(list))
	for _, u := range list {
		out = append(out, toAdminUserJSON(u))
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

func (h *userHandlers) create(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	otp, u, err := h.users.AdminCreateUser(r.Context(), actor(r), body.Username)
	if err != nil {
		h.userError(w, "creating user", err)
		return
	}
	writeOneTime(w, http.StatusCreated, otp, u)
}

func (h *userHandlers) resetPassword(w http.ResponseWriter, r *http.Request) {
	id, ok := userPathID(w, r, "id")
	if !ok {
		return
	}
	otp, u, err := h.users.AdminResetPassword(r.Context(), actor(r), id)
	if err != nil {
		h.userError(w, "resetting password", err)
		return
	}
	writeOneTime(w, http.StatusOK, otp, u)
}

func (h *userHandlers) setInstanceAdmin(w http.ResponseWriter, r *http.Request) {
	id, ok := userPathID(w, r, "id")
	if !ok {
		return
	}
	// Required, so that an empty body cannot demote anyone by accident.
	var body struct {
		InstanceAdmin *bool `json:"instanceAdmin"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.InstanceAdmin == nil {
		writeError(w, http.StatusBadRequest, "Give instanceAdmin: true or false.")
		return
	}
	if err := h.users.SetInstanceAdmin(r.Context(), actor(r), id, *body.InstanceAdmin); err != nil {
		h.userError(w, "setting instance admin", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// userPathID returns the path value name, or answers 404 if it is too long
// to be an ID or username.
func userPathID(w http.ResponseWriter, r *http.Request, name string) (string, bool) {
	v := r.PathValue(name)
	if v == "" || len(v) > maxPathID {
		writeError(w, http.StatusNotFound, "No such user.")
		return "", false
	}
	return v, true
}

func (h *userHandlers) userError(w http.ResponseWriter, doing string, err error) {
	if errors.Is(err, auth.ErrNotAudited) {
		h.logger.Error("writing audit event", "doing", doing, "err", err)
	}
	switch {
	case errors.Is(err, auth.ErrNotFound):
		writeError(w, http.StatusNotFound, "No such user.")
	case errors.Is(err, auth.ErrInvalidUsername):
		writeError(w, http.StatusBadRequest, "Usernames are 1 to 64 letters, digits, '.', '_' or '-'.")
	case errors.Is(err, auth.ErrUsernameTaken):
		writeError(w, http.StatusConflict, "That username is taken.")
	case errors.Is(err, auth.ErrSelf):
		writeError(w, http.StatusConflict, "Change your own password under your account instead.")
	case errors.Is(err, auth.ErrLastAdmin):
		writeError(w, http.StatusConflict, "The last instance admin cannot be demoted.")
	default:
		h.internalError(w, doing, err)
	}
}

// workspaceSource returns the workspace a membership route acts on, or
// answers 404.
type workspaceSource func(w http.ResponseWriter, r *http.Request) (string, bool)

// fromWorkspace: the workspace the router authorized (T12).
func fromWorkspace(_ http.ResponseWriter, r *http.Request) (string, bool) {
	return workspaceFrom(r.Context())
}

// fromAdminPath: any workspace, for instance admins; the service answers
// ErrNotFound for one that does not exist.
func fromAdminPath(w http.ResponseWriter, r *http.Request) (string, bool) {
	return pathID(w, r, "id")
}

type memberJSON struct {
	UserID   string `json:"userId"`
	Username string `json:"username"`
	Role     string `json:"role"`
	// Fleet is the run_fleet grant, set only on operators (T9.3a).
	Fleet bool `json:"fleet"`
}

func (h *userHandlers) listMembers(src workspaceSource) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ws, ok := src(w, r)
		if !ok {
			return
		}
		list, err := h.members.Members(r.Context(), ws)
		if err != nil {
			h.memberError(w, "listing members", err)
			return
		}
		out := make([]memberJSON, 0, len(list))
		for _, m := range list {
			out = append(out, memberJSON{UserID: m.UserID, Username: m.Username, Role: string(m.Role), Fleet: m.Fleet})
		}
		writeJSON(w, http.StatusOK, map[string]any{"members": out})
	}
}

// setMember adds or changes a member, named by exact username in the path
// so that workspace admins need no list of every user.
func (h *userHandlers) setMember(src workspaceSource) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ws, ok := src(w, r)
		if !ok {
			return
		}
		username, ok := userPathID(w, r, "user")
		if !ok {
			return
		}
		var body struct {
			Role string `json:"role"`
			// Fleet omitted leaves an operator's run_fleet grant as it
			// is; any role but operator clears it (T9.3a).
			Fleet *bool `json:"fleet"`
		}
		if !decodeJSON(w, r, &body) {
			return
		}
		if err := h.members.SetMember(r.Context(), actor(r), ws, username, rbac.Role(body.Role), body.Fleet); err != nil {
			h.memberError(w, "setting member", err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func (h *userHandlers) removeMember(src workspaceSource) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ws, ok := src(w, r)
		if !ok {
			return
		}
		username, ok := userPathID(w, r, "user")
		if !ok {
			return
		}
		if err := h.members.RemoveMember(r.Context(), actor(r), ws, username); err != nil {
			h.memberError(w, "removing member", err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func (h *userHandlers) memberError(w http.ResponseWriter, doing string, err error) {
	if errors.Is(err, rbac.ErrNotAudited) {
		h.logger.Error("writing audit event", "doing", doing, "err", err)
	}
	switch {
	case errors.Is(err, rbac.ErrNotFound):
		writeError(w, http.StatusNotFound, "No such workspace, user or membership.")
	case errors.Is(err, rbac.ErrInvalidRole):
		writeError(w, http.StatusBadRequest, "The role must be admin, operator or viewer.")
	case errors.Is(err, rbac.ErrFleetRole):
		writeError(w, http.StatusBadRequest, "Only operators can be granted running commands on many hosts; admins have it already.")
	default:
		h.internalError(w, doing, err)
	}
}

func (h *userHandlers) internalError(w http.ResponseWriter, doing string, err error) {
	h.logger.Error(doing, "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}
