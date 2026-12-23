package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Users is what the HTTP layer needs for user management (T2.1c).
type Users interface {
	Users(ctx context.Context) ([]auth.User, error)
	AdminCreateUser(ctx context.Context, actorID, username string) (string, auth.User, error)
	AdminResetPassword(ctx context.Context, actorID, userID string) (string, auth.User, error)
	SetInstanceAdmin(ctx context.Context, actorID, userID string, admin bool) error
	// SetDisabled, LinkIdentity and UnlinkIdentity are the user lifecycle
	// (T10.3a).
	SetDisabled(ctx context.Context, actorID, userID string, disabled bool) error
	LinkIdentity(ctx context.Context, actorID, userID string, identity auth.Identity, ssoOnly bool) error
	UnlinkIdentity(ctx context.Context, actorID, userID string) error
	// AdminResetTOTP removes a user's second factor and ends their
	// sessions (T1.8).
	AdminResetTOTP(ctx context.Context, actorID, userID string) error
	PasswordLogin(ctx context.Context) (auth.PasswordLoginPolicy, error)
	SetPasswordLogin(ctx context.Context, actorID string, p auth.PasswordLoginPolicy) error
}

// SSOProviders resolves a configured single sign-on provider ID to its
// issuer, from operator config only (T10.3 decision 2).
type SSOProviders interface {
	Issuer(provider string) (string, bool)
}

// Members is what the HTTP layer needs to manage workspace memberships.
type Members interface {
	Members(ctx context.Context, workspaceID string) ([]rbac.Membership, error)
	// SetMember sets the role and, when fleet is not nil, the run_fleet
	// grant (T9.3a).
	SetMember(ctx context.Context, actorID, workspaceID, username string, role rbac.Role, fleet *bool) error
	RemoveMember(ctx context.Context, actorID, workspaceID, username string) error
	// SetScopedMember makes the member folder-scoped with base role none
	// or viewer (T10.1).
	SetScopedMember(ctx context.Context, actorID, workspaceID, username string, base rbac.Role) error
	// WorkspaceGrants returns the folder grants of the workspace's scoped
	// members by user ID.
	WorkspaceGrants(ctx context.Context, workspaceID string) (map[string][]rbac.Grant, error)
	SetMemberGrant(ctx context.Context, actorID, workspaceID, username, folderID string, role rbac.Role, fleet bool) error
	RemoveMemberGrant(ctx context.Context, actorID, workspaceID, username, folderID string) error
}

// userHandlers serves user management and workspace memberships.
type userHandlers struct {
	users     Users
	members   Members
	providers SSOProviders
	// groups names the groups that make users instance admins; nil: none.
	groups GroupMappings
	logger *slog.Logger
}

func newUserHandlers(u Users, m Members, p SSOProviders, logger *slog.Logger) *userHandlers {
	return &userHandlers{users: u, members: m, providers: p, logger: logger}
}

func (h *userHandlers) register(rt *router) {
	users := instance(rbac.PermManageUsers)
	rt.handle("GET /api/admin/users", users, h.withUsers(h.list))
	rt.handle("POST /api/admin/users", users, h.withUsers(h.create))
	rt.handle("POST /api/admin/users/{id}/reset-password", users, h.withUsers(h.resetPassword))
	rt.handle("PUT /api/admin/users/{id}/instance-admin", users, h.withUsers(h.setInstanceAdmin))
	rt.handle("PUT /api/admin/users/{id}/disabled", users, h.withUsers(h.setDisabled))
	rt.handle("PUT /api/admin/users/{id}/identity", users, h.withUsers(h.linkIdentity))
	rt.handle("DELETE /api/admin/users/{id}/identity", users, h.withUsers(h.unlinkIdentity))
	rt.handle("DELETE /api/admin/users/{id}/totp", users, h.withUsers(h.resetTOTP))
	settings := instance(rbac.PermManageSettings)
	rt.handle("GET /api/admin/password-login", settings, h.withUsers(h.getPasswordLogin))
	rt.handle("PUT /api/admin/password-login", settings, h.withUsers(h.putPasswordLogin))

	// Two route sets, one declaration each: workspace admins in their own
	// workspace, and instance admins in any, without a membership (T1.3).
	ws := workspace(rbac.PermManageWorkspace)
	rt.handle("GET /api/workspaces/{workspace}/members", ws, h.withMembers(h.listMembers(fromWorkspace)))
	rt.handle("PUT /api/workspaces/{workspace}/members/{user}", ws, h.withMembers(h.setMember(fromWorkspace)))
	rt.handle("DELETE /api/workspaces/{workspace}/members/{user}", ws, h.withMembers(h.removeMember(fromWorkspace)))
	// Folder grants of scoped members (T10.1): workspace admins only; the
	// {folder} is the grant's target, checked by rbac against the
	// workspace, not an object the caller acts on.
	rt.handle("PUT /api/workspaces/{workspace}/members/{user}/grants/{folder}", ws, h.withMembers(h.setGrant(fromWorkspace)))
	rt.handle("DELETE /api/workspaces/{workspace}/members/{user}/grants/{folder}", ws, h.withMembers(h.removeGrant(fromWorkspace)))
	inst := instance(rbac.PermManageWorkspaces)
	rt.handle("GET /api/admin/workspaces/{id}/members", inst, h.withMembers(h.listMembers(fromAdminPath)))
	rt.handle("PUT /api/admin/workspaces/{id}/members/{user}", inst, h.withMembers(h.setMember(fromAdminPath)))
	rt.handle("DELETE /api/admin/workspaces/{id}/members/{user}", inst, h.withMembers(h.removeMember(fromAdminPath)))
	rt.handle("PUT /api/admin/workspaces/{id}/members/{user}/grants/{folder}", inst, h.withMembers(h.setGrant(fromAdminPath)))
	rt.handle("DELETE /api/admin/workspaces/{id}/members/{user}/grants/{folder}", inst, h.withMembers(h.removeGrant(fromAdminPath)))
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
	ID            string `json:"id"`
	Username      string `json:"username"`
	InstanceAdmin bool   `json:"instanceAdmin"`
	// AdminGroups are the groups that make the user an instance admin, apart
	// from InstanceAdmin, which was given by hand.
	AdminGroups            []string      `json:"adminGroups,omitempty"`
	PasswordChangeRequired bool          `json:"passwordChangeRequired"`
	Disabled               bool          `json:"disabled"`
	HasPassword            bool          `json:"hasPassword"`
	Identity               *identityJSON `json:"identity"`
	TOTPEnabled            bool          `json:"totpEnabled"`
}

// identityJSON shows a linked or provisioned account's provider and
// subject, so that an IdP account is visibly one (T10.3 review L3).
type identityJSON struct {
	Provider string `json:"provider"`
	Issuer   string `json:"issuer"`
	Subject  string `json:"subject"`
}

func toAdminUserJSON(u auth.User) adminUserJSON {
	out := adminUserJSON{ID: u.ID, Username: u.Username, InstanceAdmin: u.InstanceAdmin,
		PasswordChangeRequired: u.PasswordChangeRequired, Disabled: u.Disabled, HasPassword: u.HasPassword,
		TOTPEnabled: u.TOTPEnabled}
	if u.External != nil {
		out.Identity = &identityJSON{Provider: u.External.Provider, Issuer: u.External.Issuer, Subject: u.External.Subject}
	}
	return out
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
	admins := map[string][]string{}
	if h.groups != nil {
		if admins, err = h.groups.GroupAdmins(r.Context()); err != nil {
			h.internalError(w, "listing group admins", err)
			return
		}
	}
	for _, u := range list {
		j := toAdminUserJSON(u)
		j.AdminGroups = admins[u.ID]
		out = append(out, j)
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

func (h *userHandlers) setDisabled(w http.ResponseWriter, r *http.Request) {
	id, ok := userPathID(w, r, "id")
	if !ok {
		return
	}
	// Required, as for instance-admin: an empty body changes nothing.
	var body struct {
		Disabled *bool `json:"disabled"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.Disabled == nil {
		writeError(w, http.StatusBadRequest, "Give disabled: true or false.")
		return
	}
	if err := h.users.SetDisabled(r.Context(), actor(r), id, *body.Disabled); err != nil {
		h.userError(w, "disabling user", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// linkIdentity links a user to an account at a configured provider. The
// issuer comes from the provider's configuration, never from the request.
func (h *userHandlers) linkIdentity(w http.ResponseWriter, r *http.Request) {
	id, ok := userPathID(w, r, "id")
	if !ok {
		return
	}
	var body struct {
		Provider string `json:"provider"`
		Subject  string `json:"subject"`
		SSOOnly  bool   `json:"ssoOnly"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	// An unknown provider gets no issuer, which the service refuses and
	// audits as an invalid identity (T10.3a review L2).
	var issuer string
	if h.providers != nil {
		issuer, _ = h.providers.Issuer(body.Provider)
	}
	if body.Provider == auth.ProviderDirectory {
		body.Subject = strings.ToLower(strings.TrimSpace(body.Subject)) // a UUID, as the directory service writes it
	}
	identity := auth.Identity{Provider: body.Provider, Issuer: issuer, Subject: body.Subject}
	if err := h.users.LinkIdentity(r.Context(), actor(r), id, identity, body.SSOOnly); err != nil {
		h.userError(w, "linking identity", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *userHandlers) unlinkIdentity(w http.ResponseWriter, r *http.Request) {
	id, ok := userPathID(w, r, "id")
	if !ok {
		return
	}
	if err := h.users.UnlinkIdentity(r.Context(), actor(r), id); err != nil {
		h.userError(w, "unlinking identity", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *userHandlers) resetTOTP(w http.ResponseWriter, r *http.Request) {
	id, ok := userPathID(w, r, "id")
	if !ok {
		return
	}
	if err := h.users.AdminResetTOTP(r.Context(), actor(r), id); err != nil {
		h.userError(w, "resetting two-factor login", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type passwordLoginJSON struct {
	Mode auth.PasswordLoginPolicy `json:"mode"`
}

func (h *userHandlers) getPasswordLogin(w http.ResponseWriter, r *http.Request) {
	mode, err := h.users.PasswordLogin(r.Context())
	if err != nil {
		h.internalError(w, "reading password login policy", err)
		return
	}
	writeJSON(w, http.StatusOK, passwordLoginJSON{Mode: mode})
}

func (h *userHandlers) putPasswordLogin(w http.ResponseWriter, r *http.Request) {
	var body passwordLoginJSON
	if !decodeJSON(w, r, &body) {
		return
	}
	if err := h.users.SetPasswordLogin(r.Context(), actor(r), body.Mode); err != nil {
		h.userError(w, "storing password login policy", err)
		return
	}
	writeJSON(w, http.StatusOK, body)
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
	case errors.Is(err, auth.ErrSelf) && doing == "disabling user":
		writeError(w, http.StatusConflict, "You cannot disable your own account.")
	case errors.Is(err, auth.ErrSelf) && doing == "linking identity":
		writeError(w, http.StatusConflict, "You cannot remove your own password.")
	case errors.Is(err, auth.ErrSelf) && doing == "resetting two-factor login":
		writeError(w, http.StatusConflict, "Turn off your own two-factor login under your account instead.")
	case errors.Is(err, auth.ErrSelf):
		writeError(w, http.StatusConflict, "Change your own password under your account instead.")
	case errors.Is(err, auth.ErrTOTPNotEnabled):
		writeErrorCode(w, http.StatusConflict, codeNotEnabled, "The user has no two-factor login.")
	case errors.Is(err, auth.ErrLastAdmin):
		writeError(w, http.StatusConflict, "The last enabled instance admin cannot be demoted or disabled.")
	case errors.Is(err, auth.ErrLastPasswordAdmin):
		writeError(w, http.StatusConflict, "At least one enabled instance admin must keep a Lumarack password, "+
			"to get in when single sign-on or the directory is down. Give another admin a password first.")
	case errors.Is(err, auth.ErrIdentityTaken):
		writeError(w, http.StatusConflict, "That identity is linked to another user.")
	case errors.Is(err, auth.ErrInvalidIdentity):
		writeError(w, http.StatusBadRequest, "Choose a configured sign-in provider and a subject of 1 to 255 bytes of printable text.")
	case errors.Is(err, auth.ErrSelfLinkSecondFactor):
		writeError(w, http.StatusConflict, "Link your own account under your account settings, which asks for your code.")
	case errors.Is(err, auth.ErrNotLinked):
		writeError(w, http.StatusConflict, "The user has no linked identity.")
	case errors.Is(err, auth.ErrSSOOnly):
		writeError(w, http.StatusConflict, "The user signs in only through single sign-on. Remove the link first.")
	case errors.Is(err, auth.ErrInvalidPasswordLogin):
		writeError(w, http.StatusBadRequest, "Give mode: all or admins_only.")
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
	// Scope is "folders" for a folder-scoped member, whose Role is the
	// base role (none or viewer) and whose grants are in the listing's
	// "grants" by user ID; omitted for a workspace-wide member (T10.1).
	Scope string `json:"scope,omitempty"`
	// Provider is the single sign-on provider the user is linked to or was
	// provisioned from; omitted for a local account. A provisioned username
	// may have been chosen by the user at the provider, so the member list
	// marks these accounts (T10.3 review M3).
	Provider string `json:"provider,omitempty"`
	// Groups are the rights the member has through groups, in addition to
	// Role and the grants, which were given by hand. Role is empty for a
	// member only through groups.
	Groups []groupRightJSON `json:"groups,omitempty"`
}

type groupRightJSON struct {
	Group    string `json:"group"`
	FolderID string `json:"folderId,omitempty"`
	Role     string `json:"role"`
	Fleet    bool   `json:"fleet"`
}

type grantJSON struct {
	FolderID string `json:"folderId"`
	Role     string `json:"role"`
	Fleet    bool   `json:"fleet"`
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
		grants, err := h.members.WorkspaceGrants(r.Context(), ws)
		if err != nil {
			h.memberError(w, "listing folder grants", err)
			return
		}
		out := make([]memberJSON, 0, len(list))
		byUser := map[string][]grantJSON{}
		for _, m := range list {
			j := memberJSON{UserID: m.UserID, Username: m.Username, Role: string(m.Role), Fleet: m.Fleet, Provider: m.ExternalProvider}
			for _, g := range m.Groups {
				j.Groups = append(j.Groups, groupRightJSON{Group: g.GroupName, FolderID: g.FolderID, Role: string(g.Role), Fleet: g.Fleet})
			}
			if m.Scoped {
				j.Scope = string(rbac.ScopeFolders)
				gs := []grantJSON{}
				for _, g := range grants[m.UserID] {
					gs = append(gs, grantJSON{FolderID: g.FolderID, Role: string(g.Role), Fleet: g.Fleet})
				}
				byUser[m.UserID] = gs
			}
			out = append(out, j)
		}
		writeJSON(w, http.StatusOK, map[string]any{"members": out, "grants": byUser})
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
			// Scope omitted or "workspace" makes a workspace-wide
			// member (and deletes folder grants); "folders" a scoped
			// one with base Role none or viewer (T10.1).
			Scope string `json:"scope"`
		}
		if !decodeJSON(w, r, &body) {
			return
		}
		var err error
		switch rbac.Scope(body.Scope) {
		case "", rbac.ScopeWorkspace:
			err = h.members.SetMember(r.Context(), actor(r), ws, username, rbac.Role(body.Role), body.Fleet)
		case rbac.ScopeFolders:
			if body.Fleet != nil && *body.Fleet {
				// The base role is never operator; grants carry run_fleet.
				writeError(w, http.StatusBadRequest, "A folder-scoped member gets running commands on many hosts only through an operator folder grant.")
				return
			}
			err = h.members.SetScopedMember(r.Context(), actor(r), ws, username, rbac.Role(body.Role))
		default:
			writeError(w, http.StatusBadRequest, "The scope must be workspace or folders.")
			return
		}
		if err != nil {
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

// setGrant gives a folder-scoped member a viewer or operator grant on the
// folder in the path (T10.1).
func (h *userHandlers) setGrant(src workspaceSource) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ws, ok := src(w, r)
		if !ok {
			return
		}
		username, ok := userPathID(w, r, "user")
		if !ok {
			return
		}
		folder, ok := pathID(w, r, "folder")
		if !ok {
			return
		}
		var body struct {
			Role  string `json:"role"`
			Fleet bool   `json:"fleet"`
		}
		if !decodeJSON(w, r, &body) {
			return
		}
		if err := h.members.SetMemberGrant(r.Context(), actor(r), ws, username, folder, rbac.Role(body.Role), body.Fleet); err != nil {
			h.memberError(w, "setting folder grant", err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func (h *userHandlers) removeGrant(src workspaceSource) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ws, ok := src(w, r)
		if !ok {
			return
		}
		username, ok := userPathID(w, r, "user")
		if !ok {
			return
		}
		folder, ok := pathID(w, r, "folder")
		if !ok {
			return
		}
		if err := h.members.RemoveMemberGrant(r.Context(), actor(r), ws, username, folder); err != nil {
			h.memberError(w, "removing folder grant", err)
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
	case errors.Is(err, rbac.ErrFolderNotFound):
		writeError(w, http.StatusNotFound, "No such folder.")
	case errors.Is(err, rbac.ErrGrantNotFound):
		writeError(w, http.StatusNotFound, "The member has no grant on this folder.")
	case errors.Is(err, rbac.ErrBaseRole):
		writeError(w, http.StatusBadRequest, "A folder-scoped member's workspace-wide role must be none or viewer.")
	case errors.Is(err, rbac.ErrGrantRole):
		writeError(w, http.StatusBadRequest, "A folder grant's role must be viewer or operator.")
	case errors.Is(err, rbac.ErrNotScoped):
		writeError(w, http.StatusConflict, "Folder grants are for folder-scoped members; change the member's scope first.")
	case errors.Is(err, rbac.ErrTooManyGrants):
		writeError(w, http.StatusConflict, "The member already has the most folder grants allowed.")
	default:
		h.internalError(w, doing, err)
	}
}

func (h *userHandlers) internalError(w http.ResponseWriter, doing string, err error) {
	h.logger.Error(doing, "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}
