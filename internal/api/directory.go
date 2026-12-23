package api

// Sign-in with an LDAP directory or Active Directory and the group mappings
// (R0.13, T163 to T172). internal/core/directory asks the directory; the
// limits per client and name are the ones of the password login, under keys
// of their own, so that wrong passwords there lock nobody out here.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/directory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Directory is what the HTTP layer needs from the directory service.
type Directory interface {
	Public(ctx context.Context) (name string, on bool, err error)
	SignIn(ctx context.Context, login string, password []byte, ip string) (auth.LoginResult, error)
	Config(ctx context.Context) (directory.View, error)
	Configure(ctx context.Context, actorID string, ch directory.Change) error
	Remove(ctx context.Context, actorID string) error
	Test(ctx context.Context, actorID string, ch directory.Change, login string, password []byte) (directory.TestResult, error)
	FindUser(ctx context.Context, login string) (*directory.Found, error)
	FindGroups(ctx context.Context, name string) ([]directory.Group, error)
	VerifyOwner(ctx context.Context, userID string, password []byte) error
	Link(ctx context.Context, userID, sessionRef, login string, password []byte) error
	Kick()
}

// GroupMappings keeps the rights that groups give.
type GroupMappings interface {
	Mappings(ctx context.Context) ([]rbac.Mapping, error)
	CreateMapping(ctx context.Context, actorID string, m rbac.Mapping) (rbac.Mapping, error)
	DeleteMapping(ctx context.Context, actorID, mappingID string) error
	GroupAdmins(ctx context.Context) (map[string][]string, error)
}

// Auth event actions of the directory.
const (
	ActionDirectoryLogin = "directory_login"
	ActionDirectoryLink  = "directory_link"
)

const (
	// maxDirectoryBody bounds a configuration: 64 KiB of certificates and
	// the names around them.
	maxDirectoryBody = 128 << 10

	directoryRefusedMsg = "The username or password is wrong, or sign-in is paused after several wrong tries."
	directoryDownMsg    = "The directory gave no usable answer. Try again, or sign in with a Lumarack password."
)

type directoryHandlers struct {
	d      Directory
	groups GroupMappings
	// sso lists the single sign-on providers; nil without any.
	sso    OIDC
	auth   *authHandlers
	totp   *totpHandlers
	logger *slog.Logger
}

func (h *directoryHandlers) register(rt *router) {
	rt.handle("GET /api/auth/directory", public(), h.ready(h.public))
	rt.handle("POST /api/login/directory", public(), h.ready(h.login))
	rt.handle("POST /api/auth/directory/link", authenticated(), h.ready(h.link))

	settings := instance(rbac.PermManageSettings)
	rt.handle("GET /api/admin/directory", settings, h.ready(h.config))
	rt.handle("PUT /api/admin/directory", settings, h.ready(h.configure))
	rt.handle("DELETE /api/admin/directory", settings, h.ready(h.remove))
	rt.handle("POST /api/admin/directory/test", settings, h.ready(h.test))
	users := instance(rbac.PermManageUsers)
	rt.handle("POST /api/admin/directory/find-user", users, h.ready(h.findUser))
	rt.handle("POST /api/admin/directory/find-groups", users, h.ready(h.findGroups))
	rt.handle("GET /api/admin/group-mappings", users, h.ready(h.mappings))
	rt.handle("POST /api/admin/group-mappings", users, h.ready(h.createMapping))
	rt.handle("DELETE /api/admin/group-mappings/{mapping}", users, h.ready(h.deleteMapping))
}

func (h *directoryHandlers) ready(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.d == nil || h.groups == nil {
			writeError(w, http.StatusServiceUnavailable, "Directory sign-in is not available.")
			return
		}
		next(w, r)
	}
}

// public tells the sign-in page whether to offer the directory, and its name.
func (h *directoryHandlers) public(w http.ResponseWriter, r *http.Request) {
	name, on, err := h.d.Public(r.Context())
	if err != nil {
		h.auth.internalError(w, "reading the directory configuration", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": on, "name": name})
}

// directoryKey is the limits' key of a name typed for the directory.
func (h *directoryHandlers) directoryKey(login string) string {
	return h.auth.users.hash("directory\x00" + strings.ToLower(login))
}

func (h *directoryHandlers) login(w http.ResponseWriter, r *http.Request) {
	var req loginBody
	if !decodeJSON(w, r, &req) {
		return
	}
	ah, ctx, ip := h.auth, r.Context(), clientIP(r)
	uh := h.directoryKey(req.Username)
	pair := ip + "\x00" + uh
	ev := AuthEvent{Action: ActionDirectoryLogin, IP: ip, UserHash: uh}
	pairTry, userTry, ok := ah.admit(ctx, w, ev, pair)
	if !ok {
		return
	}
	// A slow directory must not hold the places of the password login, the
	// way in when it is down. The service bounds its own.
	ah.leave()

	password := []byte(req.Password)
	defer clear(password)
	res, err := h.d.SignIn(ctx, req.Username, password, ip)
	var refusal *directory.Refusal
	switch {
	case err == nil && res.Challenge != nil:
		ah.byPair.reset(pair)
		ah.byUser.refund(userTry)
		ev.Result, ev.UserID = ResultSecondFactor, res.Challenge.UserID
		if err := ah.events.AuthEvent(ctx, ev); err != nil {
			ah.internalError(w, "logging in: audit event not written", err)
			return
		}
		ah.secondFactor(ctx, w, res.Challenge)
	case err == nil:
		ah.byIP.refund(ip)
		ah.byPair.reset(pair)
		ah.byUser.refund(userTry)
		ev.Result, ev.UserID = ResultSuccess, res.Session.User.ID
		if err := ah.events.AuthEvent(ctx, ev); err != nil {
			ah.revoke(ctx, w, res.Token, "logging in", err)
			return
		}
		ah.endHeldSession(r, res.Token)
		setSessionCookie(w, res.Token)
		writeJSON(w, http.StatusOK, ah.sessionBody(ctx, res.Session, csrfToken(res.Token)))
	case errors.As(err, &refusal):
		ev.Reason = refusal.Reason
		if refusal.Accepted {
			// Not a guess, but the client's attempt stays counted.
			ah.giveBack(pairTry, userTry)
			ah.reportFailure(ctx, ev)
			writeError(w, http.StatusForbidden, acceptedRefusal(refusal.Reason))
			return
		}
		ah.reportFailure(ctx, ev)
		if userTry.lockedNow || pairTry.lockedNow {
			ev.Result = ResultLockout
			ah.emit(ctx, ev)
		}
		writeError(w, http.StatusUnauthorized, directoryRefusedMsg)
	case errors.Is(err, directory.ErrBusy), errors.Is(err, auth.ErrTooManyPending):
		ah.giveBack(pairTry, userTry)
		ah.report(ctx, ev, ResultBusy)
		w.Header().Set("Retry-After", "10")
		writeError(w, http.StatusServiceUnavailable, "Too many sign-ins are running. Try again in a few seconds.")
	case errors.Is(err, directory.ErrOff):
		ah.giveBack(pairTry, userTry)
		writeError(w, http.StatusNotFound, "Directory sign-in is off.")
	default:
		ah.giveBack(pairTry, userTry)
		ev.Reason = problemCode(err)
		ah.report(ctx, ev, ResultError)
		var p *directory.Problem
		if errors.As(err, &p) {
			// What is wrong with the directory is for the admins: the audit
			// log and the administration page say it.
			h.logger.Warn("signing in with the directory", "problem", p.Code)
			writeError(w, http.StatusBadGateway, directoryDownMsg)
			return
		}
		h.fail(w, "signing in with the directory", err)
	}
}

// acceptedRefusal tells a user whose password the directory took why they
// are not let in.
func acceptedRefusal(reason string) string {
	switch reason {
	case directory.ReasonUsername:
		return "Your password is right, but a Lumarack account with your name exists already, or the name cannot be used here. Ask an admin to link the account."
	case directory.ReasonProvisionCap:
		return "Your password is right, but too many new accounts were made in the last hour. Try again later."
	case directory.ReasonDisabledHere:
		return "Your password is right, but your Lumarack account is disabled. Ask an admin."
	}
	return "Your password is right, but no Lumarack account is linked to you. Ask an admin to link one."
}

func problemCode(err error) string {
	var p *directory.Problem
	switch {
	case errors.As(err, &p):
		return p.Code
	case errors.Is(err, vault.ErrSealed):
		return "sealed"
	}
	return ""
}

// fail answers an error that is no refusal of a password.
func (h *directoryHandlers) fail(w http.ResponseWriter, doing string, err error) {
	var p *directory.Problem
	switch {
	case errors.As(err, &p):
		h.logger.Warn(doing, "problem", p.Code)
		writeErrorCode(w, http.StatusBadGateway, p.Code, directoryDownMsg)
	case errors.Is(err, directory.ErrInvalid):
		writeError(w, http.StatusBadRequest, "Check this: "+strings.TrimPrefix(err.Error(), directory.ErrInvalid.Error()+": ")+".")
	case errors.Is(err, directory.ErrOff):
		writeError(w, http.StatusConflict, "Directory sign-in is not set up, or it is turned off.")
	case errors.Is(err, directory.ErrNeedsAccount):
		writeError(w, http.StatusConflict, "This needs a service account in the directory's settings.")
	case errors.Is(err, directory.ErrBusy):
		w.Header().Set("Retry-After", "10")
		writeError(w, http.StatusServiceUnavailable, "Too many directory requests are running. Try again in a few seconds.")
	case errors.Is(err, vault.ErrSealed):
		writeErrorCode(w, http.StatusLocked, codeVaultSealed,
			"The vault is sealed, so the directory cannot be asked. An admin with a Lumarack password can unseal it.")
	case errors.Is(err, rbac.ErrInvalidMapping):
		writeError(w, http.StatusBadRequest, "Choose a group, a role and where it counts.")
	case errors.Is(err, rbac.ErrMappingExists):
		writeError(w, http.StatusConflict, "This group has a role there already. Remove that one first.")
	case errors.Is(err, rbac.ErrTooManyMappings):
		writeError(w, http.StatusConflict, "There are too many group roles.")
	case errors.Is(err, rbac.ErrFolderNotFound):
		writeError(w, http.StatusNotFound, "No such folder.")
	case errors.Is(err, rbac.ErrNotFound):
		writeError(w, http.StatusNotFound, "No such workspace or group role.")
	default:
		h.auth.internalError(w, doing, err)
	}
}

// directoryLinkBody is the POST /api/auth/directory/link request. It formats
// and logs redacted.
type directoryLinkBody struct {
	linkBody
	Username          string `json:"username"`
	DirectoryPassword string `json:"directoryPassword"`
}

func (b directoryLinkBody) String() string               { return "api.directoryLinkBody{" + redacted + "}" }
func (b directoryLinkBody) GoString() string             { return b.String() }
func (b directoryLinkBody) LogValue() slog.Value         { return slog.StringValue(b.String()) }
func (b directoryLinkBody) Format(f fmt.State, _ rune)   { _, _ = io.WriteString(f, b.String()) }
func (b directoryLinkBody) MarshalJSON() ([]byte, error) { return json.Marshal(b.String()) }

// link links the signed-in user to their own directory account: first their
// Lumarack password, and code if they have one, then the directory's
// password.
func (h *directoryHandlers) link(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r.Context())
	live, _ := liveFrom(r.Context())
	var req directoryLinkBody
	if !decodeJSON(w, r, &req) {
		return
	}
	ah, ctx, ip := h.auth, r.Context(), clientIP(r)
	uh := ah.users.hash(sess.User.Username)
	ev := AuthEvent{Action: ActionDirectoryLink, IP: ip, UserHash: uh, UserID: sess.User.ID}
	if !h.owner(w, r, ev, sess, req.linkBody) {
		return
	}

	// The directory's password counts under the directory's own key.
	dev := AuthEvent{Action: ActionDirectoryLink, IP: ip, UserHash: h.directoryKey(req.Username), UserID: sess.User.ID}
	pair := ip + "\x00" + dev.UserHash
	pairTry, userTry, ok := ah.admit(ctx, w, dev, pair)
	if !ok {
		return
	}
	ah.leave()
	password := []byte(req.DirectoryPassword)
	defer clear(password)
	err := h.d.Link(ctx, sess.User.ID, live.key, req.Username, password)
	var refusal *directory.Refusal
	if errors.As(err, &refusal) {
		dev.Reason = refusal.Reason
		ah.reportFailure(ctx, dev)
		if userTry.lockedNow || pairTry.lockedNow {
			dev.Result = ResultLockout
			ah.emit(ctx, dev)
		}
		writeError(w, http.StatusForbidden, "The directory refused that username or password, or sign-in is paused after several wrong tries.")
		return
	}
	ah.giveBack(pairTry, userTry)
	ah.byIP.refund(ip)
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, auth.ErrIdentityTaken):
		writeError(w, http.StatusConflict, "That directory account is linked to another user.")
	case errors.Is(err, auth.ErrAlreadyLinked):
		writeError(w, http.StatusConflict, "Your account is linked already. Ask an admin to change it.")
	case errors.Is(err, auth.ErrSessionInvalid):
		writeError(w, http.StatusUnauthorized, "Log in to continue.")
	case errors.Is(err, auth.ErrDisabled):
		writeError(w, http.StatusForbidden, "Your account is disabled.")
	default:
		h.fail(w, "linking a directory account", err)
	}
}

// owner checks the signed-in user's own password and second factor. On false
// it has answered.
func (h *directoryHandlers) owner(w http.ResponseWriter, r *http.Request, ev AuthEvent, sess auth.Session, req linkBody) bool {
	ah, ctx := h.auth, r.Context()
	pair := ev.IP + "\x00" + ev.UserHash
	pairTry, userTry, ok := ah.admit(ctx, w, ev, pair)
	if !ok {
		return false
	}
	defer h.totp.leaveFor(ctx, sess.User.ID)()
	if sess.User.TOTPEnabled {
		if !h.totp.verifyForLink(w, r, ev, pairTry, userTry, req) {
			return false
		}
	} else if err := h.d.VerifyOwner(ctx, sess.User.ID, []byte(req.Password)); errors.Is(err, auth.ErrInvalidCredentials) {
		ah.reportFailure(ctx, ev)
		if userTry.lockedNow || pairTry.lockedNow {
			ev.Result = ResultLockout
			ah.emit(ctx, ev)
		}
		writeErrorCode(w, http.StatusForbidden, codeWrongPassword, "Your Lumarack password is wrong.")
		return false
	} else if err != nil {
		ah.giveBack(pairTry, userTry)
		ah.internalError(w, "checking a password", err)
		return false
	}
	ah.byIP.refund(ev.IP)
	ah.byPair.reset(pair)
	ah.byUser.refund(userTry)
	return true
}

func (h *directoryHandlers) config(w http.ResponseWriter, r *http.Request) {
	v, err := h.d.Config(r.Context())
	if err != nil {
		h.fail(w, "reading the directory configuration", err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// directoryBody is a configuration to save or test. It formats and logs
// redacted.
type directoryBody struct {
	directory.Config
	// BindPassword is the service account's; empty keeps the stored one.
	BindPassword string `json:"bindPassword"`
	// TestUser and TestPassword are for a test only.
	TestUser     string `json:"testUser"`
	TestPassword string `json:"testPassword"`
}

func (b directoryBody) String() string               { return "api.directoryBody{" + redacted + "}" }
func (b directoryBody) GoString() string             { return b.String() }
func (b directoryBody) LogValue() slog.Value         { return slog.StringValue(b.String()) }
func (b directoryBody) Format(f fmt.State, _ rune)   { _, _ = io.WriteString(f, b.String()) }
func (b directoryBody) MarshalJSON() ([]byte, error) { return json.Marshal(b.String()) }

func (h *directoryHandlers) configure(w http.ResponseWriter, r *http.Request) {
	var body directoryBody
	if !decodeJSONMax(w, r, &body, maxDirectoryBody) {
		return
	}
	secret := []byte(body.BindPassword)
	defer clear(secret)
	if err := h.d.Configure(r.Context(), actor(r), directory.Change{Config: body.Config, Secret: secret}); err != nil {
		h.fail(w, "saving the directory configuration", err)
		return
	}
	h.config(w, r)
}

func (h *directoryHandlers) remove(w http.ResponseWriter, r *http.Request) {
	if err := h.d.Remove(r.Context(), actor(r)); err != nil {
		h.fail(w, "removing the directory configuration", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *directoryHandlers) test(w http.ResponseWriter, r *http.Request) {
	var body directoryBody
	if !decodeJSONMax(w, r, &body, maxDirectoryBody) {
		return
	}
	secret, password := []byte(body.BindPassword), []byte(body.TestPassword)
	defer clear(secret)
	defer clear(password)
	res, err := h.d.Test(r.Context(), actor(r), directory.Change{Config: body.Config, Secret: secret}, body.TestUser, password)
	if err != nil {
		h.fail(w, "testing the directory", err)
		return
	}
	// The groups with a role here are named; of the others only the number.
	known, err := h.groups.Mappings(r.Context())
	if err != nil {
		h.fail(w, "listing group mappings", err)
		return
	}
	sources, err := h.sources(r.Context())
	if err != nil {
		h.fail(w, "reading the directory configuration", err)
		return
	}
	in := map[string]bool{}
	for _, k := range res.Groups {
		in[k] = true
	}
	mapped := []mappingJSON{}
	for _, m := range known {
		if j := toMappingJSON(m, sources); m.Provider == rbac.ProviderDirectory && in[m.GroupKey] && !j.Inactive {
			mapped = append(mapped, j)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"steps": res.Steps, "user": res.User, "groupCount": len(res.Groups), "roles": mapped})
}

func (h *directoryHandlers) findUser(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	u, err := h.d.FindUser(r.Context(), body.Username)
	if err != nil {
		h.fail(w, "looking up a directory user", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (h *directoryHandlers) findGroups(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	list, err := h.d.FindGroups(r.Context(), body.Name)
	if err != nil {
		h.fail(w, "searching directory groups", err)
		return
	}
	if list == nil {
		list = []directory.Group{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": list})
}

type mappingJSON struct {
	ID string `json:"id"`
	// Inactive: made for an earlier issuer of the provider, so it gives
	// nothing.
	Inactive  bool   `json:"inactive,omitempty"`
	Provider  string `json:"provider"`
	GroupKey  string `json:"groupKey"`
	GroupName string `json:"groupName"`
	// WorkspaceID is empty for an instance admin, FolderID for the whole
	// workspace.
	WorkspaceID string    `json:"workspaceId"`
	Workspace   string    `json:"workspace"`
	FolderID    string    `json:"folderId"`
	Folder      string    `json:"folder"`
	Role        rbac.Role `json:"role"`
	Fleet       bool      `json:"fleet"`
	Holders     int       `json:"holders"`
}

// issuerOf returns the present issuer of a provider that sends groups, or "".
func issuerOf(sources []providerJSON, provider string) string {
	for _, s := range sources {
		if s.ID == provider {
			return s.issuer
		}
	}
	return ""
}

// toMappingJSON marks a mapping of an issuer the provider no longer has: it
// gives nothing (T171).
func toMappingJSON(m rbac.Mapping, sources []providerJSON) mappingJSON {
	return mappingJSON{ID: m.ID, Inactive: issuerOf(sources, m.Provider) != m.Issuer, Provider: m.Provider,
		GroupKey: m.GroupKey, GroupName: m.GroupName, WorkspaceID: m.WorkspaceID,
		Workspace: m.Workspace, FolderID: m.FolderID, Folder: m.Folder, Role: m.Role, Fleet: m.Fleet, Holders: m.Holders}
}

// sources are the providers whose groups can get roles.
func (h *directoryHandlers) sources(ctx context.Context) ([]providerJSON, error) {
	v, err := h.d.Config(ctx)
	if err != nil {
		return nil, err
	}
	out := []providerJSON{}
	if v.Configured {
		out = append(out, providerJSON{ID: rbac.ProviderDirectory, Name: v.Name, issuer: v.Issuer})
	}
	if h.sso != nil {
		for _, p := range h.sso.Providers() {
			if p.Groups {
				out = append(out, providerJSON{ID: p.ID, Name: p.Name, issuer: p.Issuer})
			}
		}
	}
	return out, nil
}

func (h *directoryHandlers) mappings(w http.ResponseWriter, r *http.Request) {
	sources, err := h.sources(r.Context())
	if err != nil {
		h.fail(w, "reading the directory configuration", err)
		return
	}
	list, err := h.groups.Mappings(r.Context())
	if err != nil {
		h.fail(w, "listing group mappings", err)
		return
	}
	out := make([]mappingJSON, 0, len(list))
	for _, m := range list {
		out = append(out, toMappingJSON(m, sources))
	}
	writeJSON(w, http.StatusOK, map[string]any{"mappings": out, "providers": sources})
}

func (h *directoryHandlers) createMapping(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Provider    string `json:"provider"`
		GroupKey    string `json:"groupKey"`
		GroupName   string `json:"groupName"`
		WorkspaceID string `json:"workspaceId"`
		FolderID    string `json:"folderId"`
		Role        string `json:"role"`
		Fleet       bool   `json:"fleet"`
		// ConfirmInstanceAdmin must accompany that role: it is never given by
		// a default or by leaving a field out (T171).
		ConfirmInstanceAdmin bool `json:"confirmInstanceAdmin"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	role := rbac.Role(body.Role)
	if (role == rbac.RoleInstanceAdmin) != body.ConfirmInstanceAdmin {
		writeError(w, http.StatusBadRequest, "Confirm that every member of the group becomes an instance admin.")
		return
	}
	sources, err := h.sources(r.Context())
	if err != nil {
		h.fail(w, "reading the directory configuration", err)
		return
	}
	issuer := issuerOf(sources, body.Provider)
	if issuer == "" {
		writeError(w, http.StatusBadRequest, "Choose the directory or a sign-in provider that sends groups.")
		return
	}
	m, err := h.groups.CreateMapping(r.Context(), actor(r), rbac.Mapping{Provider: body.Provider, Issuer: issuer, GroupKey: body.GroupKey,
		GroupName: body.GroupName, WorkspaceID: body.WorkspaceID, FolderID: body.FolderID, Role: role, Fleet: body.Fleet})
	if err != nil {
		h.fail(w, "storing a group mapping", err)
		return
	}
	h.d.Kick() // users signed in through the directory get it now
	writeJSON(w, http.StatusCreated, toMappingJSON(m, sources))
}

func (h *directoryHandlers) deleteMapping(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "mapping")
	if !ok {
		return
	}
	if err := h.groups.DeleteMapping(r.Context(), actor(r), id); err != nil {
		h.fail(w, "deleting a group mapping", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
