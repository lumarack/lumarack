package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Credentials is what the HTTP layer needs from the credential service. No
// method returns a secret.
type Credentials interface {
	CreateProfile(ctx context.Context, actorID, workspaceID string, in credential.NewProfile) (credential.Profile, error)
	UpdateProfile(ctx context.Context, actorID, workspaceID, profileID string, u credential.ProfileUpdate) (credential.Profile, error)
	DeleteProfile(ctx context.Context, actorID, workspaceID, profileID string) error
	Profiles(ctx context.Context, workspaceID string) ([]credential.Profile, error)
}

// maxCredentialBody bounds a profile request: a private key of at most
// credential.MaxPrivateKeyBytes, JSON-escaped, and the other fields.
const maxCredentialBody = 32 << 10

const msgNoProfile = "No such credential profile."

// credentialHandlers serves credential profiles.
type credentialHandlers struct {
	creds  Credentials
	logger *slog.Logger
}

func newCredentialHandlers(c Credentials, logger *slog.Logger) *credentialHandlers {
	return &credentialHandlers{creds: c, logger: logger}
}

func (h *credentialHandlers) register(rt *router) {
	const base = "/api/workspaces/{workspace}/credential-profiles"
	// Every member sees names and usernames so that settings can name a
	// profile; only admins create, change or delete one.
	view, manage := workspace(rbac.PermView), workspace(rbac.PermManageCredentials)
	rt.handle("GET "+base, view, h.with(h.profiles))
	rt.handle("POST "+base, manage, h.with(h.createProfile))
	rt.handle("PATCH "+base+"/{profile}", manage, h.with(h.updateProfile))
	rt.handle("DELETE "+base+"/{profile}", manage, h.with(h.deleteProfile))
}

// with answers 500 when the server was built without a credential service
// (tests).
func (h *credentialHandlers) with(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.creds == nil {
			h.internalError(w, "serving credential profiles", errors.New("no credential service configured"))
			return
		}
		fn(w, r)
	}
}

// profileJSON is a profile as the API shows it: never a secret or a
// reference to one.
type profileJSON struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Kind       string     `json:"kind"`
	SecretType string     `json:"secretType"`
	Username   string     `json:"username"`
	CreatedAt  *time.Time `json:"createdAt"`
	RotatedAt  *time.Time `json:"rotatedAt"`
}

func toProfileJSON(p credential.Profile) profileJSON {
	out := profileJSON{ID: p.ID, Name: p.Name, Kind: string(p.Kind), SecretType: string(p.SecretType),
		Username: p.Username, RotatedAt: p.RotatedAt}
	if !p.CreatedAt.IsZero() {
		out.CreatedAt = &p.CreatedAt
	}
	return out
}

// profilePath returns the workspace and profile IDs of the request, or
// answers 404 for an ID too long to exist.
func profilePath(w http.ResponseWriter, r *http.Request) (ws, profileID string, ok bool) {
	ws, _ = workspaceFrom(r.Context())
	profileID = r.PathValue("profile")
	if profileID == "" || len(profileID) > maxPathID {
		writeError(w, http.StatusNotFound, msgNoProfile)
		return "", "", false
	}
	return ws, profileID, true
}

func (h *credentialHandlers) profiles(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	list, err := h.creds.Profiles(r.Context(), ws)
	if err != nil {
		h.internalError(w, "listing credential profiles", err)
		return
	}
	out := make([]profileJSON, 0, len(list))
	for _, p := range list {
		out = append(out, toProfileJSON(p))
	}
	writeJSON(w, http.StatusOK, map[string]any{"profiles": out})
}

// secretBytes copies a decoded secret into a slice the handler clears after
// the call. The decoded string itself cannot be cleared.
func secretBytes(s *string) []byte {
	if s == nil {
		return nil
	}
	return []byte(*s)
}

func (h *credentialHandlers) createProfile(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	var body struct {
		Name       string  `json:"name"`
		Kind       string  `json:"kind"`
		SecretType string  `json:"secretType"`
		Username   string  `json:"username"`
		Secret     *string `json:"secret"`
	}
	if !decodeJSONMax(w, r, &body, maxCredentialBody) {
		return
	}
	if body.SecretType == "" {
		body.SecretType = string(credential.SecretPassword)
	}
	in := credential.NewProfile{Name: body.Name, Kind: credential.Kind(body.Kind),
		SecretType: credential.SecretType(body.SecretType), Username: body.Username, Secret: secretBytes(body.Secret)}
	defer clear(in.Secret)
	p, err := h.creds.CreateProfile(r.Context(), actor(r), ws, in)
	if err != nil {
		h.credentialError(w, "creating credential profile", err)
		return
	}
	writeJSON(w, http.StatusCreated, toProfileJSON(p))
}

func (h *credentialHandlers) updateProfile(w http.ResponseWriter, r *http.Request) {
	ws, id, ok := profilePath(w, r)
	if !ok {
		return
	}
	var body struct {
		Name     *string `json:"name"`
		Username *string `json:"username"`
		Secret   *string `json:"secret"`
	}
	if !decodeJSONMax(w, r, &body, maxCredentialBody) {
		return
	}
	if body.Name == nil && body.Username == nil && body.Secret == nil {
		writeError(w, http.StatusBadRequest, "Give name, username or secret.")
		return
	}
	u := credential.ProfileUpdate{Name: body.Name, Username: body.Username, Secret: secretBytes(body.Secret)}
	defer clear(u.Secret)
	p, err := h.creds.UpdateProfile(r.Context(), actor(r), ws, id, u)
	if err != nil {
		h.credentialError(w, "updating credential profile", err)
		return
	}
	writeJSON(w, http.StatusOK, toProfileJSON(p))
}

func (h *credentialHandlers) deleteProfile(w http.ResponseWriter, r *http.Request) {
	ws, id, ok := profilePath(w, r)
	if !ok {
		return
	}
	if err := h.creds.DeleteProfile(r.Context(), actor(r), ws, id); err != nil {
		h.credentialError(w, "deleting credential profile", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// credentialError answers a refused change with its status and a constant
// message, and anything else with 500. No message quotes submitted values.
func (h *credentialHandlers) credentialError(w http.ResponseWriter, doing string, err error) {
	if errors.Is(err, credential.ErrNotAudited) {
		h.logger.Error("writing audit event", "doing", doing, "err", err)
	}
	switch {
	case errors.Is(err, credential.ErrNotFound):
		writeError(w, http.StatusNotFound, msgNoProfile)
	case errors.Is(err, credential.ErrInvalidName):
		writeError(w, http.StatusBadRequest, "Names are 1 to 128 characters, without control characters.")
	case errors.Is(err, credential.ErrNameTaken):
		writeError(w, http.StatusConflict, "A credential profile with that name already exists in this workspace.")
	case errors.Is(err, credential.ErrInvalidKind):
		writeError(w, http.StatusBadRequest, "The kind must be ssh or bmc, the secret type password or private_key; BMC profiles hold a password.")
	case errors.Is(err, credential.ErrInvalidUsername):
		writeError(w, http.StatusBadRequest, "The username is not valid for this kind of profile.")
	case errors.Is(err, credential.ErrInvalidPassword):
		writeError(w, http.StatusBadRequest, "The password must be 1 to 1024 bytes of text without control characters.")
	case errors.Is(err, credential.ErrInvalidPrivateKey):
		writeError(w, http.StatusBadRequest, "The private key must be an unencrypted Ed25519 key, or an RSA key of 2048 to 8192 bits, in PEM form.")
	case errors.Is(err, credential.ErrTooMany):
		writeError(w, http.StatusConflict, "This workspace already holds the maximum number of credential profiles.")
	case errors.Is(err, credential.ErrInUse):
		writeError(w, http.StatusConflict, "This credential profile is used by folders or hosts. Change those settings first.")
	case errors.Is(err, vault.ErrSealed):
		writeError(w, http.StatusServiceUnavailable, "The vault is sealed.")
	default:
		h.internalError(w, doing, err)
	}
}

func (h *credentialHandlers) internalError(w http.ResponseWriter, doing string, err error) {
	h.logger.Error(doing, "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}
