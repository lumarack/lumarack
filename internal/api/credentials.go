package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Credentials is what the HTTP layer needs from the credential service.
// Only Reveal returns a secret; Use is for core callers and never here.
type Credentials interface {
	CreateProfile(ctx context.Context, actorID, workspaceID string, in credential.NewProfile) (credential.Profile, error)
	UpdateProfile(ctx context.Context, actorID, workspaceID, profileID string, u credential.ProfileUpdate) (credential.Profile, error)
	DeleteProfile(ctx context.Context, actorID, workspaceID, profileID string) error
	Profiles(ctx context.Context, workspaceID string) ([]credential.Profile, error)
	ProfileNames(ctx context.Context, workspaceID string, ids ...string) (map[string]string, error)
	Usage(ctx context.Context, workspaceID, profileID string) (credential.Usage, error)
	// Reveal is the one method that returns a secret: to an admin, checked
	// and audited by the service.
	// ErrUnconfirmed asks for a fresh confirmation first.
	Reveal(ctx context.Context, actorID, workspaceID, profileID string, confirmedBy credential.Confirmation) ([]byte, error)
	// PublicKey returns a key profile's public half, never the private one.
	PublicKey(ctx context.Context, actorID, workspaceID, profileID string) (string, error)
	// RestorePrevious puts back the login before the last change.
	RestorePrevious(ctx context.Context, actorID, workspaceID, profileID string, revision int) (credential.Profile, error)
	// EndKeySession drops the locked keys that a session opened (T221).
	EndKeySession(sessionID string)
	// ForgetPrevious deletes that login at once.
	ForgetPrevious(ctx context.Context, actorID, workspaceID, profileID string, revision int) error
}

// loginUsers lists the hosts that log in with a profile, inherited or not.
type loginUsers interface {
	LoginHosts(ctx context.Context, workspaceID, profileID string) ([]inventory.LoginHost, int, error)
}

// maxCredentialBody bounds a profile request: a private key of at most
// credential.MaxPrivateKeyBytes, JSON-escaped, and the other fields.
const maxCredentialBody = 32 << 10

const msgNoProfile = "No such credential profile."

// credentialHandlers serves credential profiles.
type credentialHandlers struct {
	creds Credentials
	users loginUsers // nil: usage lists no inheriting hosts
	// confirm asks the user to prove again who they are before a reveal.
	confirm *confirmer
	logger  *slog.Logger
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
	rt.handle("GET "+base+"/{profile}/usage", view, h.with(h.usage))
	// A POST, so that it carries the CSRF check and is never prefetched or
	// cached. The router admits members only; the service checks
	// view_credentials itself, so that every refused attempt is audited as
	// credential.reveal naming the profile, never collapsed with others.
	rt.handle("POST "+base+"/{profile}/reveal", view, h.with(h.reveal))
	rt.handle("POST "+base+"/{profile}/public-key", manage, h.with(h.publicKey))
	rt.handle("POST "+base+"/{profile}/restore", manage, h.with(h.restore))
	rt.handle("POST "+base+"/{profile}/forget-previous", manage, h.with(h.forget))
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
	ID         string `json:"id"`
	Name       string `json:"name"`
	Kind       string `json:"kind"`
	SecretType string `json:"secretType"`
	Username   string `json:"username"`
	Comment    string `json:"comment"`
	// KeyLocked: the key keeps its own passphrase, asked for once a session.
	KeyLocked  bool       `json:"keyLocked"`
	CreatedAt  *time.Time `json:"createdAt"`
	RotatedAt  *time.Time `json:"rotatedAt"`
	LastUsedAt *time.Time `json:"lastUsedAt"`
	// Revision goes back with a change, so that it applies only to the
	// login the user saw (T158).
	Revision int `json:"revision"`
	// Previous is the login before the last change while it can be put back.
	Previous *previousJSON `json:"previous"`
}

type previousJSON struct {
	Username   string    `json:"username"`
	ReplacedAt time.Time `json:"replacedAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
}

func toProfileJSON(p credential.Profile) profileJSON {
	out := profileJSON{ID: p.ID, Name: p.Name, Kind: string(p.Kind), SecretType: string(p.SecretType),
		Username: p.Username, Comment: p.Comment, RotatedAt: p.RotatedAt, LastUsedAt: p.LastUsedAt, Revision: p.Revision,
		KeyLocked: p.KeyLocked}
	if p.Previous != nil {
		out.Previous = &previousJSON{Username: p.Previous.Username, ReplacedAt: p.Previous.ReplacedAt,
			ExpiresAt: p.Previous.ExpiresAt}
	}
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
		Passphrase *string `json:"passphrase"`
		KeepLocked bool    `json:"keepLocked"`
		Generate   string  `json:"generate"`
		Comment    string  `json:"comment"`
	}
	if !decodeJSONMax(w, r, &body, maxCredentialBody) {
		return
	}
	if body.SecretType == "" {
		body.SecretType = string(credential.SecretPassword)
		if body.Generate != "" {
			body.SecretType = string(credential.SecretPrivateKey)
		}
	}
	in := credential.NewProfile{Name: body.Name, Kind: credential.Kind(body.Kind),
		SecretType: credential.SecretType(body.SecretType), Username: body.Username, Secret: secretBytes(body.Secret),
		Generate: body.Generate, Comment: body.Comment, Passphrase: secretBytes(body.Passphrase), KeepLocked: body.KeepLocked}
	defer in.Clear()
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
		Comment  *string `json:"comment"`
		// For a new key.
		Passphrase *string `json:"passphrase"`
		KeepLocked bool    `json:"keepLocked"`
		Revision   *int    `json:"revision"`
	}
	if !decodeJSONMax(w, r, &body, maxCredentialBody) {
		return
	}
	if body.Name == nil && body.Username == nil && body.Secret == nil && body.Comment == nil {
		writeError(w, http.StatusBadRequest, "Give name, username, secret or comment.")
		return
	}
	u := credential.ProfileUpdate{Name: body.Name, Username: body.Username, Secret: secretBytes(body.Secret),
		Comment: body.Comment, Revision: body.Revision, Passphrase: secretBytes(body.Passphrase), KeepLocked: body.KeepLocked}
	defer clear(u.Secret)
	defer clear(u.Passphrase)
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

// usageItemJSON is a folder or host that sets a profile.
type usageItemJSON struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func toUsageItemsJSON(items []credential.UsageItem) []usageItemJSON {
	out := make([]usageItemJSON, 0, len(items))
	for _, it := range items {
		out = append(out, usageItemJSON(it))
	}
	return out
}

// usage lists the folders and hosts that set the profile directly.
func (h *credentialHandlers) usage(w http.ResponseWriter, r *http.Request) {
	ws, id, ok := profilePath(w, r)
	if !ok {
		return
	}
	u, err := h.creds.Usage(r.Context(), ws, id)
	if err != nil {
		h.credentialError(w, "reading credential profile usage", err)
		return
	}
	logins, total := []loginHostJSON{}, 0
	if h.users != nil {
		list, n, err := h.users.LoginHosts(r.Context(), ws, id)
		if err != nil {
			h.internalError(w, "reading who uses a login", err)
			return
		}
		total = n
		for _, x := range list {
			logins = append(logins, loginHostJSON(x))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"folders": toUsageItemsJSON(u.Folders), "hosts": toUsageItemsJSON(u.Hosts),
		"folderTotal": u.FolderTotal, "hostTotal": u.HostTotal, "loginHosts": logins, "loginTotal": total})
}

// loginHostJSON is a host that logs in with a profile, its own or one its
// folder names.
type loginHostJSON struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Inherited bool   `json:"inherited"`
	// Environment is empty for a host without one.
	Environment string `json:"environment,omitempty"`
}

// restore puts back the login before the last change.
func (h *credentialHandlers) restore(w http.ResponseWriter, r *http.Request) {
	ws, id, ok := profilePath(w, r)
	if !ok {
		return
	}
	var body struct {
		Revision int `json:"revision"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	p, err := h.creds.RestorePrevious(r.Context(), actor(r), ws, id, body.Revision)
	if err != nil {
		h.credentialError(w, "restoring a login", err)
		return
	}
	writeJSON(w, http.StatusOK, toProfileJSON(p))
}

// forget deletes the kept earlier login at once.
func (h *credentialHandlers) forget(w http.ResponseWriter, r *http.Request) {
	ws, id, ok := profilePath(w, r)
	if !ok {
		return
	}
	var body struct {
		Revision int `json:"revision"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if err := h.creds.ForgetPrevious(r.Context(), actor(r), ws, id, body.Revision); err != nil {
		h.credentialError(w, "forgetting an earlier login", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// publicKey answers the authorized_keys line of a key profile. A POST,
// like reveal: it opens the stored key and writes an audit event.
func (h *credentialHandlers) publicKey(w http.ResponseWriter, r *http.Request) {
	ws, id, ok := profilePath(w, r)
	if !ok {
		return
	}
	line, err := h.creds.PublicKey(r.Context(), actor(r), ws, id)
	if err != nil {
		h.credentialError(w, "reading public key", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"publicKey": line})
}

// reveal answers the profile's secret to an admin who has just proved again
// who they are (T189); no cache may keep it. Without a proof it answers which
// one is needed.
func (h *credentialHandlers) reveal(w http.ResponseWriter, r *http.Request) {
	ws, id, ok := profilePath(w, r)
	if !ok {
		return
	}
	var body confirmBody
	if !decodeJSON(w, r, &body) {
		return
	}
	by, ok := h.confirm.confirmed(w, r, body)
	if !ok {
		return
	}
	secret, err := h.creds.Reveal(r.Context(), actor(r), ws, id, by)
	if errors.Is(err, credential.ErrUnconfirmed) {
		h.confirm.ask(w, r)
		return
	}
	if err != nil {
		h.credentialError(w, "revealing credential", err)
		return
	}
	defer clear(secret)
	w.Header().Set("Cache-Control", "no-store")
	writeSecretJSON(w, secret)
}

// credentialError answers a refused change with its status and a constant
// message, and anything else with 500. No message quotes submitted values.
func (h *credentialHandlers) credentialError(w http.ResponseWriter, doing string, err error) {
	if errors.Is(err, credential.ErrNotAudited) {
		h.logger.Error("writing audit event", "doing", doing, "err", err)
	}
	if status, msg, ok := credentialRefusal(err); ok {
		writeError(w, status, msg)
		return
	}
	h.internalError(w, doing, err)
}

// credentialRefusal returns the status and constant message of a refused
// change, or false for any other error.
func credentialRefusal(err error) (status int, msg string, ok bool) {
	if msg, ok := keyFileMessage(err); ok {
		return http.StatusBadRequest, msg, true
	}
	switch {
	case errors.Is(err, credential.ErrNotFound):
		return http.StatusNotFound, msgNoProfile, true
	case errors.Is(err, credential.ErrInvalidName):
		return http.StatusBadRequest, "Names are 1 to 128 characters, without control characters.", true
	case errors.Is(err, credential.ErrNameTaken):
		return http.StatusConflict, "A credential profile with that name already exists in this workspace.", true
	case errors.Is(err, credential.ErrInvalidKind):
		return http.StatusBadRequest, "The kind must be ssh or bmc, the secret type password or private_key; BMC profiles hold a password.", true
	case errors.Is(err, credential.ErrInvalidUsername):
		return http.StatusBadRequest, "The username is not valid for this kind of profile.", true
	case errors.Is(err, credential.ErrInvalidPassword):
		return http.StatusBadRequest, "The password must be 1 to 1024 bytes of text without control characters.", true
	case errors.Is(err, credential.ErrInvalidPrivateKey):
		return http.StatusBadRequest, "The private key must be an Ed25519 key or an RSA key of 2048 to 8192 bits, as a PuTTY or OpenSSH file, with its passphrase if it has one.", true
	case errors.Is(err, credential.ErrKeyNotLocked):
		return http.StatusBadRequest, "Only a key file with a passphrase can keep it.", true
	case errors.Is(err, credential.ErrKeyUnproven):
		return http.StatusConflict, "Open this key once first: connect to a host that uses it and enter its passphrase. Then its public half is proved.", true
	case errors.Is(err, credential.ErrInvalidGenerate):
		return http.StatusBadRequest, "A key can be generated for an SSH profile only, as ed25519, rsa3072 or rsa4096, without a secret.", true
	case errors.Is(err, credential.ErrInvalidComment):
		return http.StatusBadRequest, "A key comment is one line of up to 128 bytes, on a private key profile.", true
	case errors.Is(err, credential.ErrWrongKind):
		return http.StatusConflict, "This credential profile does not hold a private key.", true
	case errors.Is(err, credential.ErrTooMany):
		return http.StatusConflict, "This workspace already holds the maximum number of credential profiles.", true
	case errors.Is(err, credential.ErrInUse):
		return http.StatusConflict, "This credential profile is used by folders or hosts. Change those settings first.", true
	case errors.Is(err, credential.ErrChanged):
		return http.StatusConflict, "Someone changed this login meanwhile. Close this, look at it again and repeat your change.", true
	case errors.Is(err, credential.ErrNoPrevious):
		return http.StatusConflict, "There is no earlier login to go back to. It is kept for 72 hours after a change.", true
	case errors.Is(err, credential.ErrUnreadable):
		return http.StatusConflict, "The stored secret cannot be read. Replace it.", true
	case errors.Is(err, rbac.ErrForbidden):
		return http.StatusForbidden, "You do not have permission to do this.", true
	case errors.Is(err, rbac.ErrNotMember):
		return http.StatusNotFound, msgNoProfile, true
	case errors.Is(err, vault.ErrSealed):
		return http.StatusServiceUnavailable, "The vault is sealed.", true
	}
	return 0, "", false
}

func (h *credentialHandlers) internalError(w http.ResponseWriter, doing string, err error) {
	h.logger.Error(doing, "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}
