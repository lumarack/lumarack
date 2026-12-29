package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
	rf "github.com/lumarack/lumarack/internal/core/redfish"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Virtual media bodies (T9.9b): an insert carries an operator URL of at
// most 2 KiB, which JSON escaping may grow.
const (
	maxMediaBody  = 16 << 10
	maxMediaSmall = 1 << 10
)

// registerMedia adds the virtual media routes (T9.9b). The router admits
// members only; the service checks power itself for the slot read and the
// actions, so that every refused action is audited naming the endpoint
// (T79). Writes: CSRF and Origin apply (T19).
func (h *redfishHandlers) registerMedia(rt *router) {
	view := workspace(rbac.PermView)
	// The library lists through the request's visible set: a scoped member
	// sees it only with power on a host they can see (T10.1c).
	rt.handle("GET /api/workspaces/{workspace}/virtual-media/images", view.scopedList(), h.with(h.mediaImages))
	base := "/api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/redfish/virtual-media"
	rt.handle("GET "+base, view.scopedHost("host"), h.with(h.mediaSlots))
	rt.handle("POST "+base+"/insert", view.scopedHost("host"), h.with(h.mediaInsert))
	rt.handle("POST "+base+"/eject", view.scopedHost("host"), h.with(h.mediaEject))
	rt.handle("POST "+base+"/boot", view.scopedHost("host"), h.with(h.mediaBoot))
}

// mediaLibraryJSON is the image library for the insert dialog. Enabled is
// false when built-in serving is off; scheme "http" calls for the
// warning.
type mediaLibraryJSON struct {
	Enabled bool              `json:"enabled"`
	Scheme  string            `json:"scheme"`
	Images  []rf.LibraryImage `json:"images"`
}

func (h *redfishHandlers) mediaImages(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	lib, err := h.rf.MediaImages(r.Context(), actor(r), ws, visibleFrom(r.Context()))
	if err != nil {
		h.redfishError(w, "listing virtual media images", err)
		return
	}
	writeJSON(w, http.StatusOK, mediaLibraryJSON{Enabled: lib.Enabled, Scheme: lib.Scheme, Images: lib.Images})
}

// mediaPath reads the host and endpoint IDs of a virtual media route.
func mediaPath(w http.ResponseWriter, r *http.Request) (host, ep string, ok bool) {
	if host, ok = pathID(w, r, "host"); !ok {
		return "", "", false
	}
	ep, ok = pathID(w, r, "endpoint")
	return host, ep, ok
}

func (h *redfishHandlers) mediaSlots(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	host, ep, ok := mediaPath(w, r)
	if !ok {
		return
	}
	system := r.URL.Query().Get("system")
	slots, err := h.rf.MediaSlots(r.Context(), actor(r), ws, host, ep, system)
	if err != nil {
		h.mediaError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"slots": slots})
}

// insertRequest is an insert's body: image (a library image name) or url
// (an operator URL); ttl_minutes is the token's lifetime, 0 for 4 h.
type insertRequest struct {
	System     string `json:"system"`
	Slot       string `json:"slot"`
	Image      string `json:"image"`
	URL        string `json:"url"`
	TTLMinutes int    `json:"ttl_minutes"`
}

// insertedJSON is what an insert mounted: never its URL or token.
type insertedJSON struct {
	Scheme    string     `json:"scheme"`
	TokenID   string     `json:"token_id,omitempty"`
	Image     string     `json:"image,omitempty"`
	SHA256    string     `json:"sha256,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Host      string     `json:"host,omitempty"`
}

func (h *redfishHandlers) mediaInsert(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	host, ep, ok := mediaPath(w, r)
	if !ok {
		return
	}
	var body insertRequest
	if !decodeJSONMax(w, r, &body, maxMediaBody) {
		return
	}
	ttl := time.Duration(0)
	if body.TTLMinutes != 0 {
		if body.TTLMinutes < 0 || body.TTLMinutes > int(rf.MaxMediaTTL/time.Minute) {
			body.TTLMinutes = -1
		}
		ttl = time.Duration(body.TTLMinutes) * time.Minute
	}
	out, err := h.rf.InsertMedia(r.Context(), actor(r), ws, host, ep, rf.InsertRequest{System: body.System,
		Slot: body.Slot, Image: body.Image, URL: body.URL, TTL: ttl})
	if err != nil {
		h.mediaError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, insertedJSON{Scheme: out.Scheme, TokenID: out.TokenID, Image: out.Image,
		SHA256: out.SHA256, ExpiresAt: timeOrNil(out.Expires), Host: out.Host})
}

// ejectRequest is an eject's body.
type ejectRequest struct {
	System string `json:"system"`
	Slot   string `json:"slot"`
}

func (h *redfishHandlers) mediaEject(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	host, ep, ok := mediaPath(w, r)
	if !ok {
		return
	}
	var body ejectRequest
	if !decodeJSONMax(w, r, &body, maxMediaSmall) {
		return
	}
	if err := h.rf.EjectMedia(r.Context(), actor(r), ws, host, ep, body.System, body.Slot); err != nil {
		h.mediaError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ejected"})
}

// bootRequest is a one-time boot's body; confirm is the host's name,
// required when the host is in prod.
type bootRequest struct {
	System  string `json:"system"`
	Confirm string `json:"confirm"`
}

func (h *redfishHandlers) mediaBoot(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	host, ep, ok := mediaPath(w, r)
	if !ok {
		return
	}
	var body bootRequest
	if !decodeJSONMax(w, r, &body, maxMediaSmall) {
		return
	}
	if err := h.rf.BootMedia(r.Context(), actor(r), ws, host, ep, body.System, body.Confirm); err != nil {
		h.mediaError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "set"})
}

// mediaError answers a failed virtual media call with a constant code and
// message; nothing from the BMC, the URL or a token is quoted.
func (h *redfishHandlers) mediaError(w http.ResponseWriter, err error) {
	if errors.Is(err, rf.ErrNotAudited) {
		h.internalError(w, "writing virtual media audit event", err)
		return
	}
	code, status, msg := "", 0, ""
	switch {
	case errors.Is(err, rf.ErrNotFound), errors.Is(err, rbac.ErrNotMember):
		writeError(w, http.StatusNotFound, "No such BMC endpoint.")
		return
	case errors.Is(err, rbac.ErrForbidden):
		writeError(w, http.StatusForbidden, "You do not have permission to do this.")
		return
	case errors.Is(err, rf.ErrInvalidMedia):
		writeError(w, http.StatusBadRequest, "The system and slot must be IDs, with either a library image or an "+
			"http(s) URL of at most 2 KiB without user info, and a lifetime from 1 minute to 24 hours.")
		return
	case errors.Is(err, rf.ErrConfirm):
		code, status, msg = "confirm", http.StatusConflict, "The host is in prod: type its name to confirm."
	case errors.Is(err, rf.ErrBusy):
		code, status, msg = "busy", http.StatusConflict, "An action is already running on this endpoint."
	case errors.Is(err, rf.ErrRateLimited):
		code, status, msg = "rate_limited", http.StatusTooManyRequests, "Too many virtual media actions. Try again shortly."
	case errors.Is(err, rf.ErrActionsOff):
		code, status, msg = codeActionsOff, http.StatusForbidden, msgActionsOff
	case errors.Is(err, vault.ErrSealed):
		code, status, msg = "sealed", http.StatusServiceUnavailable, "The vault is sealed."
	case errors.Is(err, rf.ErrClosing):
		code, status, msg = "closing", http.StatusServiceUnavailable, "The server is shutting down."
	case errors.Is(err, rf.ErrNoLibrary):
		code, status, msg = "no_library", http.StatusConflict, "Built-in image serving is off on this server."
	case errors.Is(err, rf.ErrNoImage):
		code, status, msg = "no_image", http.StatusConflict, "The image is not in the library."
	case errors.Is(err, rf.ErrMediaAddress):
		code, status, msg = "address", http.StatusConflict, "This endpoint's address cannot be served an image."
	case errors.Is(err, rf.ErrMediaTooMany):
		code, status, msg = "too_many", http.StatusServiceUnavailable, "Too many images are mounted. Eject one first."
	case errors.Is(err, rf.ErrMediaNotOffered):
		code, status, msg = "not_offered", http.StatusConflict,
			"The BMC does not offer this virtual media slot, media type or action."
	case errors.Is(err, rf.ErrMediaInserted):
		code, status, msg = "inserted", http.StatusConflict, "The slot already holds media. Eject it first."
	case errors.Is(err, rf.ErrPin):
		code, status, msg = "pin_unconfirmed", http.StatusConflict, "The endpoint's certificate is not confirmed."
	case errors.Is(err, rf.ErrNewAddress):
		code, status, msg = "new_address", http.StatusConflict, msgNewAddress
	case errors.Is(err, rf.ErrNoProfile), errors.Is(err, rf.ErrCredential):
		code, status, msg = "no_profile", http.StatusConflict, "The host has no usable BMC credential profile."
	case errors.Is(err, rf.ErrAuth):
		code, status, msg = "auth_failed", http.StatusBadGateway, "The BMC refused the credential."
	case errors.Is(err, rf.ErrMediaRefused), errors.Is(err, rf.ErrBMC):
		code, status, msg = "refused", http.StatusBadGateway, "The BMC refused the virtual media action."
	case errors.Is(err, rf.ErrNoRedfish), errors.Is(err, rf.ErrUnreachable), errors.Is(err, rf.ErrTimeout),
		errors.Is(err, rf.ErrInvalid):
		code, status, msg = "unreachable", http.StatusBadGateway, "The BMC could not be reached or answered badly."
	default:
		h.internalError(w, "running virtual media action", err)
		return
	}
	writeJSON(w, status, map[string]string{"error": msg, "code": code})
}
