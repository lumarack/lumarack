package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/lumarack/lumarack/internal/core/assistant"
	"github.com/lumarack/lumarack/internal/core/netguard"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Assistant proposes commands and explains text (R0.12). It returns text and
// has no way to reach a host (T147).
type Assistant interface {
	Providers(ctx context.Context) ([]assistant.Config, error)
	Configure(ctx context.Context, actorID, id string, ch assistant.Change) (assistant.Config, error)
	Remove(ctx context.Context, actorID, id string) error
	SetDefault(ctx context.Context, actorID, id string) error
	Offered(ctx context.Context, userID, workspaceID string) ([]assistant.Config, error)
	EndSession(ref string)
	Preview(ctx context.Context, userID, workspaceID string, in assistant.Input) (assistant.Preview, error)
	Start(ctx context.Context, userID, workspaceID string, session assistant.Session, in assistant.Input, hash string) (assistant.Job, error)
	Job(userID, workspaceID, id string) (assistant.Job, error)
	Cancel(userID, workspaceID, id string) error
}

// maxAssistantBody bounds a request to the assistant: its text and question,
// escaped in JSON, and the chosen hosts.
const maxAssistantBody = 256 << 10

type assistantHandlers struct {
	s      Assistant
	logger *slog.Logger
}

func (h *assistantHandlers) register(rt *router) {
	settings := instance(rbac.PermManageSettings)
	rt.handle("GET /api/admin/assistant", settings, h.ready(h.providers))
	rt.handle("POST /api/admin/assistant", settings, h.ready(h.configure))
	rt.handle("PUT /api/admin/assistant/{provider}", settings, h.ready(h.configure))
	rt.handle("PUT /api/admin/assistant/{provider}/default", settings, h.ready(h.setDefault))
	rt.handle("DELETE /api/admin/assistant/{provider}", settings, h.ready(h.remove))
	// A caller needs connect on each host named, or on some host when none
	// is; a request is its owner's only.
	own := workspace(rbac.PermConnect).scopedOwn()
	rt.handle("GET /api/workspaces/{workspace}/assistant", own, h.ready(h.status))
	rt.handle("POST /api/workspaces/{workspace}/assistant/preview", own, h.ready(h.preview))
	rt.handle("POST /api/workspaces/{workspace}/assistant/requests", own, h.ready(h.start))
	rt.handle("GET /api/workspaces/{workspace}/assistant/requests/{request}", own, h.ready(h.job))
	rt.handle("DELETE /api/workspaces/{workspace}/assistant/requests/{request}", own, h.ready(h.cancel))
}

// ready answers for a server built without the assistant.
func (h *assistantHandlers) ready(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.s == nil {
			writeError(w, http.StatusServiceUnavailable, "The assistant is not available.")
			return
		}
		next(w, r)
	}
}

func (h *assistantHandlers) fail(w http.ResponseWriter, doing string, err error) {
	switch {
	case errors.Is(err, assistant.ErrOff):
		writeError(w, http.StatusConflict, "This AI provider is turned off or gone. Choose another one.")
	case errors.Is(err, assistant.ErrNoProvider):
		writeError(w, http.StatusNotFound, "This AI provider does not exist any more.")
	case errors.Is(err, assistant.ErrNameTaken):
		writeError(w, http.StatusConflict, "Another provider has this name.")
	case errors.Is(err, assistant.ErrTooMany):
		writeError(w, http.StatusConflict, "There are too many providers. Remove one first.")
	case errors.Is(err, assistant.ErrChanged):
		writeError(w, http.StatusConflict, "What would be sent has changed. Look at it again before you send it.")
	case errors.Is(err, assistant.ErrInvalid):
		writeError(w, http.StatusBadRequest, "Check this: "+err.Error()+".")
	case errors.Is(err, assistant.ErrNotFound):
		writeError(w, http.StatusNotFound, "No such host or request.")
	case errors.Is(err, assistant.ErrBusy):
		w.Header().Set("Retry-After", "10")
		writeError(w, http.StatusTooManyRequests, "A request is still running. Wait for it or cancel it.")
	case errors.Is(err, assistant.ErrLimit):
		writeError(w, http.StatusTooManyRequests, "The assistant’s hourly or daily limit is reached. Try again later.")
	case errors.Is(err, netguard.ErrDenied):
		writeError(w, http.StatusBadRequest,
			"That address is not allowed. A local model is on this computer or its private network; other providers are not.")
	case errors.Is(err, netguard.ErrUnreachable):
		writeError(w, http.StatusBadRequest, "That name cannot be resolved.")
	case errors.Is(err, vault.ErrSealed):
		writeError(w, http.StatusServiceUnavailable, "The vault is sealed. Unseal it first.")
	default:
		h.logger.Error(doing, "error", err)
		writeError(w, http.StatusInternalServerError, "Something went wrong.")
	}
}

func (h *assistantHandlers) providers(w http.ResponseWriter, r *http.Request) {
	list, err := h.s.Providers(r.Context())
	if err != nil {
		h.fail(w, "reading the assistant's configuration", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"providers": list})
}

func (h *assistantHandlers) setDefault(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r.Context())
	if err := h.s.SetDefault(r.Context(), sess.User.ID, r.PathValue("provider")); err != nil {
		h.fail(w, "choosing the default assistant provider", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *assistantHandlers) remove(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r.Context())
	if err := h.s.Remove(r.Context(), sess.User.ID, r.PathValue("provider")); err != nil {
		h.fail(w, "removing an assistant provider", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type assistantConfigBody struct {
	Name       string `json:"name"`
	Default    bool   `json:"default"`
	Enabled    bool   `json:"enabled"`
	Provider   string `json:"provider"`
	BaseURL    string `json:"baseUrl"`
	Model      string `json:"model"`
	DailyLimit int    `json:"dailyLimit"`
	APIKey     string `json:"apiKey"`
	RemoveKey  bool   `json:"removeKey"`
}

func (h *assistantHandlers) configure(w http.ResponseWriter, r *http.Request) {
	var body assistantConfigBody
	if !decodeJSON(w, r, &body) {
		return
	}
	sess, _ := sessionFrom(r.Context())
	key := []byte(body.APIKey)
	defer clear(key)
	cfg, err := h.s.Configure(r.Context(), sess.User.ID, r.PathValue("provider"), assistant.Change{Name: body.Name,
		Default: body.Default, Enabled: body.Enabled,
		Provider: body.Provider, BaseURL: body.BaseURL, Model: body.Model, DailyLimit: body.DailyLimit,
		Key: key, RemoveKey: body.RemoveKey})
	if err != nil {
		h.fail(w, "saving the assistant's configuration", err)
		return
	}
	writeJSON(w, http.StatusOK, cfg)
}

// status is what a user may know: which providers they can ask, and where each
// sends the text.
func (h *assistantHandlers) status(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r.Context())
	list, err := h.s.Offered(r.Context(), sess.User.ID, r.PathValue(workspacePathValue))
	if err != nil {
		h.fail(w, "reading the assistant's status", err)
		return
	}
	type offer struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Provider string `json:"provider"`
		Address  string `json:"address"`
		Model    string `json:"model"`
		Default  bool   `json:"default"`
	}
	out := make([]offer, 0, len(list))
	for _, c := range list {
		out = append(out, offer{c.ID, c.Name, c.Provider, c.BaseURL, c.Model, c.Default})
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": len(out) > 0, "providers": out})
}

func (h *assistantHandlers) preview(w http.ResponseWriter, r *http.Request) {
	var in assistant.Input
	if !decodeJSONMax(w, r, &in, maxAssistantBody) {
		return
	}
	sess, _ := sessionFrom(r.Context())
	p, err := h.s.Preview(r.Context(), sess.User.ID, r.PathValue(workspacePathValue), in)
	if err != nil {
		h.fail(w, "previewing an assistant request", err)
		return
	}
	writeJSON(w, http.StatusOK, p)
}

type assistantStartBody struct {
	assistant.Input
	Hash string `json:"hash"`
}

func (h *assistantHandlers) start(w http.ResponseWriter, r *http.Request) {
	var body assistantStartBody
	if !decodeJSONMax(w, r, &body, maxAssistantBody) {
		return
	}
	sess, _ := sessionFrom(r.Context())
	live, ok := liveFrom(r.Context())
	if !ok {
		writeError(w, http.StatusUnauthorized, "Log in to continue.")
		return
	}
	valid := func(ctx context.Context) bool {
		s, err := live.check(ctx, false)
		return err == nil && !s.User.PasswordChangeRequired
	}
	job, err := h.s.Start(r.Context(), sess.User.ID, r.PathValue(workspacePathValue),
		assistant.Session{Ref: live.key, Valid: valid}, body.Input, body.Hash)
	if err != nil {
		h.fail(w, "asking the assistant", err)
		return
	}
	writeJSON(w, http.StatusAccepted, job)
}

func (h *assistantHandlers) job(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r.Context())
	job, err := h.s.Job(sess.User.ID, r.PathValue(workspacePathValue), r.PathValue("request"))
	if err != nil {
		h.fail(w, "reading an assistant request", err)
		return
	}
	writeJSON(w, http.StatusOK, job)
}

func (h *assistantHandlers) cancel(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r.Context())
	if err := h.s.Cancel(sess.User.ID, r.PathValue(workspacePathValue), r.PathValue("request")); err != nil {
		h.fail(w, "cancelling an assistant request", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
