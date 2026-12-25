package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/loginaddress"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

const msgNewAddress = "Nobody has confirmed yet that the saved password may go to this address. A workspace admin confirms it in the details of the host."

// LoginAddresses says which addresses wait until an admin confirms that a
// saved password may go there (R0.17, T211).
type LoginAddresses interface {
	Waiting(ctx context.Context, actorID, workspaceID string, hostIDs []string) ([]loginaddress.Use, error)
	Confirm(ctx context.Context, actorID, workspaceID string, seen []loginaddress.Use, proof credential.Confirmation) (int, error)
}

type loginAddressHandlers struct {
	s       LoginAddresses
	confirm *confirmer
	logger  *slog.Logger
}

func (h *loginAddressHandlers) register(rt *router) {
	const base = "/api/workspaces/{workspace}/login-addresses"
	manage := workspace(rbac.PermManageCredentials)
	rt.handle("GET "+base, manage, h.waiting)
	rt.handle("POST "+base+"/confirm", manage, h.yes)
}

type loginAddressJSON struct {
	HostID      string `json:"hostId"`
	HostName    string `json:"hostName"`
	EndpointID  string `json:"endpointId"`
	Kind        string `json:"kind"`
	ProfileID   string `json:"profileId"`
	ProfileName string `json:"profileName"`
	Username    string `json:"username"`
	Address     string `json:"address"`
	Port        int    `json:"port"`
	Key         string `json:"key"`
}

func (h *loginAddressHandlers) waiting(w http.ResponseWriter, r *http.Request) {
	if h.s == nil {
		h.fail(w, errors.New("no login address service configured"))
		return
	}
	ws, _ := workspaceFrom(r.Context())
	var hosts []string
	if id := r.URL.Query().Get("host"); id != "" {
		if len(id) > maxPathID {
			writeError(w, http.StatusBadRequest, "The request is not valid.")
			return
		}
		hosts = []string{id}
	}
	list, err := h.s.Waiting(r.Context(), actor(r), ws, hosts)
	if err != nil {
		h.fail(w, err)
		return
	}
	more := len(list) > loginaddress.MaxConfirm
	out := make([]loginAddressJSON, 0, len(list))
	for _, u := range list[:min(len(list), loginaddress.MaxConfirm)] {
		out = append(out, loginAddressJSON{u.HostID, u.HostName, u.EndpointID, u.Kind, u.ProfileID, u.ProfileName, u.Username, u.Address, u.Port, u.Key})
	}
	writeJSON(w, http.StatusOK, map[string]any{"addresses": out, "more": more})
}

// yes confirms the addresses the page showed. Without a fresh proof it
// answers which one is needed, as a reveal does.
func (h *loginAddressHandlers) yes(w http.ResponseWriter, r *http.Request) {
	if h.s == nil {
		h.fail(w, errors.New("no login address service configured"))
		return
	}
	var body struct {
		Addresses []loginAddressJSON `json:"addresses"`
		Proof     confirmProof       `json:"proof"`
	}
	if !decodeJSONMax(w, r, &body, 1<<20) {
		return
	}
	by, ok := h.confirm.confirmed(w, r, confirmBody(body.Proof))
	if !ok {
		return
	}
	ws, _ := workspaceFrom(r.Context())
	seen := make([]loginaddress.Use, 0, len(body.Addresses))
	for _, a := range body.Addresses {
		seen = append(seen, loginaddress.Use{HostID: a.HostID, HostName: a.HostName, EndpointID: a.EndpointID, Kind: a.Kind, ProfileID: a.ProfileID, ProfileName: a.ProfileName, Username: a.Username, Address: a.Address, Port: a.Port, Key: a.Key})
	}
	n, err := h.s.Confirm(r.Context(), actor(r), ws, seen, by)
	switch {
	case errors.Is(err, credential.ErrUnconfirmed):
		h.confirm.ask(w, r)
	case errors.Is(err, loginaddress.ErrNothing):
		writeErrorCode(w, http.StatusConflict, "changed", "These addresses changed or were confirmed already. Look at the list again.")
	case err != nil:
		h.fail(w, err)
	default:
		writeJSON(w, http.StatusOK, map[string]int{"confirmed": n})
	}
}

func (h *loginAddressHandlers) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, rbac.ErrForbidden) || errors.Is(err, rbac.ErrNotMember) {
		writeError(w, http.StatusForbidden, "You do not have permission to do this.")
		return
	}
	h.logger.Error("serving login addresses", "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}

// confirmProof is a confirmBody inside another request. It decodes the same
// way and formats redacted, too.
type confirmProof confirmBody

func (confirmProof) String() string { return "api.confirmProof{" + redacted + "}" }

// GoString implements fmt.GoStringer for %#v.
func (p confirmProof) GoString() string { return p.String() }

// LogValue implements slog.LogValuer.
func (p confirmProof) LogValue() slog.Value { return slog.StringValue(p.String()) }

// MarshalJSON encodes the redacted form.
func (p confirmProof) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }
