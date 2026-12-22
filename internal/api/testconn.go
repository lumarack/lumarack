package api

import (
	"errors"
	"math"
	"net/http"
	"strconv"

	"github.com/lumarack/lumarack/internal/core/sshx"
)

type testConnectionBody struct {
	Kind       string `json:"kind"`
	Address    string `json:"address"`
	Port       int    `json:"port"`
	JumpHostID string `json:"jumpHostId"`
}

type testConnectionJSON struct {
	Fingerprint  string   `json:"fingerprint,omitempty"`
	KeyType      string   `json:"keyType,omitempty"`
	SameKeyAs    []string `json:"sameKeyAs,omitempty"`
	OtherKeyThan []string `json:"otherKeyThan,omitempty"`
}

// testConnection tries an endpoint of a host that is not saved yet (R0.10,
// T107). It shares the key fetch's per-user limit.
func (h *hostKeyHandlers) testConnection(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	var body testConnectionBody
	if !decodeJSON(w, r, &body) {
		return
	}
	switch body.Kind {
	case "ssh", "bmc", "https":
	default:
		writeError(w, http.StatusBadRequest, "The endpoint kind must be ssh, bmc or https.")
		return
	}
	if len(body.Address) > 253 || len(body.JumpHostID) > 64 {
		writeError(w, http.StatusBadRequest, "The address or jump host is too long.")
		return
	}
	if ok, wait := h.perUser.take(actor(r)); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		writeError(w, http.StatusTooManyRequests, "Too many connection tests. Wait and try again.")
		return
	}
	res, err := h.keys.TestConnection(r.Context(), actor(r), ws,
		sshx.TestRequest{Address: body.Address, Port: body.Port, SSH: body.Kind == "ssh", JumpHostID: body.JumpHostID})
	switch {
	case err == nil:
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, testConnectionJSON{Fingerprint: res.Fingerprint, KeyType: res.KeyType,
			SameKeyAs: res.SameKeyAs, OtherKeyThan: res.OtherKeyThan})
	case errors.Is(err, sshx.ErrDeniedAddress):
		writeError(w, http.StatusBadRequest, "The address or port is not allowed.")
	case errors.Is(err, sshx.ErrHostKeyUnconfirmed), errors.Is(err, sshx.ErrHostKeyChanged):
		writeError(w, http.StatusConflict, msgJumpKey)
	default:
		h.keyError(w, "testing a connection", err)
	}
}
