package api

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/sshx/knownkeys"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// HostKeys is what the HTTP layer needs from the sshx service. The service
// checks each permission again and audits every change and scan.
type HostKeys interface {
	HostKey(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (sshx.HostKeyView, error)
	ConfirmHostKey(ctx context.Context, actorID, workspaceID, hostID, endpointID, fingerprint string) error
	ResetHostKey(ctx context.Context, actorID, workspaceID, hostID, endpointID string) error
	ScanHostKey(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (sshx.ScanResult, error)
	TestConnection(ctx context.Context, actorID, workspaceID string, req sshx.TestRequest) (sshx.TestResult, error)
	PlanKnownHosts(ctx context.Context, actorID, workspaceID string, file []byte) (sshx.KnownPlan, error)
	ConfirmKnownHosts(ctx context.Context, actorID, workspaceID string, file []byte, chosen []sshx.KnownChoice) (int, error)
}

// Fetch key limits: each fetch dials, and through a jump chain
// authenticates to every jump host.
const (
	scansPerUser  = 10
	scanWindow    = time.Minute
	msgScanBusy   = "A key fetch for this endpoint is already running. Wait for it to finish."
	msgScanLimit  = "Too many key fetches. Wait and try again."
	msgNoPending  = "No host key is waiting for confirmation."
	msgStaleKey   = "The key waiting for confirmation changed since it was shown. Check the new key."
	msgJumpKey    = "A jump host's key is not confirmed or changed. A workspace admin must confirm it on that host first."
	msgKeyType    = "The device offers no accepted host key: Ed25519, ECDSA, or RSA of 2048 bits or more."
	msgEPChanged  = "The endpoint's address or port changed during the fetch. Fetch the key again."
	msgDenied     = "The endpoint's address is not allowed."
	msgJumpChain  = "The jump host chain is refused: a loop, more than 4 jump hosts, or a jump host without exactly one SSH endpoint."
	msgNoJumpCred = "A jump host has no usable SSH credential profile." //nolint:gosec // a message, not a credential
	msgJumpAuth   = "A jump host refused its credential."
	msgNoReach    = "The endpoint cannot be reached."
	msgHandshake  = "The SSH handshake failed: the host ended the connection before the login, or did not answer in time."
	msgAlgorithms = "The host knows only outdated SSH encryption, which Lumarack does not use."
	msgChain      = "The key was fetched through other jump hosts than the host now uses. Fetch the key again."
	msgJumpHop    = "A jump host could not be reached, failed the handshake, or offered no accepted host key."
)

// hostKeyHandlers serves SSH host keys: their state, an admin's
// confirmation and reset, and the key fetch (T44, T45).
type hostKeyHandlers struct {
	keys    HostKeys
	authz   Authorizer
	members Members // nil: no usernames
	logger  *slog.Logger
	perUser *limiter

	mu       sync.Mutex
	scanning map[string]bool // workspace and endpoint IDs of running fetches
}

func newHostKeyHandlers(k HostKeys, authz Authorizer, m Members, logger *slog.Logger, now func() time.Time) *hostKeyHandlers {
	return &hostKeyHandlers{keys: k, authz: authz, members: m, logger: logger,
		perUser: newLimiter(scansPerUser, scanWindow, limiterKeys, now), scanning: map[string]bool{}}
}

func (h *hostKeyHandlers) register(rt *router) {
	const base = "/api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/host-key"
	trust := workspace(rbac.PermTrustHostKeys)
	rt.handle("GET "+base, workspace(rbac.PermView), h.with(h.hostKey))
	rt.handle("POST "+base+"/confirm", trust, h.with(h.confirm))
	rt.handle("DELETE "+base, trust, h.with(h.reset))
	rt.handle("POST "+base+"/scan", workspace(rbac.PermConnect), h.with(h.scan))
	rt.handle("POST /api/workspaces/{workspace}/host-keys/import/preview", trust, h.with(h.planKnown))
	rt.handle("POST /api/workspaces/{workspace}/host-keys/import", trust, h.with(h.confirmKnown))
	// The service also requires connect (T107).
	rt.handle("POST /api/workspaces/{workspace}/connection-test", workspace(rbac.PermEdit), h.with(h.testConnection))
}

// with answers 500 when the server was built without an sshx service
// (tests).
func (h *hostKeyHandlers) with(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.keys == nil {
			h.internalError(w, "serving host keys", errors.New("no sshx service configured"))
			return
		}
		fn(w, r)
	}
}

// keyPath returns the workspace, host and endpoint IDs of the request, or
// answers 404.
func keyPath(w http.ResponseWriter, r *http.Request) (ws, hostID, endpointID string, ok bool) {
	if ws, hostID, ok = hostPath(w, r); !ok {
		return "", "", "", false
	}
	if endpointID, ok = endpointPath(w, r); !ok {
		return "", "", "", false
	}
	return ws, hostID, endpointID, true
}

type keyInfoJSON struct {
	Type        string    `json:"type"`
	Fingerprint string    `json:"fingerprint"`
	At          time.Time `json:"at"`
	// By is the user who observed or pinned the key; ByName is their
	// username, shown to admins only.
	By     string  `json:"by"`
	ByName *string `json:"byName,omitempty"`
}

type hostRefJSON struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type profileRefJSON struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Username string `json:"username"`
}

// hostKeyJSON is an endpoint's host key state and what an admin must see
// before confirming a key: never a key or a secret.
type hostKeyJSON struct {
	HostID     string `json:"hostId"`
	HostName   string `json:"hostName"`
	EndpointID string `json:"endpointId"`
	Address    string `json:"address"`
	Port       int    `json:"port"`
	// State is none, pinned, pending (no pin yet) or changed (a pending
	// key next to a different pin).
	State            string          `json:"state"`
	Pinned           *keyInfoJSON    `json:"pinned"`
	Pending          *keyInfoJSON    `json:"pending"`
	SSHProfile       *profileRefJSON `json:"sshProfile"`
	SSHUser          string          `json:"sshUser"`
	JumpChain        []hostRefJSON   `json:"jumpChain"`
	JumpChainRefused bool            `json:"jumpChainRefused"`
	// ChainChanged: the pending key was read through other jump hosts
	// than the host uses now, and cannot be confirmed.
	ChainChanged bool `json:"chainChanged"`
}

func keyState(v sshx.HostKeyView) string {
	switch {
	case v.Pending != nil && v.Pinned != nil:
		return "changed"
	case v.Pending != nil:
		return "pending"
	case v.Pinned != nil:
		return "pinned"
	}
	return "none"
}

func toKeyInfoJSON(k *sshx.KeyInfo) *keyInfoJSON {
	if k == nil {
		return nil
	}
	return &keyInfoJSON{Type: k.Type, Fingerprint: k.Fingerprint, At: k.At, By: k.By}
}

func toHostKeyJSON(v sshx.HostKeyView) hostKeyJSON {
	out := hostKeyJSON{HostID: v.HostID, HostName: v.HostName, EndpointID: v.EndpointID, Address: v.Address,
		Port: v.Port, State: keyState(v), Pinned: toKeyInfoJSON(v.Pinned), Pending: toKeyInfoJSON(v.Pending),
		SSHUser: v.SSHUser, JumpChain: make([]hostRefJSON, 0, len(v.JumpChain)), JumpChainRefused: v.JumpChainRefused, ChainChanged: v.ChainChanged}
	if v.SSHProfile != nil {
		out.SSHProfile = &profileRefJSON{ID: v.SSHProfile.ID, Name: v.SSHProfile.Name, Username: v.SSHProfile.Username}
	}
	for _, j := range v.JumpChain {
		out.JumpChain = append(out.JumpChain, hostRefJSON(j))
	}
	return out
}

func (h *hostKeyHandlers) hostKey(w http.ResponseWriter, r *http.Request) {
	ws, hostID, epID, ok := keyPath(w, r)
	if !ok {
		return
	}
	v, err := h.keys.HostKey(r.Context(), actor(r), ws, hostID, epID)
	if err != nil {
		h.keyError(w, "reading host key", err)
		return
	}
	out := toHostKeyJSON(v)
	if err := h.addNames(r.Context(), actor(r), ws, out.Pinned, out.Pending); err != nil {
		h.internalError(w, "reading member names", err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// addNames sets the usernames of who observed and pinned the keys, for a
// user who may confirm keys: the confirmation names the observer (T45).
func (h *hostKeyHandlers) addNames(ctx context.Context, actorID, ws string, keys ...*keyInfoJSON) error {
	if keys[0] == nil && keys[1] == nil {
		return nil
	}
	names, err := trustedNames(ctx, h.authz, h.members, actorID, ws)
	if err != nil || names == nil {
		return err
	}
	for _, k := range keys {
		if k == nil {
			continue
		}
		if n, ok := names[k.By]; ok {
			k.ByName = &n
		}
	}
	return nil
}

// trustedNames returns the workspace's usernames by user ID for a user who
// may confirm host keys and certificates (trust_host_keys), and nil for
// anyone else: other members are not shown the workspace's usernames, as
// the member list is for admins.
func trustedNames(ctx context.Context, authz Authorizer, members Members, actorID, ws string) (map[string]string, error) {
	if members == nil {
		return nil, nil
	}
	err := authz.Authorize(ctx, actorID, rbac.PermTrustHostKeys, ws)
	if errors.Is(err, rbac.ErrForbidden) || errors.Is(err, rbac.ErrNotMember) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	ms, err := members.Members(ctx, ws)
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(ms))
	for _, m := range ms {
		names[m.UserID] = m.Username
	}
	return names, nil
}

func (h *hostKeyHandlers) confirm(w http.ResponseWriter, r *http.Request) {
	ws, hostID, epID, ok := keyPath(w, r)
	if !ok {
		return
	}
	var body struct {
		Fingerprint string `json:"fingerprint"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.Fingerprint == "" {
		writeError(w, http.StatusBadRequest, "Give the fingerprint of the key you checked.")
		return
	}
	if err := h.keys.ConfirmHostKey(r.Context(), actor(r), ws, hostID, epID, body.Fingerprint); err != nil {
		h.keyError(w, "confirming host key", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *hostKeyHandlers) reset(w http.ResponseWriter, r *http.Request) {
	ws, hostID, epID, ok := keyPath(w, r)
	if !ok {
		return
	}
	if err := h.keys.ResetHostKey(r.Context(), actor(r), ws, hostID, epID); err != nil {
		h.keyError(w, "resetting host key", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// scanJSON is a fetched key. State is pinned (it matches the pin), pending
// or changed (it now waits for an admin).
type scanJSON struct {
	Fingerprint string `json:"fingerprint"`
	KeyType     string `json:"keyType"`
	State       string `json:"state"`
}

// scan fetches the endpoint's host key, through its jump hosts, without
// authenticating to it. At most scansPerUser fetches per user each
// scanWindow, and one at a time per endpoint; the service bounds each dial
// and handshake.
func (h *hostKeyHandlers) scan(w http.ResponseWriter, r *http.Request) {
	ws, hostID, epID, ok := keyPath(w, r)
	if !ok {
		return
	}
	if ok, wait := h.perUser.take(actor(r)); !ok {
		h.logger.Info("host key fetch throttled", "user_id", actor(r), "reason", "per_user")
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		writeError(w, http.StatusTooManyRequests, msgScanLimit)
		return
	}
	key := ws + "\x00" + epID
	if !h.startScan(key) {
		h.logger.Info("host key fetch throttled", "user_id", actor(r), "reason", "endpoint_busy")
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusTooManyRequests, msgScanBusy)
		return
	}
	defer h.endScan(key)
	res, err := h.keys.ScanHostKey(r.Context(), actor(r), ws, hostID, epID)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, scanJSON{Fingerprint: res.Fingerprint, KeyType: res.KeyType, State: "pinned"})
	case errors.Is(err, sshx.ErrPendingNotStored):
		h.internalError(w, "fetching host key", err)
	case res.AtJumpHost && refusedAtHop(err):
		h.logNotAudited("fetching host key", err)
		writeError(w, http.StatusBadGateway, msgJumpHop)
	case !res.AtJumpHost && errors.Is(err, sshx.ErrHostKeyUnconfirmed):
		h.logNotAudited("fetching host key", err)
		writeJSON(w, http.StatusOK, scanJSON{Fingerprint: res.Fingerprint, KeyType: res.KeyType, State: "pending"})
	case !res.AtJumpHost && errors.Is(err, sshx.ErrHostKeyChanged):
		h.logNotAudited("fetching host key", err)
		writeJSON(w, http.StatusOK, scanJSON{Fingerprint: res.Fingerprint, KeyType: res.KeyType, State: "changed"})
	case errors.Is(err, sshx.ErrHostKeyUnconfirmed), errors.Is(err, sshx.ErrHostKeyChanged):
		h.logNotAudited("fetching host key", err)
		writeError(w, http.StatusConflict, msgJumpKey)
	default:
		h.keyError(w, "fetching host key", err)
	}
}

func (h *hostKeyHandlers) startScan(key string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.scanning[key] {
		return false
	}
	h.scanning[key] = true
	return true
}

func (h *hostKeyHandlers) endScan(key string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.scanning, key)
}

func (h *hostKeyHandlers) logNotAudited(doing string, err error) {
	if errors.Is(err, sshx.ErrNotAudited) {
		h.logger.Error("writing audit event", "doing", doing, "err", err)
	}
}

// maxKnownBody bounds a file of host keys in base64 and the choice of up to a
// few thousand hosts.
const maxKnownBody = 8 << 20

type knownHostJSON struct {
	HostID           string `json:"hostId"`
	HostName         string `json:"hostName"`
	EndpointID       string `json:"endpointId"`
	Address          string `json:"address"`
	Port             int    `json:"port"`
	Via              string `json:"via"`
	State            string `json:"state"`
	Type             string `json:"type"`
	Fingerprint      string `json:"fingerprint"`
	OtherFingerprint string `json:"otherFingerprint"`
}

// planKnown shows which hosts a file has keys for (T223).
func (h *hostKeyHandlers) planKnown(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	var body struct {
		File []byte `json:"file"`
	}
	if !decodeJSONMax(w, r, &body, maxKnownBody) || h.importLimited(w, r) {
		return
	}
	p, err := h.keys.PlanKnownHosts(r.Context(), actor(r), ws, body.File)
	if err != nil {
		h.keyError(w, "reading a file of host keys", err)
		return
	}
	hosts := make([]knownHostJSON, 0, len(p.Hosts))
	for _, k := range p.Hosts {
		hosts = append(hosts, knownHostJSON{HostID: k.HostID, HostName: k.HostName, EndpointID: k.EndpointID, Address: k.Address,
			Port: k.Port, Via: k.Via, State: k.State, Type: k.Type, Fingerprint: k.Fingerprint, OtherFingerprint: k.OtherFingerprint})
	}
	writeJSON(w, http.StatusOK, map[string]any{"format": p.Format, "keys": p.Keys, "skipped": p.Skipped, "unmatched": p.Unmatched, "hosts": hosts})
}

// confirmKnown confirms the keys of a file that an admin chose.
func (h *hostKeyHandlers) confirmKnown(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	var body struct {
		File   []byte `json:"file"`
		Chosen []struct {
			EndpointID  string `json:"endpointId"`
			Fingerprint string `json:"fingerprint"`
		} `json:"chosen"`
	}
	if !decodeJSONMax(w, r, &body, maxKnownBody) || h.importLimited(w, r) {
		return
	}
	if len(body.Chosen) == 0 {
		writeError(w, http.StatusBadRequest, "Choose at least one host.")
		return
	}
	chosen := make([]sshx.KnownChoice, 0, len(body.Chosen))
	for _, c := range body.Chosen {
		chosen = append(chosen, sshx.KnownChoice(c))
	}
	n, err := h.keys.ConfirmKnownHosts(r.Context(), actor(r), ws, body.File, chosen)
	if err != nil {
		h.keyError(w, "confirming the host keys of a file", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"confirmed": n})
}

func (h *hostKeyHandlers) importLimited(w http.ResponseWriter, r *http.Request) bool {
	ok, wait := h.perUser.take(actor(r))
	if !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		writeError(w, http.StatusTooManyRequests, "Too many attempts. Wait a minute and try again.")
	}
	return !ok
}

// keyError answers a refusal with its status and a constant message, and
// anything else with 500. No message quotes server output or a submitted
// value.
func (h *hostKeyHandlers) keyError(w http.ResponseWriter, doing string, err error) {
	h.logNotAudited(doing, err)
	switch {
	case errors.Is(err, sshx.ErrNotFound), errors.Is(err, rbac.ErrNotMember):
		writeError(w, http.StatusNotFound, msgNoHost)
	case errors.Is(err, rbac.ErrForbidden):
		writeError(w, http.StatusForbidden, "You do not have permission to do this.")
	case errors.Is(err, vault.ErrSealed):
		writeError(w, http.StatusServiceUnavailable, "The vault is sealed.")
	case errors.Is(err, knownkeys.ErrFormat):
		writeError(w, http.StatusBadRequest, "No host keys were found in this file. Choose a known_hosts file, an export of PuTTY's SshHostKeys, or MobaXterm.ini.")
	case errors.Is(err, knownkeys.ErrTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, "The file is too large: at most 2 MiB and 20,000 keys.")
	case errors.Is(err, sshx.ErrNoPendingKey):
		writeError(w, http.StatusConflict, msgNoPending)
	case errors.Is(err, sshx.ErrFingerprintMismatch):
		writeError(w, http.StatusConflict, msgStaleKey)
	case errors.Is(err, sshx.ErrHostKeyType):
		writeError(w, http.StatusConflict, msgKeyType)
	case errors.Is(err, sshx.ErrChainChanged):
		writeError(w, http.StatusConflict, msgChain)
	case errors.Is(err, sshx.ErrEndpointChanged):
		writeError(w, http.StatusConflict, msgEPChanged)
	case errors.Is(err, sshx.ErrDeniedAddress):
		writeError(w, http.StatusConflict, msgDenied)
	case errors.Is(err, sshx.ErrJumpChain):
		writeError(w, http.StatusConflict, msgJumpChain)
	case errors.Is(err, credential.ErrNewAddress):
		writeErrorCode(w, http.StatusConflict, "new_address", msgNewAddress)
	case errors.Is(err, sshx.ErrKeyLocked), errors.Is(err, sshx.ErrPasswordNeeded):
		code, msg := terminalRefusal(err)
		writeErrorCode(w, http.StatusConflict, code, msg)
	case errors.Is(err, sshx.ErrNoCredential):
		writeError(w, http.StatusConflict, msgNoJumpCred)
	case errors.Is(err, sshx.ErrAuthFailed):
		writeError(w, http.StatusBadGateway, msgJumpAuth)
	case errors.Is(err, sshx.ErrUnreachable):
		writeError(w, http.StatusBadGateway, msgNoReach)
	case errors.Is(err, sshx.ErrAlgorithms):
		writeError(w, http.StatusBadGateway, msgAlgorithms)
	case errors.Is(err, sshx.ErrHandshake):
		writeError(w, http.StatusBadGateway, msgHandshake)
	default:
		h.internalError(w, doing, err)
	}
}

func (h *hostKeyHandlers) internalError(w http.ResponseWriter, doing string, err error) {
	h.logger.Error(doing, "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}

// refusedAtHop reports errors a jump host's handshake can end with, which
// the target's own messages would misplace.
func refusedAtHop(err error) bool {
	return errors.Is(err, sshx.ErrHostKeyType) || errors.Is(err, sshx.ErrHandshake) ||
		errors.Is(err, sshx.ErrUnreachable) || errors.Is(err, sshx.ErrDeniedAddress)
}
