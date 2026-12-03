package api

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// TLSPins is what the HTTP layer needs from the TLS pin service. The
// service checks each permission again and audits every change and scan.
type TLSPins interface {
	Pin(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (tlslegacy.PinView, error)
	ConfirmPin(ctx context.Context, actorID, workspaceID, hostID, endpointID, fingerprint, revision string) error
	ResetPin(ctx context.Context, actorID, workspaceID, hostID, endpointID string) error
	ScanCertificate(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (tlslegacy.ScanResult, error)
}

// Constant answers of the certificate routes: none quotes the device, a
// server error or a submitted value.
const (
	msgCertScanBusy    = "A certificate fetch for this endpoint is already running. Wait for it to finish."
	msgCertScanLimit   = "Too many certificate fetches. Wait and try again."
	msgCertNoPending   = "No certificate is waiting for confirmation."
	msgCertStale       = "The certificate waiting for confirmation changed since it was shown. Check the new certificate."
	msgCertKeyType     = "The device's certificate has no accepted key: RSA of 2048 bits or more, ECDSA P-256, P-384 or P-521, or Ed25519."
	msgCertInvalid     = "The device sent no certificate or one that is too large."
	msgCertHandshake   = "The TLS handshake failed."
	msgCertTimeout     = "The TLS handshake timed out."
	msgCertEPChanged   = "The endpoint's address or port changed during the fetch. Fetch the certificate again."
	msgCertPinRevoked  = "The endpoint's pin changed during the fetch. Fetch the certificate again."
	msgCertNotProven   = "The device did not prove it holds the certificate's key, so nothing was stored."
	msgCertUnreachable = "The endpoint cannot be reached."
)

// tlsPinHandlers serves the certificate pins of BMC and HTTPS endpoints:
// their state, an admin's confirmation and reset, and the certificate
// fetch (T29, T44, T45).
type tlsPinHandlers struct {
	pins    TLSPins
	authz   Authorizer
	members Members // nil: no usernames
	logger  *slog.Logger
	perUser *limiter

	mu       sync.Mutex
	scanning map[string]bool // workspace and endpoint IDs of running fetches
}

func newTLSPinHandlers(p TLSPins, authz Authorizer, m Members, logger *slog.Logger, now func() time.Time) *tlsPinHandlers {
	return &tlsPinHandlers{pins: p, authz: authz, members: m, logger: logger,
		perUser: newLimiter(scansPerUser, scanWindow, limiterKeys, now), scanning: map[string]bool{}}
}

func (h *tlsPinHandlers) register(rt *router) {
	const base = "/api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tls-pin"
	trust := workspace(rbac.PermTrustHostKeys)
	rt.handle("GET "+base, workspace(rbac.PermView), h.with(h.pin))
	rt.handle("POST "+base+"/confirm", trust, h.with(h.confirm))
	rt.handle("DELETE "+base, trust, h.with(h.reset))
	rt.handle("POST "+base+"/scan", workspace(rbac.PermConnect), h.with(h.scan))
}

// with answers 500 when the server was built without a pin service
// (tests).
func (h *tlsPinHandlers) with(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.pins == nil {
			h.internalError(w, "serving TLS pins", errors.New("no TLS pin service configured"))
			return
		}
		fn(w, r)
	}
}

// certJSON is a stored certificate: the pin (fingerprint), the details an
// admin compares, and how the device spoke TLS. Never a key or a secret.
type certJSON struct {
	Fingerprint string    `json:"fingerprint"`
	CertSHA256  string    `json:"certSha256"`
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	Serial      string    `json:"serial"`
	NotBefore   time.Time `json:"notBefore"`
	NotAfter    time.Time `json:"notAfter"`
	KeyType     string    `json:"keyType"`
	// Profile is modern or legacy; Version and Suite are what the device
	// negotiated when it was observed.
	Profile string    `json:"profile"`
	Version string    `json:"version"`
	Suite   string    `json:"suite"`
	At      time.Time `json:"at"`
	// By is the user who observed or pinned it; ByName is their username,
	// shown to admins only.
	By     string  `json:"by"`
	ByName *string `json:"byName,omitempty"`
	// Revision names this exact record; a confirm sends it back.
	Revision string `json:"revision"`
}

// tlsPinJSON is an endpoint's certificate state and what an admin must see
// before confirming a certificate (T45).
type tlsPinJSON struct {
	HostID     string `json:"hostId"`
	HostName   string `json:"hostName"`
	EndpointID string `json:"endpointId"`
	Kind       string `json:"kind"`
	Driver     string `json:"driver"`
	Address    string `json:"address"`
	Port       int    `json:"port"`
	// State is none, pinned, pending (no pin yet) or changed (a pending
	// certificate next to a different pin).
	State      string          `json:"state"`
	Pinned     *certJSON       `json:"pinned"`
	Pending    *certJSON       `json:"pending"`
	BMCProfile *profileRefJSON `json:"bmcProfile"`
}

func pinState(v tlslegacy.PinView) string {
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

func toCertJSON(c *tlslegacy.CertView) *certJSON {
	if c == nil {
		return nil
	}
	return &certJSON{Fingerprint: c.Fingerprint, CertSHA256: c.CertSHA256, Subject: shownName(c.Subject),
		Issuer: shownName(c.Issuer), Serial: c.Serial, NotBefore: c.NotBefore, NotAfter: c.NotAfter, KeyType: c.KeyType,
		Profile: string(c.Profile), Version: c.Version, Suite: c.Suite, At: c.At, By: c.By, Revision: c.Revision}
}

// maxShownName bounds a certificate's subject and issuer in the dialog.
const maxShownName = 256

// shownName is a subject or issuer the device chose, made safe to show
// beside the facts an admin checks: control, format (bidi, zero-width) and
// separator characters other than a space become visible \u{…} escapes,
// and it is cut to maxShownName characters.
func shownName(v string) string {
	var b strings.Builder
	n := 0
	for _, r := range v {
		if n == maxShownName {
			b.WriteString("…")
			break
		}
		n++
		if r != ' ' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Zs) || r == unicode.ReplacementChar) {
			b.WriteString(`\u{` + strconv.FormatInt(int64(r), 16) + `}`)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func toTLSPinJSON(v tlslegacy.PinView) tlsPinJSON {
	out := tlsPinJSON{HostID: v.HostID, HostName: v.HostName, EndpointID: v.EndpointID, Kind: v.Kind, Driver: v.Driver,
		Address: v.Address, Port: v.Port, State: pinState(v), Pinned: toCertJSON(v.Pinned), Pending: toCertJSON(v.Pending)}
	if v.BMCProfile != nil {
		out.BMCProfile = &profileRefJSON{ID: v.BMCProfile.ID, Name: v.BMCProfile.Name, Username: v.BMCProfile.Username}
	}
	return out
}

func (h *tlsPinHandlers) pin(w http.ResponseWriter, r *http.Request) {
	ws, hostID, epID, ok := keyPath(w, r)
	if !ok {
		return
	}
	v, err := h.pins.Pin(r.Context(), actor(r), ws, hostID, epID)
	if err != nil {
		h.pinError(w, "reading TLS pin", err)
		return
	}
	out := toTLSPinJSON(v)
	if out.Pinned != nil || out.Pending != nil {
		names, err := trustedNames(r.Context(), h.authz, h.members, actor(r), ws)
		if err != nil {
			h.internalError(w, "reading member names", err)
			return
		}
		for _, c := range []*certJSON{out.Pinned, out.Pending} {
			if c == nil {
				continue
			}
			if n, ok := names[c.By]; ok {
				c.ByName = &n
			}
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *tlsPinHandlers) confirm(w http.ResponseWriter, r *http.Request) {
	ws, hostID, epID, ok := keyPath(w, r)
	if !ok {
		return
	}
	var body struct {
		Fingerprint string `json:"fingerprint"`
		Revision    string `json:"revision"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.Fingerprint == "" || body.Revision == "" {
		writeError(w, http.StatusBadRequest, "Give the fingerprint and revision of the certificate you checked.")
		return
	}
	if err := h.pins.ConfirmPin(r.Context(), actor(r), ws, hostID, epID, body.Fingerprint, body.Revision); err != nil {
		h.pinError(w, "confirming TLS pin", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *tlsPinHandlers) reset(w http.ResponseWriter, r *http.Request) {
	ws, hostID, epID, ok := keyPath(w, r)
	if !ok {
		return
	}
	if err := h.pins.ResetPin(r.Context(), actor(r), ws, hostID, epID); err != nil {
		h.pinError(w, "resetting TLS pin", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// certScanJSON is a fetched certificate. State is pinned (it matches the
// pin), pending or changed (it now waits for an admin).
type certScanJSON struct {
	Fingerprint string `json:"fingerprint"`
	Profile     string `json:"profile"`
	Version     string `json:"version"`
	Suite       string `json:"suite"`
	State       string `json:"state"`
}

// scan reads the endpoint's certificate without sending a request. At most
// scansPerUser fetches per user each scanWindow, and one at a time per
// endpoint; the service bounds each dial and handshake.
func (h *tlsPinHandlers) scan(w http.ResponseWriter, r *http.Request) {
	ws, hostID, epID, ok := keyPath(w, r)
	if !ok {
		return
	}
	if ok, wait := h.perUser.take(actor(r)); !ok {
		h.logger.Info("certificate fetch throttled", "user_id", actor(r), "reason", "per_user")
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		writeError(w, http.StatusTooManyRequests, msgCertScanLimit)
		return
	}
	key := ws + "\x00" + epID
	if !h.startScan(key) {
		h.logger.Info("certificate fetch throttled", "user_id", actor(r), "reason", "endpoint_busy")
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusTooManyRequests, msgCertScanBusy)
		return
	}
	defer h.endScan(key)
	res, err := h.pins.ScanCertificate(r.Context(), actor(r), ws, hostID, epID)
	out := certScanJSON{Fingerprint: res.Fingerprint, Profile: string(res.Profile), Version: res.Version, Suite: res.Suite}
	switch {
	case err == nil:
		out.State = "pinned"
		writeJSON(w, http.StatusOK, out)
	case errors.Is(err, tlslegacy.ErrPendingNotStored):
		h.internalError(w, "fetching certificate", err)
	case (errors.Is(err, tlslegacy.ErrPinUnconfirmed) || errors.Is(err, tlslegacy.ErrPinChanged)) && res.Fingerprint == "":
		// Refused, but the peer never proved its key: nothing was stored.
		h.logNotAudited("fetching certificate", err)
		writeError(w, http.StatusBadGateway, msgCertNotProven)
	case errors.Is(err, tlslegacy.ErrPinUnconfirmed):
		h.logNotAudited("fetching certificate", err)
		out.State = "pending"
		writeJSON(w, http.StatusOK, out)
	case errors.Is(err, tlslegacy.ErrPinChanged):
		h.logNotAudited("fetching certificate", err)
		out.State = "changed"
		writeJSON(w, http.StatusOK, out)
	default:
		h.pinError(w, "fetching certificate", err)
	}
}

func (h *tlsPinHandlers) startScan(key string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.scanning[key] {
		return false
	}
	h.scanning[key] = true
	return true
}

func (h *tlsPinHandlers) endScan(key string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.scanning, key)
}

func (h *tlsPinHandlers) logNotAudited(doing string, err error) {
	if errors.Is(err, tlslegacy.ErrNotAudited) {
		h.logger.Error("writing audit event", "doing", doing, "err", err)
	}
}

// pinError answers a refusal with its status and a constant message, and
// anything else with 500.
func (h *tlsPinHandlers) pinError(w http.ResponseWriter, doing string, err error) {
	h.logNotAudited(doing, err)
	switch {
	case errors.Is(err, tlslegacy.ErrNotFound), errors.Is(err, rbac.ErrNotMember):
		writeError(w, http.StatusNotFound, msgNoHost)
	case errors.Is(err, rbac.ErrForbidden):
		writeError(w, http.StatusForbidden, "You do not have permission to do this.")
	case errors.Is(err, vault.ErrSealed):
		writeError(w, http.StatusServiceUnavailable, "The vault is sealed.")
	case errors.Is(err, tlslegacy.ErrNoPending):
		writeError(w, http.StatusConflict, msgCertNoPending)
	case errors.Is(err, tlslegacy.ErrFingerprintMismatch):
		writeError(w, http.StatusConflict, msgCertStale)
	case errors.Is(err, tlslegacy.ErrKeyType):
		writeError(w, http.StatusConflict, msgCertKeyType)
	case errors.Is(err, tlslegacy.ErrEndpointChanged):
		writeError(w, http.StatusConflict, msgCertEPChanged)
	case errors.Is(err, tlslegacy.ErrPinRevoked):
		writeError(w, http.StatusConflict, msgCertPinRevoked)
	case errors.Is(err, tlslegacy.ErrDeniedAddress):
		writeError(w, http.StatusConflict, msgDenied)
	case errors.Is(err, tlslegacy.ErrCertificate):
		writeError(w, http.StatusBadGateway, msgCertInvalid)
	case errors.Is(err, tlslegacy.ErrTimeout):
		writeError(w, http.StatusBadGateway, msgCertTimeout)
	case errors.Is(err, tlslegacy.ErrHandshake):
		writeError(w, http.StatusBadGateway, msgCertHandshake)
	case errors.Is(err, tlslegacy.ErrUnreachable):
		writeError(w, http.StatusBadGateway, msgCertUnreachable)
	default:
		h.internalError(w, doing, err)
	}
}

func (h *tlsPinHandlers) internalError(w http.ResponseWriter, doing string, err error) {
	h.logger.Error(doing, "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}
