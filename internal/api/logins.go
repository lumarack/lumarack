package api

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/login"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/redfish"
	"github.com/lumarack/lumarack/internal/core/remotex"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

// Logins is what the HTTP layer needs from the login service (R0.13). The
// services behind it check every right again.
type Logins interface {
	CreateHost(ctx context.Context, actorID, workspaceID string, in inventory.HostSetup, logins []login.Setup) (inventory.CreatedHost, error)
	Set(ctx context.Context, actorID, workspaceID, hostID string, c login.Change) error
	Test(ctx context.Context, actorID, workspaceID, hostID, endpointID string, t login.Typed) error
	PlanKeyInstall(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (sshx.KeyPlan, error)
	InstallKey(ctx context.Context, actorID, workspaceID, hostID, endpointID string, in sshx.KeyInstall) (sshx.KeyInstalled, error)
}

// Bounds on login requests.
const (
	// maxHostLogins is how many logins one new host may come with.
	maxHostLogins = 8
	// loginTestsPerUser bounds one user's tests in loginTestWindow (T157).
	loginTestsPerUser = 10
	loginTestWindow   = time.Minute
	// Refused tests of one login on one endpoint, and of all logins on it,
	// whoever runs them, in any stretch of refusedWindow: fewer than the five
	// failures in a row that commonly lock an account (T157).
	refusedPerLogin    = 3
	refusedPerEndpoint = 4
	refusedWindow      = 15 * time.Minute
)

// hostLoginBody is a login in a request: a stored profile, or a new one with a
// secret or a key to generate. It is never logged or echoed.
type hostLoginBody struct {
	Kind       string  `json:"kind"`
	ProfileID  string  `json:"profileId"`
	Name       string  `json:"name"`
	Username   string  `json:"username"`
	SecretType string  `json:"secretType"`
	Secret     *string `json:"secret"`
	Passphrase *string `json:"passphrase"`
	KeepLocked bool    `json:"keepLocked"`
	Generate   string  `json:"generate"`
	Comment    string  `json:"comment"`
	ForFolder  bool    `json:"forFolder"`
}

// String keeps a stray format verb from printing the secret (T10).
func (hostLoginBody) String() string { return "api.hostLoginBody" }

// GoString implements fmt.GoStringer for %#v.
func (b hostLoginBody) GoString() string { return b.String() }

// Format writes the redacted form for every verb.
func (b hostLoginBody) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, b.String()) }

// LogValue implements slog.LogValuer.
func (b hostLoginBody) LogValue() slog.Value { return slog.StringValue(b.String()) }

// MarshalJSON encodes the redacted form.
func (b hostLoginBody) MarshalJSON() ([]byte, error) { return json.Marshal(b.String()) }

// loginTestBody is a typed login to try once. It is never logged or echoed.
type loginTestBody struct {
	Kind       string  `json:"kind"`
	SecretType string  `json:"secretType"`
	Username   string  `json:"username"`
	Secret     *string `json:"secret"`
	Passphrase *string `json:"passphrase"`
	Unverified bool    `json:"unverified"`
}

// String keeps a stray format verb from printing the secret (T154).
func (loginTestBody) String() string { return "api.loginTestBody" }

// GoString implements fmt.GoStringer for %#v.
func (b loginTestBody) GoString() string { return b.String() }

// Format writes the redacted form for every verb.
func (b loginTestBody) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, b.String()) }

// LogValue implements slog.LogValuer.
func (b loginTestBody) LogValue() slog.Value { return slog.StringValue(b.String()) }

// MarshalJSON encodes the redacted form.
func (b loginTestBody) MarshalJSON() ([]byte, error) { return json.Marshal(b.String()) }

func (b hostLoginBody) secretType() credential.SecretType {
	switch {
	case b.SecretType != "":
		return credential.SecretType(b.SecretType)
	case b.Generate != "":
		return credential.SecretPrivateKey
	}
	return credential.SecretPassword
}

// login returns what the service assigns. The new profile's secret is a copy
// that the service clears.
func (b hostLoginBody) login() login.Login {
	if b.ProfileID != "" {
		return login.Login{ProfileID: b.ProfileID}
	}
	return login.Login{New: &credential.NewProfile{Name: b.Name, Kind: credential.Kind(b.Kind), SecretType: b.secretType(),
		Username: b.Username, Secret: secretBytes(b.Secret), Generate: b.Generate, Comment: b.Comment,
		Passphrase: secretBytes(b.Passphrase), KeepLocked: b.KeepLocked}}
}

// valid refuses what no login can be, before anything reads it.
func (b hostLoginBody) valid() bool {
	typed := b.Secret != nil || b.Generate != "" || b.Username != "" || b.Name != "" || b.Comment != "" || b.Passphrase != nil || b.KeepLocked
	return len(b.ProfileID) <= maxPathID && (b.ProfileID == "" || !typed)
}

const msgLoginForm = "Give a kind and either a stored credential profile or a new login, not both."

// loginHandlers changes and tries the logins of existing hosts.
type loginHandlers struct {
	logins  Logins
	hosts   *inventoryHandlers
	logger  *slog.Logger
	perUser *limiter
	// Refused tests, by endpoint and user name, and by endpoint.
	byLogin, byEndpoint *slidingLimiter

	mu      sync.Mutex
	testing map[string]bool // workspace and endpoint IDs of running tests
}

func newLoginHandlers(l Logins, hosts *inventoryHandlers, logger *slog.Logger, now func() time.Time) *loginHandlers {
	return &loginHandlers{logins: l, hosts: hosts, logger: logger, testing: map[string]bool{},
		perUser:    newLimiter(loginTestsPerUser, loginTestWindow, limiterKeys, now),
		byLogin:    newSlidingLimiter(refusedPerLogin, refusedWindow, limiterKeys, now),
		byEndpoint: newSlidingLimiter(refusedPerEndpoint, refusedWindow, limiterKeys, now)}
}

func (h *loginHandlers) register(rt *router) {
	const host = "/api/workspaces/{workspace}/hosts/{host}"
	// Assigning a login and storing one both need manage_credentials (T45),
	// which only workspace-wide members hold.
	manage := workspace(rbac.PermManageCredentials)
	rt.handle("PUT "+host+"/login", manage, h.with(h.set))
	rt.handle("POST "+host+"/endpoints/{endpoint}/login-test", manage, h.with(h.test))
	rt.handle("GET "+host+"/endpoints/{endpoint}/key-install", manage, h.with(h.planKey))
	rt.handle("POST "+host+"/endpoints/{endpoint}/key-install", manage, h.with(h.installKey))
}

func (h *loginHandlers) with(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.logins == nil {
			h.hosts.internalError(w, "serving logins", errors.New("no login service configured"))
			return
		}
		fn(w, r)
	}
}

// set assigns a login to a host, its folder or a VNC endpoint, and answers
// with the host's settings.
func (h *loginHandlers) set(w http.ResponseWriter, r *http.Request) {
	ws, id, ok := hostPath(w, r)
	if !ok {
		return
	}
	var body struct {
		hostLoginBody
		// EndpointID is the VNC endpoint, for that kind.
		EndpointID string `json:"endpointId"`
		Unverified bool   `json:"unverified"`
		// Inherit takes the host's own login away.
		Inherit bool `json:"inherit"`
	}
	if !decodeJSONMax(w, r, &body, maxCredentialBody) {
		return
	}
	c := login.Change{Kind: credential.Kind(body.Kind), EndpointID: body.EndpointID, ForFolder: body.ForFolder,
		Unverified: body.Unverified}
	named := body.ProfileID != "" || body.Secret != nil || body.Generate != ""
	if !body.valid() || len(body.EndpointID) > maxPathID || body.Inherit == named {
		writeError(w, http.StatusBadRequest, msgLoginForm)
		return
	}
	if !body.Inherit {
		c.Login = body.login()
	}
	if err := h.logins.Set(r.Context(), actor(r), ws, id, c); err != nil {
		h.hosts.inventoryError(w, "changing a host's login", err)
		return
	}
	h.hosts.hostSettings(w, r)
}

// Outcomes of a login test.
const (
	loginAccepted = "accepted"
	loginRefused  = "refused"
	// loginUnclear: the device was reached but the test says nothing about
	// the login.
	loginUnclear = "unclear"
)

type loginTestJSON struct {
	Result  string `json:"result"`
	Message string `json:"message"`
}

// test tries a typed login once. A device's answer is a result; whatever
// kept the test from reaching the login is an error, so that the page never
// calls a password wrong that was not tried.
func (h *loginHandlers) test(w http.ResponseWriter, r *http.Request) {
	ws, hostID, epID, ok := keyPath(w, r)
	if !ok {
		return
	}
	var body loginTestBody
	if !decodeJSONMax(w, r, &body, maxCredentialBody) {
		return
	}
	if body.Secret == nil {
		writeError(w, http.StatusBadRequest, "Enter the password or key to test.")
		return
	}
	if body.SecretType == "" {
		body.SecretType = string(credential.SecretPassword)
	}
	done, ok := h.takeTest(w, actor(r), ws, epID, body.Kind, body.Username)
	if !ok {
		return
	}
	t := login.Typed{Kind: credential.Kind(body.Kind), SecretType: credential.SecretType(body.SecretType),
		Username: body.Username, Secret: secretBytes(body.Secret), Unverified: body.Unverified,
		Passphrase: secretBytes(body.Passphrase)}
	defer clear(t.Secret)
	defer clear(t.Passphrase)
	var err error
	defer func() { done(err) }()
	err = h.logins.Test(r.Context(), actor(r), ws, hostID, epID, t)
	h.answer(w, err)
}

// takeTest applies the limits on trying logins (T157), or answers 429. The
// caller defers done, which takes the outcome.
func (h *loginHandlers) takeTest(w http.ResponseWriter, actorID, ws, epID, kind, username string) (done func(error), ok bool) {
	if ok, wait := h.perUser.take(actorID); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		writeError(w, http.StatusTooManyRequests, "Too many login tests. Wait a minute: many wrong logins can lock an account.")
		return nil, false
	}
	key := ws + "\x00" + epID
	if !h.start(key) {
		writeError(w, http.StatusTooManyRequests, "A login test for this endpoint is already running.")
		return nil, false
	}
	counted, ok, wait := h.count(key, kind, username)
	if !ok {
		h.end(key)
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		writeError(w, http.StatusTooManyRequests,
			"This device refused several logins. Wait 15 minutes before the next test: more wrong ones can lock the account.")
		return nil, false
	}
	return func(err error) {
		counted(err)
		h.end(key)
	}, true
}

// takeTyped counts a login that is typed for a connection with the tests of
// logins: they lock the same accounts (T222).
func (h *loginHandlers) takeTyped(ws, epID, username string) (done func(error), ok bool) {
	done, ok, _ = h.count(ws+"\x00"+epID, string(credential.KindSSH), username)
	return done, ok
}

// count applies the limits on refused logins at an endpoint. A login is counted
// before the try and given back only when it worked or was never sent.
func (h *loginHandlers) count(key, kind, username string) (done func(error), ok bool, wait time.Duration) {
	// Many devices ignore the case of a user name.
	name := sha256.Sum256([]byte(kind + "\x00" + strings.ToLower(username)))
	loginKey := key + "\x00" + string(name[:])
	for _, l := range []struct {
		l   *slidingLimiter
		key string
	}{{h.byLogin, loginKey}, {h.byEndpoint, key}} {
		if ok, wait := l.l.take(l.key); !ok {
			if l.l == h.byEndpoint {
				h.byLogin.refund(loginKey)
			}
			return nil, false, wait
		}
	}
	return func(err error) {
		if !refusedTest(err) && !unclearTest(err) {
			h.byLogin.refund(loginKey)
			h.byEndpoint.refund(key)
		}
	}, true, 0
}

func (h *loginHandlers) start(key string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.testing[key] {
		return false
	}
	h.testing[key] = true
	return true
}

func (h *loginHandlers) end(key string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.testing, key)
}

// refusedTest says that the device itself refused the login.
func refusedTest(err error) bool {
	if _, hop := errors.AsType[*sshx.JumpHopError](err); hop {
		return false
	}
	return errors.Is(err, sshx.ErrAuthFailed) || errors.Is(err, redfish.ErrAuth) || remotex.Code(err) == "password_rejected"
}

// unclearTest says that the login was sent and nobody knows how the device
// counted it.
func unclearTest(err error) bool {
	return errors.Is(err, sshx.ErrTestUnclear) || errors.Is(err, redfish.ErrTestUnclear) || errors.Is(err, remotex.ErrTestUnclear)
}

// testResult is what a test that reached the device says about the login.
func testResult(err error) (loginTestJSON, bool) {
	if _, hop := errors.AsType[*sshx.JumpHopError](err); hop {
		return loginTestJSON{}, false
	}
	switch {
	case err == nil:
		return loginTestJSON{loginAccepted, "The login works."}, true
	case errors.Is(err, sshx.ErrPasswordNeeded):
		return loginTestJSON{loginAccepted, "The host takes the key, and wants a password as well. Lumarack asks for it when you connect."}, true
	case refusedTest(err):
		return loginTestJSON{loginRefused, "The device refused this login. It was tried once."}, true
	case errors.Is(err, sshx.ErrUnasked), errors.Is(err, redfish.ErrUnasked), errors.Is(err, remotex.ErrUnasked):
		return loginTestJSON{loginUnclear, "The device did not ask for this login, so the test says nothing about it."}, true
	case unclearTest(err):
		return loginTestJSON{loginUnclear, "The device did not say whether it accepts the login, so the test says nothing about this login."}, true
	case errors.Is(err, redfish.ErrNoRedfish), errors.Is(err, redfish.ErrInvalid), errors.Is(err, redfish.ErrBMC):
		return loginTestJSON{loginUnclear, "This BMC does not answer over Redfish, so the login cannot be tested here. Save it and open the panel."}, true
	}
	return loginTestJSON{}, false
}

func (h *loginHandlers) answer(w http.ResponseWriter, err error) {
	if errors.Is(err, sshx.ErrNotAudited) || errors.Is(err, redfish.ErrNotAudited) {
		h.logger.Error("writing audit event", "doing", "testing a login", "err", err)
	}
	if hop, ok := errors.AsType[*sshx.JumpHopError](err); ok {
		msg := "A jump host in front of this host could not be used, so the login was not tried."
		if errors.Is(hop, sshx.ErrAuthFailed) {
			msg = "A jump host refused its own login, so this one was not tried."
		}
		writeError(w, http.StatusBadGateway, msg)
		return
	}
	if res, ok := testResult(err); ok {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, res)
		return
	}
	switch {
	case errors.Is(err, sshx.ErrHostKeyUnconfirmed), errors.Is(err, sshx.ErrHostKeyChanged):
		writeError(w, http.StatusConflict, "The host key is not confirmed, so nothing was sent. Check the host key first, then test again.")
	case errors.Is(err, redfish.ErrPin):
		writeError(w, http.StatusConflict, "The certificate is not confirmed, so nothing was sent. Check the certificate first, then test again.")
	case errors.Is(err, redfish.ErrBusy), errors.Is(err, redfish.ErrRateLimited):
		writeError(w, http.StatusTooManyRequests, "This BMC was used a moment ago. Wait ten seconds and test again.")
	case errors.Is(err, redfish.ErrUnreachable), errors.Is(err, redfish.ErrTimeout):
		writeError(w, http.StatusBadGateway, "The BMC cannot be reached.")
	case errors.Is(err, redfish.ErrNotFound), errors.Is(err, rbac.ErrNotVisible):
		writeError(w, http.StatusNotFound, msgNoHost)
	case errors.Is(err, redfish.ErrClosing):
		writeError(w, http.StatusServiceUnavailable, "The server is shutting down.")
	case errors.Is(err, login.ErrNoTester):
		writeError(w, http.StatusBadRequest, "A login of this kind cannot be tested.")
	default:
		if status, msg, ok := credentialRefusal(err); ok {
			writeError(w, status, msg)
			return
		}
		if status, code, msg := remoteRefusal(err); code != "internal" {
			writeError(w, status, msg)
			return
		}
		h.hosts.internalError(w, "testing a login", err)
	}
}
