package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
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
	"github.com/lumarack/lumarack/internal/core/credential/keyfile"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

// What a pane asks for while it connects (R0.19): the passphrase of a locked
// key (T221), and a login where none is stored (T222). A login comes in a
// request of its own, never in an address, waits in memory for the one
// connection it was typed for, and is used up by it.

const (
	// askedProtocol prefixes the ticket of a typed login in
	// Sec-WebSocket-Protocol.
	askedProtocol = "lumarack.login."
	askedTTL      = time.Minute
	askedBytes    = 32
	// maxAsked bounds all waiting logins, maxAskedPerUser one user's.
	maxAsked        = 1000
	maxAskedPerUser = 20
	// askedPerUser bounds what one user sends to these routes a minute:
	// opening a key costs memory and time.
	askedPerUser = 30
	askedWindow  = time.Minute
	// desktopKeySession names the desktop app's one session for opened keys.
	// Its login session is renewed after an idle hour; the user in front of it
	// stays the same, so their keys stay open until Lock or Quit (T221).
	desktopKeySession = "desktop"
)

// SSHAsks is what the routes need from the sshx service. It checks connect
// again and audits every attempt.
type SSHAsks interface {
	OpenKey(ctx context.Context, actorID, workspaceID, hostID, profileID string, passphrase []byte) error
	HoldPassword(ctx context.Context, actorID, workspaceID, hostID, endpointID, profileID string, password []byte) error
}

// askedLogin is a login that was typed for one connection.
type askedLogin struct {
	user, session, ws, host, ep string
	login                       credential.Credential
	timer                       *time.Timer
}

// String keeps the secret out of a stray format verb (T10).
func (askedLogin) String() string { return "api.askedLogin" }

// GoString implements fmt.GoStringer for %#v.
func (a askedLogin) GoString() string { return a.String() }

// askedLogins are the typed logins that wait for their connection. Only each
// ticket's SHA-256 is kept.
type askedLogins struct {
	mu      sync.Mutex
	pending map[[sha256.Size]byte]*askedLogin
}

func newAskedLogins() *askedLogins {
	return &askedLogins{pending: map[[sha256.Size]byte]*askedLogin{}}
}

var errTooManyAsked = errors.New("too many typed logins wait for a connection")

// issue keeps a, whose secret it now owns, and returns its ticket.
func (l *askedLogins) issue(a *askedLogin) (string, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, p := range l.pending {
		if p.user == a.user {
			n++
		}
	}
	if len(l.pending) >= maxAsked || n >= maxAskedPerUser {
		a.login.Clear()
		return "", errTooManyAsked
	}
	var raw [askedBytes]byte
	_, _ = rand.Read(raw[:]) // never fails (crypto/rand)
	v := base64.RawURLEncoding.EncodeToString(raw[:])
	k := sha256.Sum256([]byte(v))
	l.pending[k] = a
	a.timer = time.AfterFunc(askedTTL, func() { l.discard(k, a) })
	return v, nil
}

func (l *askedLogins) discard(k [sha256.Size]byte, a *askedLogin) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.pending[k] == a {
		delete(l.pending, k)
		a.login.Clear()
	}
}

// take uses up the ticket v and returns its login if it was typed for this
// user, session and endpoint. The caller clears it.
func (l *askedLogins) take(v, user, session, ws, host, ep string) (*credential.Credential, bool) {
	if len(v) != base64.RawURLEncoding.EncodedLen(askedBytes) {
		return nil, false
	}
	k := sha256.Sum256([]byte(v))
	l.mu.Lock()
	a, ok := l.pending[k]
	delete(l.pending, k)
	l.mu.Unlock()
	if !ok {
		return nil, false
	}
	a.timer.Stop()
	eq := func(a, b string) int { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) }
	if eq(a.user, user)&eq(a.session, session)&eq(a.ws, ws)&eq(a.host, host)&eq(a.ep, ep) != 1 {
		a.login.Clear()
		return nil, false
	}
	return &a.login, true
}

// closeSession drops what a session typed; "" drops everything.
func (l *askedLogins) closeSession(ref string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, a := range l.pending {
		if ref == "" || a.session == ref {
			a.timer.Stop()
			a.login.Clear()
			delete(l.pending, k)
		}
	}
}

// askedTicket returns the ticket that an upgrade offers as a subprotocol.
// offered without ok means more than one.
func askedTicket(r *http.Request) (v string, offered, ok bool) {
	for _, h := range r.Header.Values("Sec-WebSocket-Protocol") {
		for _, p := range strings.Split(h, ",") {
			t, is := strings.CutPrefix(strings.TrimSpace(p), askedProtocol)
			if !is {
				continue
			}
			if offered {
				return "", true, false
			}
			v, offered = t, true
		}
	}
	return v, offered, offered
}

// passphraseBody and typedLoginBody are never logged or echoed.
type passphraseBody struct {
	ProfileID  string `json:"profileId"`
	Passphrase string `json:"passphrase"`
	// Password is what a server wants after the key (ssh-password).
	Password string `json:"password"`
}

// String keeps a stray format verb from printing the passphrase (T10).
func (passphraseBody) String() string { return "api.passphraseBody" }

// GoString implements fmt.GoStringer for %#v.
func (b passphraseBody) GoString() string { return b.String() }

// Format writes the redacted form for every verb.
func (b passphraseBody) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, b.String()) }

// LogValue implements slog.LogValuer.
func (b passphraseBody) LogValue() slog.Value { return slog.StringValue(b.String()) }

// MarshalJSON encodes the redacted form.
func (b passphraseBody) MarshalJSON() ([]byte, error) { return json.Marshal(b.String()) }

type typedLoginBody struct {
	Username   string  `json:"username"`
	SecretType string  `json:"secretType"`
	Secret     string  `json:"secret"`
	Passphrase *string `json:"passphrase"`
	// Password is what a server wants after the key.
	Password *string `json:"password"`
}

// String keeps a stray format verb from printing the secret (T10).
func (typedLoginBody) String() string { return "api.typedLoginBody" }

// GoString implements fmt.GoStringer for %#v.
func (b typedLoginBody) GoString() string { return b.String() }

// Format writes the redacted form for every verb.
func (b typedLoginBody) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, b.String()) }

// LogValue implements slog.LogValuer.
func (b typedLoginBody) LogValue() slog.Value { return slog.StringValue(b.String()) }

// MarshalJSON encodes the redacted form.
func (b typedLoginBody) MarshalJSON() ([]byte, error) { return json.Marshal(b.String()) }

// askHandlers takes what panes ask for, and shows a key file before it is
// stored.
type askHandlers struct {
	ssh     SSHAsks
	logins  *askedLogins
	logger  *slog.Logger
	perUser *limiter
}

func (h *askHandlers) register(rt *router) {
	const host = "/api/workspaces/{workspace}/hosts/{host}"
	connect := workspace(rbac.PermConnect).scopedHost("host")
	rt.handle("POST "+host+"/ssh-key/open", connect, h.openKey)
	rt.handle("POST "+host+"/endpoints/{endpoint}/ssh-password", connect, h.holdPassword)
	rt.handle("POST "+host+"/endpoints/{endpoint}/typed-login", connect, h.typedLogin)
	rt.handle("POST /api/workspaces/{workspace}/credential-profiles/inspect-key", workspace(rbac.PermManageCredentials), h.inspect)
}

func (h *askHandlers) limited(w http.ResponseWriter, r *http.Request) bool {
	ok, wait := h.perUser.take(actor(r))
	if !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		writeErrorCode(w, http.StatusTooManyRequests, "rate", "Too many attempts. Wait a minute and try again.")
	}
	return !ok
}

// openKey opens the locked key that a host needs, for this session.
func (h *askHandlers) openKey(w http.ResponseWriter, r *http.Request) {
	ws, hostID, ok := hostPath(w, r)
	if !ok {
		return
	}
	var body passphraseBody
	if !decodeJSONMax(w, r, &body, maxCredentialBody) {
		return
	}
	if body.ProfileID == "" || len(body.ProfileID) > maxPathID {
		writeError(w, http.StatusNotFound, msgNoProfile)
		return
	}
	if h.ssh == nil {
		h.internal(w, "opening an SSH key", errors.New("no sshx service configured"))
		return
	}
	if h.limited(w, r) {
		return
	}
	passphrase := []byte(body.Passphrase)
	defer clear(passphrase)
	err := h.ssh.OpenKey(r.Context(), actor(r), ws, hostID, body.ProfileID, passphrase)
	if errors.Is(err, credential.ErrNotAudited) || errors.Is(err, sshx.ErrNotAudited) {
		h.logger.Error("writing audit event", "doing", "opening an SSH key", "err", err)
	}
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, credential.ErrKeyPassphrase):
		writeErrorCode(w, http.StatusBadRequest, "key_passphrase", "This passphrase does not open the key.")
	case errors.Is(err, credential.ErrKeyTries):
		w.Header().Set("Retry-After", "60")
		writeErrorCode(w, http.StatusTooManyRequests, "rate", "Too many wrong passphrases. Wait a minute and try again.")
	case errors.Is(err, credential.ErrKeyNotLocked):
		// Someone changed how it is stored: connecting again needs nothing.
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, sshx.ErrNotFound):
		writeError(w, http.StatusNotFound, msgNoProfile)
	default:
		if status, msg, ok := credentialRefusal(err); ok {
			writeError(w, status, msg)
			return
		}
		h.internal(w, "opening an SSH key", err)
	}
}

// holdPassword keeps the password that a server wants after the key, for this
// session (T226). The endpoint may be a jump host's.
func (h *askHandlers) holdPassword(w http.ResponseWriter, r *http.Request) {
	ws, hostID, epID, ok := keyPath(w, r)
	if !ok {
		return
	}
	var body passphraseBody
	if !decodeJSONMax(w, r, &body, maxCredentialBody) {
		return
	}
	if body.ProfileID == "" || len(body.ProfileID) > maxPathID {
		writeError(w, http.StatusNotFound, msgNoProfile)
		return
	}
	if h.ssh == nil {
		h.internal(w, "keeping a second password", errors.New("no sshx service configured"))
		return
	}
	if h.limited(w, r) {
		return
	}
	password := []byte(body.Password)
	defer clear(password)
	err := h.ssh.HoldPassword(r.Context(), actor(r), ws, hostID, epID, body.ProfileID, password)
	if errors.Is(err, credential.ErrNotAudited) || errors.Is(err, sshx.ErrNotAudited) {
		h.logger.Error("writing audit event", "doing", "keeping a second password", "err", err)
	}
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, credential.ErrPasswordTries):
		w.Header().Set("Retry-After", "900")
		writeErrorCode(w, http.StatusTooManyRequests, "rate", "Hosts refused several passwords for this login. Wait 15 minutes: more wrong ones can lock the account.")
	case errors.Is(err, sshx.ErrNotFound):
		writeError(w, http.StatusNotFound, msgNoProfile)
	default:
		if status, msg, ok := credentialRefusal(err); ok {
			writeError(w, status, msg)
			return
		}
		h.internal(w, "keeping a second password", err)
	}
}

// typedLogin keeps a typed login for the one connection that names its ticket.
func (h *askHandlers) typedLogin(w http.ResponseWriter, r *http.Request) {
	ws, hostID, epID, ok := keyPath(w, r)
	if !ok {
		return
	}
	var body typedLoginBody
	if !decodeJSONMax(w, r, &body, maxCredentialBody) || h.limited(w, r) {
		return
	}
	if body.SecretType == "" {
		body.SecretType = string(credential.SecretPassword)
	}
	secret, passphrase := []byte(body.Secret), secretBytes(body.Passphrase)
	second := secretBytes(body.Password)
	defer clear(secret)
	defer clear(passphrase)
	defer clear(second)
	c, err := credential.TypedLogin(credential.KindSSH, credential.SecretType(body.SecretType), body.Username, secret, passphrase)
	if err == nil {
		key := c
		if c, err = c.WithSecond(second); err != nil {
			key.Clear()
		}
	}
	if err != nil {
		h.keyRefused(w, "reading a typed login", err)
		return
	}
	live, _ := liveFrom(r.Context())
	v, err := h.logins.issue(&askedLogin{user: actor(r), session: live.key, ws: ws, host: hostID, ep: epID, login: c})
	if err != nil {
		writeErrorCode(w, http.StatusTooManyRequests, "rate", "Too many logins wait for their connection. Wait a minute and try again.")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"ticket": v})
}

type keyFileJSON struct {
	Format      string `json:"format"`
	Type        string `json:"type"`
	Bits        int    `json:"bits"`
	Fingerprint string `json:"fingerprint"`
	Comment     string `json:"comment"`
	Locked      bool   `json:"locked"`
	Opened      bool   `json:"opened"`
}

// inspect shows the type and fingerprint of a key file, and with the
// passphrase of a locked one also proves it. Nothing is stored.
func (h *askHandlers) inspect(w http.ResponseWriter, r *http.Request) {
	var body typedLoginBody
	if !decodeJSONMax(w, r, &body, maxCredentialBody) || h.limited(w, r) {
		return
	}
	file, passphrase := []byte(body.Secret), secretBytes(body.Passphrase)
	defer clear(file)
	defer clear(passphrase)
	k, err := credential.InspectKey(file, passphrase)
	if err != nil {
		h.keyRefused(w, "reading a key file", err)
		return
	}
	writeJSON(w, http.StatusOK, keyFileJSON{Format: k.Format, Type: k.Type, Bits: k.Bits, Fingerprint: k.Fingerprint, Comment: k.Comment,
		Locked: k.Locked, Opened: k.Opened})
}

// keyRefused answers a key or login that cannot be used, saying whether its
// passphrase is at fault.
func (h *askHandlers) keyRefused(w http.ResponseWriter, doing string, err error) {
	status, msg, ok := credentialRefusal(err)
	switch {
	case !ok:
		h.internal(w, doing, err)
	case errors.Is(err, keyfile.ErrPassphrase), errors.Is(err, keyfile.ErrNeedsPassphrase):
		writeErrorCode(w, status, "key_passphrase", msg)
	default:
		writeError(w, status, msg)
	}
}

func (h *askHandlers) internal(w http.ResponseWriter, doing string, err error) {
	h.logger.Error(doing, "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}

// keyFileMessage says why a key file cannot be used, in constant words.
func keyFileMessage(err error) (string, bool) {
	for _, c := range []struct {
		err error
		msg string
	}{
		{keyfile.ErrNeedsPassphrase, "This key file is protected with a passphrase. Enter it."},
		{keyfile.ErrPassphrase, "The passphrase does not open this key file, or the file was changed."},
		{keyfile.ErrFormat, "This is not a private key file that Lumarack can read. Use a PuTTY .ppk file or an OpenSSH private key."},
		{keyfile.ErrDamaged, "The key file is damaged."},
		{keyfile.ErrKeyType, "The key must be Ed25519, or RSA of 2048 to 8192 bits."},
		{keyfile.ErrArgon2d, "This .ppk file uses Argon2d, which Lumarack cannot read. Open it in PuTTYgen and save it again with Argon2id."},
		{keyfile.ErrTooCostly, "Opening this key file would take too much memory or time. Save it again in PuTTYgen with its usual settings."},
		{keyfile.ErrOldPEM, "This key file has the old PEM protection, which is weak. Save it again with ssh-keygen -p, then import it."},
		{keyfile.ErrCipher, "This key file is protected in a way that Lumarack cannot read. Save it again with PuTTYgen or ssh-keygen."},
	} {
		if errors.Is(err, c.err) {
			return c.msg, true
		}
	}
	return "", false
}

// askedFor holds a request's typed login until a connection takes it.
type askedFor struct {
	mu    sync.Mutex
	login *credential.Credential
}

type askedForKey struct{}

// takeAsked returns the login typed for the request of ctx, once.
func takeAsked(ctx context.Context) *credential.Credential {
	a, _ := ctx.Value(askedForKey{}).(*askedFor)
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	c := a.login
	a.login = nil
	return c
}

// errLoginTicket means that a typed login waited too long or was used.
var errLoginTicket = errors.New("the typed login is no longer waiting")

// errLoginRefused is a refusal of a typed login, errLoginLimit too many.
var (
	errLoginRefused = errors.New("the host refused the typed login")
	// errLoginMethod: the host takes no login of that kind. It was not sent.
	errLoginMethod = errors.New("the host does not take this kind of login")
	errLoginLimit  = errors.New("too many refused logins on this host")
)

// typedTries counts typed logins that a host refused together with the tests
// of logins, since they lock the same accounts (T157, T222).
type typedTries interface {
	takeTyped(ws, epID, username string) (done func(error), ok bool)
}

// tryTyped runs open with login and counts it.
func tryTyped(tries typedTries, ws, ep string, login *credential.Credential, open func() error) error {
	if login == nil {
		return open()
	}
	done := func(error) {}
	if tries != nil {
		var ok bool
		if done, ok = tries.takeTyped(ws, ep, login.Username); !ok {
			return errLoginLimit
		}
	}
	err := open()
	done(err)
	if refusedTest(err) {
		return errors.Join(errLoginRefused, err)
	}
	// A jump host's own login is not the typed one.
	if _, jump := errors.AsType[*sshx.JumpHopError](err); jump {
		return err
	}
	if errors.Is(err, sshx.ErrNoPassword) || errors.Is(err, sshx.ErrNoKeyLogin) {
		return errors.Join(errLoginMethod, err)
	}
	return err
}
