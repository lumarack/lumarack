package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/oidc"
	"github.com/lumarack/lumarack/internal/core/vaultkeys"
)

// A stored password is shown, and an encrypted backup (which holds them all)
// made, only for someone who has just proved again who they are (R0.15, T189): with the vault passphrase on the desktop, which has
// no login, and on a server with the login password, and a code for an
// account with a second factor. An account that signs in only through a
// provider confirms there.

const (
	// confirmGrace is how long one confirmation holds for the session, so
	// that looking up a few passwords in a row asks once. It is short enough
	// that an unlocked page left behind asks again.
	confirmGrace = 5 * time.Minute
	// actionRevealConfirm names the check in events.
	actionRevealConfirm = "reveal_confirm"
	// maxConfirmations bounds the remembered sessions.
	maxConfirmations = 10000

	codeConfirmRequired = "confirm_required"
	codeWrongAnswer     = "confirm_method"
)

// confirmations remembers, in memory, which sessions confirmed and when.
type confirmations struct {
	now func() time.Time
	mu  sync.Mutex
	at  map[string]time.Time
	// drops counts the drops, so that a proof still being checked when its
	// session was locked or signed out is not remembered afterwards.
	drops uint64
}

func newConfirmations(now func() time.Time) *confirmations {
	return &confirmations{now: now, at: map[string]time.Time{}}
}

// begin is taken before a proof is checked, for grantSince.
func (c *confirmations) begin() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.drops
}

// grant remembers that the session ref confirmed now.
func (c *confirmations) grant(ref string) { c.grantSince(ref, c.begin()) }

// grantSince is grant for a proof whose check started at begin. It does
// nothing if any session was dropped since; that one asks again.
func (c *confirmations) grantSince(ref string, begun uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ref == "" || begun != c.drops {
		return
	}
	now := c.now()
	for k, t := range c.at {
		if now.Sub(t) >= confirmGrace || now.Before(t) {
			delete(c.at, k)
		}
	}
	if len(c.at) < maxConfirmations {
		c.at[ref] = now
	}
}

func (c *confirmations) valid(ref string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.at[ref]
	now := c.now()
	return ok && ref != "" && now.Sub(t) < confirmGrace && !now.Before(t)
}

func (c *confirmations) drop(ref string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.at, ref)
	c.drops++
}

// confirmBody is a proof of who the user is. It formats and logs redacted.
type confirmBody struct {
	Passphrase string `json:"passphrase"`
	Password   string `json:"password"`
	Code       string `json:"code"`
}

func (b confirmBody) String() string { return "api.confirmBody{" + redacted + "}" }

// GoString implements fmt.GoStringer for %#v.
func (b confirmBody) GoString() string { return b.String() }

// LogValue implements slog.LogValuer.
func (b confirmBody) LogValue() slog.Value { return slog.StringValue(b.String()) }

// Format writes the redacted form for every verb.
func (b confirmBody) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, b.String()) }

// MarshalJSON encodes the redacted form.
func (b confirmBody) MarshalJSON() ([]byte, error) { return json.Marshal(b.String()) }

func (c *confirmer) register(rt *router) {
	rt.handle("POST /api/confirm/provider", authenticated(), c.atProvider)
}

// confirmer asks for a confirmation and checks it.
type confirmer struct {
	desktop bool
	grants  *confirmations
	vault   *vaultHandlers
	auth    *authHandlers
	totp    *totpHandlers
	oidc    OIDC // nil: no provider to confirm at
	starts  *limiter
	logger  *slog.Logger
}

// way is how a user confirms: "passphrase", "password", "password_code",
// "directory", "directory_code", "provider", or "none" when there is no way.
type way struct {
	Method       string `json:"method"`
	Provider     string `json:"provider,omitempty"`
	ProviderName string `json:"providerName,omitempty"`
}

func (c *confirmer) way(ctx context.Context) (way, error) {
	if c.desktop {
		return way{Method: "passphrase"}, nil
	}
	if c.totp.tf == nil {
		return way{}, errors.New("no two-factor service configured")
	}
	sess, _ := sessionFrom(ctx)
	st, err := c.totp.tf.TOTPStatus(ctx, sess.User.ID)
	if err != nil {
		return way{}, err
	}
	usable := st.DirectoryPassword
	if st.HasPassword && !usable {
		if usable, err = c.totp.tf.MayUsePassword(ctx, sess.User.ID); err != nil {
			return way{}, err
		}
	}
	if usable {
		m := "password"
		if st.DirectoryPassword {
			m = "directory"
		}
		if st.Enabled {
			m += "_code"
		}
		return way{Method: m}, nil
	}
	if ext := sess.User.External; c.oidc != nil && ext != nil {
		for _, p := range c.oidc.Providers() {
			if p.ID == ext.Provider {
				return way{Method: "provider", Provider: p.ID, ProviderName: p.Name}, nil
			}
		}
	}
	return way{Method: "none"}, nil
}

// ask answers which confirmation is needed.
func (c *confirmer) ask(w http.ResponseWriter, r *http.Request) {
	how, err := c.way(r.Context())
	if err != nil {
		c.auth.internalError(w, "asking for a confirmation", err)
		return
	}
	msg := "Confirm that it is you first."
	if how.Method == "none" {
		msg = "Your account has no password and no sign-in provider to confirm with. Ask an instance admin for one."
	}
	writeJSON(w, http.StatusForbidden, struct {
		Error string `json:"error"`
		Code  string `json:"code"`
		way
	}{msg, codeConfirmRequired, how})
}

// confirmed checks the proof in body, if there is one, and returns how the
// user confirmed: now, earlier in this session, or not ("", true). On false it
// has answered a refusal.
func (c *confirmer) confirmed(w http.ResponseWriter, r *http.Request, body confirmBody) (credential.Confirmation, bool) {
	ctx := r.Context()
	live, _ := liveFrom(ctx)
	if body == (confirmBody{}) {
		if c.grants.valid(live.key) {
			return credential.ConfirmedEarlier, true
		}
		return "", true
	}
	how, err := c.way(ctx)
	if err != nil {
		c.auth.internalError(w, "checking a confirmation", err)
		return "", false
	}
	begun := c.grants.begin()
	var by credential.Confirmation
	var ok bool
	switch how.Method {
	case "passphrase":
		by = credential.ConfirmedPassphrase
		ok = c.vault.prove(w, r, vaultkeys.ActionConfirm, func(ctx context.Context, a vaultkeys.Actor) error {
			return c.vault.keys.ConfirmPassphrase(ctx, a, []byte(body.Passphrase))
		})
	case "password", "directory":
		by, ok = credential.ConfirmedPassword, c.password(w, r, body.Password)
	case "password_code", "directory_code":
		by = credential.ConfirmedSecondFactor
		ok = c.totp.reauthenticatedWith(w, r, actionRevealConfirm, reauthBody{Password: body.Password, Code: body.Code},
			func(userID string, password []byte, code, ip string) error {
				return c.totp.tf.VerifySecondFactor(ctx, userID, password, code, ip)
			})
	default:
		writeErrorCode(w, http.StatusConflict, codeWrongAnswer, "Your account confirms in another way. Try again.")
		return "", false
	}
	if !ok {
		return "", false
	}
	c.grants.grantSince(live.key, begun)
	return by, true
}

// password checks the login password of an account without a second factor,
// under the limits of a login. Its success is an event too, or it does not
// count (G4).
func (c *confirmer) password(w http.ResponseWriter, r *http.Request, password string) bool {
	ctx := r.Context()
	sess, ev := c.totp.event(r, actionRevealConfirm)
	pairTry, userTry, ok := c.auth.admit(ctx, w, ev, ev.IP+"\x00"+ev.UserHash)
	if !ok {
		return false
	}
	defer c.totp.leaveFor(ctx, sess.User.ID)()
	err := c.totp.tf.Reauthenticate(ctx, sess.User.ID, []byte(password))
	if errors.Is(err, auth.ErrInvalidCredentials) {
		c.auth.reportFailure(ctx, ev)
		if userTry.lockedNow || pairTry.lockedNow {
			ev.Result = ResultLockout
			c.auth.emit(ctx, ev)
		}
		writeErrorCode(w, http.StatusForbidden, codeWrongPassword, "The password is wrong.")
		return false
	}
	c.auth.giveBack(pairTry, userTry)
	c.auth.byIP.refund(ev.IP)
	if err == nil {
		ev.Result = ResultSuccess
		err = c.auth.events.AuthEvent(ctx, ev)
	}
	if err != nil {
		c.totp.fail(w, "checking a confirmation", err)
		return false
	}
	return true
}

// confirmPages are the pages the provider's callback returns to, by the name
// of what the confirmation is for. The browser sends the name, never a path.
var confirmPages = map[string]string{"": "/credentials", "backup": "/admin", "address": "/"}

// atProvider sends a user without a password to their sign-in provider, to
// authenticate there again. The callback remembers the confirmation.
func (c *confirmer) atProvider(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var body struct {
		For string `json:"for"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if _, ok := confirmPages[body.For]; !ok {
		writeError(w, http.StatusBadRequest, "Send what the confirmation is for.")
		return
	}
	how, err := c.way(ctx)
	if err != nil {
		c.auth.internalError(w, "starting a confirmation", err)
		return
	}
	if how.Method != "provider" {
		writeErrorCode(w, http.StatusConflict, codeWrongAnswer, "Your account confirms in another way. Try again.")
		return
	}
	sess, _ := sessionFrom(ctx)
	live, _ := liveFrom(ctx)
	if ok, wait := c.starts.take(sess.User.ID); !ok {
		tooMany(w, wait)
		return
	}
	authURL, handle, err := c.oidc.StartConfirm(ctx, how.Provider, sess.User.ID, live.key, body.For)
	switch {
	case err == nil:
		setOIDCCookie(w, handle)
		writeJSON(w, http.StatusOK, map[string]string{"url": authURL})
	case errors.Is(err, oidc.ErrBusy):
		writeError(w, http.StatusServiceUnavailable, "Too many sign-ins are pending. Try again in a minute.")
	case oidc.IsUnavailable(err):
		writeError(w, http.StatusBadGateway, "The sign-in provider cannot be reached.")
	default:
		c.auth.internalError(w, "starting a confirmation", err)
	}
}
