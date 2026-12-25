package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	"github.com/lumarack/lumarack/internal/core/auth"
)

// ActionPasswordChange is the auth event action for POST /api/password; it
// is audited as auth.password_change, like the core's success event.
const ActionPasswordChange = "password_change"

// passwordBody is the POST /api/password request. It formats and logs
// redacted.
type passwordBody struct {
	CurrentPassword string `json:"currentPassword"`
	NewPassword     string `json:"newPassword"`
}

func (b passwordBody) String() string {
	return fmt.Sprintf("api.passwordBody{CurrentPassword:%s NewPassword:%s}", redacted, redacted)
}

// GoString implements fmt.GoStringer for %#v.
func (b passwordBody) GoString() string { return b.String() }

// LogValue implements slog.LogValuer.
func (b passwordBody) LogValue() slog.Value {
	return slog.GroupValue(slog.String("current_password", redacted), slog.String("new_password", redacted))
}

// Format writes the redacted form for every verb (%d, %x and the rest).
func (b passwordBody) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, b.String()) }

// MarshalJSON encodes the redacted form.
func (b passwordBody) MarshalJSON() ([]byte, error) { return json.Marshal(b.String()) }

// changePassword lets a signed-in user replace their password. Wrong
// current passwords count against the same backoffs and lockout as failed
// logins for that user, so a stolen session guesses no faster than the
// login form. On success every session of the user ends and the caller
// gets a new one.
func (h *authHandlers) changePassword(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r.Context())
	var req passwordBody
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	ip := clientIP(r)
	uh := h.users.hash(sess.User.Username)
	ev := AuthEvent{Action: ActionPasswordChange, IP: ip, UserHash: uh, UserID: sess.User.ID}

	pairTry, userTry, ok := h.admit(ctx, w, ev, ip+"\x00"+uh)
	if !ok {
		return
	}
	defer h.leave()

	live, _ := liveFrom(ctx)
	token, newSess, err := h.auth.ChangePassword(ctx, sess.User.ID, live.key, []byte(req.CurrentPassword), []byte(req.NewPassword), ip)
	switch {
	case err == nil:
		// The success event was written with the change.
		if h.onRenew != nil {
			h.onRenew(live.key)
		}
		h.byIP.refund(ip)
		h.byPair.reset(ip + "\x00" + uh)
		h.byUser.refund(userTry)
		setSessionCookie(w, token)
		writeJSON(w, http.StatusOK, h.sessionBody(r.Context(), newSess, csrfToken(token)))
	case errors.Is(err, auth.ErrInvalidCredentials):
		h.reportFailure(ctx, ev)
		if userTry.lockedNow || pairTry.lockedNow {
			ev.Result = ResultLockout
			h.emit(ctx, ev)
		}
		// Not 401: the session is still valid.
		writeError(w, http.StatusForbidden, "The current password is wrong.")
	case errors.Is(err, auth.ErrWeakPassword), errors.Is(err, auth.ErrPasswordTooLong):
		h.giveBack(pairTry, userTry)
		h.byIP.refund(ip)
		writeError(w, http.StatusBadRequest, "The new password must be 12 to 1024 bytes long.")
	case errors.Is(err, auth.ErrSessionInvalid):
		// Signed out while the password was checked: not a guess.
		h.giveBack(pairTry, userTry)
		h.byIP.refund(ip)
		ev.Result = ResultConflict
		h.emit(ctx, ev)
		writeError(w, http.StatusUnauthorized, "You were signed out meanwhile. Your password is unchanged: sign in again.")
	case errors.Is(err, auth.ErrPasswordChanged):
		// A reset or another change won the race: not a guess.
		h.giveBack(pairTry, userTry)
		h.byIP.refund(ip)
		ev.Result = ResultConflict
		h.emit(ctx, ev)
		writeError(w, http.StatusConflict, "Your password was changed elsewhere meanwhile. Sign in again.")
	case errors.Is(err, auth.ErrSamePassword):
		h.giveBack(pairTry, userTry)
		h.byIP.refund(ip)
		writeError(w, http.StatusBadRequest, "Choose a new password that differs from the current one.")
	default:
		h.giveBack(pairTry, userTry)
		ev.Result = ResultError
		h.emit(ctx, ev)
		h.internalError(w, "changing password", err)
	}
}
