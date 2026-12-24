package api

// The HTTP side of two-factor login (T1.8): the second step of a login, the
// user's own second factor, and the workspace requirement. Code guesses are
// throttled per user and per client and user, apart from the password
// counters, so a right password never resets them (T96).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// TwoFactor is what the HTTP layer needs from the auth service for the
// second factor, beyond LoginStep.
type TwoFactor interface {
	PendingLogin(ctx context.Context, token string) (auth.PendingInfo, error)
	VerifySecondFactor(ctx context.Context, userID string, password []byte, code, ip string) error
	CompleteLogin(ctx context.Context, token, code, ip string) (string, auth.Session, auth.CodeResult, error)
	VaultSealed(ctx context.Context) (bool, error)
	TOTPStatus(ctx context.Context, userID string) (auth.TOTPStatus, error)
	// MayUsePassword: the policy lets the user sign in with their own password.
	MayUsePassword(ctx context.Context, userID string) (bool, error)
	// Reauthenticate checks the password of an account without a second factor.
	Reauthenticate(ctx context.Context, userID string, password []byte) error
	BeginTOTPEnrolment(ctx context.Context, userID, sessionRef string, password []byte) (auth.TOTPSecret, error)
	ConfirmTOTPEnrolment(ctx context.Context, userID, sessionRef, code, ip string) (auth.Enrolled, error)
	DisableTOTP(ctx context.Context, userID string, password []byte, code, ip string) error
	RegenerateRecoveryCodes(ctx context.Context, userID string, password []byte, code, ip string) ([]string, error)
}

// TOTPPolicy is the workspace requirement, kept by the rbac service.
type TOTPPolicy interface {
	RequireTOTP(ctx context.Context, workspaceID string) (bool, error)
	SetRequireTOTP(ctx context.Context, actorID, workspaceID string, on bool) error
	TOTPRequiredBy(ctx context.Context, userID string) ([]rbac.RequiringWorkspace, error)
}

// Auth event actions and results of the second factor. They are audited as
// auth.<action>; the success of totp is written by the auth service.
const (
	ActionTOTPLogin         = "totp"
	ActionTOTPEnrol         = "totp_enrol"
	ActionTOTPDisable       = "totp_disable"
	ActionTOTPRecoveryCodes = "totp_recovery_codes"
	// ResultSecondFactor: the password was right and the login now waits
	// for the second factor.
	ResultSecondFactor = "second_factor_required"
)

// TOTPCookie holds the browser's handle on its pending login.
const TOTPCookie = "__Host-lumarack_totp"

const (
	// viaPendingLogin marks an unseal, in its events, by a caller who has
	// shown only a password.
	viaPendingLogin = "pending_login"
	// ResultDenied means the pending login's user may not unseal.
	ResultDenied = "denied"
)

// Error codes of the second factor.
const (
	codeTOTPRequired     = "totp_required"
	codeTOTPUnavailable  = "totp_unavailable"
	codeLoginExpired     = "login_expired"
	codeVaultSealed      = "vault_sealed"
	codeWrongPassword    = "wrong_password"
	codeWrongCode        = "wrong_code"
	codeAlreadyEnabled   = "already_enabled"
	codeNotEnabled       = "not_enabled"
	codeNoPassword       = "no_password"
	codeEnrolmentExpired = "enrolment_expired"
	codeEnrolFirst       = "enrol_first"
)

const (
	totpUnavailableMsg = "Two-factor login cannot be set up with this version of Lumarack."
	loginExpiredMsg    = "Sign in again."
	wrongCodeMsg       = "The code is wrong."
	codeSealedMsg      = "The vault is sealed, so authenticator codes cannot be checked. Use a recovery code or unseal the vault."
)

// writeErrorCode is writeError with a code a client can branch on.
func writeErrorCode(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"error": message, "code": code})
}

type totpHandlers struct {
	tf     TwoFactor
	policy TOTPPolicy
	// enrolment allows new enrolments and turning requirements on.
	enrolment bool
	auth      *authHandlers
	vault     *vaultHandlers
	authz     Authorizer
	logger    *slog.Logger
	byPair    *backoff // wrong codes per client and user
	byUser    *backoff // wrong codes per user, all clients
}

func newTOTPHandlers(tf TwoFactor, policy TOTPPolicy, enrolment bool, ah *authHandlers, vh *vaultHandlers,
	authz Authorizer, logger *slog.Logger, now func() time.Time,
) *totpHandlers {
	return &totpHandlers{tf: tf, policy: policy, enrolment: enrolment, auth: ah, vault: vh, authz: authz, logger: logger,
		byPair: newBackoff(pairPolicy, limiterKeys, now), byUser: newBackoff(userPolicy, limiterKeys, now)}
}

func (h *totpHandlers) register(rt *router) {
	rt.handle("POST /api/login/totp", public(), h.with(h.login))
	rt.handle("POST /api/login/totp/unseal", public(), h.with(h.unseal))
	rt.handle("GET /api/totp", authenticated(), h.with(h.status))
	rt.handle("POST /api/totp/enrol", authenticated(), h.with(h.enrol))
	rt.handle("POST /api/totp/confirm", authenticated(), h.with(h.confirm))
	rt.handle("POST /api/totp/disable", authenticated(), h.with(h.disable))
	rt.handle("POST /api/totp/recovery-codes", authenticated(), h.with(h.recoveryCodes))

	ws := workspace(rbac.PermManageWorkspace)
	rt.handle("GET /api/workspaces/{workspace}/require-totp", ws, h.withPolicy(h.getRequire(fromWorkspace)))
	rt.handle("PUT /api/workspaces/{workspace}/require-totp", ws, h.withPolicy(h.putRequire(fromWorkspace)))
	inst := instance(rbac.PermManageWorkspaces)
	rt.handle("GET /api/admin/workspaces/{id}/require-totp", inst, h.withPolicy(h.getRequire(fromAdminPath)))
	rt.handle("PUT /api/admin/workspaces/{id}/require-totp", inst, h.withPolicy(h.putRequire(fromAdminPath)))
}

// with and withPolicy answer 500 when the server was built without the
// service (tests).
func (h *totpHandlers) with(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.tf == nil {
			h.auth.internalError(w, "serving two-factor login", errors.New("no two-factor service configured"))
			return
		}
		fn(w, r)
	}
}

func (h *totpHandlers) withPolicy(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.policy == nil {
			h.auth.internalError(w, "serving two-factor requirement", errors.New("no policy service configured"))
			return
		}
		fn(w, r)
	}
}

// --- request bodies, which format and log redacted ---

type codeBody struct {
	Code string `json:"code"`
}

type enrolBody struct {
	Password string `json:"password"`
}

type reauthBody struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

func (b codeBody) String() string                 { return "api.codeBody{Code:" + redacted + "}" }
func (b codeBody) GoString() string               { return b.String() }
func (b codeBody) LogValue() slog.Value           { return slog.StringValue(b.String()) }
func (b codeBody) Format(f fmt.State, _ rune)     { _, _ = io.WriteString(f, b.String()) }
func (b codeBody) MarshalJSON() ([]byte, error)   { return json.Marshal(b.String()) }
func (b enrolBody) String() string                { return "api.enrolBody{Password:" + redacted + "}" }
func (b enrolBody) GoString() string              { return b.String() }
func (b enrolBody) LogValue() slog.Value          { return slog.StringValue(b.String()) }
func (b enrolBody) Format(f fmt.State, _ rune)    { _, _ = io.WriteString(f, b.String()) }
func (b enrolBody) MarshalJSON() ([]byte, error)  { return json.Marshal(b.String()) }
func (b reauthBody) String() string               { return "api.reauthBody{" + redacted + "}" }
func (b reauthBody) GoString() string             { return b.String() }
func (b reauthBody) LogValue() slog.Value         { return slog.StringValue(b.String()) }
func (b reauthBody) Format(f fmt.State, _ rune)   { _, _ = io.WriteString(f, b.String()) }
func (b reauthBody) MarshalJSON() ([]byte, error) { return json.Marshal(b.String()) }

// --- login ---

func setPendingCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{Name: TOTPCookie, Value: token, Path: "/",
		MaxAge: int(auth.PendingLoginLifetime / time.Second), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func clearPendingCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: TOTPCookie, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

type secondFactorJSON struct {
	Method      string `json:"method"`
	VaultSealed bool   `json:"vaultSealed"`
	CanUnseal   bool   `json:"canUnseal"`
}

// challenge answers a right password of an enrolled user: 202 with the
// pending login's cookie, and no session.
func (h *totpHandlers) challenge(ctx context.Context, w http.ResponseWriter, c *auth.Challenge) {
	if h.tf == nil {
		h.auth.internalError(w, "logging in", errors.New("no two-factor service configured"))
		return
	}
	sealed, err := h.tf.VaultSealed(ctx)
	if err != nil {
		h.auth.internalError(w, "logging in", err)
		return
	}
	setPendingCookie(w, c.Token)
	writeJSON(w, http.StatusAccepted, map[string]secondFactorJSON{"secondFactor": {
		Method: auth.MethodTOTP, VaultSealed: sealed, CanUnseal: sealed && !c.PasswordChangeRequired && h.canUnseal(ctx, c.UserID),
	}})
}

func (h *totpHandlers) canUnseal(ctx context.Context, userID string) bool {
	return h.authz.Authorize(ctx, userID, rbac.PermManageVault, "") == nil
}

// pending returns the request's pending login, or answers 401.
func (h *totpHandlers) pending(w http.ResponseWriter, r *http.Request) (string, auth.PendingInfo, bool) {
	c, err := r.Cookie(TOTPCookie)
	if err == nil {
		var p auth.PendingInfo
		if p, err = h.tf.PendingLogin(r.Context(), c.Value); err == nil {
			return c.Value, p, true
		}
		if !errors.Is(err, auth.ErrPendingLogin) {
			h.auth.internalError(w, "reading pending login", err)
			return "", auth.PendingInfo{}, false
		}
	}
	clearPendingCookie(w)
	writeErrorCode(w, http.StatusUnauthorized, codeLoginExpired, loginExpiredMsg)
	return "", auth.PendingInfo{}, false
}

// admitCode counts one code attempt against the client's and the user's
// backoffs, or reports the refusal and answers 429.
func (h *totpHandlers) admitCode(ctx context.Context, w http.ResponseWriter, ev AuthEvent) (pairTry, userTry attempt, ok bool) {
	pairTry = h.byPair.take(ev.IP + "\x00" + ev.UserID)
	if pairTry.verdict != allowed {
		h.auth.refuse(ctx, w, ev, verdictResult(pairTry.verdict), pairTry.wait)
		return attempt{}, attempt{}, false
	}
	userTry = h.byUser.take(ev.UserID)
	if userTry.verdict != allowed {
		h.byPair.refund(pairTry)
		h.auth.refuse(ctx, w, ev, verdictResult(userTry.verdict), userTry.wait)
		return attempt{}, attempt{}, false
	}
	return pairTry, userTry, true
}

func (h *totpHandlers) refundCode(pairTry, userTry attempt) {
	h.byUser.refund(userTry)
	h.byPair.refund(pairTry)
}

// codeSucceeded clears the client's failures; the user's from elsewhere stay.
func (h *totpHandlers) codeSucceeded(ev AuthEvent, userTry attempt) {
	h.byPair.reset(ev.IP + "\x00" + ev.UserID)
	h.byUser.refund(userTry)
}

func (h *totpHandlers) codeFailed(ctx context.Context, ev AuthEvent, pairTry, userTry attempt) {
	h.auth.reportFailure(ctx, ev)
	if pairTry.lockedNow || userTry.lockedNow {
		ev.Result = ResultLockout
		h.auth.emit(ctx, ev)
	}
}

type loginDoneJSON struct {
	sessionJSON
	// RecoveryCodesLeft is set when a recovery code was used.
	RecoveryCodesLeft *int `json:"recoveryCodesLeft,omitempty"`
}

func (h *totpHandlers) login(w http.ResponseWriter, r *http.Request) {
	var req codeBody
	if !decodeJSON(w, r, &req) {
		return
	}
	token, p, ok := h.pending(w, r)
	if !ok {
		return
	}
	ctx, ip := r.Context(), clientIP(r)
	ev := AuthEvent{Action: ActionTOTPLogin, IP: ip, UserHash: h.auth.users.hash(p.Username), UserID: p.UserID}
	pairTry, userTry, ok := h.admitCode(ctx, w, ev)
	if !ok {
		return
	}
	sessionToken, sess, res, err := h.tf.CompleteLogin(ctx, token, req.Code, ip)
	switch {
	case err == nil:
		h.codeSucceeded(ev, userTry)
		h.auth.byIP.refund(ip)
		ev.Action, ev.Result = ActionLogin, ResultSuccess
		if err := h.auth.events.AuthEvent(ctx, ev); err != nil {
			h.auth.revoke(ctx, w, sessionToken, "logging in", err)
			return
		}
		h.auth.endHeldSession(r, sessionToken)
		setSessionCookie(w, sessionToken)
		clearPendingCookie(w)
		out := loginDoneJSON{sessionJSON: h.auth.sessionBody(ctx, sess, csrfToken(sessionToken))}
		if res.Method == auth.MethodRecovery {
			out.RecoveryCodesLeft = &res.RecoveryLeft
		}
		writeJSON(w, http.StatusOK, out)
	case errors.Is(err, auth.ErrInvalidCode):
		h.codeFailed(ctx, ev, pairTry, userTry)
		writeError(w, http.StatusUnauthorized, wrongCodeMsg)
	case errors.Is(err, auth.ErrPendingLogin):
		h.refundCode(pairTry, userTry)
		clearPendingCookie(w)
		writeErrorCode(w, http.StatusUnauthorized, codeLoginExpired, loginExpiredMsg)
	case errors.Is(err, vault.ErrSealed):
		h.refundCode(pairTry, userTry)
		writeErrorCode(w, http.StatusLocked, codeVaultSealed, codeSealedMsg)
	default:
		h.refundCode(pairTry, userTry)
		// Refunded, and the caller has shown only a password: gated like a
		// refusal, and nothing for a request the client gave up.
		if ctx.Err() == nil {
			h.auth.report(ctx, ev, ResultError)
		}
		h.auth.internalError(w, "logging in", err)
	}
}

// unseal lets an instance admin unseal from a pending login, so that an
// install whose admins all use TOTP can always be unsealed (T1.8 Decision
// 12). It takes the unseal passphrase, meets the unseal backoffs and is
// audited like any unseal; it starts no session.
func (h *totpHandlers) unseal(w http.ResponseWriter, r *http.Request) {
	var req unsealBody
	if !decodeJSON(w, r, &req) {
		return
	}
	_, p, ok := h.pending(w, r)
	if !ok {
		return
	}
	// As the session route does, not while a password change is due.
	if p.PasswordChangeRequired || !h.canUnseal(r.Context(), p.UserID) {
		h.vault.report(r.Context(), unsealAttempt{userID: p.UserID, ip: clientIP(r), via: viaPendingLogin}, ResultDenied)
		writeError(w, http.StatusForbidden, "You do not have permission to do this.")
		return
	}
	h.vault.unsealAs(w, r, unsealAttempt{userID: p.UserID, ip: clientIP(r), via: viaPendingLogin}, req)
}

// --- the user's own second factor ---

type totpStatusJSON struct {
	// DirectoryPassword: the password asked for is the directory's.
	DirectoryPassword bool            `json:"directoryPassword,omitempty"`
	Enabled           bool            `json:"enabled"`
	Available         bool            `json:"available"`
	RecoveryCodesLeft int             `json:"recoveryCodesLeft"`
	RequiredBy        []requiringJSON `json:"requiredBy"`
}

type requiringJSON struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (h *totpHandlers) status(w http.ResponseWriter, r *http.Request) {
	sess, _ := sessionFrom(r.Context())
	st, err := h.tf.TOTPStatus(r.Context(), sess.User.ID)
	if err != nil {
		h.auth.internalError(w, "reading two-factor status", err)
		return
	}
	out := totpStatusJSON{Enabled: st.Enabled, Available: h.enrolment && st.HasPassword,
		DirectoryPassword: st.DirectoryPassword,
		RecoveryCodesLeft: st.RecoveryLeft, RequiredBy: []requiringJSON{}}
	if h.policy != nil {
		list, err := h.policy.TOTPRequiredBy(r.Context(), sess.User.ID)
		if err != nil {
			h.auth.internalError(w, "reading two-factor status", err)
			return
		}
		for _, ws := range list {
			out.RequiredBy = append(out.RequiredBy, requiringJSON{ID: ws.ID, Name: ws.Name})
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// event is the auth event of an action on the caller's own second factor.
func (h *totpHandlers) event(r *http.Request, action string) (auth.Session, AuthEvent) {
	sess, _ := sessionFrom(r.Context())
	return sess, AuthEvent{Action: action, IP: clientIP(r), UserHash: h.auth.users.hash(sess.User.Username),
		UserID: sess.User.ID}
}

// leaveFor gives the place of a password check back: at once for a user whose
// password the directory checks, since a slow one must not hold the places of
// the password login, and otherwise when the returned function runs.
func (h *totpHandlers) leaveFor(ctx context.Context, userID string) func() {
	if h.tf == nil {
		return h.auth.leave
	}
	if st, err := h.tf.TOTPStatus(ctx, userID); err == nil && st.DirectoryPassword {
		h.auth.leave()
		return func() {}
	}
	return h.auth.leave
}

func (h *totpHandlers) enrol(w http.ResponseWriter, r *http.Request) {
	if !h.enrolment {
		writeErrorCode(w, http.StatusNotFound, codeTOTPUnavailable, totpUnavailableMsg)
		return
	}
	var req enrolBody
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	sess, ev := h.event(r, ActionTOTPEnrol)
	live, _ := liveFrom(ctx)
	pair := ev.IP + "\x00" + ev.UserHash
	pairTry, userTry, ok := h.auth.admit(ctx, w, ev, pair)
	if !ok {
		return
	}
	defer h.leaveFor(ctx, sess.User.ID)()

	secret, err := h.tf.BeginTOTPEnrolment(ctx, sess.User.ID, live.key, []byte(req.Password))
	if errors.Is(err, auth.ErrInvalidCredentials) {
		h.auth.reportFailure(ctx, ev)
		if userTry.lockedNow || pairTry.lockedNow {
			ev.Result = ResultLockout
			h.auth.emit(ctx, ev)
		}
		writeErrorCode(w, http.StatusForbidden, codeWrongPassword, "The password is wrong.")
		return
	}
	// Anything else was not a guess.
	h.auth.giveBack(pairTry, userTry)
	h.auth.byIP.refund(ev.IP)
	if err != nil {
		h.fail(w, "starting two-factor enrolment", err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"secret": secret.Secret, "uri": secret.URI})
}

type enrolledJSON struct {
	RecoveryCodes []string    `json:"recoveryCodes"`
	Session       sessionJSON `json:"session"`
}

func (h *totpHandlers) confirm(w http.ResponseWriter, r *http.Request) {
	if !h.enrolment {
		writeErrorCode(w, http.StatusNotFound, codeTOTPUnavailable, totpUnavailableMsg)
		return
	}
	var req codeBody
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	sess, ev := h.event(r, ActionTOTPEnrol)
	live, _ := liveFrom(ctx)
	pairTry, userTry, ok := h.admitCode(ctx, w, ev)
	if !ok {
		return
	}
	done, err := h.tf.ConfirmTOTPEnrolment(ctx, sess.User.ID, live.key, req.Code, ev.IP)
	if errors.Is(err, auth.ErrInvalidCode) {
		h.codeFailed(ctx, ev, pairTry, userTry)
		writeErrorCode(w, http.StatusForbidden, codeWrongCode, wrongCodeMsg)
		return
	}
	if err != nil {
		h.refundCode(pairTry, userTry)
		h.fail(w, "enabling two-factor login", err)
		return
	}
	h.codeSucceeded(ev, userTry)
	w.Header().Set("Cache-Control", "no-store")
	setSessionCookie(w, done.Token)
	writeJSON(w, http.StatusOK, enrolledJSON{RecoveryCodes: done.RecoveryCodes,
		Session: h.auth.sessionBody(ctx, done.Session, csrfToken(done.Token))})
}

// reauthenticated runs do for a request carrying the password and a code,
// both throttled: a wrong password counts like a failed login, a wrong code
// against the code backoffs. It reports whether do succeeded; otherwise it
// has answered.
func (h *totpHandlers) reauthenticated(w http.ResponseWriter, r *http.Request, action string,
	do func(userID string, password []byte, code, ip string) error,
) bool {
	var req reauthBody
	return decodeJSON(w, r, &req) && h.reauthenticatedWith(w, r, action, req, do)
}

// reauthenticatedWith is reauthenticated for a password and code that were
// read already.
func (h *totpHandlers) reauthenticatedWith(w http.ResponseWriter, r *http.Request, action string, req reauthBody,
	do func(userID string, password []byte, code, ip string) error,
) bool {
	ctx := r.Context()
	sess, ev := h.event(r, action)
	pair := ev.IP + "\x00" + ev.UserHash
	pairTry, userTry, ok := h.auth.admit(ctx, w, ev, pair)
	if !ok {
		return false
	}
	defer h.leaveFor(ctx, sess.User.ID)()
	passwordOK := func() {
		h.auth.giveBack(pairTry, userTry)
		h.auth.byIP.refund(ev.IP)
	}
	codePair, codeUser, ok := h.admitCode(ctx, w, ev)
	if !ok {
		passwordOK()
		return false
	}

	err := do(sess.User.ID, []byte(req.Password), req.Code, ev.IP)
	switch {
	case err == nil:
		passwordOK()
		h.codeSucceeded(ev, codeUser)
		return true
	case errors.Is(err, auth.ErrInvalidCredentials):
		h.refundCode(codePair, codeUser)
		h.auth.reportFailure(ctx, ev)
		if userTry.lockedNow || pairTry.lockedNow {
			ev.Result = ResultLockout
			h.auth.emit(ctx, ev)
		}
		writeErrorCode(w, http.StatusForbidden, codeWrongPassword, "The password is wrong.")
	case errors.Is(err, auth.ErrInvalidCode):
		passwordOK()
		h.codeFailed(ctx, ev, codePair, codeUser)
		writeErrorCode(w, http.StatusForbidden, codeWrongCode, wrongCodeMsg)
	default:
		passwordOK()
		h.refundCode(codePair, codeUser)
		h.fail(w, "changing two-factor login", err)
	}
	return false
}

// verifyForLink consumes the second factor of a link-mode start, whose
// password attempt the caller has admitted. On false it has answered and
// settled that attempt.
func (h *totpHandlers) verifyForLink(w http.ResponseWriter, r *http.Request, ev AuthEvent, pairTry, userTry attempt,
	req linkBody,
) bool {
	ctx := r.Context()
	passwordOK := func() {
		h.auth.giveBack(pairTry, userTry)
		h.auth.byIP.refund(ev.IP)
	}
	codePair, codeUser, ok := h.admitCode(ctx, w, ev)
	if !ok {
		passwordOK()
		return false
	}
	err := h.tf.VerifySecondFactor(ctx, ev.UserID, []byte(req.Password), req.Code, ev.IP)
	switch {
	case err == nil:
		// The caller settles the password attempt after the link start.
		h.codeSucceeded(ev, codeUser)
		return true
	case errors.Is(err, auth.ErrInvalidCredentials):
		h.refundCode(codePair, codeUser)
		h.auth.reportFailure(ctx, ev)
		if userTry.lockedNow || pairTry.lockedNow {
			ev.Result = ResultLockout
			h.auth.emit(ctx, ev)
		}
		writeErrorCode(w, http.StatusForbidden, codeWrongPassword, "The password is wrong.")
	case errors.Is(err, auth.ErrInvalidCode):
		passwordOK()
		h.codeFailed(ctx, ev, codePair, codeUser)
		writeErrorCode(w, http.StatusForbidden, codeWrongCode, wrongCodeMsg)
	default:
		passwordOK()
		h.refundCode(codePair, codeUser)
		h.fail(w, "checking two-factor login", err)
	}
	return false
}

func (h *totpHandlers) disable(w http.ResponseWriter, r *http.Request) {
	ok := h.reauthenticated(w, r, ActionTOTPDisable, func(userID string, password []byte, code, ip string) error {
		return h.tf.DisableTOTP(r.Context(), userID, password, code, ip)
	})
	if ok {
		w.WriteHeader(http.StatusNoContent)
	}
}

func (h *totpHandlers) recoveryCodes(w http.ResponseWriter, r *http.Request) {
	var codes []string
	ok := h.reauthenticated(w, r, ActionTOTPRecoveryCodes, func(userID string, password []byte, code, ip string) error {
		var err error
		codes, err = h.tf.RegenerateRecoveryCodes(r.Context(), userID, password, code, ip)
		return err
	})
	if ok {
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string][]string{"recoveryCodes": codes})
	}
}

// fail answers the refusals of the account routes, or 500.
func (h *totpHandlers) fail(w http.ResponseWriter, doing string, err error) {
	switch {
	case errors.Is(err, auth.ErrTOTPEnabled):
		writeErrorCode(w, http.StatusConflict, codeAlreadyEnabled, "Two-factor login is already on.")
	case errors.Is(err, auth.ErrTOTPNotEnabled):
		writeErrorCode(w, http.StatusConflict, codeNotEnabled, "Two-factor login is not on.")
	case errors.Is(err, auth.ErrNoPassword):
		writeErrorCode(w, http.StatusConflict, codeNoPassword, "Your account has no password; your sign-in provider handles the second factor.")
	case errors.Is(err, auth.ErrEnrolmentExpired):
		writeErrorCode(w, http.StatusConflict, codeEnrolmentExpired, "Start setting up two-factor login again.")
	case errors.Is(err, auth.ErrDirectoryUnavailable):
		writeError(w, http.StatusBadGateway, "The directory cannot check your password now. Try again later.")
	case errors.Is(err, vault.ErrSealed):
		writeErrorCode(w, http.StatusLocked, codeVaultSealed, codeSealedMsg)
	default:
		h.auth.internalError(w, doing, err)
	}
}

// --- workspace requirement ---

type requireJSON struct {
	Required *bool `json:"required"`
}

func (h *totpHandlers) getRequire(src workspaceSource) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ws, ok := src(w, r)
		if !ok {
			return
		}
		on, err := h.policy.RequireTOTP(r.Context(), ws)
		if err != nil {
			h.policyError(w, "reading two-factor requirement", err)
			return
		}
		writeJSON(w, http.StatusOK, requireJSON{Required: &on})
	}
}

func (h *totpHandlers) putRequire(src workspaceSource) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ws, ok := src(w, r)
		if !ok {
			return
		}
		var body requireJSON
		if !decodeJSON(w, r, &body) {
			return
		}
		if body.Required == nil {
			writeError(w, http.StatusBadRequest, "Give required: true or false.")
			return
		}
		if *body.Required && !h.enrolment {
			writeErrorCode(w, http.StatusNotFound, codeTOTPUnavailable, totpUnavailableMsg)
			return
		}
		sess, _ := sessionFrom(r.Context())
		if err := h.policy.SetRequireTOTP(r.Context(), sess.User.ID, ws, *body.Required); err != nil {
			h.policyError(w, "storing two-factor requirement", err)
			return
		}
		writeJSON(w, http.StatusOK, body)
	}
}

func (h *totpHandlers) policyError(w http.ResponseWriter, doing string, err error) {
	if errors.Is(err, rbac.ErrNotAudited) {
		h.logger.Error("writing audit event", "doing", doing, "err", err)
	}
	switch {
	case errors.Is(err, rbac.ErrNotFound):
		writeError(w, http.StatusNotFound, "No such workspace.")
	case errors.Is(err, rbac.ErrEnrolFirst):
		writeErrorCode(w, http.StatusConflict, codeEnrolFirst, "Turn on two-factor login for your own account first.")
	default:
		h.auth.internalError(w, doing, err)
	}
}
