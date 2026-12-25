package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Vault is what the HTTP layer needs from the vault service.
type Vault interface {
	Status(ctx context.Context) (vault.Status, error)
	// PrepareUnseal checks the passphrase without unsealing, so the unseal
	// is recorded before it takes effect.
	PrepareUnseal(ctx context.Context, passphrase []byte) (PendingUnseal, error)
}

// PendingUnseal is an unseal whose passphrase was right but which has not
// taken effect yet.
type PendingUnseal interface {
	Commit() error
	Discard()
}

// VaultService adapts the vault service to Vault.
func VaultService(v *vault.Service) Vault { return vaultService{v} }

type vaultService struct{ *vault.Service }

func (v vaultService) PrepareUnseal(ctx context.Context, passphrase []byte) (PendingUnseal, error) {
	p, err := v.PrepareUnsealWithPassphrase(ctx, passphrase)
	if err != nil {
		return nil, err
	}
	return p, nil
}

// ActionVaultUnseal is the audit action for an unseal attempt.
const ActionVaultUnseal = "vault.unseal"

// ResultConflict means the unseal was refused without running the KDF because
// the vault is already unsealed, not initialized, or has no passphrase slot.
// A password change that lost a race with a reset reports it too.
const ResultConflict = "conflict"

// ResultInvalid means a recovery key with a typing error, which was not
// tried.
const ResultInvalid = "invalid"

// unsealAllKey is the single key that counts wrong passphrases from every
// client together: there is one vault.
const unsealAllKey = "vault"

var (
	// unsealIPPolicy slows wrong passphrases from one client like failed
	// logins for one username from one IP.
	unsealIPPolicy = pairPolicy
	// unsealAllPolicy slows wrong passphrases from all clients together
	// like failed logins for one username from every IP.
	unsealAllPolicy = userPolicy
)

// vaultHandlers serves the vault status and unseal endpoints (T6).
type vaultHandlers struct {
	vault    Vault
	keys     VaultKeys // nil: no recovery key, no change of the passphrase (tests)
	audit    AuditLog
	logger   *slog.Logger
	gate     *refusalGate // limits refusal events per client and user
	failGate *refusalGate // limits failure events per client and user
	byIP     *backoff     // wrong passphrases per client IP
	all      *backoff     // wrong passphrases from all clients
	inFlight chan struct{}
	rekeys   rekeyJobs // the new data key being made
}

// newVaultHandlers shares inFlight with login and setup, which also run
// Argon2id.
func newVaultHandlers(v Vault, log AuditLog, logger *slog.Logger, inFlight chan struct{}, now func() time.Time) *vaultHandlers {
	return &vaultHandlers{
		vault:    v,
		audit:    log,
		logger:   logger,
		gate:     newRefusalGate(refusalEventWindow, limiterKeys, now),
		failGate: newBurstGate(refusalEventWindow, failureEventKeys, unsealIPPolicy.lockAfter, now),
		byIP:     newBackoff(unsealIPPolicy, limiterKeys, now),
		all:      newBackoff(unsealAllPolicy, 1, now),
		inFlight: inFlight,
	}
}

func (h *vaultHandlers) register(rt *router) {
	rt.handle("GET /api/vault/status", authenticated(), h.status)
	rt.handle("POST /api/vault/unseal", instance(rbac.PermManageVault), h.unseal)
	h.registerKeys(rt)
}

type vaultStatusJSON struct {
	State string `json:"state"`
}

// status reports the vault state to every signed-in user, so the UI can
// show that connections are disabled. The unseal modes are not returned.
func (h *vaultHandlers) status(w http.ResponseWriter, r *http.Request) {
	st, err := h.vault.Status(r.Context())
	if err != nil {
		h.internalError(w, "reading vault status", err)
		return
	}
	writeJSON(w, http.StatusOK, vaultStatusJSON{State: st.State.String()})
}

// unsealBody is the POST /api/vault/unseal request. It formats and logs
// redacted.
type unsealBody struct {
	Passphrase string `json:"passphrase"`
	// RecoveryKey unseals instead of the passphrase when it is set.
	RecoveryKey string `json:"recoveryKey"`
}

func (b unsealBody) String() string { return "api.unsealBody{Passphrase:" + redacted + "}" }

// GoString implements fmt.GoStringer for %#v.
func (b unsealBody) GoString() string { return b.String() }

// LogValue implements slog.LogValuer.
func (b unsealBody) LogValue() slog.Value {
	return slog.GroupValue(slog.String("passphrase", redacted))
}

// Format writes the redacted form for every verb (%d, %x and the rest).
func (b unsealBody) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, b.String()) }

// MarshalJSON encodes the redacted form.
func (b unsealBody) MarshalJSON() ([]byte, error) { return json.Marshal(b.String()) }

// unsealAttempt identifies one attempt in audit events.
type unsealAttempt struct {
	userID, ip string
	// via is set when the caller has no session (see viaPendingLogin).
	via string
	// action is the event's; empty means ActionVaultUnseal.
	action string
	// mode names the unseal method when it is not the passphrase.
	mode string
}

func (h *vaultHandlers) unseal(w http.ResponseWriter, r *http.Request) {
	var body unsealBody
	if !decodeJSON(w, r, &body) {
		return
	}
	sess, _ := sessionFrom(r.Context())
	h.unsealAs(w, r, unsealAttempt{userID: sess.User.ID, ip: clientIP(r)}, body)
}

// admit counts one attempt at an unseal secret and takes a place for it, or
// answers the refusal. The caller gives the place back.
func (h *vaultHandlers) admit(ctx context.Context, w http.ResponseWriter, at unsealAttempt) (ipTry, allTry attempt, giveBack func(), ok bool) {
	// Both backoffs are checked before the KDF runs. The client's key is
	// checked first, so a client whose own key is locked never touches the
	// shared one.
	ipTry = h.byIP.take(at.ip)
	if ipTry.verdict != allowed {
		h.refuse(ctx, w, at, verdictResult(ipTry.verdict), ipTry.wait)
		return ipTry, allTry, nil, false
	}
	allTry = h.all.take(unsealAllKey)
	if allTry.verdict != allowed {
		h.byIP.refund(ipTry)
		h.refuse(ctx, w, at, verdictResult(allTry.verdict), allTry.wait)
		return ipTry, allTry, nil, false
	}
	giveBack = func() {
		h.all.refund(allTry)
		h.byIP.refund(ipTry)
	}
	select {
	case h.inFlight <- struct{}{}:
	default:
		giveBack()
		h.report(ctx, at, ResultBusy)
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusServiceUnavailable, "The server is busy. Try again in a few seconds.")
		return ipTry, allTry, nil, false
	}
	return ipTry, allTry, giveBack, true
}

// failed records a wrong secret, and the lockout if this attempt began one.
func (h *vaultHandlers) failed(ctx context.Context, at unsealAttempt, ipTry, allTry attempt) {
	h.reportFailure(ctx, at)
	// Only the attempt that reached the threshold reports the lockout,
	// and only if the key is still locked once refunded attempts that
	// ran alongside it are given back.
	if (ipTry.lockedNow && h.byIP.isLocked(at.ip)) || (allTry.lockedNow && h.all.isLocked(unsealAllKey)) {
		_ = h.record(ctx, at, ResultLockout, 0)
	}
}

// prepare checks the body's recovery key, or its passphrase.
func (h *vaultHandlers) prepare(ctx context.Context, body unsealBody) (PendingUnseal, error) {
	if body.RecoveryKey == "" {
		return h.vault.PrepareUnseal(ctx, []byte(body.Passphrase))
	}
	if h.keys == nil {
		return nil, vault.ErrModeNotEnabled
	}
	p, err := h.keys.PrepareUnseal(ctx, []byte(body.RecoveryKey))
	if err != nil {
		return nil, ofRecovery(err)
	}
	return p, nil
}

// unsealAs runs one unseal attempt by at, whom the caller has
// authenticated and authorized: the session route, or an instance admin's
// pending login (T1.8).
func (h *vaultHandlers) unsealAs(w http.ResponseWriter, r *http.Request, at unsealAttempt, body unsealBody) {
	ctx := r.Context()
	if body.RecoveryKey != "" {
		if body.Passphrase != "" {
			writeError(w, http.StatusBadRequest, "Give the passphrase or the recovery key, not both.")
			return
		}
		at.mode = string(vault.ModeRecovery)
	}
	ipTry, allTry, giveBack, ok := h.admit(ctx, w, at)
	if !ok {
		return
	}
	defer func() { <-h.inFlight }()

	// Wiping the passphrase is not attempted: the request body buffer and
	// the decoded string keep their own copies (as with login, T1.2b).
	pending, err := h.prepare(ctx, body)
	switch {
	case err == nil:
		// A success clears this client's failures, but not the shared
		// count or its lockout.
		h.byIP.reset(at.ip)
		h.all.refund(allTry)
		// The event is written before the unseal takes effect, so an
		// unrecorded unseal never stands, not even briefly (G4).
		if aerr := h.record(ctx, at, ResultSuccess, 0); aerr != nil {
			pending.Discard()
			h.internalError(w, "unsealing vault: audit event not written; vault left sealed", aerr)
			return
		}
		if cerr := pending.Commit(); cerr != nil {
			if errors.Is(cerr, vault.ErrAlreadyUnsealed) {
				writeError(w, http.StatusConflict, "The vault is already unsealed.")
				return
			}
			h.internalError(w, "unsealing vault", cerr)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, vault.ErrUnsealFailed):
		h.failed(ctx, at, ipTry, allTry)
		msg := msgWrongPassphrase
		if errors.Is(err, errWrongRecovery) {
			msg = msgWrongRecovery
		}
		writeError(w, http.StatusBadRequest, msg)
	case errors.Is(err, vault.ErrInvalidRecoveryKey):
		// A typing error: no slot was tried.
		giveBack()
		h.report(ctx, at, ResultInvalid)
		writeErrorCode(w, http.StatusBadRequest, codeInvalidRecoveryKey, msgTypedRecovery)
	case errors.Is(err, vault.ErrAlreadyUnsealed):
		giveBack()
		h.report(ctx, at, ResultConflict)
		writeError(w, http.StatusConflict, "The vault is already unsealed.")
	case errors.Is(err, vault.ErrNotInitialized):
		giveBack()
		h.report(ctx, at, ResultConflict)
		writeError(w, http.StatusConflict, "The vault is not initialized. Complete first-run setup.")
	case errors.Is(err, vault.ErrModeNotEnabled):
		giveBack()
		h.report(ctx, at, ResultConflict)
		msg := "This vault has no unseal passphrase. Unseal it with its key file."
		if at.mode != "" {
			msg = "This vault has no recovery key."
		}
		writeError(w, http.StatusConflict, msg)
	default:
		giveBack()
		// Refunded, so gated like a refusal to keep the rows bounded.
		h.report(ctx, at, ResultError)
		h.internalError(w, "unsealing vault", err)
	}
}

// refuse reports a throttled or locked attempt and answers 429.
func (h *vaultHandlers) refuse(ctx context.Context, w http.ResponseWriter, at unsealAttempt, result string, wait time.Duration) {
	h.report(ctx, at, result)
	tooMany(w, wait)
}

// report records a refusal, at most one per client, user and result each
// refusalEventWindow; the next one carries the count suppressed in between.
func (h *vaultHandlers) report(ctx context.Context, at unsealAttempt, result string) {
	ok, suppressed := h.gate.pass(at.action + "\x00" + result + "\x00" + at.ip + "\x00" + at.userID)
	if ok {
		_ = h.record(ctx, at, result, suppressed)
	}
}

// reportFailure records a wrong passphrase through the failure gate, so
// failures cannot grow the audit log without bound either.
func (h *vaultHandlers) reportFailure(ctx context.Context, at unsealAttempt) {
	ok, suppressed := h.failGate.pass(at.action + "\x00" + at.ip + "\x00" + at.userID)
	if ok {
		_ = h.record(ctx, at, ResultFailure, suppressed)
	}
}

// record writes one event of an attempt to the server log and the audit log.
// It never carries the passphrase. A failed audit write is logged and
// returned; only the success path acts on it.
func (h *vaultHandlers) record(ctx context.Context, at unsealAttempt, result string, suppressed int) error {
	level := slog.LevelWarn
	if result == ResultSuccess {
		level = slog.LevelInfo
	}
	attrs := []slog.Attr{slog.String("result", result), slog.String("ip", at.ip), slog.String("user_id", at.userID)}
	details := map[string]any{"ip": at.ip}
	if at.via != "" {
		attrs = append(attrs, slog.String("via", at.via))
		details["via"] = at.via
	}
	if suppressed > 0 {
		attrs = append(attrs, slog.Int("suppressed", suppressed))
		details["suppressed"] = suppressed
	}
	if at.mode != "" {
		attrs = append(attrs, slog.String("mode", at.mode))
		details["mode"] = at.mode
	}
	action, msg := ActionVaultUnseal, "vault unseal"
	if at.action != "" {
		action, msg = at.action, "vault secret check"
		attrs = append(attrs, slog.String("action", action))
	}
	h.logger.LogAttrs(ctx, level, msg, attrs...)

	actx, cancel := detach(ctx)
	defer cancel()
	ev := audit.Event{UserID: at.userID, Target: "vault", Action: action, Result: result, Details: details}
	if err := h.audit.Append(actx, ev); err != nil {
		h.logger.Error("writing audit event", "action", ev.Action, "result", ev.Result, "err", err)
		return err
	}
	return nil
}

func (h *vaultHandlers) internalError(w http.ResponseWriter, doing string, err error) {
	h.logger.Error(doing, "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}

// noVault stands in when the server is built without a vault (tests): it
// is never initialized.
type noVault struct{}

func (noVault) Status(context.Context) (vault.Status, error) {
	return vault.Status{State: vault.StateUninitialized}, nil
}

func (noVault) PrepareUnseal(context.Context, []byte) (PendingUnseal, error) {
	return nil, vault.ErrNotInitialized
}
