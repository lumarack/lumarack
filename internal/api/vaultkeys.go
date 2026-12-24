package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/core/vaultkeys"
)

// VaultKeys changes the ways to unseal the vault (R0.15, T190, T191). Each
// success is audited with the change.
type VaultKeys interface {
	HasRecoveryKey(ctx context.Context) (bool, error)
	ConfirmPassphrase(ctx context.Context, a vaultkeys.Actor, passphrase []byte) error
	PrepareUnseal(ctx context.Context, recoveryKey []byte) (*vault.PendingUnseal, error)
	ChangePassphrase(ctx context.Context, a vaultkeys.Actor, current, next []byte) error
	ResetPassphrase(ctx context.Context, a vaultkeys.Actor, recoveryKey, next []byte) error
	CreateRecoveryKey(ctx context.Context, a vaultkeys.Actor, passphrase []byte) (vault.RecoveryKey, error)
	RevokeRecoveryKey(ctx context.Context, a vaultkeys.Actor, passphrase []byte) error
}

// Codes of a refused passphrase or recovery key.
const (
	codeWrongPassphrase    = "wrong_passphrase"
	codeWrongRecoveryKey   = "wrong_recovery_key"
	codeInvalidRecoveryKey = "invalid_recovery_key"

	msgWrongPassphrase = "The unseal passphrase is wrong."
	msgWrongRecovery   = "This is not the recovery key of this vault. A key that was replaced or revoked no longer works."
	msgTypedRecovery   = "This is not a recovery key. Check each group of four characters for a typing error."
)

func (h *vaultHandlers) registerKeys(rt *router) {
	manage := instance(rbac.PermManageVault)
	rt.handle("POST /api/vault/passphrase", manage, h.changePassphrase)
	rt.handle("GET /api/vault/recovery-key", manage, h.recoveryStatus)
	rt.handle("POST /api/vault/recovery-key", manage, h.createRecovery)
	rt.handle("POST /api/vault/recovery-key/revoke", manage, h.revokeRecovery)
}

// vaultSecretsBody is a request that carries unseal secrets. It formats and
// logs redacted.
type vaultSecretsBody struct {
	Passphrase    string `json:"passphrase"`
	RecoveryKey   string `json:"recoveryKey"`
	NewPassphrase string `json:"newPassphrase"`
}

func (b vaultSecretsBody) String() string {
	return "api.vaultSecretsBody{" + redacted + "}"
}

// GoString implements fmt.GoStringer for %#v.
func (b vaultSecretsBody) GoString() string { return b.String() }

// LogValue implements slog.LogValuer.
func (b vaultSecretsBody) LogValue() slog.Value { return slog.StringValue(b.String()) }

// Format writes the redacted form for every verb.
func (b vaultSecretsBody) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, b.String()) }

// MarshalJSON encodes the redacted form.
func (b vaultSecretsBody) MarshalJSON() ([]byte, error) { return json.Marshal(b.String()) }

// prove runs do, which checks an unseal passphrase or a recovery key, under
// the limits of an unseal: the same secrets are guessed here, so they share
// its counters (T6). A wrong one is audited as action and answered; so is
// every other refusal. It reports whether do succeeded.
func (h *vaultHandlers) prove(w http.ResponseWriter, r *http.Request, action string, do func(context.Context, vaultkeys.Actor) error) bool {
	ctx := r.Context()
	sess, _ := sessionFrom(ctx)
	at := unsealAttempt{userID: sess.User.ID, ip: clientIP(r), action: action}
	if h.keys == nil {
		h.internalError(w, "changing the vault's keys", errors.New("no vault key service configured"))
		return false
	}
	ipTry, allTry, giveBack, ok := h.admit(ctx, w, at)
	if !ok {
		return false
	}
	defer func() { <-h.inFlight }()

	err := do(ctx, vaultkeys.Actor{UserID: at.userID, IP: at.ip})
	if errors.Is(err, vault.ErrUnsealFailed) {
		h.failed(ctx, at, ipTry, allTry)
		return h.refuseSecret(w, action, err)
	}
	// Nothing else was a guess.
	giveBack()
	if err == nil {
		return true
	}
	return h.refuseSecret(w, action, err)
}

// refuseSecret answers a refusal of prove, and returns false.
func (h *vaultHandlers) refuseSecret(w http.ResponseWriter, doing string, err error) bool {
	switch {
	case errors.Is(err, errWrongRecovery):
		writeErrorCode(w, http.StatusForbidden, codeWrongRecoveryKey, msgWrongRecovery)
	case errors.Is(err, vault.ErrUnsealFailed):
		writeErrorCode(w, http.StatusForbidden, codeWrongPassphrase, msgWrongPassphrase)
	case errors.Is(err, vault.ErrInvalidRecoveryKey):
		writeErrorCode(w, http.StatusBadRequest, codeInvalidRecoveryKey, msgTypedRecovery)
	case errors.Is(err, vault.ErrSealed):
		writeErrorCode(w, http.StatusLocked, codeVaultSealed, "Unseal the vault first.")
	case errors.Is(err, vault.ErrModeNotEnabled):
		writeErrorCode(w, http.StatusConflict, "not_enabled", "The vault has no such unseal method.")
	case errors.Is(err, vault.ErrSlotChanged):
		writeErrorCode(w, http.StatusConflict, "changed", "The passphrase was changed elsewhere meanwhile. Nothing was changed here.")
	case errors.Is(err, vault.ErrSamePassphrase):
		writeError(w, http.StatusBadRequest, "Choose a new passphrase that differs from the current one.")
	case errors.Is(err, vault.ErrEmptyPassphrase), errors.Is(err, vault.ErrWeakPassphrase):
		writeError(w, http.StatusBadRequest, fmt.Sprintf("The unseal passphrase must be at least %d bytes long.", vault.MinPassphraseLen))
	case errors.Is(err, vault.ErrPassphraseTooLong):
		writeError(w, http.StatusBadRequest, fmt.Sprintf("The unseal passphrase must be at most %d bytes long.", vault.MaxPassphraseLen))
	default:
		h.internalError(w, doing, err)
	}
	return false
}

// errWrongRecovery is vault.ErrUnsealFailed for a recovery key.
var errWrongRecovery = fmt.Errorf("recovery key: %w", vault.ErrUnsealFailed)

func ofRecovery(err error) error {
	if errors.Is(err, vault.ErrUnsealFailed) {
		return errWrongRecovery
	}
	return err
}

// changePassphrase replaces the unseal passphrase, proved by the current one
// or by the recovery key. Recovery keys, the keychain and key files keep
// working: each wraps the same data key on its own.
func (h *vaultHandlers) changePassphrase(w http.ResponseWriter, r *http.Request) {
	var body vaultSecretsBody
	if !decodeJSON(w, r, &body) {
		return
	}
	if (body.Passphrase == "") == (body.RecoveryKey == "") {
		writeError(w, http.StatusBadRequest, "Give the current passphrase or the recovery key.")
		return
	}
	next := []byte(body.NewPassphrase)
	ok := h.prove(w, r, vaultkeys.ActionPassphrase, func(ctx context.Context, a vaultkeys.Actor) error {
		if body.RecoveryKey != "" {
			return ofRecovery(h.keys.ResetPassphrase(ctx, a, []byte(body.RecoveryKey), next))
		}
		return h.keys.ChangePassphrase(ctx, a, []byte(body.Passphrase), next)
	})
	if ok {
		w.WriteHeader(http.StatusNoContent)
	}
}

func (h *vaultHandlers) recoveryStatus(w http.ResponseWriter, r *http.Request) {
	if h.keys == nil {
		h.internalError(w, "reading the recovery key's status", errors.New("no vault key service configured"))
		return
	}
	exists, err := h.keys.HasRecoveryKey(r.Context())
	if err != nil {
		h.internalError(w, "reading the recovery key's status", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"exists": exists})
}

// createRecovery makes a recovery key and answers it, this once.
func (h *vaultHandlers) createRecovery(w http.ResponseWriter, r *http.Request) {
	var body unsealBody
	if !decodeJSON(w, r, &body) {
		return
	}
	var key vault.RecoveryKey
	ok := h.prove(w, r, vaultkeys.ActionRecoveryCreate, func(ctx context.Context, a vaultkeys.Actor) error {
		var err error
		key, err = h.keys.CreateRecoveryKey(ctx, a, []byte(body.Passphrase))
		return err
	})
	if !ok {
		return
	}
	defer key.Clear()
	w.Header().Set("Cache-Control", "no-store")
	writeSecretJSON(w, key.Text())
}

func (h *vaultHandlers) revokeRecovery(w http.ResponseWriter, r *http.Request) {
	var body unsealBody
	if !decodeJSON(w, r, &body) {
		return
	}
	ok := h.prove(w, r, vaultkeys.ActionRecoveryRevoke, func(ctx context.Context, a vaultkeys.Actor) error {
		return h.keys.RevokeRecoveryKey(ctx, a, []byte(body.Passphrase))
	})
	if ok {
		w.WriteHeader(http.StatusNoContent)
	}
}
