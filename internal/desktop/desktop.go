// Package desktop is the desktop shell's local mode (T8.D1): first-run
// setup of the single local user and the vault, the unlock at launch from
// the OS keychain, lock, the keychain switch, the in-memory session of the
// local user, the local user's workspace (T8.D4), and the per-user data
// directory.
//
// It composes the core services and knows nothing about Wails or HTTP; the
// API (internal/api) serves it to the WebView and cmd/desktop wires it.
package desktop

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Audit actions written by the desktop.
const (
	ActionSetup    = "desktop.setup"
	ActionKeychain = "desktop.keychain"
	// ActionUnseal and ActionSeal match the server's vault events
	// (api.ActionVaultUnseal), so one log query covers both shells.
	ActionUnseal = "vault.unseal"
	ActionSeal   = "vault.seal"
)

// actor marks the desktop's events, as "startup" and "cli" mark the
// server's.
const actor = "desktop"

// LocalWorkspaceName is the workspace desktop setup creates for the local
// user (T8.D4 Decision 1).
const LocalWorkspaceName = "Local"

// keySize is the vault's unseal key size (AES-256).
const keySize = 32

// passphraseGap is the least time between keychain switch attempts that
// check the passphrase, so the switch is no fast guessing oracle beside the
// rate-limited unseal (T6).
const passphraseGap = time.Second

// Sentinel errors.
var (
	// ErrSetupDone is returned by Setup once the local user exists.
	ErrSetupDone = errors.New("desktop setup is already complete")
	// ErrNotSetUp is returned before setup has run.
	ErrNotSetUp = errors.New("desktop setup is not complete")
	// ErrKeychainUnavailable means the OS keychain cannot be used.
	ErrKeychainUnavailable = errors.New("the OS keychain is not available")
	// ErrKeychainFailed means setup finished but the keychain could not be
	// turned on; the passphrase still unseals the vault.
	ErrKeychainFailed = errors.New("the vault was set up, but the keychain could not be turned on")
	// ErrWrongPassphrase is a passphrase that does not unwrap the vault.
	ErrWrongPassphrase = errors.New("the passphrase is not correct")
	// ErrTooSoon refuses a passphrase check within passphraseGap of the
	// last failed one.
	ErrTooSoon = errors.New("wait a moment before trying again")
	// ErrNoKey is returned by Keychain.Get when no key is stored.
	ErrNoKey = errors.New("no key in the keychain")
)

// Keychain stores one secret per target in the OS keychain.
type Keychain interface {
	// Available reports whether the keychain can be used at all.
	Available() bool
	// Get returns the secret for target, or ErrNoKey. The caller clears it.
	Get(target string) ([]byte, error)
	// Set stores secret for target, replacing any earlier one.
	Set(target string, secret []byte) error
	// Delete removes target's secret; a missing one is not an error.
	Delete(target string) error
}

// PendingUnseal is a checked key whose DEK is not installed yet.
type PendingUnseal interface {
	Commit() error
	Discard()
}

// Vault is what the desktop needs from the vault.
type Vault interface {
	Status(ctx context.Context) (vault.Status, error)
	PrepareUnsealWithKey(ctx context.Context, key []byte) (PendingUnseal, error)
	Seal()
	AddKeySlot(ctx context.Context, passphrase, key []byte) error
	RemoveKeySlot(ctx context.Context) error
}

// VaultService adapts *vault.Service to Vault.
func VaultService(v *vault.Service) Vault { return vaultService{v} }

type vaultService struct{ *vault.Service }

func (v vaultService) PrepareUnsealWithKey(ctx context.Context, key []byte) (PendingUnseal, error) {
	return v.Service.PrepareUnsealWithKey(ctx, key)
}

// Auth is what the desktop needs from the auth service.
type Auth interface {
	SetupComplete(ctx context.Context) (bool, error)
	SetupLocal(ctx context.Context, passphrase []byte) (auth.User, error)
	LocalUser(ctx context.Context) (auth.User, error)
	LocalSession(ctx context.Context) (string, auth.Session, error)
	Check(ctx context.Context, token string) (auth.Session, error)
}

// Workspaces is what the desktop needs from the org service to give the
// local user a workspace.
type Workspaces interface {
	AllWorkspaces(ctx context.Context) ([]org.Workspace, error)
	CreateWorkspace(ctx context.Context, actorID, name, color string) (org.Workspace, error)
}

// Members is what the desktop needs from the RBAC service to make the
// local user a member of its workspaces.
type Members interface {
	Memberships(ctx context.Context, userID string) ([]rbac.Membership, error)
	SetMembership(ctx context.Context, actorID, userID, workspaceID string, role rbac.Role) error
}

// AuditLog receives the desktop's events.
type AuditLog interface {
	Append(ctx context.Context, e audit.Event) error
}

// Config configures a Service.
type Config struct {
	Vault    Vault
	Auth     Auth
	Audit    AuditLog
	Keychain Keychain
	// Workspaces and Members give the local user its workspace; nil
	// leaves workspaces alone (tests).
	Workspaces Workspaces
	Members    Members
	// DataDir names the install; the keychain target is derived from it,
	// so two data directories never share a key.
	DataDir string
	Logger  *slog.Logger
	// Now is the clock for the passphrase gap; nil means time.Now.
	Now func() time.Time
}

// Service is the desktop's local mode. It is safe for concurrent use.
type Service struct {
	vault    Vault
	auth     Auth
	audit    AuditLog
	keychain Keychain
	spaces   Workspaces
	members  Members
	target   string
	logger   *slog.Logger
	now      func() time.Time

	// switchMu serializes setup and keychain changes.
	switchMu sync.Mutex
	lastFail time.Time // guarded by switchMu

	sessMu sync.Mutex
	token  string // the local user's session token; guarded by sessMu

	// wsMu serializes EnsureWorkspaces, so two calls never create two
	// workspaces.
	wsMu sync.Mutex
}

// New returns the desktop service for cfg.
func New(cfg Config) *Service {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Service{vault: cfg.Vault, auth: cfg.Auth, audit: cfg.Audit, keychain: cfg.Keychain,
		spaces: cfg.Workspaces, members: cfg.Members, target: KeychainTarget(cfg.DataDir), logger: cfg.Logger, now: cfg.Now}
}

// String keeps the session token out of formatted output.
func (s *Service) String() string { return "desktop.Service" }

// GoString implements fmt.GoStringer for %#v.
func (s *Service) GoString() string { return s.String() }

// KeychainTarget is the keychain entry name for the install in dataDir:
// "Lumarack/vault-key/" and the first 16 hex digits of the SHA-256 of its
// absolute, cleaned path.
func KeychainTarget(dataDir string) string {
	if abs, err := filepath.Abs(dataDir); err == nil {
		dataDir = abs
	}
	sum := sha256.Sum256([]byte(filepath.Clean(dataDir)))
	return "Lumarack/vault-key/" + hex.EncodeToString(sum[:8])
}

// Status describes the install for the UI. It holds nothing secret.
type Status struct {
	SetupRequired     bool
	KeychainAvailable bool
	// KeychainEnabled is true when the vault has a key slot, whose key the
	// desktop keeps in the keychain.
	KeychainEnabled bool
	Vault           vault.State
}

// Status reports whether setup is needed and the keychain's state.
func (s *Service) Status(ctx context.Context) (Status, error) {
	done, err := s.auth.SetupComplete(ctx)
	if err != nil {
		return Status{}, err
	}
	vs, err := s.vault.Status(ctx)
	if err != nil {
		return Status{}, err
	}
	return Status{
		SetupRequired:     !done,
		KeychainAvailable: s.keychain.Available(),
		KeychainEnabled:   slices.Contains(vs.Modes, vault.ModeKey),
		Vault:             vs.State,
	}, nil
}

// Setup creates the vault with passphrase and the local user, and leaves
// the vault unsealed. With keychain, it also turns the keychain on; if that
// step fails, setup stays done and it returns an error wrapping
// ErrKeychainFailed. It works once (ErrSetupDone). The caller clears
// passphrase.
func (s *Service) Setup(ctx context.Context, passphrase []byte, keychain bool) error {
	s.switchMu.Lock()
	defer s.switchMu.Unlock()
	if keychain && !s.keychain.Available() {
		s.recordSetupFailure(ctx, "keychain_unavailable")
		return ErrKeychainUnavailable
	}
	user, err := s.auth.SetupLocal(ctx, passphrase)
	if err != nil {
		if errors.Is(err, auth.ErrSetupDone) {
			s.recordSetupFailure(ctx, "setup_done")
			return ErrSetupDone
		}
		s.recordSetupFailure(ctx, setupReason(err))
		return err
	}
	s.record(ctx, audit.Event{Target: "desktop", Action: ActionSetup, Result: "success",
		Details: map[string]any{"actor": actor, "keychain": keychain}})
	if err := s.ensureWorkspaces(ctx, user.ID); err != nil && s.logger != nil {
		// Setup is done; the next launch tries again (EnsureWorkspaces).
		s.logger.Error("creating the local workspace", "err", err)
	}
	if !keychain {
		return nil
	}
	if err := s.enableKeychain(ctx, passphrase); err != nil {
		return fmt.Errorf("%w: %w", ErrKeychainFailed, err)
	}
	return nil
}

// UnsealKey reads the key of the vault's key slot from the keychain, for a new
// data key (R0.17, T212). The caller clears it.
func (s *Service) UnsealKey(context.Context) ([]byte, error) {
	key, err := s.keychain.Get(s.target)
	if err != nil {
		return nil, fmt.Errorf("reading the unseal key from the keychain: %w", err)
	}
	return key, nil
}

// Unlock unseals the vault at launch with the key from the keychain, when
// setup is done, the vault has a key slot and the keychain holds a key. It
// returns nil when there is nothing to do (no setup, no key slot, already
// unsealed), and an error when a key was expected but could not unseal;
// the passphrase still works then. Every attempt that reads a key is
// audited.
func (s *Service) Unlock(ctx context.Context) error {
	st, err := s.Status(ctx)
	if err != nil {
		return err
	}
	if st.SetupRequired || !st.KeychainEnabled || st.Vault != vault.StateSealed {
		return nil
	}
	if !st.KeychainAvailable {
		s.recordUnseal(ctx, "failure", "keychain_unavailable")
		return ErrKeychainUnavailable
	}
	key, err := s.keychain.Get(s.target)
	if err != nil {
		reason := "keychain_error"
		if errors.Is(err, ErrNoKey) {
			reason = "no_key"
		}
		s.recordUnseal(ctx, "failure", reason)
		return fmt.Errorf("reading the unseal key from the keychain: %w", err)
	}
	defer clear(key)
	pending, err := s.vault.PrepareUnsealWithKey(ctx, key)
	switch {
	case err == nil:
	case errors.Is(err, vault.ErrAlreadyUnsealed):
		return nil
	case errors.Is(err, vault.ErrUnsealFailed):
		s.recordUnseal(ctx, "failure", "wrong_key")
		return fmt.Errorf("the keychain's key does not unseal this vault: %w", err)
	default:
		s.recordUnseal(ctx, "error", "")
		return fmt.Errorf("unsealing with the keychain's key: %w", err)
	}
	// The unseal is recorded before it takes effect, as on the server.
	if err := s.audit.Append(ctx, unsealEvent("success", "")); err != nil {
		pending.Discard()
		return fmt.Errorf("writing audit event for the keychain unseal: %w", err)
	}
	if err := pending.Commit(); err != nil && !errors.Is(err, vault.ErrAlreadyUnsealed) {
		return fmt.Errorf("unsealing with the keychain's key: %w", err)
	}
	return nil
}

func unsealEvent(result, reason string) audit.Event {
	details := map[string]any{"actor": actor, "mode": string(vault.ModeKey), "source": "keychain"}
	if reason != "" {
		details["reason"] = reason
	}
	return audit.Event{Target: "vault", Action: ActionUnseal, Result: result, Details: details}
}

func (s *Service) recordUnseal(ctx context.Context, result, reason string) {
	s.record(ctx, unsealEvent(result, reason))
}

// Lock seals the vault. Secret operations fail until the next unseal.
func (s *Service) Lock(ctx context.Context, userID string) error {
	s.vault.Seal()
	if err := s.audit.Append(ctx, audit.Event{UserID: userID, Target: "vault", Action: ActionSeal, Result: "success",
		Details: map[string]any{"actor": actor}}); err != nil {
		// The vault is sealed either way; the missing event is reported.
		return fmt.Errorf("writing audit event for the lock: %w", err)
	}
	return nil
}

// SetKeychain turns the keychain on or off. Turning it on needs an unsealed
// vault and its passphrase; it adds a new random key as the vault's key
// slot and stores the key in the keychain. Turning it off removes the key
// slot first, then the stored key, so a key left behind by a failure
// unseals nothing. Both are audited. The caller clears passphrase.
func (s *Service) SetKeychain(ctx context.Context, userID string, enabled bool, passphrase []byte) error {
	s.switchMu.Lock()
	defer s.switchMu.Unlock()
	if done, err := s.auth.SetupComplete(ctx); err != nil {
		return err
	} else if !done {
		return ErrNotSetUp
	}
	ev := audit.Event{UserID: userID, Target: "desktop", Action: ActionKeychain,
		Details: map[string]any{"actor": actor, "enabled": enabled}}
	var err error
	if enabled {
		err = s.checkedEnable(ctx, passphrase)
	} else {
		err = s.disableKeychain(ctx)
	}
	ev.Result = "success"
	switch {
	case err == nil:
	case errors.Is(err, ErrWrongPassphrase), errors.Is(err, ErrTooSoon), errors.Is(err, vault.ErrSealed),
		errors.Is(err, ErrKeychainUnavailable), errors.Is(err, vault.ErrSlotExists):
		ev.Result = "failure"
		ev.Details["reason"] = reasonOf(err)
	default:
		ev.Result = "error"
	}
	s.record(ctx, ev)
	return err
}

func reasonOf(err error) string {
	switch {
	case errors.Is(err, ErrWrongPassphrase):
		return "wrong_passphrase"
	case errors.Is(err, ErrTooSoon):
		return "too_soon"
	case errors.Is(err, vault.ErrSealed):
		return "sealed"
	case errors.Is(err, ErrKeychainUnavailable):
		return "keychain_unavailable"
	case errors.Is(err, vault.ErrSlotExists):
		return "already_enabled"
	}
	return ""
}

// checkedEnable is enableKeychain behind the passphrase gap. It runs with
// switchMu held.
func (s *Service) checkedEnable(ctx context.Context, passphrase []byte) error {
	if !s.lastFail.IsZero() && s.now().Sub(s.lastFail) < passphraseGap {
		return ErrTooSoon
	}
	err := s.enableKeychain(ctx, passphrase)
	if errors.Is(err, ErrWrongPassphrase) {
		s.lastFail = s.now()
	}
	return err
}

// enableKeychain runs with switchMu held.
func (s *Service) enableKeychain(ctx context.Context, passphrase []byte) error {
	if !s.keychain.Available() {
		return ErrKeychainUnavailable
	}
	key := make([]byte, keySize)
	_, _ = rand.Read(key)
	defer clear(key)
	if err := s.vault.AddKeySlot(ctx, passphrase, key); err != nil {
		if errors.Is(err, vault.ErrUnsealFailed) {
			return ErrWrongPassphrase
		}
		return err
	}
	if err := s.keychain.Set(s.target, key); err != nil {
		if rerr := s.vault.RemoveKeySlot(ctx); rerr != nil {
			return fmt.Errorf("storing the key in the keychain: %w; removing the key slot again: %w", err, rerr)
		}
		return fmt.Errorf("storing the key in the keychain: %w", err)
	}
	return nil
}

// disableKeychain runs with switchMu held.
func (s *Service) disableKeychain(ctx context.Context) error {
	if err := s.vault.RemoveKeySlot(ctx); err != nil && !errors.Is(err, vault.ErrModeNotEnabled) {
		return err
	}
	if !s.keychain.Available() {
		return nil
	}
	if err := s.keychain.Delete(s.target); err != nil {
		return fmt.Errorf("deleting the key from the keychain: %w", err)
	}
	return nil
}

// EnsureWorkspaces gives the local user a workspace to work in (T8.D4
// Decision 1): when the database has no workspace it creates
// LocalWorkspaceName, and it makes the local user an admin of every
// workspace it is not a member of yet. Each change is audited by the org
// and RBAC services (workspace.create, membership.set with self). It does
// nothing before setup. The shell calls it at every launch; setup calls it
// too.
//
// The desktop has one user, who is the instance admin and may add itself
// to any workspace anyway (T1.3), so this grants nothing new; it replaces
// the member management that desktop mode leaves out (T8.D1 Decision 4).
func (s *Service) EnsureWorkspaces(ctx context.Context) error {
	if s.spaces == nil || s.members == nil {
		return nil
	}
	user, err := s.auth.LocalUser(ctx)
	if errors.Is(err, auth.ErrNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading the local user: %w", err)
	}
	return s.ensureWorkspaces(ctx, user.ID)
}

func (s *Service) ensureWorkspaces(ctx context.Context, userID string) error {
	if s.spaces == nil || s.members == nil {
		return nil
	}
	s.wsMu.Lock()
	defer s.wsMu.Unlock()
	all, err := s.spaces.AllWorkspaces(ctx)
	if err != nil {
		return fmt.Errorf("listing workspaces: %w", err)
	}
	if len(all) == 0 {
		w, err := s.spaces.CreateWorkspace(ctx, userID, LocalWorkspaceName, "")
		if err != nil {
			return fmt.Errorf("creating the local workspace: %w", err)
		}
		all = append(all, w)
	}
	mine, err := s.members.Memberships(ctx, userID)
	if err != nil {
		return fmt.Errorf("listing memberships: %w", err)
	}
	member := make(map[string]bool, len(mine))
	for _, m := range mine {
		member[m.WorkspaceID] = true
	}
	for _, w := range all {
		if member[w.ID] {
			continue
		}
		if err := s.members.SetMembership(ctx, userID, userID, w.ID, rbac.RoleAdmin); err != nil {
			return fmt.Errorf("joining workspace: %w", err)
		}
	}
	return nil
}

// SessionToken returns the local user's session token, starting a new
// session when there is none or the last one ended (idle or absolute
// limit). Before setup it returns an error wrapping ErrNotSetUp. The token
// never leaves the process: the API adds it to requests from the WebView.
func (s *Service) SessionToken(ctx context.Context) (string, error) {
	s.sessMu.Lock()
	defer s.sessMu.Unlock()
	if s.token != "" {
		if _, err := s.auth.Check(ctx, s.token); err == nil {
			return s.token, nil
		} else if !errors.Is(err, auth.ErrSessionInvalid) {
			return "", err
		}
		s.token = ""
	}
	token, _, err := s.auth.LocalSession(ctx)
	if errors.Is(err, auth.ErrNotFound) {
		return "", ErrNotSetUp
	}
	if err != nil {
		return "", err
	}
	s.token = token
	return token, nil
}

// record writes ev, logging a failure: the action it describes has already
// happened or been refused.
// recordSetupFailure audits a refused setup (G4). reason is a fixed word,
// never input.
func (s *Service) recordSetupFailure(ctx context.Context, reason string) {
	s.record(ctx, audit.Event{Target: "desktop", Action: ActionSetup, Result: "failure",
		Details: map[string]any{"actor": actor, "reason": reason}})
}

func setupReason(err error) string {
	switch {
	case errors.Is(err, vault.ErrWeakPassphrase), errors.Is(err, vault.ErrEmptyPassphrase),
		errors.Is(err, vault.ErrPassphraseTooLong):
		return "invalid_passphrase"
	case errors.Is(err, vault.ErrUnsealFailed):
		return "wrong_passphrase"
	default:
		return "error"
	}
}

func (s *Service) record(ctx context.Context, ev audit.Event) {
	if err := s.audit.Append(ctx, ev); err != nil && s.logger != nil {
		s.logger.Error("writing audit event", "action", ev.Action, "result", ev.Result, "err", err)
	}
}
