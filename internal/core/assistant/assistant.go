package assistant

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/netguard"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Providers.
const (
	// ProviderClaude is the Claude API (or a gateway speaking it).
	ProviderClaude = "claude"
	// ProviderOpenAI is any OpenAI-compatible address.
	ProviderOpenAI = "openai"
	// ProviderLocal is a model on this computer or its private network,
	// such as Ollama: the only one that may be reached over plain HTTP.
	ProviderLocal = "local"
)

// The defaults offered for a provider.
const (
	DefaultClaudeURL   = "https://api.anthropic.com"
	DefaultClaudeModel = "claude-opus-5-6"
	DefaultOpenAIURL   = "https://api.openai.com/v1"
	DefaultLocalURL    = "http://127.0.0.1:11434/v1"
	DefaultDailyLimit  = 200
)

// Bounds on the configuration.
const (
	maxURLBytes   = 300
	maxModelBytes = 120
	maxKeyBytes   = 4 << 10
	maxDailyLimit = 10_000
	dialTimeout   = 10 * time.Second
)

// keyBinding binds the stored key to this use.
var keyBinding = []byte("assistant/api-key")

// Audit actions.
const (
	ActionConfigure = "assistant.configure"
	ActionRequest   = "assistant.request"
)

// Errors.
var (
	// ErrOff means the assistant is not set up or is turned off.
	ErrOff = errors.New("the assistant is off")
	// ErrInvalid means a refused value. It wraps a field name, never a value.
	ErrInvalid = errors.New("not valid")
	// ErrNotFound means a host or a request that is not the caller's to see.
	ErrNotFound = errors.New("not found")
	// ErrChanged means what would be sent is not what was shown.
	ErrChanged = errors.New("what would be sent has changed; look at it again")
	// ErrBusy means the caller, or everyone, has too many requests running.
	ErrBusy = errors.New("a request is still running")
	// ErrLimit means the hourly or daily limit is reached.
	ErrLimit = errors.New("the request limit is reached")
)

func invalid(field string) error { return fmt.Errorf("%w: %s", ErrInvalid, field) }

// Inventory reads hosts.
type Inventory interface {
	Host(ctx context.Context, workspaceID, hostID string) (inventory.HostView, []inventory.Endpoint, error)
}

// Authorizer checks the caller's right on the hosts (T147).
type Authorizer interface {
	AuthorizeHost(ctx context.Context, userID string, perm rbac.Permission, workspaceID, hostID string) error
	AuthorizeSomeHost(ctx context.Context, userID string, perm rbac.Permission, workspaceID string) error
}

// Vault keeps the provider's API key (T150).
type Vault interface {
	PutBoundSecretTx(ctx context.Context, tx *sql.Tx, binding, plaintext []byte) (string, error)
	BoundSecret(ctx context.Context, q vault.Querier, secretID string, binding []byte) ([]byte, error)
	DeleteSecretTx(ctx context.Context, tx *sql.Tx, secretID string) error
}

// AuditLog records configuration and requests, never their text.
type AuditLog interface {
	Append(ctx context.Context, e audit.Event) error
	AppendTx(ctx context.Context, tx *sql.Tx, e audit.Event) error
}

// Deps are what the service needs. Guard dials the provider (T151).
type Deps struct {
	DB    *sql.DB
	Inv   Inventory
	Authz Authorizer
	Vault Vault
	Audit AuditLog
	Guard netguard.Guard
}

// Service is the assistant.
type Service struct {
	Deps
	client *http.Client
	jobs   jobs
	now    func() time.Time
}

// New returns the service.
func New(d Deps) *Service {
	if d.Guard.Resolver == nil {
		d.Guard.Resolver = net.DefaultResolver
	}
	if d.Guard.Dialer == nil {
		d.Guard.Dialer = &net.Dialer{}
	}
	if d.Guard.Timeout <= 0 {
		d.Guard.Timeout = dialTimeout
	}
	return &Service{Deps: d, now: time.Now, jobs: jobs{byID: map[string]*job{}}}
}

// Config is the instance's configuration. It never carries the key.
type Config struct {
	Enabled    bool   `json:"enabled"`
	Provider   string `json:"provider"`
	BaseURL    string `json:"baseUrl"`
	Model      string `json:"model"`
	HasKey     bool   `json:"hasKey"`
	DailyLimit int    `json:"dailyLimit"`

	secretID string
}

// Change is a new configuration. An empty Key keeps the stored one, unless
// RemoveKey is set or the provider or its address changes: a key is never
// sent anywhere it was not entered for.
type Change struct {
	Enabled    bool
	Provider   string
	BaseURL    string
	Model      string
	DailyLimit int
	Key        []byte
	RemoveKey  bool
}

// Config returns the configuration; the zero provider means none yet.
func (s *Service) Config(ctx context.Context) (Config, error) {
	var c Config
	err := s.DB.QueryRowContext(ctx, `SELECT enabled, provider, base_url, model, secret_id, daily_limit
		FROM assistant_config WHERE id = 1`).
		Scan(&c.Enabled, &c.Provider, &c.BaseURL, &c.Model, &c.secretID, &c.DailyLimit)
	if errors.Is(err, sql.ErrNoRows) {
		return Config{DailyLimit: DefaultDailyLimit}, nil
	}
	if err != nil {
		return Config{}, fmt.Errorf("reading the assistant's configuration: %w", err)
	}
	c.HasKey = c.secretID != ""
	return c, nil
}

// endpoint is a checked provider address.
type endpoint struct {
	url  *url.URL
	port int
}

// parseEndpoint checks a provider's base address: https, except for a local
// model, and nothing but scheme, host, port and path.
func parseEndpoint(provider, raw string) (endpoint, error) {
	bad := invalid("address")
	if len(raw) > maxURLBytes || strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r > unicode.MaxASCII }) {
		return endpoint{}, bad
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" ||
		u.Hostname() == "" || strings.Contains(u.EscapedPath(), "%") || strings.Contains(u.Path, "..") {
		return endpoint{}, bad
	}
	port := 443
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && provider == ProviderLocal:
		port = 80
	default:
		return endpoint{}, bad
	}
	if p := u.Port(); p != "" {
		port, err = strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return endpoint{}, bad
		}
	}
	u.Path = strings.TrimRight(u.Path, "/")
	return endpoint{url: u, port: port}, nil
}

func validModel(m string) bool {
	return m != "" && len(m) <= maxModelBytes &&
		!strings.ContainsFunc(m, func(r rune) bool { return r <= ' ' || r > '~' || r == '"' || r == '\\' })
}

// Configure stores the configuration. The caller has checked that actorID may
// manage instance settings.
func (s *Service) Configure(ctx context.Context, actorID string, ch Change) (Config, error) {
	switch ch.Provider {
	case ProviderClaude, ProviderOpenAI, ProviderLocal:
	default:
		return Config{}, invalid("provider")
	}
	ep, err := parseEndpoint(ch.Provider, ch.BaseURL)
	if err != nil {
		return Config{}, err
	}
	if !validModel(ch.Model) {
		return Config{}, invalid("model")
	}
	if ch.DailyLimit < 1 || ch.DailyLimit > maxDailyLimit {
		return Config{}, invalid("daily limit")
	}
	if len(ch.Key) > maxKeyBytes || len(ch.Key) > 0 && (ch.RemoveKey ||
		strings.ContainsFunc(string(ch.Key), func(r rune) bool { return r <= ' ' || r > '~' })) {
		return Config{}, invalid("API key")
	}
	if err := s.Guard.Check(ctx, ep.url.Hostname(), ch.Provider == ProviderLocal); err != nil {
		return Config{}, fmt.Errorf("checking the address: %w", err)
	}
	old, err := s.Config(ctx)
	if err != nil {
		return Config{}, err
	}
	base := ep.url.String()
	secretID := old.secretID
	moved := old.Provider != ch.Provider || old.BaseURL != base
	drop := secretID != "" && (ch.RemoveKey || len(ch.Key) > 0 || moved)
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Config{}, fmt.Errorf("saving the assistant's configuration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if drop {
		if err := s.Vault.DeleteSecretTx(ctx, tx, secretID); err != nil {
			return Config{}, fmt.Errorf("removing the old key: %w", err)
		}
		secretID = ""
	}
	if len(ch.Key) > 0 {
		if secretID, err = s.Vault.PutBoundSecretTx(ctx, tx, keyBinding, ch.Key); err != nil {
			return Config{}, fmt.Errorf("storing the key: %w", err)
		}
	}
	if ch.Enabled && ch.Provider == ProviderClaude && secretID == "" {
		return Config{}, invalid("API key")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO assistant_config
		(id, enabled, provider, base_url, model, secret_id, daily_limit, updated_at) VALUES (1, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET enabled = excluded.enabled, provider = excluded.provider,
		base_url = excluded.base_url, model = excluded.model, secret_id = excluded.secret_id,
		daily_limit = excluded.daily_limit, updated_at = excluded.updated_at`,
		ch.Enabled, ch.Provider, base, ch.Model, secretID, ch.DailyLimit, s.now().UTC().Format(time.RFC3339)); err != nil {
		return Config{}, fmt.Errorf("saving the assistant's configuration: %w", err)
	}
	if err := s.Audit.AppendTx(ctx, tx, audit.Event{UserID: actorID, Target: "assistant", Action: ActionConfigure,
		Result: "success", Details: map[string]any{"enabled": ch.Enabled, "provider": ch.Provider, "address": base,
			"model": ch.Model, "dailyLimit": ch.DailyLimit, "keyChanged": len(ch.Key) > 0 || drop}}); err != nil {
		return Config{}, fmt.Errorf("recording the change: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Config{}, fmt.Errorf("saving the assistant's configuration: %w", err)
	}
	s.jobs.cancelAll()
	return s.Config(ctx)
}
