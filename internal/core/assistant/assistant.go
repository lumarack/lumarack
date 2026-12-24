package assistant

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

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
	// ProviderGemini is the Gemini API, through its OpenAI-compatible
	// endpoint at one fixed address.
	ProviderGemini = "gemini"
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
	GeminiURL          = "https://generativelanguage.googleapis.com/v1beta/openai"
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
	maxNameRunes  = 60
	// maxProviders bounds how many are set up at once.
	maxProviders = 20
	dialTimeout  = 10 * time.Second
)

// keyBinding binds the stored key to the provider and address it was entered
// for: an edited row or a restored one cannot send it anywhere else (T150).
func keyBinding(provider, base string) []byte {
	return []byte("assistant/api-key\x00" + provider + "\x00" + base)
}

// known reports whether provider is one of the four.
func known(provider string) bool {
	return slices.Contains([]string{ProviderClaude, ProviderGemini, ProviderOpenAI, ProviderLocal}, provider)
}

// Audit actions.
const (
	ActionConfigure = "assistant.configure"
	ActionRequest   = "assistant.request"
	// ActionAnswer records how a request ended.
	ActionAnswer = "assistant.answer"
)

// Errors.
var (
	// ErrOff means the provider asked for is not set up or is turned off.
	ErrOff = errors.New("the assistant is off")
	// ErrInvalid means a refused value. It wraps a field name, never a value.
	ErrInvalid = errors.New("not valid")
	// ErrNotFound means a host or a request that is not the caller's to see.
	ErrNotFound = errors.New("not found")
	// ErrNoProvider means the provider is gone or was never there.
	ErrNoProvider = errors.New("no such provider")
	// ErrNameTaken means another provider has the name.
	ErrNameTaken = errors.New("another provider has this name")
	// ErrTooMany means maxProviders are set up.
	ErrTooMany = errors.New("too many providers")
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
	Status(ctx context.Context) (vault.Status, error)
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
	// OwnPorts are the ports Lumarack listens on: a local model may not be
	// at one of them on this computer (T151).
	OwnPorts []int
}

// Service is the assistant.
type Service struct {
	Deps
	jobs jobs
	// recheck is how often a running request's rights are checked again.
	recheck time.Duration
	now     func() time.Time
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
	return &Service{Deps: d, now: time.Now, recheck: 3 * time.Second, jobs: jobs{byID: map[string]*job{}}}
}

// Config is one provider of the instance. It never carries the key.
type Config struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Enabled    bool   `json:"enabled"`
	Default    bool   `json:"default"`
	Provider   string `json:"provider"`
	BaseURL    string `json:"baseUrl"`
	Model      string `json:"model"`
	HasKey     bool   `json:"hasKey"`
	DailyLimit int    `json:"dailyLimit"`

	secretID string
}

// Change is a provider's new configuration. An empty Key keeps the stored one,
// unless RemoveKey is set or the provider or its address changes: a key is
// never sent anywhere it was not entered for.
type Change struct {
	Name       string
	Enabled    bool
	Default    bool
	Provider   string
	BaseURL    string
	Model      string
	DailyLimit int
	Key        []byte
	RemoveKey  bool
}

type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

const configColumns = `id, name, enabled, is_default, provider, base_url, model, secret_id, daily_limit`

func scanConfig(scan func(...any) error) (Config, error) {
	var c Config
	err := scan(&c.ID, &c.Name, &c.Enabled, &c.Default, &c.Provider, &c.BaseURL, &c.Model, &c.secretID, &c.DailyLimit)
	c.HasKey = c.secretID != ""
	return c, err
}

// config reads one provider.
func config(ctx context.Context, q querier, id string) (Config, error) {
	c, err := scanConfig(q.QueryRowContext(ctx, `SELECT `+configColumns+` FROM assistant_providers WHERE id = ?`, id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return Config{}, ErrNoProvider
	}
	if err != nil {
		return Config{}, fmt.Errorf("reading an assistant provider: %w", err)
	}
	return c, nil
}

// Providers lists the providers, the default one first.
func (s *Service) Providers(ctx context.Context) ([]Config, error) { return providers(ctx, s.DB) }

func providers(ctx context.Context, q querier) ([]Config, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+configColumns+` FROM assistant_providers ORDER BY is_default DESC, name`)
	if err != nil {
		return nil, fmt.Errorf("listing the assistant's providers: %w", err)
	}
	defer func() { _ = rows.Close() }()
	list := []Config{}
	for rows.Next() {
		c, err := scanConfig(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("listing the assistant's providers: %w", err)
		}
		list = append(list, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing the assistant's providers: %w", err)
	}
	return list, nil
}

// Offered are the providers a user may ask: those turned on. It needs the right
// to connect to some host; without it the answer is empty.
func (s *Service) Offered(ctx context.Context, userID, workspaceID string) ([]Config, error) {
	if err := s.Authz.AuthorizeSomeHost(ctx, userID, rbac.PermConnect, workspaceID); err != nil {
		if errors.Is(err, rbac.ErrForbidden) || errors.Is(err, rbac.ErrNotFound) {
			return []Config{}, nil
		}
		return nil, fmt.Errorf("checking the hosts: %w", err)
	}
	list, err := s.Providers(ctx)
	return slices.DeleteFunc(list, func(c Config) bool { return !c.Enabled }), err
}

// chosen is the provider a request names. No other one takes its place when it
// is off or gone (T201).
func (s *Service) chosen(ctx context.Context, id string) (Config, error) {
	c, err := config(ctx, s.DB, id)
	if errors.Is(err, ErrNoProvider) || err == nil && !c.Enabled {
		return Config{}, ErrOff
	}
	return c, err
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

func validName(name string) bool {
	return name != "" && name == strings.TrimSpace(name) && utf8.ValidString(name) && utf8.RuneCountInString(name) <= maxNameRunes &&
		!strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) })
}

// Configure stores a provider: a new one for an empty id. The caller has
// checked that actorID may manage instance settings. A refused change is
// recorded too.
func (s *Service) Configure(ctx context.Context, actorID, id string, ch Change) (Config, error) {
	cfg, err := s.configure(ctx, actorID, id, ch)
	if err != nil {
		provider := ch.Provider
		if !known(provider) {
			provider = "unknown"
		}
		return Config{}, s.refused(ctx, actorID, map[string]any{"provider": provider}, err)
	}
	return cfg, nil
}

// refused records a change that was not made.
func (s *Service) refused(ctx context.Context, actorID string, details map[string]any, err error) error {
	reason := "failed"
	switch {
	case errors.Is(err, ErrInvalid):
		reason = "not valid"
	case errors.Is(err, netguard.ErrDenied):
		reason = "address not allowed"
	case errors.Is(err, netguard.ErrUnreachable):
		reason = "address not resolved"
	case errors.Is(err, ErrNoProvider):
		reason = "not found"
	case errors.Is(err, ErrNameTaken):
		reason = "name taken"
	case errors.Is(err, ErrTooMany):
		reason = "too many"
	}
	details["reason"] = reason
	if aerr := s.Audit.Append(ctx, audit.Event{UserID: actorID, Target: "assistant", Action: ActionConfigure,
		Result: "failure", Details: details}); aerr != nil {
		return errors.Join(err, fmt.Errorf("recording the refusal: %w", aerr))
	}
	return err
}

// SetDefault makes a provider the one that is chosen first, and changes nothing
// else.
func (s *Service) SetDefault(ctx context.Context, actorID, id string) error {
	err := func() error {
		tx, err := s.DB.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("choosing the default provider: %w", err)
		}
		defer func() { _ = tx.Rollback() }()
		c, err := config(ctx, tx, id)
		if err != nil {
			return err
		}
		for _, q := range []string{`UPDATE assistant_providers SET is_default = 0 WHERE is_default = 1 AND id <> ?`,
			`UPDATE assistant_providers SET is_default = 1 WHERE id = ?`} {
			if _, err := tx.ExecContext(ctx, q, id); err != nil {
				return fmt.Errorf("choosing the default provider: %w", err)
			}
		}
		if err := s.Audit.AppendTx(ctx, tx, audit.Event{UserID: actorID, Target: "assistant", Action: ActionConfigure, Result: "success",
			Details: map[string]any{"id": c.ID, "name": c.Name, "default": true}}); err != nil {
			return fmt.Errorf("recording the change: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("choosing the default provider: %w", err)
		}
		return nil
	}()
	if err != nil {
		return s.refused(ctx, actorID, map[string]any{"default": true}, err)
	}
	return nil
}

// Remove deletes a provider and its key, and stops its requests. No other one
// becomes the default by itself.
func (s *Service) Remove(ctx context.Context, actorID, id string) error {
	err := func() error {
		tx, err := s.DB.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("removing an assistant provider: %w", err)
		}
		defer func() { _ = tx.Rollback() }()
		old, err := config(ctx, tx, id)
		if err != nil {
			return err
		}
		if old.secretID != "" {
			if err := s.Vault.DeleteSecretTx(ctx, tx, old.secretID); err != nil && !errors.Is(err, vault.ErrNotFound) {
				return fmt.Errorf("removing the key: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM assistant_providers WHERE id = ?`, id); err != nil {
			return fmt.Errorf("removing an assistant provider: %w", err)
		}
		if err := s.Audit.AppendTx(ctx, tx, audit.Event{UserID: actorID, Target: "assistant", Action: ActionConfigure, Result: "success",
			Details: map[string]any{"removed": true, "id": old.ID, "name": old.Name, "provider": old.Provider, "address": old.BaseURL}}); err != nil {
			return fmt.Errorf("recording the change: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("removing an assistant provider: %w", err)
		}
		return nil
	}()
	if err != nil {
		return s.refused(ctx, actorID, map[string]any{"removed": true}, err)
	}
	s.jobs.changed(id)
	return nil
}

func (s *Service) configure(ctx context.Context, actorID, id string, ch Change) (Config, error) {
	if !validName(ch.Name) {
		return Config{}, invalid("name")
	}
	if !known(ch.Provider) {
		return Config{}, invalid("provider")
	}
	if ch.Provider == ProviderGemini {
		ch.BaseURL = GeminiURL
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
	local := ch.Provider == ProviderLocal
	if err := s.Guard.Check(ctx, ep.url.Hostname(), local); err != nil {
		return Config{}, fmt.Errorf("checking the address: %w", err)
	}
	if local && slices.Contains(s.OwnPorts, ep.port) && s.onThisComputer(ctx, ep.url.Hostname()) {
		return Config{}, netguard.ErrDenied
	}
	base := ep.url.String()
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return Config{}, fmt.Errorf("saving an assistant provider: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	// Read under the write lock, so that two changes cannot both start from
	// the same key.
	all, err := providers(ctx, tx)
	if err != nil {
		return Config{}, err
	}
	var old Config
	taken := false
	for _, c := range all {
		if c.ID == id {
			old = c
		} else if strings.EqualFold(c.Name, ch.Name) {
			taken = true
		}
	}
	switch {
	case id != "" && old.ID == "":
		return Config{}, ErrNoProvider
	case taken:
		return Config{}, ErrNameTaken
	case id == "" && len(all) >= maxProviders:
		return Config{}, ErrTooMany
	case id == "":
		if id, err = newID(); err != nil {
			return Config{}, err
		}
		// The first one is the default.
		ch.Default = ch.Default || len(all) == 0
	}
	secretID := old.secretID
	moved := old.Provider != ch.Provider || old.BaseURL != base
	drop := secretID != "" && (ch.RemoveKey || len(ch.Key) > 0 || moved)
	if drop {
		if err := s.Vault.DeleteSecretTx(ctx, tx, secretID); err != nil && !errors.Is(err, vault.ErrNotFound) {
			return Config{}, fmt.Errorf("removing the old key: %w", err)
		}
		secretID = ""
	}
	if len(ch.Key) > 0 {
		if secretID, err = s.Vault.PutBoundSecretTx(ctx, tx, keyBinding(ch.Provider, base), ch.Key); err != nil {
			return Config{}, fmt.Errorf("storing the key: %w", err)
		}
	}
	if ch.Enabled && (ch.Provider == ProviderClaude || ch.Provider == ProviderGemini) && secretID == "" {
		return Config{}, invalid("API key")
	}
	// A key never crosses a network unencrypted (T150).
	if secretID != "" && ep.url.Scheme == "http" && !loopbackHost(ep.url.Hostname()) {
		return Config{}, invalid("API key: it needs https unless the model is on this computer")
	}
	if ch.Default {
		if _, err := tx.ExecContext(ctx, `UPDATE assistant_providers SET is_default = 0 WHERE is_default = 1 AND id <> ?`, id); err != nil {
			return Config{}, fmt.Errorf("saving an assistant provider: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO assistant_providers
		(id, name, enabled, is_default, provider, base_url, model, secret_id, daily_limit, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET name = excluded.name, enabled = excluded.enabled, is_default = excluded.is_default,
		provider = excluded.provider, base_url = excluded.base_url, model = excluded.model, secret_id = excluded.secret_id,
		daily_limit = excluded.daily_limit, updated_at = excluded.updated_at`,
		id, ch.Name, ch.Enabled, ch.Default, ch.Provider, base, ch.Model, secretID, ch.DailyLimit, s.now().UTC().Format(time.RFC3339)); err != nil {
		return Config{}, fmt.Errorf("saving an assistant provider: %w", err)
	}
	if err := s.Audit.AppendTx(ctx, tx, audit.Event{UserID: actorID, Target: "assistant", Action: ActionConfigure,
		Result: "success", Details: map[string]any{"id": id, "name": ch.Name, "enabled": ch.Enabled, "default": ch.Default,
			"provider": ch.Provider, "address": base, "model": ch.Model, "dailyLimit": ch.DailyLimit,
			"keyChanged": len(ch.Key) > 0 || drop}}); err != nil {
		return Config{}, fmt.Errorf("recording the change: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Config{}, fmt.Errorf("saving an assistant provider: %w", err)
	}
	s.jobs.changed(id)
	return config(ctx, s.DB, id)
}

func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("naming the provider: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// loopbackHost reports whether host names this computer by itself, without a
// lookup.
func loopbackHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().IsLoopback()
	}
	return host == "localhost"
}

// onThisComputer reports whether host is, or resolves to, a loopback or
// interface address of this computer.
func (s *Service) onThisComputer(ctx context.Context, host string) bool {
	self, err := s.Guard.Self(ctx)
	if err != nil {
		return true
	}
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip}
	} else if addrs, err = s.Guard.Resolver.LookupNetIP(ctx, "ip", host); err != nil {
		return true
	}
	return slices.ContainsFunc(addrs, func(a netip.Addr) bool { return a.Unmap().IsLoopback() || self(a) })
}
