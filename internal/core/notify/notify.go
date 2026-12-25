// Package notify sends short messages to the channels a workspace admin set
// up: email over SMTP and webhooks for Slack, Teams and anything that takes
// JSON (R0.17, T204, T205). A message holds a host's name, a problem in
// Lumarack's own words and a time; never log text, a command or a secret.
//
// It is the only part of a workspace that calls out to the internet, and only
// to what an admin named, over TLS with a checked certificate.
package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/mail"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"crypto/x509"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/netguard"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/id"
)

// Audit actions.
const (
	ActionChannel = "notify.channel"
	ActionTest    = "notify.test"
	// ActionFailed is a message given up after its last try.
	ActionFailed = "notify.failed"
)

// Bounds.
const (
	MaxChannels  = 20
	maxName      = 64
	maxRecipient = 10
	maxURL       = 2048
	maxPassword  = 1024
	maxCA        = 32 << 10
	// testsPerMinute bounds the tests of one workspace.
	testsPerMinute = 5
)

// Kind is a channel's kind.
type Kind string

// Kinds.
const (
	KindEmail   Kind = "email"
	KindSlack   Kind = "slack"
	KindTeams   Kind = "teams"
	KindWebhook Kind = "webhook"
)

// Errors. Their texts are constant.
var (
	ErrNotFound  = errors.New("no such channel")
	ErrInvalid   = errors.New("the channel's settings are not valid")
	ErrNameTaken = errors.New("a channel of this name exists")
	ErrTooMany   = errors.New("the workspace has the maximum number of channels")
	ErrNeedsKey  = errors.New("the server or the address changed: enter the password or address again")
	ErrLimited   = errors.New("too many tests; wait a minute")
)

// Mail is what an email channel needs besides its password.
type Mail struct {
	Host string `json:"host"`
	Port int    `json:"port"`
	// Implicit is TLS from the first byte (465); otherwise STARTTLS, which
	// the server must offer.
	Implicit bool     `json:"implicit"`
	Username string   `json:"username"`
	From     string   `json:"from"`
	To       []string `json:"to"`
}

// Channel is where messages go. It never holds the secret.
type Channel struct {
	ID      string
	Name    string
	Kind    Kind
	Enabled bool
	Mail    Mail
	// Server names a webhook's host, for people; the address itself is a
	// secret, since whoever knows it can post there.
	Server string
	// Internal: the server is meant to be inside the own network.
	Internal bool
	// CA is an own certificate authority in PEM, or "".
	CA        string
	HasSecret bool
	LastOK    time.Time
	// LastError is a constant word, and LastErrorAt when it happened.
	LastError   string
	LastErrorAt time.Time

	secretID string
}

type stored struct {
	Mail     *Mail  `json:"mail,omitempty"`
	Server   string `json:"server,omitempty"`
	Internal bool   `json:"internal,omitempty"`
	CA       string `json:"ca,omitempty"`
}

// Change is a channel to save. Secret is the password of a mail server or the
// address of a webhook; nil keeps the one there is. The caller clears it.
type Change struct {
	Name     string
	Kind     Kind
	Enabled  bool
	Mail     Mail
	Internal bool
	CA       string
	Secret   []byte
}

// String keeps the secret out of a stray format verb.
func (c Change) String() string { return "notify.Change{" + string(c.Kind) + "}" }

// GoString implements fmt.GoStringer for %#v.
func (c Change) GoString() string { return c.String() }

// LogValue implements slog.LogValuer.
func (c Change) LogValue() slog.Value { return slog.StringValue(c.String()) }

// Authorizer is rbac.Authorize.
type Authorizer interface {
	Authorize(ctx context.Context, userID string, perm rbac.Permission, workspaceID string) error
}

// Vault keeps the channels' secrets.
type Vault interface {
	Status(ctx context.Context) (vault.Status, error)
	PutBoundSecretTx(ctx context.Context, tx *sql.Tx, binding, plaintext []byte) (string, error)
	BoundSecret(ctx context.Context, q vault.Querier, secretID string, binding []byte) ([]byte, error)
	DeleteSecretTx(ctx context.Context, tx *sql.Tx, secretID string) error
}

// Config is what a Service needs.
type Config struct {
	DB     *sql.DB
	Audit  *audit.Log
	Authz  Authorizer
	Vault  Vault
	Guard  netguard.Guard
	Logger *slog.Logger
	Now    func() time.Time
	// Ready, when set, gates sending: the desktop sends only while unlocked.
	Ready func(context.Context) bool
	// Every is the pause between two looks at the outbox.
	Every time.Duration
	// roots replaces the system's certificate authorities in tests.
	roots *x509.CertPool
}

// Service keeps channels and sends messages.
type Service struct {
	cfg Config

	mu    sync.Mutex
	tests map[string][]time.Time
	// fullAt is when a channel was last said to take no more.
	fullAt  map[string]time.Time
	started bool
	stop    context.CancelFunc
	wg      sync.WaitGroup
}

// New returns a service; Start begins to send.
func New(cfg Config) *Service {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Every <= 0 {
		cfg.Every = 15 * time.Second
	}
	if cfg.Guard.Resolver == nil {
		cfg.Guard.Resolver = net.DefaultResolver
	}
	if cfg.Guard.Dialer == nil {
		cfg.Guard.Dialer = &net.Dialer{}
	}
	if cfg.Guard.Timeout <= 0 {
		cfg.Guard.Timeout = 10 * time.Second
	}
	return &Service{cfg: cfg, tests: map[string][]time.Time{}, fullAt: map[string]time.Time{}}
}

const columns = `id, name, kind, enabled, config, coalesce(secret_id, ''), coalesce(last_ok_at, ''), last_error, coalesce(last_error_at, '')`

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func channels(ctx context.Context, q querier, ws string) ([]Channel, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+columns+` FROM notify_channels WHERE workspace_id = ? ORDER BY name COLLATE NOCASE, id`, ws)
	if err != nil {
		return nil, fmt.Errorf("listing channels: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Channel{}
	for rows.Next() {
		var c Channel
		var raw, ok, bad string
		if err := rows.Scan(&c.ID, &c.Name, &c.Kind, &c.Enabled, &raw, &c.secretID, &ok, &c.LastError, &bad); err != nil {
			return nil, fmt.Errorf("reading a channel: %w", err)
		}
		var st stored
		if err := json.Unmarshal([]byte(raw), &st); err != nil {
			return nil, fmt.Errorf("reading a channel: %w", err)
		}
		if st.Mail != nil {
			c.Mail = *st.Mail
		}
		c.Server, c.Internal, c.CA, c.HasSecret = st.Server, st.Internal, st.CA, c.secretID != ""
		c.LastOK, _ = time.Parse(time.RFC3339, ok)
		c.LastErrorAt, _ = time.Parse(time.RFC3339, bad)
		out = append(out, c)
	}
	return out, rows.Err()
}

// Channels lists the workspace's channels (manage_workspace).
func (s *Service) Channels(ctx context.Context, actorID, ws string) ([]Channel, error) {
	if err := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermManageWorkspace, ws); err != nil {
		return nil, err
	}
	return channels(ctx, s.cfg.DB, ws)
}

// binding ties a secret to its channel and to the server it is for: whoever
// changes the server must know the password.
func binding(ws string, c Channel) []byte {
	b := "notify-channel\x00" + ws + "\x00" + c.ID + "\x00" + string(c.Kind)
	if c.Kind == KindEmail {
		b += "\x00" + strings.ToLower(c.Mail.Host) + "\x00" + strconv.Itoa(c.Mail.Port) + "\x00" + c.Mail.Username
	}
	return []byte(b)
}

func printable(v string, limit int) bool {
	return v != "" && len(v) <= limit && utf8.ValidString(v) && strings.TrimSpace(v) == v &&
		!strings.ContainsFunc(v, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) })
}

// address checks one mail address and returns it bare.
func address(v string) (string, bool) {
	a, err := mail.ParseAddress(v)
	if err != nil || len(a.Address) > 254 || !printable(a.Address, 254) || strings.ContainsAny(a.Address, " <>\"") {
		return "", false
	}
	return a.Address, true
}

func pool(pem string) (*x509.CertPool, bool) {
	p := x509.NewCertPool()
	return p, p.AppendCertsFromPEM([]byte(pem))
}

// webhook checks the address of a webhook: https, a host, no login in it.
func webhook(raw []byte) (*url.URL, bool) {
	if len(raw) == 0 || len(raw) > maxURL || !printable(string(raw), maxURL) {
		return nil, false
	}
	u, err := url.Parse(string(raw))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return nil, false
	}
	return u, true
}

func portOf(u *url.URL) int {
	if p, err := strconv.Atoi(u.Port()); err == nil {
		return p
	}
	return 443
}

// check validates ch and returns the channel it describes, without its ID.
func (s *Service) check(ctx context.Context, ch *Change) (Channel, error) {
	c := Channel{Name: ch.Name, Kind: ch.Kind, Enabled: ch.Enabled, Internal: ch.Internal, CA: strings.TrimSpace(ch.CA)}
	if !printable(ch.Name, maxName) || len(c.CA) > maxCA {
		return c, ErrInvalid
	}
	if c.CA != "" {
		if _, ok := pool(c.CA); !ok {
			return c, ErrInvalid
		}
	}
	host := ""
	switch ch.Kind {
	case KindEmail:
		m := ch.Mail
		m.Host = strings.ToLower(strings.TrimSpace(m.Host))
		if !printable(m.Host, 253) || strings.ContainsAny(m.Host, "/:@ ") && !strings.Contains(m.Host, "::") || m.Port < 1 || m.Port > 65535 ||
			m.Username != "" && !printable(m.Username, 254) || len(m.To) < 1 || len(m.To) > maxRecipient || len(ch.Secret) > maxPassword ||
			strings.ContainsAny(string(ch.Secret), "\r\n\x00") {
			return c, ErrInvalid
		}
		var ok bool
		if m.From, ok = address(m.From); !ok {
			return c, ErrInvalid
		}
		m.To = slices.Clone(m.To)
		for i, t := range m.To {
			if m.To[i], ok = address(t); !ok {
				return c, ErrInvalid
			}
		}
		c.Mail, host = m, m.Host
	case KindSlack, KindTeams, KindWebhook:
		if ch.Secret == nil {
			return c, nil
		}
		u, ok := webhook(ch.Secret)
		if !ok {
			return c, ErrInvalid
		}
		c.Server, host = u.Hostname(), u.Hostname()
	default:
		return c, ErrInvalid
	}
	if err := s.cfg.Guard.CheckOutside(ctx, host, c.Internal); err != nil && !errors.Is(err, netguard.ErrUnreachable) {
		return c, err
	}
	return c, nil
}

// Save creates a channel, or changes the one named id (manage_workspace). The
// event commits with it and names no secret.
func (s *Service) Save(ctx context.Context, actorID, ws, channelID string, ch Change) (Channel, error) {
	ev := audit.Event{UserID: actorID, WorkspaceID: ws, Target: "workspace:" + ws, Action: ActionChannel, Result: "success",
		Details: map[string]any{"change": "create", "kind": string(ch.Kind)}}
	if channelID != "" {
		ev.Details["change"] = "update"
	}
	if err := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermManageWorkspace, ws); err != nil {
		return Channel{}, s.refused(ctx, ev, err)
	}
	if !slices.Contains([]Kind{KindEmail, KindSlack, KindTeams, KindWebhook}, ch.Kind) {
		ev.Details["kind"] = "unknown"
	}
	c, err := s.check(ctx, &ch)
	if err != nil {
		return Channel{}, s.refused(ctx, ev, err)
	}
	err = s.write(ctx, func(tx *sql.Tx) error {
		all, err := channels(ctx, tx, ws)
		if err != nil {
			return err
		}
		var old Channel
		for _, x := range all {
			if x.ID == channelID {
				old = x
			} else if strings.EqualFold(x.Name, c.Name) {
				return ErrNameTaken
			}
		}
		switch {
		case channelID != "" && old.ID == "":
			return ErrNotFound
		case channelID != "" && old.Kind != c.Kind:
			return ErrInvalid
		case channelID == "" && len(all) >= MaxChannels:
			return ErrTooMany
		}
		c.ID, c.secretID = old.ID, old.secretID
		if c.ID == "" {
			c.ID = id.New()
		}
		if ch.Secret == nil {
			if c.Kind != KindEmail {
				if old.secretID == "" {
					return ErrInvalid
				}
				c.Server = old.Server
				// The tick decides where the address may point: it is not
				// changed for one nobody can see.
				if c.Internal != old.Internal || c.CA != old.CA {
					return ErrNeedsKey
				}
			} else if old.secretID != "" && (string(binding(ws, old)) != string(binding(ws, c)) || c.Internal != old.Internal || c.CA != old.CA) {
				return ErrNeedsKey
			}
		} else {
			if old.secretID != "" {
				if _, err := tx.ExecContext(ctx, `UPDATE notify_channels SET secret_id = NULL WHERE id = ? AND workspace_id = ?`, c.ID, ws); err != nil {
					return fmt.Errorf("changing a channel: %w", err)
				}
				if err := s.cfg.Vault.DeleteSecretTx(ctx, tx, old.secretID); err != nil && !errors.Is(err, vault.ErrNotFound) {
					return fmt.Errorf("removing the old secret: %w", err)
				}
				c.secretID = ""
			}
			if len(ch.Secret) > 0 {
				if c.secretID, err = s.cfg.Vault.PutBoundSecretTx(ctx, tx, binding(ws, c), ch.Secret); err != nil {
					return fmt.Errorf("storing the secret: %w", err)
				}
			}
		}
		if c.Kind == KindEmail && c.Mail.Username != "" && c.secretID == "" {
			return ErrInvalid
		}
		c.HasSecret = c.secretID != ""
		st := stored{Server: c.Server, Internal: c.Internal, CA: c.CA}
		if c.Kind == KindEmail {
			st.Mail = &c.Mail
		}
		raw, err := json.Marshal(st)
		if err != nil {
			return fmt.Errorf("encoding a channel: %w", err)
		}
		var secret any
		if c.secretID != "" {
			secret = c.secretID
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO notify_channels (id, workspace_id, name, kind, enabled, config, secret_id, updated_at, updated_by)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET name = excluded.name, enabled = excluded.enabled, config = excluded.config,
			secret_id = excluded.secret_id, updated_at = excluded.updated_at, updated_by = excluded.updated_by, last_error = '', last_error_at = NULL`,
			c.ID, ws, c.Name, string(c.Kind), c.Enabled, string(raw), secret, s.now(), actorID); err != nil {
			return fmt.Errorf("saving a channel: %w", err)
		}
		ev.Target = "channel:" + c.ID
		ev.Details["name"], ev.Details["enabled"], ev.Details["internal"] = c.Name, c.Enabled, c.Internal
		ev.Details["server"], ev.Details["new_secret"], ev.Details["own_ca"] = c.server(), ch.Secret != nil, c.CA != ""
		if c.Kind == KindEmail {
			ev.Details["recipients"] = c.Mail.To
		}
		return s.cfg.Audit.AppendTx(ctx, tx, ev)
	})
	if err != nil {
		return Channel{}, s.refused(ctx, ev, err)
	}
	return c, nil
}

func (c Channel) server() string {
	if c.Kind == KindEmail {
		return net.JoinHostPort(c.Mail.Host, strconv.Itoa(c.Mail.Port))
	}
	return c.Server
}

// Delete removes a channel, its secret and what waited for it.
func (s *Service) Delete(ctx context.Context, actorID, ws, channelID string) error {
	ev := audit.Event{UserID: actorID, WorkspaceID: ws, Target: "workspace:" + ws, Action: ActionChannel, Result: "success",
		Details: map[string]any{"change": "delete"}}
	if err := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermManageWorkspace, ws); err != nil {
		return s.refused(ctx, ev, err)
	}
	err := s.write(ctx, func(tx *sql.Tx) error {
		c, err := one(ctx, tx, ws, channelID)
		if err != nil {
			return err
		}
		ev.Target, ev.Details["name"], ev.Details["kind"] = "channel:"+c.ID, c.Name, string(c.Kind)
		if _, err := tx.ExecContext(ctx, `DELETE FROM notify_channels WHERE id = ? AND workspace_id = ?`, c.ID, ws); err != nil {
			return fmt.Errorf("deleting a channel: %w", err)
		}
		if c.secretID != "" {
			if err := s.cfg.Vault.DeleteSecretTx(ctx, tx, c.secretID); err != nil && !errors.Is(err, vault.ErrNotFound) {
				return fmt.Errorf("removing the secret: %w", err)
			}
		}
		return s.cfg.Audit.AppendTx(ctx, tx, ev)
	})
	if err != nil {
		return s.refused(ctx, ev, err)
	}
	return nil
}

func one(ctx context.Context, q querier, ws, channelID string) (Channel, error) {
	all, err := channels(ctx, q, ws)
	if err != nil {
		return Channel{}, err
	}
	for _, c := range all {
		if c.ID == channelID {
			return c, nil
		}
	}
	return Channel{}, ErrNotFound
}

// Test sends a message to a saved channel now (manage_workspace) and answers
// how it went.
func (s *Service) Test(ctx context.Context, actorID, ws, channelID string) error {
	ev := audit.Event{UserID: actorID, WorkspaceID: ws, Target: "workspace:" + ws, Action: ActionTest, Result: "success", Details: map[string]any{}}
	if err := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermManageWorkspace, ws); err != nil {
		return s.refused(ctx, ev, err)
	}
	c, err := one(ctx, s.cfg.DB, ws, channelID)
	if err != nil {
		return s.refused(ctx, ev, err)
	}
	ev.Target, ev.Details["kind"] = "channel:"+c.ID, string(c.Kind)
	now := s.cfg.Now()
	s.mu.Lock()
	s.tests[ws] = slices.DeleteFunc(s.tests[ws], func(t time.Time) bool { return now.Sub(t) >= time.Minute })
	limited := len(s.tests[ws]) >= testsPerMinute
	if !limited {
		s.tests[ws] = append(s.tests[ws], now)
	}
	s.mu.Unlock()
	if limited {
		return ErrLimited
	}
	name := ""
	if err := s.cfg.DB.QueryRowContext(ctx, `SELECT name FROM workspaces WHERE id = ?`, ws).Scan(&name); err != nil {
		return fmt.Errorf("reading the workspace: %w", err)
	}
	err = s.send(ctx, ws, c, name, []Item{{Event: EventTest, At: now}})
	s.outcome(ctx, c.ID, err)
	if err != nil {
		return s.refused(ctx, ev, err)
	}
	return s.append(ctx, ev)
}

func (s *Service) outcome(ctx context.Context, channelID string, err error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	q, args := `UPDATE notify_channels SET last_ok_at = ?, last_error = '', last_error_at = NULL WHERE id = ?`, []any{s.now(), channelID}
	if err != nil {
		q, args = `UPDATE notify_channels SET last_error = ?, last_error_at = ? WHERE id = ?`, []any{Code(err), s.now(), channelID}
	}
	if _, err := s.cfg.DB.ExecContext(ctx, q, args...); err != nil {
		s.cfg.Logger.Error("recording how a channel does", "err", err)
	}
}

func (s *Service) now() string { return s.cfg.Now().UTC().Format(time.RFC3339) }

func (s *Service) write(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.cfg.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("starting transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("committing: %w", err)
	}
	return nil
}

func (s *Service) append(ctx context.Context, ev audit.Event) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.cfg.Audit.Append(ctx, ev); err != nil {
		return fmt.Errorf("writing audit event: %w", err)
	}
	return nil
}

func (s *Service) refused(ctx context.Context, ev audit.Event, cause error) error {
	ev.Result, ev.Details["error"] = "failure", Code(cause)
	if err := s.append(ctx, ev); err != nil {
		return errors.Join(cause, err)
	}
	return cause
}

// Code is a constant word for err; nothing a server said is ever in it.
func Code(err error) string {
	for _, c := range []struct {
		err  error
		word string
	}{
		{rbac.ErrForbidden, "forbidden"}, {rbac.ErrNotMember, "forbidden"}, {ErrNotFound, "not_found"}, {ErrInvalid, "invalid"}, {ErrNameTaken, "name_taken"},
		{ErrTooMany, "too_many"}, {ErrNeedsKey, "needs_secret"}, {ErrLimited, "limited"}, {netguard.ErrPrivate, "internal_address"}, {netguard.ErrDenied, "denied_address"},
		{netguard.ErrUnreachable, "unreachable"}, {vault.ErrSealed, "sealed"}, {vault.ErrCorrupt, "secret_unreadable"}, {errTLS, "certificate"}, {errNoTLS, "no_tls"}, {errLogin, "login_refused"},
		{errRefused, "refused"}, {errRedirect, "redirect"}, {errAnswer, "bad_answer"}, {context.DeadlineExceeded, "timeout"},
	} {
		if errors.Is(err, c.err) {
			return c.word
		}
	}
	return "internal"
}
