package directory

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Kinds of directory.
const (
	KindAD   = "ad"
	KindLDAP = "ldap"
)

// Ways to secure the connection; there is no third.
const (
	TLSDirect = "ldaps"
	TLSStart  = "starttls"
)

// Ways to find the user.
const (
	// BindService searches with a service account.
	BindService = "service"
	// BindDirect binds as name@suffix (Active Directory only). Nobody can be
	// asked about the user later, so sessions are short.
	BindDirect = "direct"
)

// Bounds on the configuration.
const (
	MaxServers         = 3
	DefaultMaxFailures = 3
	maxMaxFailures     = 10
	maxCABytes         = 64 << 10
	maxFilterBytes     = 1024
	maxSecretBytes     = 1024
)

// Audit actions.
const (
	ActionConfigure = "directory.configure"
	ActionRemove    = "directory.remove"
	ActionTest      = "directory.test"
)

// Errors.
var (
	// ErrOff means directory sign-in is not set up or turned off.
	ErrOff = errors.New("directory sign-in is off")
	// ErrInvalid means a refused setting. It wraps the setting's name, never
	// its value.
	ErrInvalid = errors.New("not valid")
	// ErrNeedsAccount means a question only a service account can ask.
	ErrNeedsAccount = errors.New("the directory is set up without a service account")
	// ErrBusy means too many sign-ins run at once.
	ErrBusy = errors.New("too many directory sign-ins are running")
)

func invalid(what string) error { return fmt.Errorf("%w: %s", ErrInvalid, what) }

// Config is the configuration without the service account's password.
type Config struct {
	Enabled bool `json:"enabled"`
	// Name is what the sign-in page calls the directory.
	Name string `json:"name"`
	Kind string `json:"kind"`
	// Servers are tried in order, each as host:port.
	Servers []string `json:"servers"`
	TLS     string   `json:"tls"`
	// CA is the certificate, or several, in PEM form that the servers'
	// certificates are checked with instead of the system's.
	CA   string `json:"ca"`
	Bind string `json:"bind"`
	// BindDN is the service account: a DN, or in Active Directory also
	// name@domain.
	BindDN string `json:"bindDn"`
	// UPNSuffix is the domain a user name gets with BindDirect.
	UPNSuffix string `json:"upnSuffix"`
	BaseDN    string `json:"baseDn"`
	// UserFilter limits who may sign in, in addition to the search for the
	// name.
	UserFilter string `json:"userFilter"`
	// LoginAttr is the attribute with the sign-in name; Active Directory has
	// fixed ones.
	LoginAttr string `json:"loginAttr"`
	// GroupBase is where groups are; empty means BaseDN.
	GroupBase string `json:"groupBase"`
	// Provision makes an account at the first sign-in.
	Provision bool `json:"provision"`
	// MaxFailures wrong passwords in 30 minutes pause a user's sign-in here,
	// before the directory locks the account.
	MaxFailures int `json:"maxFailures"`
}

func (c Config) groupBase() string {
	if c.GroupBase != "" {
		return c.GroupBase
	}
	return c.BaseDN
}

var (
	hostPattern = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?$`)
	attrPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,63}$`)
)

func validHost(h string) bool {
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Zone() == ""
	}
	return len(h) <= 253 && hostPattern.MatchString(h)
}

func text(v string, limit int) bool {
	return v != "" && len(v) <= limit && utf8.ValidString(v) && !strings.ContainsFunc(v, func(r rune) bool { return !unicode.IsPrint(r) })
}

func validDN(v string) bool {
	dn, err := ldap.ParseDN(v)
	return text(v, maxDNBytes) && err == nil && len(dn.RDNs) > 0
}

// check returns c in its stored form, or ErrInvalid.
func (c Config) check() (Config, error) {
	limitBER()
	for _, p := range []*string{&c.Name, &c.BindDN, &c.UPNSuffix, &c.BaseDN, &c.UserFilter, &c.LoginAttr, &c.GroupBase, &c.CA} {
		*p = strings.TrimSpace(*p)
	}
	c.UPNSuffix = strings.TrimPrefix(c.UPNSuffix, "@")
	if c.MaxFailures == 0 {
		c.MaxFailures = DefaultMaxFailures
	}
	if c.Kind == KindAD {
		c.LoginAttr = ""
	} else if c.LoginAttr == "" {
		c.LoginAttr = "uid"
	}
	if c.Bind == BindDirect {
		c.BindDN = ""
	} else {
		c.UPNSuffix = ""
	}
	servers := make([]string, 0, len(c.Servers))
	for _, s := range c.Servers {
		s = strings.TrimSpace(s)
		if _, _, err := splitServer(s); err != nil {
			return Config{}, err
		}
		servers = append(servers, s)
	}
	c.Servers = servers
	switch {
	case !text(c.Name, 60):
		return Config{}, invalid("the name")
	case c.Kind != KindAD && c.Kind != KindLDAP:
		return Config{}, invalid("the kind of directory")
	case len(servers) == 0 || len(servers) > MaxServers || len(slices.Compact(slices.Sorted(slices.Values(servers)))) != len(servers):
		return Config{}, invalid("the server address")
	case c.TLS != TLSDirect && c.TLS != TLSStart:
		return Config{}, invalid("the encryption")
	case c.Bind != BindService && (c.Bind != BindDirect || c.Kind != KindAD):
		return Config{}, invalid("the way to find users")
	case c.Bind == BindService && !text(c.BindDN, maxDNBytes):
		return Config{}, invalid("the service account")
	case c.Bind == BindDirect && (!hostPattern.MatchString(c.UPNSuffix) || len(c.UPNSuffix) > 253):
		return Config{}, invalid("the domain")
	case !validDN(c.BaseDN):
		return Config{}, invalid("where users are")
	case c.GroupBase != "" && !validDN(c.GroupBase):
		return Config{}, invalid("where groups are")
	case c.Kind == KindLDAP && !attrPattern.MatchString(c.LoginAttr):
		return Config{}, invalid("the attribute with the user name")
	case !validFilter(c.UserFilter):
		return Config{}, invalid("the user filter")
	case !validCA(c.CA):
		return Config{}, invalid("the CA certificate")
	case c.MaxFailures < 1 || c.MaxFailures > maxMaxFailures:
		return Config{}, invalid("the number of wrong passwords")
	}
	return c, nil
}

// validFilter: empty, or one complete filter in parentheses, so that it can
// only narrow the search it is added to.
func validFilter(f string) bool {
	if f == "" {
		return true
	}
	if !text(f, maxFilterBytes) || f[0] != '(' {
		return false
	}
	_, err := ldap.CompileFilter(f)
	return err == nil
}

func validCA(v string) bool {
	if v == "" {
		return true
	}
	if len(v) > maxCABytes {
		return false
	}
	rest := []byte(v)
	for n := 0; ; n++ {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return n > 0 && strings.TrimSpace(string(rest)) == ""
		}
		if b.Type != "CERTIFICATE" {
			return false
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			return false
		}
	}
}

// binding ties the service account's password to where it is sent and how
// (T170): with any other server, encryption, CA or account it does not open.
func (c Config) binding() []byte {
	raw, _ := json.Marshal([]any{c.Servers, c.TLS, c.CA, c.BindDN})
	sum := sha256.Sum256(raw)
	return append([]byte("directory/bind\x00"), sum[:]...)
}

// stored is the configuration as saved.
type stored struct {
	Config
	issuer, secretID string
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// load reads the configuration; ok is false when there is none.
func load(ctx context.Context, q queryRower) (st stored, ok bool, err error) {
	var raw string
	err = q.QueryRowContext(ctx, `SELECT config, issuer, secret_id FROM directory_config WHERE id = 1`).
		Scan(&raw, &st.issuer, &st.secretID)
	if errors.Is(err, sql.ErrNoRows) {
		return stored{}, false, nil
	}
	if err == nil {
		err = json.Unmarshal([]byte(raw), &st.Config)
	}
	if err != nil {
		return stored{}, false, fmt.Errorf("reading the directory configuration: %w", err)
	}
	return st, true, nil
}

// active is load for a sign-in: ErrOff unless directory sign-in is on.
func (s *Service) active(ctx context.Context) (stored, error) {
	st, ok, err := load(ctx, s.DB)
	if err == nil && (!ok || !st.Enabled) {
		err = ErrOff
	}
	return st, err
}

// View is the configuration as an admin sees it.
type View struct {
	Config
	// Configured is false when nothing was saved yet.
	Configured bool `json:"configured"`
	// HasSecret says that the service account's password is stored.
	HasSecret bool `json:"hasSecret"`
	// Issuer names the configuration in linked accounts.
	Issuer string `json:"-"`
	// Check is the last recheck of signed-in users, nil before the first.
	Check *Check `json:"check"`
}

// Check is the outcome of a recheck.
type Check struct {
	At    time.Time `json:"at"`
	Users int       `json:"users"`
	// Problem is a Problem code, or empty.
	Problem string `json:"problem"`
}

// Config returns the configuration for an admin.
func (s *Service) Config(ctx context.Context) (View, error) {
	st, ok, err := load(ctx, s.DB)
	if err != nil {
		return View{}, err
	}
	return View{Config: st.Config, Configured: ok, HasSecret: st.secretID != "", Issuer: st.issuer, Check: s.lastCheck.Load()}, nil
}

// Change is a new configuration. An empty Secret keeps the stored password
// of the service account, if that is still sent to the same place.
type Change struct {
	Config
	Secret []byte
}

// Configure stores ch on behalf of actorID, an instance admin the caller has
// authorized. Turning the sign-in off ends the sessions it opened. Refusals
// are audited.
func (s *Service) Configure(ctx context.Context, actorID string, ch Change) error {
	cfg, err := ch.check()
	if err == nil && (len(ch.Secret) > maxSecretBytes || !utf8.Valid(ch.Secret) || strings.ContainsRune(string(ch.Secret), 0)) {
		err = invalid("the service account's password")
	}
	if err == nil {
		err = s.save(ctx, actorID, cfg, ch.Secret)
	}
	if err != nil {
		return s.refused(ctx, actorID, ActionConfigure, err)
	}
	s.accepted.Store(nil)
	if !cfg.Enabled {
		return s.end(ctx, "off")
	}
	s.Kick()
	return nil
}

func (s *Service) save(ctx context.Context, actorID string, cfg Config, secret []byte) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("encoding the directory configuration: %w", err)
	}
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("saving the directory configuration: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	old, ok, err := load(ctx, tx)
	if err != nil {
		return err
	}
	st := stored{Config: cfg, issuer: old.issuer, secretID: old.secretID}
	if !ok {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		st.issuer = auth.DirectoryIssuerPrefix + hex.EncodeToString(b)
	}
	replace := cfg.Bind != BindService || len(secret) > 0 || string(old.binding()) != string(cfg.binding())
	if st.secretID != "" && replace {
		if err := s.Vault.DeleteSecretTx(ctx, tx, st.secretID); err != nil && !errors.Is(err, vault.ErrNotFound) {
			return fmt.Errorf("removing the old password: %w", err)
		}
		st.secretID = ""
	}
	if cfg.Bind == BindService && len(secret) > 0 {
		if st.secretID, err = s.Vault.PutBoundSecretTx(ctx, tx, cfg.binding(), secret); err != nil {
			return fmt.Errorf("storing the password: %w", err)
		}
	}
	if cfg.Bind == BindService && st.secretID == "" {
		return invalid("the service account's password")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO directory_config (id, config, issuer, secret_id, updated_at)
		VALUES (1, ?, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET config = excluded.config, secret_id = excluded.secret_id,
		updated_at = excluded.updated_at`, string(raw), st.issuer, st.secretID, s.now().UTC().Format(time.RFC3339)); err != nil {
		return fmt.Errorf("saving the directory configuration: %w", err)
	}
	if err := s.Audit.AppendTx(ctx, tx, audit.Event{UserID: actorID, Target: "directory", Action: ActionConfigure, Result: "success",
		Details: map[string]any{"enabled": cfg.Enabled, "kind": cfg.Kind, "servers": strings.Join(cfg.Servers, " "), "tls": cfg.TLS,
			"own_ca": cfg.CA != "", "bind": cfg.Bind, "bind_dn": clip(cfg.BindDN), "base_dn": clip(cfg.BaseDN),
			"user_filter": clip(cfg.UserFilter), "provision": cfg.Provision, "max_failures": cfg.MaxFailures,
			"password_changed": len(secret) > 0}}); err != nil {
		return fmt.Errorf("recording the change: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("saving the directory configuration: %w", err)
	}
	return nil
}

// Remove deletes the configuration and ends the sessions it opened.
// Accounts stay linked to it, and a later configuration is another one: an
// admin links them again.
func (s *Service) Remove(ctx context.Context, actorID string) error {
	err := func() error {
		tx, err := s.DB.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("removing the directory configuration: %w", err)
		}
		defer func() { _ = tx.Rollback() }()
		st, ok, err := load(ctx, tx)
		if err != nil {
			return err
		}
		if !ok {
			return ErrOff
		}
		if st.secretID != "" {
			if err := s.Vault.DeleteSecretTx(ctx, tx, st.secretID); err != nil && !errors.Is(err, vault.ErrNotFound) {
				return fmt.Errorf("removing the password: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM directory_config`); err != nil {
			return fmt.Errorf("removing the directory configuration: %w", err)
		}
		if err := s.Audit.AppendTx(ctx, tx, audit.Event{UserID: actorID, Target: "directory", Action: ActionRemove,
			Result: "success", Details: map[string]any{"servers": strings.Join(st.Servers, " ")}}); err != nil {
			return fmt.Errorf("recording the change: %w", err)
		}
		return tx.Commit()
	}()
	if err != nil {
		return s.refused(ctx, actorID, ActionRemove, err)
	}
	return s.end(ctx, "removed")
}

// end ends every session the directory opened and every right its groups
// gave.
func (s *Service) end(ctx context.Context, reason string) error {
	// The configuration is gone already, so a client that leaves must not
	// keep the sessions alive.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	return errors.Join(s.Accounts.EndDirectorySessions(ctx, "", reason), s.Groups.ClearProvider(ctx, auth.ProviderDirectory))
}

// refused audits a failed change and returns err.
func (s *Service) refused(ctx context.Context, actorID, action string, err error) error {
	reason := "failed"
	var p *Problem
	switch {
	case errors.Is(err, ErrInvalid):
		reason = "not valid"
	case errors.Is(err, ErrOff):
		reason = "not configured"
	case errors.Is(err, vault.ErrSealed):
		reason = "sealed"
	case errors.As(err, &p):
		reason = p.Code
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	if aerr := s.Audit.Append(actx, audit.Event{UserID: actorID, Target: "directory", Action: action, Result: "failure",
		Details: map[string]any{"reason": reason}}); aerr != nil {
		return errors.Join(err, fmt.Errorf("recording the refusal: %w", aerr))
	}
	return err
}

// clip shortens a setting for the audit log.
func clip(v string) string {
	const limit = 200
	if len(v) <= limit {
		return v
	}
	for i := limit; ; i-- {
		if utf8.RuneStart(v[i]) {
			return v[:i] + "…"
		}
	}
}
