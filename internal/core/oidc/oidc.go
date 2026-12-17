// Package oidc is the OpenID Connect sign-in of T10.3b: the authorization
// code flow with PKCE as a confidential client, ID token validation pinned to
// the configured issuer, login through a linked external identity, optional
// just-in-time provisioning and link mode for a signed-in user.
//
// Users are matched by (issuer, subject) only, never by email or username.
// Access and refresh tokens are discarded; only the ID token is read. The
// package never imports net/http handlers: internal/api calls Service.
package oidc

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
)

// ActionLogin is the audit action of every OIDC sign-in attempt.
const ActionLogin = "auth.oidc_login"

// Constant refusal reasons (T10.3 decision 7). They are all that reaches the
// audit log, the browser and the log about a failed sign-in.
const (
	ReasonStateMismatch   = "state_mismatch"
	ReasonExpired         = "expired"
	ReasonIDPError        = "idp_error"
	ReasonTokenInvalid    = "token_invalid"
	ReasonIssuerChanged   = "issuer_changed"
	ReasonUnknownIdentity = "unknown_identity"
	ReasonDisabled        = "disabled"
	ReasonUsernameTaken   = "username_taken"
	ReasonThrottled       = "throttled"
	ReasonAlreadyLinked   = "already_linked"
	ReasonIdentityTaken   = "identity_taken"
)

// Refusal is a sign-in refused for a constant reason.
type Refusal struct{ Reason string }

func (r *Refusal) Error() string { return "sign-in refused: " + r.Reason }

func refuse(reason string) error { return &Refusal{Reason: reason} }

// ErrUnknownProvider means the provider ID is not configured.
var ErrUnknownProvider = errors.New("unknown sign-in provider")

// ErrNoPendingLink means no verified identity waits for this session to confirm.
var ErrNoPendingLink = errors.New("no pending link")

// Config limits.
const (
	MaxProviders  = 4
	maxIDToken    = 16 << 10
	maxClaimLen   = 255
	maxNameLen    = 100
	iatMaxAge     = 10 * time.Minute
	clockSkew     = 60 * time.Second
	maxSecretLen  = 1024
	maxScopes     = 16
	maxStringConf = 2048
)

var providerID = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// ProviderConfig is one identity provider, from the operator's config.
type ProviderConfig struct {
	ID     string // [a-z0-9-]{1,32}
	Name   string // button label
	Issuer string // https URL, exactly the discovery document's issuer
	// ClientID and ClientSecret identify Lumarack at the provider.
	ClientID     string
	ClientSecret string
	Scopes       []string // besides openid
	// UsernameClaim names the claim a provisioned user's username comes
	// from; default preferred_username.
	UsernameClaim string
	Provision     bool
	// RequiredACR, if set, must equal the token's acr claim; RequiredAMR, if
	// set, must be one of its amr values.
	RequiredACR string
	RequiredAMR string
	// RootCAs verifies the provider's certificate; nil means system roots.
	RootCAs *x509.CertPool
}

// Config configures Service.
type Config struct {
	// RedirectBase is the https origin the provider redirects back to;
	// the callback is RedirectBase/auth/oidc/<id>/callback.
	RedirectBase string
	Providers    []ProviderConfig
}

// Accounts is what the flow needs from the auth service.
type Accounts interface {
	LoginExternal(ctx context.Context, identity auth.Identity, ip string) (string, auth.Session, error)
	ProvisionExternal(ctx context.Context, identity auth.Identity, username string) (auth.User, error)
	LinkOwnIdentity(ctx context.Context, userID string, identity auth.Identity) error
	VerifyPassword(ctx context.Context, userID string, password []byte) error
	Revoke(ctx context.Context, token string) error
}

// Auditor writes audit events.
type Auditor interface {
	Append(ctx context.Context, e audit.Event) error
}

// Option adjusts a Service, for tests.
type Option func(*Service)

// WithClock sets the clock.
func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

// Service runs the sign-in flow.
type Service struct {
	cfg       Config
	accounts  Accounts
	audit     Auditor
	log       *slog.Logger
	now       func() time.Time
	providers map[string]*provider
	order     []string
	attempts  *attempts
	unknown   *failures
}

// New validates cfg and returns the service. No network is touched: each
// provider's discovery document is fetched at its first use.
func New(cfg Config, accounts Accounts, aud Auditor, log *slog.Logger, opts ...Option) (*Service, error) {
	s := &Service{cfg: cfg, accounts: accounts, audit: aud, log: log, now: time.Now, providers: map[string]*provider{}}
	for _, o := range opts {
		o(s)
	}
	s.attempts, s.unknown = newAttempts(s.now), newFailures(s.now)
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	for _, pc := range cfg.Providers {
		if pc.UsernameClaim == "" {
			pc.UsernameClaim = "preferred_username"
		}
		s.providers[pc.ID] = newProvider(pc, cfg.RedirectBase, s.now)
		s.order = append(s.order, pc.ID)
	}
	return s, nil
}

// Validate checks the configuration.
func (c Config) Validate() error {
	base, err := url.Parse(c.RedirectBase)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil ||
		(base.Path != "" && base.Path != "/") || base.RawQuery != "" || base.Fragment != "" {
		return errors.New("oidc.redirect_base must be an https origin, such as https://lumarack.example.com")
	}
	if len(c.Providers) == 0 || len(c.Providers) > MaxProviders {
		return fmt.Errorf("oidc.providers needs 1 to %d providers", MaxProviders)
	}
	seen := map[string]bool{}
	for _, p := range c.Providers {
		if !providerID.MatchString(p.ID) || seen[p.ID] {
			return fmt.Errorf("oidc provider id %q must be unique and match [a-z0-9-]{1,32}", p.ID)
		}
		seen[p.ID] = true
		iss, err := url.Parse(p.Issuer)
		if err != nil || iss.Scheme != "https" || iss.Host == "" || iss.User != nil || iss.RawQuery != "" ||
			iss.Fragment != "" || len(p.Issuer) > maxStringConf {
			return fmt.Errorf("oidc provider %s: issuer must be an https URL without query or fragment", p.ID)
		}
		if p.ClientID == "" || len(p.ClientID) > maxStringConf || p.ClientSecret == "" || len(p.ClientSecret) > maxSecretLen {
			return fmt.Errorf("oidc provider %s: client_id and a client secret are required", p.ID)
		}
		if strings.TrimSpace(p.Name) == "" || len(p.Name) > 64 || len(p.Scopes) > maxScopes ||
			len(p.UsernameClaim) > 64 || len(p.RequiredACR) > maxStringConf || len(p.RequiredAMR) > maxStringConf {
			return fmt.Errorf("oidc provider %s: name, scopes or claims are out of bounds", p.ID)
		}
		for _, sc := range p.Scopes {
			if sc == "" || strings.ContainsAny(sc, " \t\r\n\"\\") {
				return fmt.Errorf("oidc provider %s: invalid scope", p.ID)
			}
		}
	}
	return nil
}

// Public is a provider as the login screen lists it.
type Public struct{ ID, Name string }

// Providers lists the configured providers in config order.
func (s *Service) Providers() []Public {
	out := make([]Public, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, Public{ID: id, Name: s.providers[id].cfg.Name})
	}
	return out
}

// Issuer returns the issuer of a configured provider (api.SSOProviders).
func (s *Service) Issuer(id string) (string, bool) {
	p, ok := s.providers[id]
	if !ok {
		return "", false
	}
	return p.cfg.Issuer, true
}

// provider is one configured provider and its cached discovery.
type provider struct {
	cfg      ProviderConfig
	redirect string
	now      func() time.Time
	// discClient serves discovery and the token endpoint; keyClient the
	// JWKS, at most once a minute.
	discClient, keyClient *http.Client

	mu   sync.Mutex
	disc *discovery
	at   time.Time
}

type discovery struct {
	oauth    oauth2.Config
	verifier *gooidc.IDTokenVerifier
}

func newProvider(pc ProviderConfig, base string, now func() time.Time) *provider {
	return &provider{cfg: pc, now: now,
		redirect:   strings.TrimRight(base, "/") + "/auth/oidc/" + pc.ID + "/callback",
		discClient: newClient(pc.RootCAs, 0, now), keyClient: newClient(pc.RootCAs, jwksRefreshGap, now)}
}

// discover returns the provider's discovery, fetched at most hourly. The
// document must name exactly the configured issuer and https endpoints; the
// signing keys come from its jwks_uri only (T10.3 decision 2).
func (p *provider) discover(ctx context.Context) (*discovery, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.disc != nil && p.now().Sub(p.at) < discoveryMaxAge && !p.now().Before(p.at) {
		return p.disc, nil
	}
	op, err := gooidc.NewProvider(gooidc.ClientContext(ctx, p.discClient), p.cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	var meta struct {
		JWKS string `json:"jwks_uri"`
	}
	if err := op.Claims(&meta); err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	ep := op.Endpoint()
	for _, u := range []string{ep.AuthURL, ep.TokenURL, meta.JWKS} {
		if parsed, err := url.Parse(u); err != nil || parsed.Scheme != "https" || parsed.Host == "" {
			return nil, errors.New("discovery: an endpoint is not an https URL")
		}
	}
	ep.AuthStyle = oauth2.AuthStyleInHeader // client_secret_basic
	// The key set outlives this request: its own long-lived context.
	keys := gooidc.NewRemoteKeySet(gooidc.ClientContext(context.Background(), p.keyClient), meta.JWKS)
	d := &discovery{
		oauth: oauth2.Config{ClientID: p.cfg.ClientID, ClientSecret: p.cfg.ClientSecret, Endpoint: ep,
			RedirectURL: p.redirect, Scopes: append([]string{gooidc.ScopeOpenID}, p.cfg.Scopes...)},
		verifier: gooidc.NewVerifier(p.cfg.Issuer, keys, &gooidc.Config{ClientID: p.cfg.ClientID,
			SupportedSigningAlgs: []string{"RS256", "ES256"}, Now: p.now}),
	}
	p.disc, p.at = d, p.now()
	return d, nil
}

// Start begins a sign-in at provider id from ip. It returns the provider's
// authorization URL and the browser handle, which the caller sets as the
// attempt cookie.
func (s *Service) Start(ctx context.Context, id string) (authURL, handle string, err error) {
	return s.start(ctx, id, modeLogin, "", "")
}

// StartLink begins link mode for the signed-in user userID, whose session
// has hash sessionRef, after re-checking their password. The provider is told
// to ask the user to authenticate again (prompt=login, max_age=0), so an IdP
// session forced on them cannot supply an attacker's subject.
func (s *Service) StartLink(ctx context.Context, id, userID, sessionRef string, password []byte) (authURL, handle string, err error) {
	if _, ok := s.providers[id]; !ok {
		return "", "", ErrUnknownProvider
	}
	if err := s.accounts.VerifyPassword(ctx, userID, password); err != nil {
		return "", "", err
	}
	return s.start(ctx, id, modeLink, userID, sessionRef)
}

func (s *Service) start(ctx context.Context, id string, m mode, userID, sessionRef string) (string, string, error) {
	p, ok := s.providers[id]
	if !ok {
		return "", "", ErrUnknownProvider
	}
	d, err := p.discover(ctx)
	if err != nil {
		s.log.Warn("oidc discovery failed", "provider", id, "err", truncate(err.Error(), 200))
		return "", "", fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	a := &attempt{provider: id, mode: m, state: randomToken(32), nonce: randomToken(32),
		verifier: oauth2.GenerateVerifier(), userID: userID, sessionRef: sessionRef}
	opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(a.verifier), gooidc.Nonce(a.nonce)}
	if m == modeLink {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	}
	handle, err := s.attempts.add(a)
	if err != nil {
		return "", "", err
	}
	return d.oauth.AuthCodeURL(a.state, opts...), handle, nil
}

// ErrUnavailable means the provider could not be reached or its discovery is bad.
var ErrUnavailable = errors.New("sign-in provider unavailable")

// IsUnavailable reports whether err is a provider that cannot be reached.
func IsUnavailable(err error) bool { return errors.Is(err, ErrUnavailable) }

// Outcome is a callback's result: a session for a login, or the identity a
// link-mode callback verified, which waits for the user's confirmation.
type Outcome struct {
	Token   string
	Session auth.Session
	Link    bool
}

// Callback completes the sign-in the browser holding handle began at
// provider id. state, code and idpError are the query parameters. It
// consumes the attempt whatever the outcome and returns a *Refusal for every
// refused sign-in; each outcome is audited with a constant reason.
func (s *Service) Callback(ctx context.Context, id, handle, state, code, idpError, ip string) (Outcome, error) {
	out, reason, userID, subject, err := s.callback(ctx, id, handle, state, code, idpError, ip)
	switch {
	case err != nil && reason == "":
		// An internal error: audited as such, never with its text.
		_ = s.record(ctx, id, "failure", "internal", userID, subject, ip)
		return Outcome{}, err
	case err != nil:
		_ = s.record(ctx, id, "failure", reason, userID, subject, ip)
		return Outcome{}, refuse(reason)
	case out.Link:
		return out, nil // the user.link event is written at confirmation
	}
	if aerr := s.record(ctx, id, "success", "", out.Session.User.ID, subject, ip); aerr != nil {
		// An unrecorded login must not be usable (G4).
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if rerr := s.accounts.Revoke(rctx, out.Token); rerr != nil {
			s.log.Error("revoking unaudited oidc session", "err", rerr)
		}
		return Outcome{}, fmt.Errorf("recording sign-in: %w", aerr)
	}
	return out, nil
}

// callback runs the flow; reason is the constant refusal reason, empty for
// success and for internal errors.
func (s *Service) callback(ctx context.Context, id, handle, state, code, idpError, ip string) (out Outcome, reason, userID, subject string, err error) {
	fail := func(r string) (Outcome, string, string, string, error) {
		return Outcome{}, r, userID, subject, refuse(r)
	}
	p, ok := s.providers[id]
	if !ok {
		return fail(ReasonStateMismatch)
	}
	// The attempt is consumed only by the browser that holds it and knows
	// its state, so a cross-site navigation carrying the cookie cannot
	// cancel a sign-in or a pending link (T10.3b review L2).
	a, live := s.attempts.peek(handle)
	if a == nil && handle != "" {
		if gone, fresh := s.attempts.take(handle); gone != nil && !fresh { // an expired one is dropped
			return fail(ReasonExpired)
		}
	}
	if a == nil || !live {
		return fail(ReasonStateMismatch)
	}
	userID = a.userID
	if a.pending != nil || a.provider != id || len(state) > 256 ||
		subtle.ConstantTimeCompare([]byte(a.state), []byte(state)) != 1 {
		return fail(ReasonStateMismatch)
	}
	if taken, _ := s.attempts.take(handle); taken != a {
		return fail(ReasonStateMismatch)
	}
	switch {
	case idpError != "":
		return fail(ReasonIDPError)
	case code == "" || len(code) > 4096:
		return fail(ReasonIDPError)
	}
	d, err := p.discover(ctx)
	if err != nil {
		s.log.Warn("oidc discovery failed", "provider", id, "err", truncate(err.Error(), 200))
		return fail(ReasonIDPError)
	}
	xctx := gooidc.ClientContext(ctx, p.discClient)
	tok, err := d.oauth.Exchange(xctx, code, oauth2.VerifierOption(a.verifier))
	if err != nil {
		s.log.Warn("oidc code exchange failed", "provider", id) // the error may quote the provider's answer
		return fail(ReasonIDPError)
	}
	raw, _ := tok.Extra("id_token").(string)
	var freshSince time.Time
	if a.mode == modeLink {
		freshSince = a.started
	}
	claims, err := s.verify(ctx, p, d, raw, a.nonce, freshSince)
	if err != nil {
		return fail(ReasonTokenInvalid)
	}
	subject = claims.Subject
	identity := auth.Identity{Provider: id, Issuer: p.cfg.Issuer, Subject: claims.Subject}
	if identity.Validate() != nil {
		return fail(ReasonTokenInvalid)
	}
	if a.mode == modeLink {
		a.pending, a.pendingName = &identity, claims.Name
		s.attempts.putPending(handle, a)
		return Outcome{Link: true}, "", a.userID, subject, nil
	}
	token, sess, err := s.accounts.LoginExternal(ctx, identity, ip)
	if errors.Is(err, auth.ErrUnknownIdentity) {
		if !s.unknown.take(hashKey(id, subject)) {
			return fail(ReasonThrottled)
		}
		if !p.cfg.Provision {
			return fail(ReasonUnknownIdentity)
		}
		user, perr := s.provision(ctx, p, identity, claims)
		if perr != nil {
			var r *Refusal
			if errors.As(perr, &r) {
				return fail(r.Reason)
			}
			return Outcome{}, "", "", subject, perr
		}
		userID = user.ID
		token, sess, err = s.accounts.LoginExternal(ctx, identity, ip)
	}
	switch {
	case err == nil:
		return Outcome{Token: token, Session: sess}, "", sess.User.ID, subject, nil
	case errors.Is(err, auth.ErrIssuerChanged):
		return fail(ReasonIssuerChanged)
	case errors.Is(err, auth.ErrDisabled):
		return fail(ReasonDisabled)
	case errors.Is(err, auth.ErrUnknownIdentity):
		return fail(ReasonUnknownIdentity)
	}
	return Outcome{}, "", userID, subject, fmt.Errorf("signing in: %w", err)
}

func (s *Service) provision(ctx context.Context, p *provider, identity auth.Identity, c *claims) (auth.User, error) {
	name := c.username(p.cfg.UsernameClaim)
	user, err := s.accounts.ProvisionExternal(ctx, identity, name)
	switch {
	case err == nil:
		return user, nil
	case errors.Is(err, auth.ErrUsernameTaken):
		return auth.User{}, refuse(ReasonUsernameTaken)
	case errors.Is(err, auth.ErrInvalidUsername):
		return auth.User{}, refuse(ReasonUnknownIdentity)
	case errors.Is(err, auth.ErrIdentityTaken):
		return auth.User{}, nil // created by a concurrent sign-in: log in as that user
	}
	return auth.User{}, fmt.Errorf("provisioning: %w", err)
}

// hashKey is the throttling key of an identity.
func hashKey(provider, subject string) string {
	sum := sha256.Sum256([]byte(provider + "\x00" + subject))
	return hex.EncodeToString(sum[:])
}

// record writes the auth.oidc_login event. Failures are written even if the
// request's context is cancelled; a failure to write one is logged and, for a
// success, returned.
func (s *Service) record(ctx context.Context, id, result, reason, userID, subject, ip string) error {
	ev := audit.Event{Action: ActionLogin, Result: result, Target: "oidc:" + id,
		Details: map[string]any{"provider": id, "ip": truncate(ip, 64)}}
	if reason != "" {
		ev.Details["reason"] = reason
	}
	if subject != "" {
		ev.Details["subject"] = truncate(subject, maxClaimLen)
	}
	if userID != "" {
		ev.UserID, ev.Target = userID, "user:"+userID
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.audit.Append(actx, ev); err != nil {
		s.log.Error("writing oidc sign-in event", "err", err)
		return err
	}
	return nil
}

func truncate(v string, n int) string {
	if len(v) > n {
		return v[:n]
	}
	return v
}

// Pending is an identity a link-mode callback verified, shown to the user
// for confirmation.
type Pending struct {
	Provider, ProviderName, Subject, Name string
}

// PendingLink returns the identity waiting for the session sessionRef to
// confirm, or ErrNoPendingLink.
func (s *Service) PendingLink(handle, sessionRef string) (Pending, error) {
	a, ok := s.attempts.peek(handle)
	if !ok || a.pending == nil || subtle.ConstantTimeCompare([]byte(a.sessionRef), []byte(sessionRef)) != 1 {
		return Pending{}, ErrNoPendingLink
	}
	return Pending{Provider: a.provider, ProviderName: s.providers[a.provider].cfg.Name,
		Subject: a.pending.Subject, Name: a.pendingName}, nil
}

// ConfirmLink writes the link the user confirmed, once: the attempt is
// consumed. It is refused unless the attempt began in this same session and
// user. An identity linked to another user, a user already linked or a
// disabled one is refused with the auth sentinel error.
func (s *Service) ConfirmLink(ctx context.Context, handle, sessionRef, userID string) error {
	a, ok := s.attempts.peek(handle)
	if !ok || a.pending == nil || subtle.ConstantTimeCompare([]byte(a.sessionRef), []byte(sessionRef)) != 1 || a.userID != userID {
		ev := audit.Event{UserID: truncate(userID, 64), Target: "user:" + truncate(userID, 64), Action: auth.ActionUserLink,
			Result: "failure", Details: map[string]any{"reason": "no_pending", "self": true}}
		actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := s.audit.Append(actx, ev); err != nil {
			s.log.Error("writing oidc link event", "err", err)
		}
		return ErrNoPendingLink
	}
	if taken, _ := s.attempts.take(handle); taken != a {
		return ErrNoPendingLink
	}
	p, ok := s.providers[a.provider]
	if !ok || p.cfg.Issuer != a.pending.Issuer {
		return ErrNoPendingLink
	}
	return s.accounts.LinkOwnIdentity(ctx, userID, *a.pending)
}
