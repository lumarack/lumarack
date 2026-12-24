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
	"slices"
	"strings"
	"sync"
	"time"

	gooidc "github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// ActionLogin is the audit action of every OIDC sign-in attempt.
const ActionLogin = "auth.oidc_login"

// ActionConfirm is the audit action of a signed-in user who proved again at
// their provider who they are (StartConfirm). Its refusals are ActionLogin's.
const ActionConfirm = "auth.oidc_confirm"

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
	// ReasonOtherAccount: another account signed in where the session's user
	// was to confirm.
	ReasonOtherAccount = "other_account"
)

// Refusal is a sign-in refused for a constant reason. Consumed reports whether
// the refusal used up the browser's pending attempt: only then may the caller
// clear the attempt cookie, since a refusal that did not (a state mismatch, say)
// can be provoked by a cross-site navigation and must not cancel a sign-in or
// a pending link that is in progress (review L1).
type Refusal struct {
	Reason   string
	Consumed bool
}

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

	// DefaultMaxProvisionsPerHour is the cap on users a provider may create
	// in an hour when the config sets none.
	DefaultMaxProvisionsPerHour = 50
	maxProvisionsPerHour        = 10000
	maxClaimValues              = 32
	provisionWindow             = time.Hour
)

// protocolClaims are present in every valid ID token, so as required_claim
// they would restrict nobody.
var protocolClaims = []string{"iss", "aud", "azp", "nonce", "iat", "exp", "nbf", "at_hash", "c_hash", "auth_time", "jti", "sid"}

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
	// RequiredClaim, with RequiredClaimValues, limits who may sign in at all:
	// the ID token's claim of that name (a string, or an array of strings)
	// must be one of the values, as with Google's hd, Entra's tid or a
	// groups claim. Provision requires it (review M2).
	RequiredClaim       string
	RequiredClaimValues []string
	// GroupsClaim names the ID token claim with the user's groups, a string
	// or an array of strings, that group mappings are matched with (R0.13).
	// Empty means none; a token without the claim means no groups.
	GroupsClaim string
	// MaxProvisionsPerHour caps the users this provider may create in an
	// hour; zero means DefaultMaxProvisionsPerHour.
	MaxProvisionsPerHour int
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
	LinkOwnIdentity(ctx context.Context, userID, sessionRef string, identity auth.Identity) error
	VerifyPassword(ctx context.Context, userID string, password []byte) error
	Revoke(ctx context.Context, token string) error
	User(ctx context.Context, userID string) (auth.User, error)
}

// Auditor writes audit events.
type Auditor interface {
	Append(ctx context.Context, e audit.Event) error
}

// Option adjusts a Service, for tests.
type Option func(*Service)

// Groups gives users the rights mapped to their groups.
type Groups interface {
	ApplyGroups(ctx context.Context, userID string, from rbac.GroupIdentity, a rbac.GroupAnswer) error
}

// WithGroups applies the groups of each sign-in.
func WithGroups(g Groups) Option { return func(s *Service) { s.groups = g } }

// WithClock sets the clock.
func WithClock(now func() time.Time) Option { return func(s *Service) { s.now = now } }

// Service runs the sign-in flow.
type Service struct {
	cfg         Config
	accounts    Accounts
	groups      Groups
	audit       Auditor
	log         *slog.Logger
	now         func() time.Time
	providers   map[string]*provider
	order       []string
	attempts    *attempts
	unknown     *failures
	provisioned *provisionCap
}

// New validates cfg and returns the service. No network is touched: each
// provider's discovery document is fetched at its first use.
func New(cfg Config, accounts Accounts, aud Auditor, log *slog.Logger, opts ...Option) (*Service, error) {
	s := &Service{cfg: cfg, accounts: accounts, audit: aud, log: log, now: time.Now, providers: map[string]*provider{}}
	for _, o := range opts {
		o(s)
	}
	s.attempts, s.unknown, s.provisioned = newAttempts(s.now), newFailures(s.now), newProvisionCap(s.now)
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
		if p.ID == auth.ProviderDirectory {
			return fmt.Errorf("oidc provider id %q is the LDAP directory's; choose another", p.ID)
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
			len(p.UsernameClaim) > 64 || len(p.GroupsClaim) > 64 || len(p.RequiredACR) > maxStringConf || len(p.RequiredAMR) > maxStringConf {
			return fmt.Errorf("oidc provider %s: name, scopes or claims are out of bounds", p.ID)
		}
		for _, sc := range p.Scopes {
			if sc == "" || strings.ContainsAny(sc, " \t\r\n\"\\") {
				return fmt.Errorf("oidc provider %s: invalid scope", p.ID)
			}
		}
		if len(p.RequiredClaim) > 64 || len(p.RequiredClaimValues) > maxClaimValues ||
			(p.RequiredClaim == "") != (len(p.RequiredClaimValues) == 0) ||
			p.MaxProvisionsPerHour < 0 || p.MaxProvisionsPerHour > maxProvisionsPerHour {
			return fmt.Errorf("oidc provider %s: required_claim needs required_claim_values (at most %d, and the reverse); max_provisions_per_hour is out of bounds", p.ID, maxClaimValues)
		}
		for _, v := range p.RequiredClaimValues {
			if v == "" || len(v) > maxClaimLen {
				return fmt.Errorf("oidc provider %s: invalid required_claim_values entry", p.ID)
			}
		}
		// Anyone with an account at the provider could otherwise create a
		// user here (review M2): ACR and AMR ask how they signed in, not who
		// they are.
		if slices.Contains(protocolClaims, p.RequiredClaim) {
			return fmt.Errorf("oidc provider %s: required_claim cannot be a protocol claim such as iss or aud, which every token carries", p.ID)
		}
		if p.Provision && p.RequiredClaim == "" {
			return fmt.Errorf("oidc provider %s: provision needs required_claim and required_claim_values, to limit who may create an account (such as hd for a Google Workspace domain, tid for an Entra tenant or groups)", p.ID)
		}
	}
	return nil
}

// Public is a provider as the login screen lists it.
type Public struct {
	ID, Name string
	// Groups: the provider's tokens carry groups.
	Groups bool
	// Issuer is for the group mappings; the login screen does not show it.
	Issuer string
}

// Providers lists the configured providers in config order.
func (s *Service) Providers() []Public {
	out := make([]Public, 0, len(s.order))
	for _, id := range s.order {
		out = append(out, Public{ID: id, Name: s.providers[id].cfg.Name, Groups: s.providers[id].cfg.GroupsClaim != "",
			Issuer: s.providers[id].cfg.Issuer})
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

	// fetching holds a token while a discovery fetch runs; a waiter gives up
	// with its context. mu guards the cache and is never held during network
	// I/O, so a slow provider does not block sign-ins that the cache can
	// serve.
	fetching chan struct{}
	mu       sync.Mutex
	disc     *discovery
	at       time.Time
	// failure is the last fetch's error, answered for discoveryFailureAge
	// so that an unreachable provider is not asked by every sign-in.
	failure  error
	failedAt time.Time
	// keys is the key set of jwksURI, kept across rediscoveries so its
	// cached keys survive them (review L2).
	keys    *gooidc.RemoteKeySet
	jwksURI string
}

type discovery struct {
	oauth    oauth2.Config
	verifier *gooidc.IDTokenVerifier
}

func newProvider(pc ProviderConfig, base string, now func() time.Time) *provider {
	return &provider{cfg: pc, now: now, fetching: make(chan struct{}, 1),
		redirect:   strings.TrimRight(base, "/") + "/auth/oidc/" + pc.ID + "/callback",
		discClient: newClient(pc.RootCAs, 0, now), keyClient: newClient(pc.RootCAs, jwksRefreshGap, now)}
}

// discover returns the provider's discovery, fetched at most hourly. The
// document must name exactly the configured issuer and https endpoints; the
// signing keys come from its jwks_uri only (T10.3 decision 2).
//
// One fetch runs at a time. A failed one is remembered briefly, unless it
// failed because its own caller gave up.
func (p *provider) discover(ctx context.Context) (*discovery, error) {
	if d, err := p.known(); d != nil || err != nil {
		return d, err
	}
	select {
	case p.fetching <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("discovery: %w", ctx.Err())
	}
	defer func() { <-p.fetching }()
	if d, err := p.known(); d != nil || err != nil { // fetched while this call waited
		return d, err
	}
	d, err := p.fetch(ctx)
	if err != nil && ctx.Err() == nil {
		p.mu.Lock()
		p.failure, p.failedAt = err, p.now()
		p.mu.Unlock()
	}
	return d, err
}

// fetch reads the discovery document and caches what it yields.
func (p *provider) fetch(ctx context.Context) (*discovery, error) {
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
	p.mu.Lock()
	keys := p.keys
	if keys == nil || p.jwksURI != meta.JWKS {
		// The key set outlives this request: its own long-lived context.
		keys = gooidc.NewRemoteKeySet(gooidc.ClientContext(context.Background(), p.keyClient), meta.JWKS)
	}
	p.mu.Unlock()
	d := &discovery{
		oauth: oauth2.Config{ClientID: p.cfg.ClientID, ClientSecret: p.cfg.ClientSecret, Endpoint: ep,
			RedirectURL: p.redirect, Scopes: append([]string{gooidc.ScopeOpenID}, p.cfg.Scopes...)},
		verifier: gooidc.NewVerifier(p.cfg.Issuer, keys, &gooidc.Config{ClientID: p.cfg.ClientID,
			SupportedSigningAlgs: []string{"RS256", "ES256"}, Now: p.now}),
	}
	p.mu.Lock()
	p.disc, p.at, p.keys, p.jwksURI, p.failure = d, p.now(), keys, meta.JWKS, nil
	p.mu.Unlock()
	return d, nil
}

// known returns the discovery if it is under an hour old, or else the last
// fetch's error if that is recent; both nil means a fetch is due.
func (p *provider) known() (*discovery, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if p.disc != nil && now.Sub(p.at) < discoveryMaxAge && !now.Before(p.at) {
		return p.disc, nil
	}
	if p.failure != nil && now.Sub(p.failedAt) < discoveryFailureAge && !now.Before(p.failedAt) {
		return nil, p.failure
	}
	return nil, nil
}

// Start begins a sign-in at provider id from ip. It returns the provider's
// authorization URL and the browser handle, which the caller sets as the
// attempt cookie.
//
// heldRef is the hash of the session token the browser holds, or "". The
// callback is a cross-site navigation, so the Strict session cookie is not
// sent there: the handler reads it here, at the same-origin start, and the
// successful callback hands the reference back in Outcome.HeldSession to be
// revoked. Only the hash is kept, never the token.
func (s *Service) Start(ctx context.Context, id, heldRef string) (authURL, handle string, err error) {
	return s.start(ctx, id, modeLogin, "", heldRef, "")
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
	return s.start(ctx, id, modeLink, userID, sessionRef, "")
}

// StartConfirm sends the signed-in user userID, whose session has hash
// sessionRef, to their provider to prove again who they are (T189): as in link
// mode they must authenticate there now. The callback answers the session
// and purpose, the caller's own name for what the confirmation is for.
func (s *Service) StartConfirm(ctx context.Context, id, userID, sessionRef, purpose string) (authURL, handle string, err error) {
	if userID == "" || sessionRef == "" {
		return "", "", ErrUnknownProvider
	}
	return s.start(ctx, id, modeConfirm, userID, sessionRef, purpose)
}

func (s *Service) start(ctx context.Context, id string, m mode, userID, sessionRef, purpose string) (string, string, error) {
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
		verifier: oauth2.GenerateVerifier(), userID: userID, sessionRef: sessionRef, purpose: purpose}
	opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(a.verifier), gooidc.Nonce(a.nonce)}
	if m == modeLink || m == modeConfirm {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	}
	handle, err := s.attempts.add(a)
	if err != nil {
		return "", "", err
	}
	if acr := p.cfg.RequiredACR; acr != "" {
		// Ask for the level that the token must show, so that a provider
		// with several asks for the second factor. The token decides.
		opts = append(opts, oauth2.SetAuthURLParam("acr_values", acr))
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
	// HeldSession is the reference (token hash) of the session the browser
	// held when the sign-in began, for a login only; the caller revokes it.
	HeldSession string
	// ConfirmedSession is the reference of the session whose user proved
	// again who they are (StartConfirm).
	ConfirmedSession string
	// ConfirmedFor is the purpose StartConfirm got.
	ConfirmedFor string
}

// Callback completes the sign-in the browser holding handle began at
// provider id. state, code and idpError are the query parameters. It
// consumes the attempt whatever the outcome and returns a *Refusal for every
// refused sign-in; each outcome is audited with a constant reason.
func (s *Service) Callback(ctx context.Context, id, handle, state, code, idpError, ip string) (Outcome, error) {
	out, reason, userID, subject, consumed, err := s.callback(ctx, id, handle, state, code, idpError, ip)
	switch {
	case err != nil && reason == "":
		// An internal error: audited as such, never with its text.
		_ = s.record(ctx, id, "failure", "internal", userID, subject, ip)
		return Outcome{}, err
	case err != nil:
		_ = s.record(ctx, id, "failure", reason, userID, subject, ip)
		return Outcome{}, &Refusal{Reason: reason, Consumed: consumed}
	case out.Link:
		return out, nil // the user.link event is written at confirmation
	case out.ConfirmedSession != "":
		ev := loginEvent(id, "success", "", userID, subject, ip)
		ev.Action = ActionConfirm
		if aerr := s.write(ctx, ev); aerr != nil {
			return Outcome{}, fmt.Errorf("recording confirmation: %w", aerr)
		}
		return out, nil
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
// success and for internal errors. consumed reports whether the browser's
// attempt was used up.
func (s *Service) callback(ctx context.Context, id, handle, state, code, idpError, ip string) (out Outcome, reason, userID, subject string, consumed bool, err error) {
	fail := func(r string) (Outcome, string, string, string, bool, error) {
		return Outcome{}, r, userID, subject, consumed, refuse(r)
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
		gone, fresh := s.attempts.take(handle) // an expired one is dropped
		// An unknown handle is stale: nothing in progress to protect, so the
		// cookie may go.
		consumed = true
		if gone != nil && !fresh {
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
	taken, _ := s.attempts.take(handle)
	consumed = taken != nil
	if taken != a {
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
	asked := s.now()
	var freshSince time.Time
	if a.mode != modeLogin {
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
		return Outcome{Link: true}, "", a.userID, subject, true, nil
	}
	if a.mode == modeConfirm {
		// The same person at the provider, or nothing: another account of
		// theirs proves nothing about this session's user.
		user, uerr := s.accounts.User(ctx, a.userID)
		if uerr != nil {
			return Outcome{}, "", a.userID, subject, true, fmt.Errorf("reading user: %w", uerr)
		}
		if user.Disabled || user.External == nil || *user.External != identity {
			return fail(ReasonOtherAccount)
		}
		return Outcome{ConfirmedSession: a.sessionRef, ConfirmedFor: a.purpose, Session: auth.Session{User: user}}, "", a.userID, subject, true, nil
	}
	token, sess, err := s.accounts.LoginExternal(ctx, identity, ip)
	if errors.Is(err, auth.ErrUnknownIdentity) {
		if !s.unknown.take(hashKey(id, subject)) {
			return fail(ReasonThrottled)
		}
		if !p.cfg.Provision {
			return fail(ReasonUnknownIdentity)
		}
		limit := p.cfg.MaxProvisionsPerHour
		if limit == 0 {
			limit = DefaultMaxProvisionsPerHour
		}
		if !s.provisioned.reserve(id, limit) {
			return fail(ReasonThrottled)
		}
		user, perr := s.provision(ctx, p, identity, claims)
		if perr != nil || user.ID == "" {
			s.provisioned.release(id) // nothing was created
		}
		if perr != nil {
			var r *Refusal
			if errors.As(perr, &r) {
				return fail(r.Reason)
			}
			return Outcome{}, "", "", subject, true, perr
		}
		userID = user.ID
		token, sess, err = s.accounts.LoginExternal(ctx, identity, ip)
	}
	switch {
	case err == nil:
		// The browser has no session yet, so none starts with the rights of a
		// group the user has left. Without a groups claim they have none.
		if s.groups != nil {
			if err := s.groups.ApplyGroups(ctx, sess.User.ID, rbac.GroupIdentity{Provider: id, Issuer: identity.Issuer, Subject: subject},
				rbac.GroupAnswer{Keys: claims.groups(p.cfg.GroupsClaim), Asked: asked}); err != nil {
				rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
				defer cancel()
				return Outcome{}, "", sess.User.ID, subject, true,
					fmt.Errorf("applying groups: %w", errors.Join(err, s.accounts.Revoke(rctx, token)))
			}
		}
		return Outcome{Token: token, Session: sess, HeldSession: a.sessionRef}, "", sess.User.ID, subject, true, nil
	case errors.Is(err, auth.ErrIssuerChanged):
		return fail(ReasonIssuerChanged)
	case errors.Is(err, auth.ErrDisabled):
		return fail(ReasonDisabled)
	case errors.Is(err, auth.ErrUnknownIdentity):
		return fail(ReasonUnknownIdentity)
	}
	return Outcome{}, "", userID, subject, true, fmt.Errorf("signing in: %w", err)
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

// CallbackThrottled audits a callback that the HTTP layer's per-client limit
// refused before it reached Callback. The caller bounds how often it calls;
// suppressed counts the refusals it left out since the last one.
func (s *Service) CallbackThrottled(ctx context.Context, id, ip string, suppressed int) {
	// The path's provider is the client's text until it names one of ours.
	if _, ok := s.providers[id]; !ok {
		id = "unknown"
	}
	ev := loginEvent(id, "failure", ReasonThrottled, "", "", ip)
	if suppressed > 0 {
		ev.Details["suppressed"] = suppressed
	}
	_ = s.write(ctx, ev)
}

// record writes the auth.oidc_login event. Failures are written even if the
// request's context is cancelled; a failure to write one is logged and, for a
// success, returned.
func (s *Service) record(ctx context.Context, id, result, reason, userID, subject, ip string) error {
	return s.write(ctx, loginEvent(id, result, reason, userID, subject, ip))
}

func loginEvent(id, result, reason, userID, subject, ip string) audit.Event {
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
	return ev
}

func (s *Service) write(ctx context.Context, ev audit.Event) error {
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
	return s.accounts.LinkOwnIdentity(ctx, userID, sessionRef, *a.pending)
}

// provisionCap bounds the users each provider may create per hour, so that a
// provider whose accounts anyone can obtain cannot grow the user table
// without limit (review M2). Reserved slots of a provision that did not
// create a user are given back.
type provisionCap struct {
	now func() time.Time
	mu  sync.Mutex
	m   map[string][]time.Time
}

func newProvisionCap(now func() time.Time) *provisionCap {
	return &provisionCap{now: now, m: map[string][]time.Time{}}
}

// reserve takes one slot of provider's limit per hour, if one is free.
func (c *provisionCap) reserve(provider string, limit int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	keep := c.m[provider][:0:0]
	for _, t := range c.m[provider] {
		if now.Sub(t) < provisionWindow && !t.After(now) {
			keep = append(keep, t)
		}
	}
	if len(keep) >= limit {
		c.m[provider] = keep
		return false
	}
	c.m[provider] = append(keep, now)
	return true
}

// release gives back the newest slot of provider.
func (c *provisionCap) release(provider string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ts := c.m[provider]; len(ts) > 0 {
		c.m[provider] = ts[:len(ts)-1]
	}
}
