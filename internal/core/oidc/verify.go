package oidc

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// claims are the ID token claims the flow reads. Email and every other claim
// are ignored: they never decide who a user is.
type claims struct {
	Subject string
	Name    string
	all     map[string]any
}

// username returns the string claim name, or "".
func (c *claims) username(name string) string {
	v, _ := c.all[name].(string)
	return v
}

// groups returns the strings of the claim name, itself one or an array.
func (c *claims) groups(name string) []string {
	if name == "" {
		return nil
	}
	list, ok := c.all[name].([]any)
	if !ok {
		list = []any{c.all[name]}
	}
	var out []string
	for _, v := range list {
		if s, ok := v.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

var errBadToken = errors.New("oidc: ID token refused")

// verify validates raw, the ID token from the token endpoint, for provider
// p's discovery d and the attempt's nonce. go-oidc checks the signature
// against the pinned issuer's keys (RS256 or ES256, matched to the key type),
// issuer, audience and expiry; the rest of T10.3 decision 2 is checked here.
// The error says nothing about why.
func (s *Service) verify(ctx context.Context, p *provider, d *discovery, raw, nonce string, fresh time.Time) (*claims, error) {
	if raw == "" || len(raw) > maxIDToken || !hasKid(raw) {
		return nil, errBadToken
	}
	tok, err := d.verifier.Verify(ctx, raw)
	if err != nil {
		return nil, errBadToken
	}
	var c struct {
		Azp  string   `json:"azp"`
		Nbf  *float64 `json:"nbf"`
		Auth *float64 `json:"auth_time"`
		ACR  string   `json:"acr"`
		AMR  []string `json:"amr"`
		Nam  string   `json:"name"`
	}
	var all map[string]any
	if err := tok.Claims(&c); err != nil || tok.Claims(&all) != nil {
		return nil, errBadToken
	}
	now := s.now()
	switch {
	case tok.Issuer != p.cfg.Issuer, // go-oidc accepts a Google alias for Google's issuer; we do not
		len(tok.Audience) == 0,
		len(tok.Audience) > 1 && c.Azp != p.cfg.ClientID,
		c.Azp != "" && c.Azp != p.cfg.ClientID,
		tok.IssuedAt.IsZero(), now.Sub(tok.IssuedAt) > iatMaxAge, tok.IssuedAt.After(now.Add(clockSkew)),
		c.Nbf != nil && time.Unix(int64(*c.Nbf), 0).After(now.Add(clockSkew)),
		// Link mode: the user must have authenticated at the provider just
		// now, whatever the provider did with prompt=login and max_age=0.
		!fresh.IsZero() && (c.Auth == nil || time.Unix(int64(*c.Auth), 0).Before(fresh.Add(-clockSkew))),
		tok.Nonce == "" || subtle.ConstantTimeCompare([]byte(tok.Nonce), []byte(nonce)) != 1,
		tok.Subject == "" || len(tok.Subject) > maxClaimLen,
		p.cfg.RequiredACR != "" && subtle.ConstantTimeCompare([]byte(c.ACR), []byte(p.cfg.RequiredACR)) != 1,
		p.cfg.RequiredAMR != "" && !slices.Contains(c.AMR, p.cfg.RequiredAMR),
		p.cfg.RequiredClaim != "" && !claimAllows(all[p.cfg.RequiredClaim], p.cfg.RequiredClaimValues):
		return nil, errBadToken
	}
	return &claims{Subject: tok.Subject, Name: display(c.Nam), all: all}, nil
}

// claimAllows reports whether v, a claim's value, is one of allowed: a string
// equal to one of them, or an array of strings holding one. Any other type, and
// a missing claim, is refused.
func claimAllows(v any, allowed []string) bool {
	match := func(x any) bool {
		str, ok := x.(string)
		if !ok {
			return false
		}
		for _, a := range allowed {
			if subtle.ConstantTimeCompare([]byte(str), []byte(a)) == 1 {
				return true
			}
		}
		return false
	}
	if list, ok := v.([]any); ok {
		return slices.ContainsFunc(list, match)
	}
	return match(v)
}

// hasKid reports whether the JWS header names a key: Decision 2 requires the
// kid to be present in the JWKS, and go-oidc would try every key without one.
func hasKid(raw string) bool {
	head, _, ok := strings.Cut(raw, ".")
	if !ok {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(head)
	if err != nil || len(b) > 1024 {
		return false
	}
	var h struct {
		Kid string `json:"kid"`
	}
	return json.Unmarshal(b, &h) == nil && h.Kid != ""
}

// display returns v if it is short printable text, else "": the name only
// labels the confirmation page.
func display(v string) string {
	if len(v) > maxNameLen || !utf8.ValidString(v) {
		return ""
	}
	for _, r := range v {
		if !unicode.IsPrint(r) {
			return ""
		}
	}
	return v
}
