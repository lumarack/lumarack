package main

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/lumarack/lumarack/internal/api"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/oidc"
)

// oidcFile is the optional oidc section of the config file (T10.3b). It has
// no flag or environment form: providers are structured, and the client
// secrets are files.
type oidcFile struct {
	RedirectBase string `yaml:"redirect_base"`
	Providers    []struct {
		ID               string   `yaml:"id"`
		Name             string   `yaml:"name"`
		Issuer           string   `yaml:"issuer"`
		ClientID         string   `yaml:"client_id"`
		ClientSecretFile string   `yaml:"client_secret_file"`
		Scopes           []string `yaml:"scopes"`
		UsernameClaim    string   `yaml:"username_claim"`
		Provision        bool     `yaml:"provision"`
		RequiredACR      string   `yaml:"required_acr"`
		RequiredAMR      string   `yaml:"required_amr"`
		// RequiredClaim limits who may sign in to tokens whose claim of that
		// name is one of RequiredClaimValues; provision needs it.
		RequiredClaim       string   `yaml:"required_claim"`
		RequiredClaimValues []string `yaml:"required_claim_values"`
		// GroupsClaim names the claim with the user's groups, for the group
		// roles an instance admin sets.
		GroupsClaim          string `yaml:"groups_claim"`
		MaxProvisionsPerHour int    `yaml:"max_provisions_per_hour"`
		CAFile               string `yaml:"ca_file"`
	} `yaml:"providers"`
}

// enabled reports whether the section configures anything.
func (o oidcFile) enabled() bool { return o.RedirectBase != "" || len(o.Providers) > 0 }

// check validates the section against the rest of the config: https only
// (the server's own TLS or a trusted proxy that terminates it), and a
// redirect host the server answers for (T10.3 decision 6).
func (o oidcFile) check(c config) error {
	if !o.enabled() {
		return nil
	}
	if !c.exposable() {
		return errors.New("oidc needs HTTPS: set tls.cert_file and tls.key_file, or trusted_proxies for a proxy that terminates TLS")
	}
	base, err := url.Parse(o.RedirectBase)
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return fmt.Errorf("invalid oidc.redirect_base %q: want an https origin", o.RedirectBase)
	}
	allowed := slices.Contains(c.allowedHosts, base.Host) || (base.Port() == "" && slices.Contains(c.allowedHosts, base.Host+":443"))
	if !allowed {
		return fmt.Errorf("oidc.redirect_base host %q is not in allowed_hosts", base.Host)
	}
	// Everything else is checked by oidc.Config.Validate with the secrets
	// loaded; a missing secret file path is caught here.
	for _, p := range o.Providers {
		if p.ClientSecretFile == "" {
			return fmt.Errorf("oidc provider %q: client_secret_file is required", p.ID)
		}
	}
	return nil
}

// build loads the client secrets and CA files and returns the service
// configuration, validated. Secrets are private files (T9) and never logged.
func (o oidcFile) build() (oidc.Config, error) {
	cfg := oidc.Config{RedirectBase: o.RedirectBase}
	for _, p := range o.Providers {
		secret, err := readFile(p.ClientSecretFile, maxKeyFileBytes, true)
		if err != nil {
			return oidc.Config{}, fmt.Errorf("oidc provider %q: client_secret_file: %w", p.ID, err)
		}
		pc := oidc.ProviderConfig{ID: p.ID, Name: p.Name, Issuer: p.Issuer, ClientID: p.ClientID,
			ClientSecret: strings.TrimSpace(string(secret)), Scopes: p.Scopes, UsernameClaim: p.UsernameClaim,
			Provision: p.Provision, RequiredACR: p.RequiredACR, RequiredAMR: p.RequiredAMR,
			RequiredClaim: p.RequiredClaim, RequiredClaimValues: p.RequiredClaimValues,
			GroupsClaim: p.GroupsClaim, MaxProvisionsPerHour: p.MaxProvisionsPerHour}
		clear(secret)
		if p.CAFile != "" {
			pem, err := readFile(p.CAFile, maxPEMBytes, false)
			if err != nil {
				return oidc.Config{}, fmt.Errorf("oidc provider %q: ca_file: %w", p.ID, err)
			}
			pc.RootCAs = x509.NewCertPool()
			if !pc.RootCAs.AppendCertsFromPEM(pem) {
				return oidc.Config{}, fmt.Errorf("oidc provider %q: ca_file holds no certificate", p.ID)
			}
		}
		cfg.Providers = append(cfg.Providers, pc)
	}
	if err := cfg.Validate(); err != nil {
		return oidc.Config{}, err
	}
	return cfg, nil
}

// oidcDetails adds the OIDC settings to the server.ops_config event:
// provider IDs, issuers and what decides who may sign in, never a secret or
// its path (T10.3 decision 6).
func (c config) oidcDetails(details map[string]any) {
	details["oidc"] = c.oidc.enabled()
	if !c.oidc.enabled() {
		return
	}
	details["oidc_redirect_base"] = c.oidc.RedirectBase
	var parts []string
	for _, p := range c.oidc.Providers {
		parts = append(parts, fmt.Sprintf("%s=%s provision=%t acr=%q amr=%q claim=%q claim_values=%q groups_claim=%q max_provisions_per_hour=%d",
			p.ID, p.Issuer, p.Provision, p.RequiredACR, p.RequiredAMR, p.RequiredClaim,
			strings.Join(p.RequiredClaimValues, ","), p.GroupsClaim, p.MaxProvisionsPerHour))
	}
	details["oidc_providers"] = strings.Join(parts, "; ")
}

// signInIssuers resolves the providers an admin can link an account to: the
// directory and, when configured, the single sign-on providers.
type signInIssuers struct{ directory, oidc api.SSOProviders }

func (s signInIssuers) Issuer(provider string) (string, bool) {
	if provider == auth.ProviderDirectory {
		return s.directory.Issuer(provider)
	}
	if s.oidc == nil {
		return "", false
	}
	return s.oidc.Issuer(provider)
}
