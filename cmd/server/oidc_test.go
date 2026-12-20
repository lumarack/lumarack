package main

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const oidcYAML = `
listen: 0.0.0.0:8443
allowed_hosts: [lumarack.example.com]
trusted_proxies: [10.0.0.1]
oidc:
  redirect_base: https://lumarack.example.com
  providers:
    - id: corp
      name: Corp SSO
      issuer: https://login.example.com/realms/ops
      client_id: lumarack
      client_secret_file: %s
      scopes: [email, profile]
      provision: true
      required_acr: mfa
      required_claim: hd
      required_claim_values: [example.com]
      max_provisions_per_hour: 20
`

func parseOIDC(t *testing.T, yaml string) (config, error) {
	t.Helper()
	dir := t.TempDir()
	path := writeConfig(t, dir, yaml)
	return parseConfig([]string{"--config", path}, envMap(nil), io.Discard)
}

func TestOIDCConfig(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	secret := filepath.Join(dir, "oidc.secret")
	if err := os.WriteFile(secret, []byte("a-client-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := parseOIDC(t, strings.Replace(oidcYAML, "%s", secret, 1))
	if err != nil {
		t.Fatalf("valid oidc config: %v", err)
	}
	oc, err := cfg.oidc.build()
	if err != nil || len(oc.Providers) != 1 || oc.Providers[0].ClientSecret != "a-client-secret" ||
		!oc.Providers[0].Provision || oc.Providers[0].RequiredACR != "mfa" || oc.Providers[0].RequiredClaim != "hd" ||
		len(oc.Providers[0].RequiredClaimValues) != 1 || oc.Providers[0].MaxProvisionsPerHour != 20 {
		t.Fatalf("built = %+v, %v", oc, err)
	}
	// The audited settings carry provider IDs and issuers, never the secret
	// or its path.
	details := map[string]any{}
	cfg.oidcDetails(details)
	for _, v := range details {
		if s, _ := v.(string); strings.Contains(s, "a-client-secret") || strings.Contains(s, secret) {
			t.Fatalf("ops_config leaks the secret: %v", details)
		}
	}
	if details["oidc_providers"] == nil || !strings.Contains(details["oidc_providers"].(string), "https://login.example.com/realms/ops") {
		t.Fatalf("details = %v", details)
	}
	if off := (config{}); func() bool { m := map[string]any{}; off.oidcDetails(m); return m["oidc"] != false }() {
		t.Fatal("oidc reported on without a section")
	}
}

func TestOIDCConfigRefusals(t *testing.T) {
	t.Parallel()
	for name, mod := range map[string]func(string) string{
		"plain http listener": func(y string) string { return strings.Replace(y, "trusted_proxies: [10.0.0.1]\n", "", 1) },
		"redirect host not allowed": func(y string) string {
			return strings.Replace(y, "redirect_base: https://lumarack.example.com", "redirect_base: https://other.example.com", 1)
		},
		"http redirect base": func(y string) string {
			return strings.Replace(y, "redirect_base: https://", "redirect_base: http://", 1)
		},
		"no secret file": func(y string) string {
			return strings.Replace(y, "client_secret_file: %s", "client_secret_file: ''", 1)
		},
		"unknown key": func(y string) string { return y + "      client_secret: inline\n" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := parseOIDC(t, mod(oidcYAML)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// Provisioning without a claim restriction would let anyone with an account at
// the provider create a user (T10.3 review M2): the config is refused.
func TestOIDCProvisionNeedsClaim(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	secret := filepath.Join(dir, "oidc.secret")
	if err := os.WriteFile(secret, []byte("a-client-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	y := strings.Replace(oidcYAML, "%s", secret, 1)
	y = strings.Replace(y, "      required_claim: hd\n      required_claim_values: [example.com]\n", "", 1)
	cfg, err := parseOIDC(t, y)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.oidc.build(); err == nil || !strings.Contains(err.Error(), "required_claim") {
		t.Fatalf("provision without required_claim = %v", err)
	}
}

func TestOIDCSecretFileMustBePrivate(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("mode bits do not apply")
	}
	dir := t.TempDir()
	secret := filepath.Join(dir, "oidc.secret")
	if err := os.WriteFile(secret, []byte("a-client-secret"), 0o644); err != nil { // #nosec G306 -- the point of the test
		t.Fatal(err)
	}
	cfg, err := parseOIDC(t, strings.Replace(oidcYAML, "%s", secret, 1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfg.oidc.build(); err == nil {
		t.Fatal("a world-readable client secret file was accepted")
	}
}
