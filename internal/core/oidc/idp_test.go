package oidc_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var b64 = base64.RawURLEncoding

const (
	testClientID     = "lumarack"
	testClientSecret = "s3cr3t-client-secret-value"
)

// codeInfo is what the fake IdP remembers about an issued authorization code.
type codeInfo struct {
	challenge string
	token     string
}

// idp is an in-process OpenID provider over TLS (httptest) with hostile
// switches.
type idp struct {
	t   *testing.T
	srv *httptest.Server
	now func() time.Time

	mu       sync.Mutex
	rsaKey   *rsa.PrivateKey
	rsaKid   string
	ecKey    *ecdsa.PrivateKey
	codes    map[string]codeInfo
	issuer   string // the issuer the discovery document names; default the server's URL
	httpOnly bool   // discovery names http endpoints
	bigDisc  bool   // discovery answer larger than the bound
	hang     bool   // discovery never answers
	redirect string // discovery and token answer with a redirect to this URL
	tokenErr bool   // the token endpoint refuses
	jwksFail bool   // the JWKS endpoint answers 500
	jwksHits int
	tokenHit int
	discHits atomic.Int64
}

func newIDP(t *testing.T, now func() time.Time) *idp {
	t.Helper()
	p := &idp{t: t, now: now, codes: map[string]codeInfo{}}
	p.rsaKey, p.rsaKid = mustRSA(t), "rsa1"
	p.ecKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("/jwks", p.jwks)
	mux.HandleFunc("/token", p.token)
	p.srv = httptest.NewTLSServer(mux)
	t.Cleanup(p.srv.Close)
	p.issuer = p.srv.URL
	return p
}

func mustRSA(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (p *idp) roots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(p.srv.Certificate())
	return pool
}

func (p *idp) discovery(w http.ResponseWriter, r *http.Request) {
	p.discHits.Add(1)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.hang {
		<-r.Context().Done()
		return
	}
	if p.redirect != "" {
		http.Redirect(w, r, p.redirect, http.StatusFound)
		return
	}
	base := p.srv.URL
	if p.httpOnly {
		base = strings.Replace(base, "https://", "http://", 1)
	}
	doc := map[string]any{
		"issuer": p.issuer, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token",
		"jwks_uri": base + "/jwks", "response_types_supported": []string{"code"},
		"subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256", "ES256"},
	}
	if p.bigDisc {
		doc["padding"] = strings.Repeat("x", 2<<20)
	}
	_ = json.NewEncoder(w).Encode(doc)
}

func (p *idp) jwks(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.jwksHits++
	if p.jwksFail {
		http.Error(w, "down", http.StatusInternalServerError)
		return
	}
	pub := &p.rsaKey.PublicKey
	ecPub, _ := p.ecKey.PublicKey.Bytes() // 0x04 || X || Y
	keys := []map[string]any{
		{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": p.rsaKid,
			"n": b64.EncodeToString(pub.N.Bytes()), "e": b64.EncodeToString(big.NewInt(int64(pub.E)).Bytes())},
		{"kty": "EC", "alg": "ES256", "use": "sig", "kid": "ec1", "crv": "P-256",
			"x": b64.EncodeToString(ecPub[1:33]), "y": b64.EncodeToString(ecPub[33:65])},
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
}

func (p *idp) token(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tokenHit++
	if p.redirect != "" {
		http.Redirect(w, r, p.redirect, http.StatusFound)
		return
	}
	id, secret, ok := r.BasicAuth()
	if !ok || id != testClientID || secret != testClientSecret || p.tokenErr {
		http.Error(w, `{"error":"invalid_client","error_description":"SECRET-ECHO"}`, http.StatusUnauthorized)
		return
	}
	_ = r.ParseForm()
	info, found := p.codes[r.PostForm.Get("code")]
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !found || r.PostForm.Get("grant_type") != "authorization_code" ||
		r.PostForm.Get("redirect_uri") != "https://lumarack.example.com/auth/oidc/corp/callback" ||
		b64.EncodeToString(sum[:]) != info.challenge {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	delete(p.codes, r.PostForm.Get("code"))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "ACCESS-TOKEN-VALUE", "refresh_token": "REFRESH-TOKEN-VALUE",
		"token_type": "Bearer", "id_token": info.token})
}

// tokenSpec shapes the ID token the IdP issues for one authorization.
type tokenSpec struct {
	sub    string
	mut    func(claims map[string]any)
	signer string // "rsa" (default), "ec", "none", "hmac", "rsa-header-ec-key", "wrong-rsa"
	kid    string // overrides the signer's kid
	raw    string // used as the whole ID token when set
	// tamper swaps the signed payload for another subject's, keeping the
	// signature.
	tamper bool
}

// issue records an authorization code for the authorization URL and returns
// it. The token is built now, with the URL's nonce.
func (p *idp) issue(authURL string, spec tokenSpec) string {
	p.t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		p.t.Fatal(err)
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("response_type") != "code" ||
		q.Get("client_id") != testClientID || q.Get("state") == "" || q.Get("nonce") == "" ||
		!strings.Contains(" "+q.Get("scope")+" ", " openid ") ||
		q.Get("redirect_uri") != "https://lumarack.example.com/auth/oidc/corp/callback" {
		p.t.Fatalf("authorization URL is wrong: %s", authURL)
	}
	now := p.now()
	claims := map[string]any{"iss": p.issuer, "aud": testClientID, "sub": spec.sub, "nonce": q.Get("nonce"),
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "email": "someone@example.com",
		"preferred_username": spec.sub, "hd": "example.com"}
	if spec.mut != nil {
		spec.mut(claims)
	}
	tok := spec.raw
	if tok == "" {
		tok = p.sign(spec, claims)
	}
	if spec.tamper {
		parts := strings.Split(tok, ".")
		claims["sub"] = "sub-admin"
		c, _ := json.Marshal(claims)
		parts[1] = b64.EncodeToString(c)
		tok = strings.Join(parts, ".")
	}
	code := "code-" + randHex()
	p.mu.Lock()
	p.codes[code] = codeInfo{challenge: q.Get("code_challenge"), token: tok}
	p.mu.Unlock()
	return code
}

func randHex() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}

// sign builds a compact JWS for claims as the spec says, including the
// hostile ones no honest IdP produces.
func (p *idp) sign(spec tokenSpec, claims map[string]any) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	alg, kid := "RS256", p.rsaKid
	switch spec.signer {
	case "ec":
		alg, kid = "ES256", "ec1"
	case "none":
		alg = "none"
	case "hmac":
		alg = "HS256"
	case "rsa-header-ec-key":
		kid = "ec1"
	}
	if spec.kid == "-" {
		kid = ""
	} else if spec.kid != "" {
		kid = spec.kid
	}
	h, _ := json.Marshal(map[string]any{"alg": alg, "kid": kid, "typ": "JWT"})
	c, _ := json.Marshal(claims)
	signing := b64.EncodeToString(h) + "." + b64.EncodeToString(c)
	digest := sha256.Sum256([]byte(signing))
	var sig []byte
	switch spec.signer {
	case "none":
		return signing + "."
	case "hmac":
		pub := x509.MarshalPKCS1PublicKey(&p.rsaKey.PublicKey)
		m := hmac.New(sha256.New, pub)
		m.Write([]byte(signing))
		sig = m.Sum(nil)
	case "ec", "rsa-header-ec-key":
		r, s, err := ecdsa.Sign(rand.Reader, p.ecKey, digest[:])
		if err != nil {
			p.t.Fatal(err)
		}
		sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case "wrong-rsa":
		sig, _ = rsa.SignPKCS1v15(rand.Reader, mustRSA(p.t), crypto.SHA256, digest[:])
	default:
		var err error
		if sig, err = rsa.SignPKCS1v15(rand.Reader, p.rsaKey, crypto.SHA256, digest[:]); err != nil {
			p.t.Fatal(err)
		}
	}
	return signing + "." + b64.EncodeToString(sig)
}

// rotate replaces the RSA signing key.
func (p *idp) rotate(kid string) {
	k := mustRSA(p.t)
	p.mu.Lock()
	p.rsaKey, p.rsaKid = k, kid
	p.mu.Unlock()
}

func (p *idp) set(f func(*idp)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f(p)
}
