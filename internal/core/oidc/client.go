package oidc

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// Outbound bounds for every request to an identity provider (T10.3
// decision 2).
const (
	requestTimeout = 10 * time.Second
	maxBodyBytes   = 1 << 20
	maxHeaderBytes = 64 << 10
	maxRedirects   = 3
	jwksRefreshGap = time.Minute
	// jwksFailureGap is the wait after a JWKS fetch that failed: a failure
	// must not use up the minute that a good fetch earns (review L2).
	jwksFailureGap  = 5 * time.Second
	discoveryMaxAge = time.Hour
	// discoveryFailureAge is how long a failed discovery is answered from
	// memory.
	discoveryFailureAge = 10 * time.Second
)

var errTooLarge = errors.New("oidc: response body too large")

// newClient returns the HTTP client for one provider: modern TLS with the
// system roots or roots, no redirect off the original host or to plain
// http, and bounded headers, bodies and time. minGap, when above zero,
// refuses a second request sooner than that after the last one (the JWKS).
func newClient(roots *x509.CertPool, minGap time.Duration, now func() time.Time) *http.Client {
	base := &http.Transport{
		Proxy:                  http.ProxyFromEnvironment,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		MaxResponseHeaderBytes: maxHeaderBytes,
		ResponseHeaderTimeout:  requestTimeout,
		TLSHandshakeTimeout:    requestTimeout,
		MaxIdleConnsPerHost:    2,
		IdleConnTimeout:        90 * time.Second,
		DisableCompression:     false,
	}
	return &http.Client{
		Transport: &boundedTransport{base: base, minGap: minGap, now: now},
		Timeout:   requestTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects {
				return errors.New("oidc: too many redirects")
			}
			if req.URL.Scheme != "https" || req.URL.Host != via[0].URL.Host {
				return errors.New("oidc: redirect off the provider's host")
			}
			return nil
		},
	}
}

// boundedTransport refuses plain http, caps response bodies and, with a
// gap, the rate of requests.
type boundedTransport struct {
	base   http.RoundTripper
	minGap time.Duration
	now    func() time.Time

	mu   sync.Mutex
	last time.Time
}

func (t *boundedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		return nil, errors.New("oidc: only https requests are made")
	}
	if t.minGap > 0 && req.Response == nil { // a redirect is the same fetch
		t.mu.Lock()
		now := t.now()
		if !t.last.IsZero() && now.Sub(t.last) < t.minGap && !now.Before(t.last) {
			t.mu.Unlock()
			return nil, errors.New("oidc: key set refreshed too recently")
		}
		t.mu.Unlock()
	}
	resp, err := t.base.RoundTrip(req)
	if t.minGap > 0 && req.Response == nil {
		// The gap runs from the end of a successful fetch, not its start.
		t.mu.Lock()
		if err == nil && resp.StatusCode == http.StatusOK {
			t.last = t.now()
		} else if soft := t.now().Add(jwksFailureGap - t.minGap); t.last.Before(soft) {
			t.last = soft
		}
		t.mu.Unlock()
	}
	if err != nil {
		return nil, fmt.Errorf("oidc request: %w", err)
	}
	if resp.ContentLength > maxBodyBytes {
		_ = resp.Body.Close()
		return nil, errTooLarge
	}
	resp.Body = &cappedBody{rc: resp.Body, left: maxBodyBytes}
	return resp, nil
}

// cappedBody fails, rather than truncates, once a body exceeds its cap.
type cappedBody struct {
	rc   io.ReadCloser
	left int64
}

func (b *cappedBody) Read(p []byte) (int, error) {
	if b.left < 0 {
		return 0, errTooLarge
	}
	if int64(len(p)) > b.left+1 {
		p = p[:b.left+1]
	}
	n, err := b.rc.Read(p)
	b.left -= int64(n)
	if b.left < 0 {
		return 0, errTooLarge
	}
	return n, err
}

func (b *cappedBody) Close() error { return b.rc.Close() }
