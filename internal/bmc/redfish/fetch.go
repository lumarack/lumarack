package redfish

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/rbac"
	rf "github.com/lumarack/lumarack/internal/core/redfish"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Bounds on answers (T30, T5.1 item 2).
const (
	maxBodyBytes = 1 << 20
	maxDepth     = 16
	maxTokens    = 100_000
	maxRequests  = 32
)

// errStatus is a status a caller may skip past (a missing member).
var errNotFound = errors.New("not found")

// conn is one poll's or one reset's connection to a BMC: its pinned
// client, base URL and credential, and the requests left. It lives only
// for that call; the caller clears cred.
type conn struct {
	c    *http.Client
	base url.URL
	// cred is sent with every request; nil sends none (TestLogin's first).
	cred *credential.Credential
	left int
	// timeout bounds each request, body included; the poll's own
	// deadline would otherwise replace the client's per-request bound.
	timeout time.Duration
}

// auth builds the Basic header for one request. It is never stored.
func (c *conn) auth() string {
	raw := make([]byte, 0, len(c.cred.Username)+1+len(c.cred.Secret))
	raw = append(append(append(raw, c.cred.Username...), ':'), c.cred.Secret...)
	defer clear(raw)
	return "Basic " + base64.StdEncoding.EncodeToString(raw)
}

// do sends one request to path, a confined path, and returns the body of
// a 2xx answer. It counts against the poll's request budget.
func (c *conn) do(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	if c.left <= 0 {
		return nil, errBudget
	}
	c.left--
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	u := c.base
	u.Path, u.RawPath = path, ""
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return nil, rf.ErrInvalid
	}
	if c.cred != nil {
		req.Header.Set("Authorization", c.auth())
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("OData-Version", "4.0")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.c.Do(req)
	if err != nil {
		return nil, mapErr(err)
	}
	defer func() { _ = resp.Body.Close() }()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return nil, rf.ErrAuth
	case resp.StatusCode == http.StatusNotFound:
		return nil, errNotFound
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		// Redirects are never followed (T30).
		return nil, rf.ErrInvalid
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return nil, statusErr{resp.StatusCode}
	}
	if method != http.MethodGet {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBodyBytes))
		return nil, nil
	}
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mt != "application/json" {
		return nil, rf.ErrInvalid
	}
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, mapErr(err)
	}
	if err := prescan(raw); err != nil {
		return nil, err
	}
	if c.echoes(raw) {
		// A BMC echoing the credential gets nothing kept (G5, T49).
		return nil, rf.ErrInvalid
	}
	return raw, nil
}

// echoes reports whether raw holds the credential's secret, the
// "user:secret" pair or its base64 form. This is best effort: a hostile
// BMC can re-encode the secret, but it already holds it.
func (c *conn) echoes(raw []byte) bool {
	if c.cred == nil || len(c.cred.Secret) == 0 {
		return false
	}
	pair := make([]byte, 0, len(c.cred.Username)+1+len(c.cred.Secret))
	pair = append(append(append(pair, c.cred.Username...), ':'), c.cred.Secret...)
	defer clear(pair)
	b64 := make([]byte, base64.StdEncoding.EncodedLen(len(pair)))
	base64.StdEncoding.Encode(b64, pair)
	defer clear(b64)
	return bytes.Contains(raw, c.cred.Secret) || bytes.Contains(raw, pair) || bytes.Contains(raw, b64)
}

// errBudget: the poll used its requests.
var errBudget = errors.New("request budget used")

// statusErr is an unexpected status, kept only as a number.
type statusErr struct{ code int }

func (statusErr) Error() string { return rf.ErrBMC.Error() }
func (statusErr) Unwrap() error { return rf.ErrBMC }

// get fetches path and decodes it into v.
func (c *conn) get(ctx context.Context, path string, v any) error {
	raw, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return rf.ErrInvalid
	}
	return nil
}

// prescan checks that raw is one JSON object, nested at most maxDepth
// deep, with at most maxTokens tokens, before anything decodes it.
func prescan(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	// Numbers stay text here, so one out of range drops only its item.
	dec.UseNumber()
	depth, tokens := 0, 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return rf.ErrInvalid
		}
		if tokens++; tokens > maxTokens {
			return rf.ErrInvalid
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				if tokens == 1 && d != '{' {
					return rf.ErrInvalid
				}
				if depth++; depth > maxDepth {
					return rf.ErrInvalid
				}
			default:
				depth--
			}
		} else if tokens == 1 {
			return rf.ErrInvalid
		}
		if depth == 0 && dec.More() {
			return rf.ErrInvalid
		}
	}
	if tokens == 0 || depth != 0 {
		return rf.ErrInvalid
	}
	return nil
}

// mapErr maps a client or setup error to a Reader error. Refusals by rbac
// and the seal pass through for callers that branch on them.
func mapErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember), errors.Is(err, vault.ErrSealed):
		return err
	case errors.Is(err, tlslegacy.ErrUnpinned), errors.Is(err, tlslegacy.ErrPinMismatch),
		errors.Is(err, tlslegacy.ErrPinRevoked), errors.Is(err, tlslegacy.ErrEndpointChanged):
		return rf.ErrPin
	case errors.Is(err, tlslegacy.ErrNotFound):
		return rf.ErrNotBMC
	case errors.Is(err, tlslegacy.ErrBodyTooLarge), errors.Is(err, tlslegacy.ErrForeignURL):
		return rf.ErrInvalid
	case errors.Is(err, tlslegacy.ErrHTTPTimeout), errors.Is(err, tlslegacy.ErrTimeout),
		errors.Is(err, context.DeadlineExceeded):
		return rf.ErrTimeout
	case errors.Is(err, context.Canceled):
		return context.Canceled
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return rf.ErrTimeout
	}
	return rf.ErrUnreachable
}
