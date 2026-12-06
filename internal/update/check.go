package update

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// Repo is the GitHub repository whose releases are checked. It is
	// fixed at build time: nothing in the database, the API or the
	// environment changes it (T8.D6 Decision 3).
	Repo = "lumarack/lumarack"
	// apiHost is the only host the check talks to, redirects included.
	apiHost = "api.github.com"
	// releasesURL lists the latest releases; the list, because
	// /releases/latest never returns a prerelease.
	releasesURL = "https://" + apiHost + "/repos/" + Repo + "/releases?per_page=10"
	// UserAgent is sent as is: no version, no install ID.
	UserAgent = "lumarack-desktop"

	maxBody        = 1 << 20
	maxHeaderBytes = 64 << 10
	maxReleases    = 100
	maxRedirects   = 3
	requestTimeout = 15 * time.Second
	releasePrefix  = "https://github.com/" + Repo + "/releases/tag/v"
)

// Errors of one check. None carries the response body.
var (
	ErrStatus    = errors.New("unexpected status")
	ErrTooLarge  = errors.New("response too large")
	ErrMalformed = errors.New("malformed response")
	ErrRedirect  = errors.New("redirect refused")
)

// checker asks GitHub for the latest releases. url, host, client and
// timeout are fields only so that the package's own tests can point them at
// a fake server; New always uses the constants.
type checker struct {
	url     string
	host    string
	client  *http.Client
	timeout time.Duration
}

func newChecker() *checker {
	c := &checker{url: releasesURL, host: apiHost, timeout: requestTimeout}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	// Go's verification with the system roots; modern TLS only. Legacy TLS
	// lives in internal/bmc/tlslegacy and never here.
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	tr.MaxResponseHeaderBytes = maxHeaderBytes
	tr.Proxy = http.ProxyFromEnvironment
	c.client = &http.Client{Transport: tr, Timeout: requestTimeout, CheckRedirect: c.checkRedirect}
	return c
}

// checkRedirect follows at most three redirects, and only to the API host
// over https (a renamed repository answers 301).
func (c *checker) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > maxRedirects {
		return fmt.Errorf("%w: too many", ErrRedirect)
	}
	if req.URL.Scheme != "https" || req.URL.Host != c.host || req.URL.User != nil {
		return fmt.Errorf("%w: to another host", ErrRedirect)
	}
	return nil
}

// release is all that is decoded of a GitHub release: never its notes,
// names or URLs.
type release struct {
	Tag        string `json:"tag_name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
}

// latest returns the highest release version, skipping drafts, invalid
// tags and, unless prereleases is set, prereleases. found is false when no
// release qualifies.
func (c *checker) latest(ctx context.Context, prereleases bool) (v Version, found bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return Version{}, false, err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	resp, err := c.client.Do(req)
	if err != nil {
		return Version{}, false, requestError(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return Version{}, false, fmt.Errorf("%w %d", ErrStatus, resp.StatusCode)
	}
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return Version{}, false, fmt.Errorf("%w: not JSON", ErrMalformed)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if ctx.Err() != nil {
		// A body cut off by the deadline can end in a clean EOF, which
		// would otherwise read as malformed JSON. The context's deadline
		// is never later than the client's, so it has always passed by
		// the time a timed-out read returns.
		return Version{}, false, errors.New("timed out")
	}
	if err != nil {
		return Version{}, false, requestError(err)
	}
	if len(body) > maxBody {
		return Version{}, false, ErrTooLarge
	}
	rels, err := parseReleases(body)
	if err != nil {
		return Version{}, false, err
	}
	for _, r := range rels {
		if r.Draft {
			continue
		}
		rv, err := ParseTag(r.Tag)
		if err != nil || !plainPre(rv) {
			continue
		}
		// Either GitHub's flag or the version itself makes a prerelease.
		if (r.Prerelease || rv.Prerelease()) && !prereleases {
			continue
		}
		if !found || rv.Compare(v) > 0 {
			v, found = rv, true
		}
	}
	return v, found, nil
}

// plainPre reports whether v is a release or a prerelease of the forms
// releases use: alpha, beta or rc, optionally followed by one number. Any
// other prerelease text is skipped, so a forged answer cannot put words
// such as a domain name into the notice (security review, low).
func plainPre(v Version) bool {
	switch {
	case !v.Prerelease():
		return true
	case len(v.Pre) > 2:
		return false
	case len(v.Pre) == 2:
		if _, ok := numeric(v.Pre[1]); !ok {
			return false
		}
	}
	switch v.Pre[0] {
	case "alpha", "beta", "rc":
		return true
	}
	return false
}

// parseReleases decodes exactly one JSON array of releases and nothing
// after it. The errors say what was wrong, never what the body held.
func parseReleases(body []byte) ([]release, error) {
	trimmed := bytes.TrimLeft(body, " \t\r\n")
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, fmt.Errorf("%w: not an array", ErrMalformed)
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	var rels []release
	if err := dec.Decode(&rels); err != nil {
		return nil, fmt.Errorf("%w: invalid JSON", ErrMalformed)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: data after the array", ErrMalformed)
	}
	if len(rels) > maxReleases {
		return nil, fmt.Errorf("%w: too many releases", ErrMalformed)
	}
	return rels, nil
}

// requestError keeps the kind of a transport error and drops the rest: a
// url.Error repeats the URL, which is fixed and harmless, but wrapping
// only the cause keeps the log line short and free of anything the
// network supplied.
func requestError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		switch {
		case ue.Timeout():
			return errors.New("timed out")
		case errors.Is(ue.Err, ErrRedirect):
			return ue.Err
		}
		err = ue.Err
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("timed out")
	}
	return fmt.Errorf("request failed: %w", err)
}

// ReleaseURL is the release page of v, rebuilt from its components: never
// a URL taken from a response.
func ReleaseURL(v Version) string { return releasePrefix + v.String() }

// ValidReleaseURL reports whether u is exactly the release page of a
// strict SemVer version of this repository: https, github.com, no user
// info, port, query or fragment.
func ValidReleaseURL(u string) bool {
	rest, ok := strings.CutPrefix(u, releasePrefix)
	if !ok {
		return false
	}
	v, err := ParseVersion(rest)
	if err != nil || ReleaseURL(v) != u {
		return false
	}
	p, err := url.Parse(u)
	return err == nil && p.Scheme == "https" && p.Host == "github.com" && p.User == nil &&
		p.RawQuery == "" && p.Fragment == "" && !p.ForceQuery && p.RawPath == ""
}
