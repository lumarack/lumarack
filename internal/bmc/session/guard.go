package session

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
	"github.com/lumarack/lumarack/internal/bmc/proxy"
)

// errEchoed cuts an answer that holds the shared session's cookie or key.
var errEchoed = errors.New("the BMC's answer holds its session")

// guarded passes an answer on until it meets one of secrets, whose last
// byte, and so the whole, never gets through (G5, T173). Only what may be
// the start of a secret is held back, so streams are not delayed.
type guarded struct {
	r       io.ReadCloser
	secrets [][]byte
	// masked are those of secrets that are overwritten with zeros instead.
	masked [][]byte
	echoed func()

	ready, held []byte
	err         error
}

func (g *guarded) Read(p []byte) (int, error) {
	for len(g.ready) == 0 {
		if g.err != nil {
			return 0, g.err
		}
		buf := make([]byte, 32<<10)
		n, err := g.r.Read(buf)
		b := append(g.held, buf[:n]...)
		for _, s := range g.masked {
			b = bytes.ReplaceAll(b, s, bytes.Repeat([]byte("0"), len(s)))
		}
		for _, s := range g.secrets {
			if bytes.Contains(b, s) {
				g.held, g.err = nil, errEchoed
				g.echoed()
				return 0, g.err
			}
		}
		hold := 0
		if err == nil {
			hold = g.start(b)
		}
		g.ready, g.held, g.err = b[:len(b)-hold], append([]byte(nil), b[len(b)-hold:]...), err
	}
	n := copy(p, g.ready)
	g.ready = g.ready[n:]
	return n, nil
}

// start is the length of b's longest end that a secret begins with.
func (g *guarded) start(b []byte) int {
	best := 0
	for _, s := range g.secrets {
		for n := min(len(s)-1, len(b)); n > best; n-- {
			if bytes.HasSuffix(b, s[:n]) {
				best = n
			}
		}
	}
	return best
}

func (g *guarded) Close() error { return g.r.Close() }

// maxGuarded and maxGuardedLen bound what is searched for: a card may set
// many long cookies. The start of a longer value finds it as well.
const (
	maxGuarded    = 32
	maxGuardedLen = 256
)

// guardedValues are the values that no answer may hold: the login's
// headers, and its cookies as they are now.
func (u *upstream) guardedValues() [][]byte {
	u.p.mu.Lock()
	auth := u.e.auth
	u.p.mu.Unlock()
	var out, others [][]byte
	add := func(vs []string) {
		for _, v := range vs {
			if len(v) < minEcho {
				continue
			}
			out = append(out, []byte(v[:min(len(v), maxGuardedLen)]))
			for _, o := range escaped(v) {
				others = append(others, []byte(o[:min(len(o), maxGuardedLen)]))
			}
		}
	}
	if auth != nil {
		for k, vs := range auth.Headers {
			if k != "Referer" { // an address, not a secret
				add(vs)
			}
		}
		add([]string{auth.Key})
	}
	add(u.e.jar.ValuesOf(u.e.protected))
	add(u.e.lastCookies())
	// The values themselves come first, if there are too many.
	out = append(out, others...)
	return out[:min(len(out), maxGuarded)]
}

// maskedValues are the tokens that the answer to r may repeat.
func (u *upstream) maskedValues(r *http.Request) [][]byte {
	d, ok := u.e.drv.(drivers.AddressTokens)
	if !ok || !d.MaskTokens(r) {
		return nil
	}
	u.p.mu.Lock()
	auth := u.e.auth
	u.p.mu.Unlock()
	if auth == nil {
		return nil
	}
	var out [][]byte
	for _, vs := range auth.Headers {
		for _, v := range vs {
			out = append(out, []byte(v))
		}
	}
	out = append(out, []byte(auth.Key))
	return maskable(out, u.guardedValues())
}

// maskable are those of tokens that can be overwritten without letting a part
// of any of secrets through.
func maskable(tokens, secrets [][]byte) [][]byte {
	return slices.DeleteFunc(tokens, func(v []byte) bool {
		// A longer one is searched for by its start only, and cut. So is one
		// that shares its text with another secret, whose rest would pass.
		return len(v) < minEcho || len(v) > maxGuardedLen || slices.ContainsFunc(secrets, func(s []byte) bool {
			return !bytes.Equal(s, v) && (bytes.Contains(s, v) || bytes.Contains(v, s))
		})
	})
}

// escaped are the other spellings of v in JSON and in an address.
func escaped(v string) []string {
	forms := []string{strings.ReplaceAll(v, "/", `\/`), url.QueryEscape(v), url.PathEscape(v)}
	if b, err := json.Marshal(v); err == nil {
		forms = append(forms, string(b[1:len(b)-1]))
	}
	slices.Sort(forms)
	return slices.DeleteFunc(slices.Compact(forms), func(f string) bool { return f == v })
}

// unpacked reads a gzip body, so that it can be searched. It starts with
// the first read, since a stream may have nothing to say yet.
type unpacked struct {
	r   io.ReadCloser
	z   *gzip.Reader
	err error
}

func (z *unpacked) Read(p []byte) (int, error) {
	if z.z == nil && z.err == nil {
		z.z, z.err = gzip.NewReader(z.r)
	}
	if z.err != nil {
		return 0, z.err
	}
	return z.z.Read(p)
}

func (z *unpacked) Close() error { return z.r.Close() }

// guard wraps an answer's body, unpacked: the browser is nearby, and only
// the way to the card may need the packed form.
func (u *upstream) guard(r *http.Request, resp *http.Response) {
	if resp.Body == nil || resp.Body == http.NoBody {
		return
	}
	if strings.EqualFold(strings.TrimSpace(resp.Header.Get("Content-Encoding")), "gzip") && r.Method != http.MethodHead {
		resp.Body, resp.ContentLength = &unpacked{r: resp.Body}, -1
		resp.Header.Del("Content-Encoding")
		resp.Header.Del("Content-Length")
	}
	secrets := u.guardedValues()
	if len(secrets) == 0 {
		return
	}
	path := r.URL.Path
	resp.Body = &guarded{r: resp.Body, secrets: secrets, masked: u.maskedValues(r), echoed: func() {
		// For whoever tries a driver with a new card.
		u.p.mu.Lock()
		at := sign{path: path}.clean(u.e)
		u.p.mu.Unlock()
		u.p.cfg.Logger.Warn("cut a BMC answer that holds its session", "bmc_session", u.e.id, "path", at.path)
	}}
}

// putKey gives a JSON request the session's key where the panel only has a
// placeholder (T4.5 item 2). A longer or other body passes as it is, and
// the card refuses it.
func (u *upstream) putKey(r *http.Request, auth *drivers.Auth) error {
	rr, ok := u.e.drv.(drivers.RequestRewriter)
	if !ok || r.Method != http.MethodPost || r.Body == nil || r.ContentLength <= 0 || r.ContentLength > drivers.MaxRequestRewrite {
		return nil
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || !strings.EqualFold(mt, "application/json") {
		return nil
	}
	in, err := io.ReadAll(io.LimitReader(r.Body, drivers.MaxRequestRewrite))
	_ = r.Body.Close()
	if err != nil {
		return err
	}
	var out []byte
	if err := safe(func() (err error) { out, err = rr.RewriteRequest(r, in, auth); return err }); err != nil {
		return err
	}
	r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(out)), int64(len(out))
	return nil
}

// atLogin is called when a browser shows up at the panel's login. That may
// be a page that found the session lost, which some cards say only inside a
// page: the session is asked, at most every loginCheck, and ended if it is
// gone, so that the browser is not sent back and forth (T46).
func (u *upstream) atLogin(r *http.Request) {
	u.p.mu.Lock()
	now := u.p.cfg.Now()
	due := u.e.state == stateLive && now.Sub(u.e.started) >= loginCheck && now.Sub(u.e.checked) >= loginCheck
	if due {
		u.e.checked = now
	}
	u.p.mu.Unlock()
	if due && u.p.confirmDropped(r.Context(), u.e) {
		u.p.dropped(r.Context(), u.e, sign{path: r.URL.Path})
	}
}

const loginCheck = 5 * time.Second

var _ proxy.LoginAnswerer = (*upstream)(nil)
