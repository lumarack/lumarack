package session

import (
	"bytes"
	"errors"
	"io"
	"mime"
	"net/http"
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
	echoed  func()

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

// guard wraps an answer's body. Packed bodies pass: a card that packs its
// session into a page is no accident, and it knows the session anyway.
func (u *upstream) guard(r *http.Request, resp *http.Response) {
	secrets := u.e.cookies
	if len(secrets) == 0 || resp.Body == nil {
		return
	}
	path := r.URL.Path
	resp.Body = &guarded{r: resp.Body, secrets: secrets, echoed: func() {
		// For whoever tries a driver with a new card.
		u.p.cfg.Logger.Warn("cut a BMC answer that holds its session", "bmc_session", u.e.id, "path", path)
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
		u.p.dropped(r.Context(), u.e)
	}
}

const loginCheck = 5 * time.Second

var _ proxy.LoginAnswerer = (*upstream)(nil)
