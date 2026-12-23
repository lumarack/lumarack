package teamclient

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Signing in (T145). Either the password and code are typed in the app and
// sent to the server from here, or the server's own page is opened in the
// default browser, which covers single sign-on: after the user approves
// there, the browser is sent back to a listener on this computer's loopback
// with a one-time code, which only the holder of the PKCE verifier can turn
// into a session (RFC 8252, RFC 7636).

// browserWait is how long a sign-in in the browser may take.
const browserWait = 3 * time.Minute

type sessionBody struct {
	User struct {
		Username string `json:"username"`
	} `json:"user"`
	PasswordChangeRequired bool   `json:"passwordChangeRequired"`
	CSRFToken              string `json:"csrfToken"`
}

// reply is what a sign-in request answered.
type reply struct {
	status  int
	cookies []*http.Cookie
	body    []byte
}

// post sends a JSON body without a session, as the sign-in page does.
func (s *Service) post(ctx context.Context, e *entry, path, cookie string, body any) (reply, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	b, err := json.Marshal(body)
	if err != nil {
		return reply{}, ErrRefused
	}
	defer clear(b)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.URL+path, strings.NewReader(string(b)))
	if err != nil {
		return reply{}, ErrURL
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", e.URL)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	res, err := e.client.Do(req)
	if err != nil {
		return reply{}, classify(err)
	}
	defer func() { _ = res.Body.Close() }()
	answer, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer))
	if err != nil {
		return reply{}, ErrUnreachable
	}
	return reply{res.StatusCode, res.Cookies(), answer}, nil
}

func (r reply) cookie(name string) string {
	for _, c := range r.cookies {
		if c.Name == name && c.Value != "" && len(c.Value) <= 512 {
			return c.Value
		}
	}
	return ""
}

func (s *Service) entry(serverID string) (*entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.find(serverID)
}

// start keeps the session an accepted sign-in returned, after recording it.
// since is the server's sign-out count when the sign-in began. A session that
// is not kept is ended on the server.
func (s *Service) start(ctx context.Context, actorID string, e *entry, since int, r reply, how string) (err error) {
	var body sessionBody
	token := r.cookie(sessionCookie)
	if r.status != http.StatusOK || token == "" || json.Unmarshal(r.body, &body) != nil || body.CSRFToken == "" ||
		len(body.CSRFToken) > 256 {
		return ErrRefused
	}
	made := &session{cookie: token, csrf: body.CSRFToken, user: clean(body.User.Username), actor: actorID}
	made.done, made.end = context.WithCancel(context.Background())
	var replaced *session
	defer func() {
		if err != nil {
			made.end()
			s.logout(ctx, e, made)
		} else if replaced != nil {
			replaced.end()
			s.logout(ctx, e, replaced)
		}
	}()
	if body.PasswordChangeRequired {
		return ErrPasswordChange
	}
	if err := s.event(ctx, actorID, ActionSignIn, e.Server, map[string]any{"user": made.user, "how": how}); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.find(e.ID); err != nil {
		return err
	}
	if e.ended != since {
		return ErrSignedOut
	}
	replaced, e.session, e.totp = e.session, made, ""
	return nil
}

// logout ends sess on the server and reports whether the server said so.
func (s *Service) logout(ctx context.Context, e *entry, sess *session) bool {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.URL+"/api/logout", strings.NewReader("{}"))
	if err != nil {
		return false
	}
	sign(req.Header, e.URL, sess)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", sess.csrf)
	res, err := e.client.Do(req)
	if err != nil {
		return false
	}
	_ = res.Body.Close()
	return res.StatusCode >= 200 && res.StatusCode < 300
}

// begin starts a sign-in: the server must still speak this app's API level
// (T146), and a sign-out from now on cancels it. A failure is recorded.
func (s *Service) begin(ctx context.Context, actorID, serverID string) (*entry, int, error) {
	s.mu.Lock()
	e, err := s.find(serverID)
	if err != nil {
		s.mu.Unlock()
		return nil, 0, err
	}
	since := e.ended
	s.mu.Unlock()
	if err := checkServer(ctx, e.client, e.URL); err != nil {
		s.failed(ctx, actorID, e, err)
		return nil, 0, err
	}
	return e, since, nil
}

// failed records a sign-in that did not happen (G4); err is one of this
// package's constants.
func (s *Service) failed(ctx context.Context, actorID string, e *entry, err error) {
	// The sign-in has failed whatever the log says.
	_ = s.record(ctx, actorID, ActionSignIn, e.Server, "failure", map[string]any{"reason": err.Error()})
}

// ErrPasswordChange says that the account has to set a new password on the
// server first.
var ErrPasswordChange = errors.New("change your password on the server first")

// ErrDirectory says that the server's directory gave no answer, or knows the
// user but the server has no account for them.
var ErrDirectory = errors.New("the server could not sign you in through its directory: sign in with the browser to see why")

// SignIn signs in with a password, of the server or, with directory, of its
// LDAP directory. secondStep is true when the server also
// wants a code: give it to SecondStep.
func (s *Service) SignIn(ctx context.Context, actorID, serverID, username string, password []byte, directory bool) (secondStep bool, err error) {
	e, since, err := s.begin(ctx, actorID, serverID)
	if err != nil {
		return false, err
	}
	defer func() {
		if err != nil {
			s.failed(ctx, actorID, e, err)
		}
	}()
	path, how := "/api/login", "password"
	if directory {
		path, how = "/api/login/directory", "directory password"
	}
	r, err := s.post(ctx, e, path, "", map[string]string{"username": username, "password": string(password)})
	if err != nil {
		return false, err
	}
	if pending := r.cookie(totpCookie); pending != "" {
		s.mu.Lock()
		defer s.mu.Unlock()
		if e.ended != since {
			return false, ErrSignedOut
		}
		e.totp, e.how = pending, how
		return true, nil
	}
	if r.status == http.StatusTooManyRequests {
		return false, ErrBusy
	}
	if directory && r.status != http.StatusOK && r.status != http.StatusUnauthorized {
		return false, ErrDirectory
	}
	return false, s.start(ctx, actorID, e, since, r, how)
}

// SecondStep finishes a sign-in with a code.
func (s *Service) SecondStep(ctx context.Context, actorID, serverID, code string) (err error) {
	e, err := s.entry(serverID)
	if err != nil {
		return err
	}
	s.mu.Lock()
	pending, how, since := e.totp, e.how, e.ended
	s.mu.Unlock()
	if pending == "" {
		return ErrSignedOut
	}
	defer func() {
		if err != nil {
			s.failed(ctx, actorID, e, err)
		}
	}()
	r, err := s.post(ctx, e, "/api/login/totp", totpCookie+"="+pending, map[string]string{"code": code})
	if err != nil {
		return err
	}
	if r.status == http.StatusTooManyRequests {
		return ErrBusy
	}
	return s.start(ctx, actorID, e, since, r, how+" and code")
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails (crypto/rand)
	return base64.RawURLEncoding.EncodeToString(b)
}

// SignInWithBrowser opens the server's page in the default browser and waits,
// in the background, for the browser to come back with a code.
func (s *Service) SignInWithBrowser(ctx context.Context, actorID, serverID string) error {
	e, since, err := s.begin(ctx, actorID, serverID)
	if err != nil {
		return err
	}
	if s.cfg.Listen == nil || s.cfg.OpenURL == nil {
		return ErrRefused
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), browserWait)
	ln, err := s.cfg.Listen(wctx)
	if err != nil {
		cancel()
		return ErrUnreachable
	}
	_, port, err := splitPort(ln.Addr().String())
	if err != nil {
		cancel()
		_ = ln.Close()
		return ErrUnreachable
	}
	state, verifier := random(), random()
	sum := sha256.Sum256([]byte(verifier))
	code := make(chan string, 1)
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			q := r.URL.Query()
			got := q.Get("code")
			if r.Method != http.MethodGet || r.URL.Path != "/callback" || got == "" || len(got) > 128 ||
				subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = io.WriteString(w, "Lumarack has your answer. You can close this tab and go back to the app.\n")
			select {
			case code <- got:
			default:
			}
		})}
	s.mu.Lock()
	if e.ended != since {
		s.mu.Unlock()
		cancel()
		_ = ln.Close()
		return ErrSignedOut
	}
	if e.browser != nil {
		e.browser()
	}
	e.browser = cancel
	s.mu.Unlock()
	go func() { _ = srv.Serve(ln) }()
	go func() {
		defer func() {
			_ = srv.Close()
			s.mu.Lock()
			// A newer attempt has its own cancel.
			if wctx.Err() == nil {
				e.browser = nil
			}
			s.mu.Unlock()
			cancel()
		}()
		select {
		case <-wctx.Done():
			s.mu.Lock()
			if errors.Is(wctx.Err(), context.DeadlineExceeded) {
				e.browser = nil
			}
			s.mu.Unlock()
		case c := <-code:
			// Let the page reach the browser before the listener closes.
			time.Sleep(200 * time.Millisecond)
			r, err := s.post(wctx, e, "/api/desktop-grant/redeem", "", map[string]string{"code": c, "verifier": verifier})
			if err == nil {
				err = s.start(wctx, actorID, e, since, r, "browser")
			}
			if err != nil {
				s.failed(wctx, actorID, e, err)
			}
		}
	}()
	q := url.Values{"port": {port}, "state": {state}, "challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}}
	if err := s.cfg.OpenURL(e.URL + "/desktop-signin?" + q.Encode()); err != nil {
		s.mu.Lock()
		if wctx.Err() == nil {
			e.browser = nil
		}
		s.mu.Unlock()
		cancel()
		return ErrRefused
	}
	return nil
}

func splitPort(addr string) (host, port string, err error) {
	i := strings.LastIndexByte(addr, ':')
	if i < 0 {
		return "", "", ErrURL
	}
	if _, err := strconv.Atoi(addr[i+1:]); err != nil {
		return "", "", ErrURL
	}
	return addr[:i], addr[i+1:], nil
}

// SignOut ends the session here and on the server.
func (s *Service) SignOut(ctx context.Context, actorID, serverID string) error {
	s.mu.Lock()
	e, err := s.find(serverID)
	if err != nil {
		s.mu.Unlock()
		return err
	}
	sess := s.leave(e)
	s.mu.Unlock()
	if sess == nil {
		return nil
	}
	defer s.gone()
	reached := s.logout(ctx, e, sess)
	e.client.CloseIdleConnections()
	return s.event(ctx, actorID, ActionSignIn, e.Server, map[string]any{"user": sess.user, "how": "signed out",
		"reached": reached})
}

// leave drops everything of e's session here, at once. A session it returns is
// counted in s.leaving until the caller has told the server. s.mu is held.
func (s *Service) leave(e *entry) *session {
	sess := e.session
	e.session, e.totp = nil, ""
	e.ended++
	if e.browser != nil {
		e.browser()
		e.browser = nil
	}
	if sess != nil {
		sess.end()
		s.leaving++
	}
	return sess
}

// CloseAll signs out of every server: Lock and quit. It returns once every
// sign-out, one that began earlier too, has been told and recorded.
func (s *Service) CloseAll() {
	type out struct {
		e    *entry
		sess *session
	}
	s.mu.Lock()
	var ended []out
	for _, e := range s.servers {
		if sess := s.leave(e); sess != nil {
			ended = append(ended, out{e, sess})
		}
	}
	s.mu.Unlock()
	for _, o := range ended {
		go func() {
			defer s.gone()
			ctx := context.Background()
			reached := s.logout(ctx, o.e, o.sess)
			o.e.client.CloseIdleConnections()
			// Recorded or not, the session is gone.
			_ = s.event(ctx, o.sess.actor, ActionSignIn, o.e.Server,
				map[string]any{"user": o.sess.user, "how": "signed out", "reached": reached})
		}()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.leaving > 0 {
		s.left.Wait()
	}
}

// gone counts one sign-out as told and recorded.
func (s *Service) gone() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.leaving--; s.leaving == 0 {
		s.left.Broadcast()
	}
}
