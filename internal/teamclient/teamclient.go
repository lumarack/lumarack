// Package teamclient is the desktop's side of a team server (R0.12,
// T141–T146): the list of servers the user added, the TLS they are reached
// with and the sessions on them. The team server stays the one that decides
// rights, holds credentials and makes connections; nothing of its vault comes
// here. Session and CSRF tokens stay in this package's memory: callers get
// answers, never tokens (T143).
package teamclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/id"
)

// APILevel is the level of the API this app speaks; a server with another
// level needs the other side updated. It changes only with an incompatible
// change.
const APILevel = 1

// Limits.
const (
	MaxServers  = 16
	maxName     = 64
	maxURL      = 300
	maxAnswer   = 64 << 10
	maxFile     = 64 << 10
	callTimeout = 15 * time.Second
	fileName    = "team-servers.json"
	// sessionCookie and totpCookie are the server's cookie names.
	sessionCookie = "__Host-lumarack_session"
	totpCookie    = "__Host-lumarack_totp"
)

// Audit actions.
const (
	ActionServer = "team.server"
	ActionSignIn = "team.sign_in"
)

// Errors. None carries text of the server.
var (
	ErrNotFound     = errors.New("no such team server")
	ErrURL          = errors.New("the address must be https://host or https://host:port")
	ErrName         = errors.New("the name must be 1 to 64 characters")
	ErrLimit        = errors.New("too many team servers")
	ErrDuplicate    = errors.New("that server is in the list")
	ErrUnreachable  = errors.New("the server cannot be reached")
	ErrCertificate  = errors.New("the server's certificate is not trusted")
	ErrPinChanged   = errors.New("the server's key is not the one you confirmed")
	ErrNotLumarack  = errors.New("that address is not a Lumarack server")
	ErrServerTooOld = errors.New("the server is older than this app and has to be updated")
	ErrServerTooNew = errors.New("the server is newer than this app: update the app")
	ErrSignedOut    = errors.New("not signed in to this server")
	ErrRefused      = errors.New("the server refused the sign-in")
	ErrBusy         = errors.New("too many attempts; wait and try again")
)

// CertificateError says what an untrusted server presented, for the user to
// compare. Unwraps to ErrCertificate.
type CertificateError struct {
	Fingerprint, Subject, Issuer string
	NotAfter                     time.Time
}

func (e *CertificateError) Error() string { return ErrCertificate.Error() }

// Unwrap lets errors.Is match ErrCertificate.
func (e *CertificateError) Unwrap() error { return ErrCertificate }

// Server is one entry of the list.
type Server struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// URL is the server's origin.
	URL string `json:"url"`
	// Pin is the public key's fingerprint the user confirmed, "" where the
	// system trusts the certificate.
	Pin string `json:"pin,omitempty"`
}

// State is a server and the session on it.
type State struct {
	Server
	// User is who is signed in, "" when nobody is.
	User string `json:"user,omitempty"`
	// Waiting says that a sign-in in the browser is under way.
	Waiting bool `json:"waiting,omitempty"`
}

type session struct {
	cookie, csrf, user string
	// actor is who signed in here, for the events of the session's end.
	actor string
	// done closes when the session ends here, which ends its sockets.
	done context.Context
	end  context.CancelFunc
}

type entry struct {
	Server
	session *session
	// totp holds the pending second step's cookie.
	totp   string
	how    string // how the first step signed in
	client *http.Client
	// browser cancels the sign-in in the browser.
	browser context.CancelFunc
	// ended counts sign-outs: a sign-in that began before one starts no
	// session here (Lock is final for work in flight).
	ended int
}

// Auditor appends audit events to the desktop's own log.
type Auditor interface {
	Append(ctx context.Context, e audit.Event) error
}

// Config configures New.
type Config struct {
	// Dir is the private data directory, where the list is kept: a file, so
	// that no restore or import adds a server.
	Dir   string
	Audit Auditor
	// Listen opens the loopback listener of a sign-in in the browser, and
	// OpenURL opens the default browser.
	Listen  func(ctx context.Context) (net.Listener, error)
	OpenURL func(url string) error
}

// Service holds the list and the sessions.
type Service struct {
	cfg Config

	mu      sync.Mutex
	servers []*entry
	// leaving are the sign-outs under way, which quitting waits for.
	leaving int
	// left is signalled, with mu, when leaving reaches zero.
	left *sync.Cond
}

// New reads the list.
func New(cfg Config) (*Service, error) {
	if !filepath.IsAbs(cfg.Dir) || cfg.Audit == nil {
		return nil, errors.New("team client: incomplete configuration")
	}
	s := &Service{cfg: cfg}
	s.left = sync.NewCond(&s.mu)
	f, err := os.Open(filepath.Join(cfg.Dir, fileName))
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the team servers: %w", err)
	}
	defer func() { _ = f.Close() }()
	var list []Server
	if err := json.NewDecoder(io.LimitReader(f, maxFile)).Decode(&list); err != nil {
		return nil, fmt.Errorf("reading the team servers: %w", err)
	}
	for _, v := range list {
		if origin, err := Origin(v.URL); err == nil && origin == v.URL && validName(v.Name) && v.ID != "" &&
			len(s.servers) < MaxServers {
			s.servers = append(s.servers, &entry{Server: v, client: newClient(v.Pin)})
		}
	}
	return s, nil
}

// save writes the list beside itself and renames it over. s.mu is held.
func (s *Service) save() error {
	list := make([]Server, len(s.servers))
	for i, e := range s.servers {
		list[i] = e.Server
	}
	b, err := json.Marshal(list)
	if err != nil {
		return fmt.Errorf("writing the team servers: %w", err)
	}
	path := filepath.Join(s.cfg.Dir, fileName)
	if err := os.WriteFile(path+".new", b, 0o600); err != nil {
		return fmt.Errorf("writing the team servers: %w", err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		return fmt.Errorf("writing the team servers: %w", err)
	}
	return nil
}

// Origin canonicalizes a server's address: https, a host and a port, and
// nothing else (T144).
func Origin(raw string) (string, error) {
	if len(raw) > maxURL {
		return "", ErrURL
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Hostname() == "" ||
		u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", ErrURL
	}
	host := strings.ToLower(u.Hostname())
	for _, r := range host {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && !strings.ContainsRune(".-:_", r) {
			return "", ErrURL
		}
	}
	port := u.Port()
	if port == "" || port == "443" {
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		return "https://" + host, nil
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return "", ErrURL
	}
	return "https://" + net.JoinHostPort(host, port), nil
}

func address(origin string) string {
	u, err := url.Parse(origin)
	if err != nil {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(u.Hostname(), port)
}

func validName(n string) bool {
	if n == "" || len([]rune(n)) > maxName || strings.TrimSpace(n) != n {
		return false
	}
	return !strings.ContainsFunc(n, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) })
}

// newClient reaches one server: its own TLS rule, no proxy, no redirect, no
// cookie jar.
func newClient(pin string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:        tlslegacy.ServerTLS(pin),
			TLSHandshakeTimeout:    tlslegacy.HandshakeTimeout,
			ResponseHeaderTimeout:  60 * time.Second,
			MaxResponseHeaderBytes: maxAnswer,
			MaxIdleConnsPerHost:    4,
			MaxConnsPerHost:        64,
			IdleConnTimeout:        time.Minute,
			// HTTP/1.1 only, so that one client serves WebSockets too.
			TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// classify maps a transport error to a constant.
func classify(err error) error {
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	var verify *tls.CertificateVerificationError
	switch {
	case errors.Is(err, tlslegacy.ErrPinMismatch):
		return ErrPinChanged
	case errors.As(err, &unknown), errors.As(err, &invalid), errors.As(err, &hostname), errors.As(err, &verify):
		return ErrCertificate
	}
	return ErrUnreachable
}

// List returns the servers and who is signed in.
func (s *Service) List() []State {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]State, len(s.servers))
	for i, e := range s.servers {
		out[i] = State{Server: e.Server, Waiting: e.browser != nil}
		if e.session != nil {
			out[i].User = e.session.user
		}
	}
	return out
}

func (s *Service) find(serverID string) (*entry, error) {
	for _, e := range s.servers {
		if e.ID == serverID {
			return e, nil
		}
	}
	return nil, ErrNotFound
}

// Add checks the server and keeps it. pin is the fingerprint the user
// confirmed; without one, an untrusted certificate is a CertificateError
// that names it, and nothing is kept.
func (s *Service) Add(ctx context.Context, actorID, name, rawURL, pin string) (Server, error) {
	origin, err := Origin(rawURL)
	if err != nil {
		return Server{}, err
	}
	if !validName(name) {
		return Server{}, ErrName
	}
	v := Server{ID: strings.ReplaceAll(id.New(), "-", "")[16:], Name: name, URL: origin, Pin: pin}
	client := newClient(pin)
	err = checkServer(ctx, client, origin)
	if errors.Is(err, ErrCertificate) && pin == "" {
		cert, cerr := tlslegacy.ServerCertificate(ctx, address(origin))
		if cerr != nil {
			return Server{}, ErrUnreachable
		}
		return Server{}, &CertificateError{Fingerprint: tlslegacy.Fingerprint(cert), Subject: clean(cert.Subject.String()),
			Issuer: clean(cert.Issuer.String()), NotAfter: cert.NotAfter}
	}
	if err != nil {
		return Server{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.servers) >= MaxServers {
		return Server{}, ErrLimit
	}
	if slices.ContainsFunc(s.servers, func(e *entry) bool { return e.URL == origin }) {
		return Server{}, ErrDuplicate
	}
	// Recorded first: a server that cannot be recorded is not added.
	if err := s.event(ctx, actorID, ActionServer, v, map[string]any{"change": "added", "pinned": pin != ""}); err != nil {
		return Server{}, err
	}
	s.servers = append(s.servers, &entry{Server: v, client: client})
	if err := s.save(); err != nil {
		s.servers = s.servers[:len(s.servers)-1]
		return Server{}, err
	}
	return v, nil
}

// clean bounds a certificate's name for display.
func clean(v string) string {
	v = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return '?'
		}
		return r
	}, v)
	if r := []rune(v); len(r) > 200 {
		return string(r[:200])
	}
	return v
}

// checkServer asks the server what it is.
func checkServer(ctx context.Context, client *http.Client, origin string) error {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/api/client-info", nil)
	if err != nil {
		return ErrURL
	}
	res, err := client.Do(req)
	if err != nil {
		return classify(err)
	}
	defer func() { _ = res.Body.Close() }()
	var info struct {
		Product string `json:"product"`
		API     int    `json:"api"`
	}
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusUnauthorized:
		// Servers before 0.12 answer an unknown route this way.
		return ErrServerTooOld
	default:
		return ErrNotLumarack
	}
	if json.NewDecoder(io.LimitReader(res.Body, maxAnswer)).Decode(&info) != nil || info.Product != "lumarack" {
		return ErrNotLumarack
	}
	switch {
	case info.API < APILevel:
		return ErrServerTooOld
	case info.API > APILevel:
		return ErrServerTooNew
	}
	return nil
}

// Remove signs out and drops the server.
func (s *Service) Remove(ctx context.Context, actorID, serverID string) error {
	_ = s.SignOut(ctx, actorID, serverID)
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.find(serverID)
	if err != nil {
		return err
	}
	if err := s.event(ctx, actorID, ActionServer, e.Server, map[string]any{"change": "removed"}); err != nil {
		return err
	}
	e.client.CloseIdleConnections()
	s.servers = slices.DeleteFunc(s.servers, func(x *entry) bool { return x == e })
	return s.save()
}

// Name is the server's name, for its window's title.
func (s *Service) Name(serverID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.find(serverID)
	if err != nil {
		return "", err
	}
	return e.Name, nil
}

// URL is the server's origin.
func (s *Service) URL(serverID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.find(serverID)
	if err != nil {
		return "", err
	}
	return e.URL, nil
}

func (s *Service) event(ctx context.Context, actorID, action string, v Server, details map[string]any) error {
	return s.record(ctx, actorID, action, v, "success", details)
}

func (s *Service) record(ctx context.Context, actorID, action string, v Server, result string, details map[string]any) error {
	details["url"] = v.URL
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := s.cfg.Audit.Append(actx, audit.Event{UserID: actorID, Target: "team-server:" + v.ID, Action: action,
		Result: result, Details: details}); err != nil {
		return fmt.Errorf("writing audit event: %w", err)
	}
	return nil
}

// Request is one call to a server's API.
type Request struct {
	Method string
	// Path starts with /api/ and is already clean.
	Path, Query string
	// RawPath, when set, is Path escaped, for a value that holds a slash.
	RawPath     string
	ContentType string
	Body        io.Reader
	Length      int64
}

// Do makes the call with the server's session. A 401 ends the session here
// too.
func (s *Service) Do(ctx context.Context, serverID string, in Request) (*http.Response, error) {
	s.mu.Lock()
	e, err := s.find(serverID)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}
	sess, client, origin := e.session, e.client, e.URL
	s.mu.Unlock()
	if sess == nil {
		return nil, ErrSignedOut
	}
	// Signing out ends what is under way, an upload or a download too. The
	// context lives until the answer's body is closed.
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(sess.done, cancel)
	release := func() {
		stop()
		cancel()
	}
	kept := false
	defer func() {
		if !kept {
			release()
		}
	}()
	target := origin + (&url.URL{Path: in.Path, RawPath: in.RawPath}).EscapedPath()
	if in.Query != "" {
		target += "?" + in.Query
	}
	req, err := http.NewRequestWithContext(ctx, in.Method, target, in.Body)
	if err != nil {
		return nil, ErrURL
	}
	req.ContentLength = in.Length
	if in.ContentType != "" {
		req.Header.Set("Content-Type", in.ContentType)
	}
	sign(req.Header, origin, sess)
	if in.Method != http.MethodGet && in.Method != http.MethodHead {
		req.Header.Set("X-CSRF-Token", sess.csrf)
	}
	res, err := client.Do(req) // #nosec G704 -- the server the user added, TLS checked above
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, classify(err)
	}
	if res.StatusCode == http.StatusUnauthorized {
		s.drop(serverID, sess)
	}
	kept = true
	res.Body = &released{ReadCloser: res.Body, ctx: ctx, release: release}
	return res, nil
}

// released ends a request's context when its answer is closed.
type released struct {
	io.ReadCloser
	ctx     context.Context
	release func()
}

// Read fails once the request was cut off. A server that sees the connection
// close may still end its answer in time, which would make the part of a
// download that arrived look whole.
func (r *released) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if errors.Is(err, io.EOF) && r.ctx.Err() != nil {
		return n, r.ctx.Err()
	}
	return n, err
}

func (r *released) Close() error {
	defer r.release()
	return r.ReadCloser.Close()
}

// sign puts the session on a request, as the server's own page would send it.
func sign(h http.Header, origin string, sess *session) {
	h.Set("Cookie", sessionCookie+"="+sess.cookie)
	h.Set("Origin", origin)
	h.Set("Sec-Fetch-Site", "same-origin")
}

func (s *Service) drop(serverID string, sess *session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, err := s.find(serverID); err == nil && e.session == sess {
		e.session = nil
		sess.end()
	}
}

// csrfPrefix is the WebSocket subprotocol that carries the CSRF token.
const csrfPrefix = "lumarack.csrf."

// Dial opens a WebSocket on the server with its session. protocols are the
// page's, without its own CSRF token, which the server's replaces.
func (s *Service) Dial(ctx context.Context, serverID, path, query string, protocols []string) (conn *websocket.Conn, done <-chan struct{}, err error) {
	s.mu.Lock()
	e, err := s.find(serverID)
	if err != nil {
		s.mu.Unlock()
		return nil, nil, err
	}
	sess, client, origin := e.session, e.client, e.URL
	s.mu.Unlock()
	if sess == nil {
		return nil, nil, ErrSignedOut
	}
	offer := slices.DeleteFunc(slices.Clone(protocols), func(p string) bool { return strings.HasPrefix(p, csrfPrefix) })
	offer = append(offer, csrfPrefix+sess.csrf)
	target := "wss" + strings.TrimPrefix(origin, "https") + (&url.URL{Path: path}).EscapedPath()
	if query != "" {
		target += "?" + query
	}
	h := http.Header{}
	sign(h, origin, sess)
	conn, res, err := websocket.Dial(ctx, target, &websocket.DialOptions{HTTPClient: client, HTTPHeader: h, Subprotocols: offer})
	// After a successful upgrade the body is the connection itself.
	if err != nil && res != nil && res.Body != nil {
		defer func() { _ = res.Body.Close() }()
	}
	if err != nil {
		if res != nil && res.StatusCode == http.StatusUnauthorized {
			s.drop(serverID, sess)
			return nil, nil, ErrSignedOut
		}
		return nil, nil, classify(err)
	}
	return conn, sess.done.Done(), nil
}
