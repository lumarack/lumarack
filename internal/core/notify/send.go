package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/termtext"
)

// sendTimeout bounds one message, from the first connection to the answer.
const sendTimeout = 30 * time.Second

// Errors of sending. A server's own words are in none.
var (
	errTLS      = errors.New("the server's certificate is not valid")
	errNoTLS    = errors.New("the server offers no encryption")
	errLogin    = errors.New("the server refused the login")
	errRefused  = errors.New("the server refused the message")
	errRedirect = errors.New("the server redirects")
	errAnswer   = errors.New("the server's answer is not understood")
)

// Events of an item.
const (
	EventTest     = "test"
	EventProblem  = "problem"
	EventResolved = "resolved"
	EventPaused   = "paused"
	EventResumed  = "resumed"
	EventSchedule = "schedule_failed"
)

// Item is one line of a message. What is in Lumarack's own words, but may name
// something of a host, such as a service or a disk; Host is the host's name in
// Lumarack.
type Item struct {
	Event string    `json:"event"`
	Host  string    `json:"host,omitempty"`
	Env   string    `json:"environment,omitempty"`
	What  string    `json:"what,omitempty"`
	At    time.Time `json:"at"`
}

// clean makes text safe and short: no control, invisible or direction
// characters, one line.
func clean(v string, n int) string {
	r := []rune(strings.Join(strings.Fields(termtext.Line(v)), " "))
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(r)
}

func (i Item) clean() Item {
	i.Host, i.Env, i.What = clean(i.Host, 128), clean(i.Env, 32), clean(i.What, 300)
	return i
}

// line is the item in words.
func (i Item) line() string {
	host := i.Host
	if i.Env != "" {
		host += " (" + i.Env + ")"
	}
	at := i.At.UTC().Format("2006-01-02 15:04 UTC")
	switch i.Event {
	case EventTest:
		return "This is a test message from Lumarack. The channel works. " + at
	case EventProblem:
		return "Problem on " + host + ": " + i.What + ". Since " + at
	case EventResolved:
		return "Solved on " + host + ": " + i.What + ". " + at
	case EventSchedule:
		return "Schedule failed: " + i.What + ". " + at
	}
	return i.What + ". " + at
}

// message is what one channel gets at once.
type message struct {
	workspace, title string
	lines            []string
	items            []Item
	more             int
}

// maxLines bounds one message.
const maxLines = 20

func compose(workspace string, items []Item) message {
	m := message{workspace: clean(workspace, 64)}
	for i, it := range items {
		if i == maxLines {
			m.more = len(items) - i
			break
		}
		it = it.clean()
		m.items = append(m.items, it)
		m.lines = append(m.lines, it.line())
	}
	if m.more > 0 {
		m.lines = append(m.lines, "And "+strconv.Itoa(m.more)+" more. Open Lumarack to see them.")
	}
	first := m.items[0]
	switch {
	case first.Event == EventTest:
		m.title = "Lumarack: test message"
	case len(items) > 1:
		m.title = "Lumarack: " + strconv.Itoa(len(items)) + " messages from " + m.workspace
	case first.Event == EventProblem:
		m.title = "Lumarack: problem on " + first.Host
	case first.Event == EventResolved:
		m.title = "Lumarack: solved on " + first.Host
	case first.Event == EventSchedule:
		m.title = "Lumarack: a schedule failed"
	default:
		m.title = "Lumarack: " + m.workspace
	}
	return m
}

// send delivers items to c in one message.
func (s *Service) send(ctx context.Context, ws string, c Channel, workspace string, items []Item) error {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()
	var secret []byte
	if c.secretID != "" {
		var err error
		if secret, err = s.cfg.Vault.BoundSecret(ctx, s.cfg.DB, c.secretID, binding(ws, c)); err != nil {
			return err
		}
		defer clear(secret)
	}
	m := compose(workspace, items)
	conf := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: s.cfg.roots}
	if c.CA != "" {
		p, ok := pool(c.CA)
		if !ok {
			return ErrInvalid
		}
		conf.RootCAs = p
	}
	var err error
	if c.Kind == KindEmail {
		err = s.mail(ctx, c, conf, secret, m)
	} else {
		err = s.post(ctx, c, conf, secret, m)
	}
	if err != nil && ctx.Err() != nil {
		return context.DeadlineExceeded
	}
	return err
}

// body is the JSON for one kind of webhook. Slack reads marks in its text, so
// the three that start one are escaped; Teams gets runs of plain text, which
// know no marks.
func body(k Kind, m message) ([]byte, error) {
	switch k {
	case KindSlack:
		esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "*", "∗", "`", "'", "_", "_\u2060", "~", "∼")
		lines := make([]string, 0, len(m.lines)+1)
		lines = append(lines, esc.Replace(m.title))
		for _, l := range m.lines {
			lines = append(lines, "• "+esc.Replace(l))
		}
		return json.Marshal(map[string]any{"text": strings.Join(lines, "\n"), "unfurl_links": false, "unfurl_media": false})
	case KindTeams:
		run := func(text string, bold bool) map[string]any {
			r := map[string]any{"type": "TextRun", "text": text}
			if bold {
				r["weight"] = "bolder"
			}
			return map[string]any{"type": "RichTextBlock", "inlines": []any{r}}
		}
		blocks := []any{run(m.title, true)}
		for _, l := range m.lines {
			blocks = append(blocks, run(l, false))
		}
		return json.Marshal(map[string]any{"type": "message", "attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content":     map[string]any{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": blocks}}}})
	}
	return json.Marshal(map[string]any{"source": "lumarack", "version": 1, "workspace": m.workspace, "title": m.title, "events": m.items, "more": m.more})
}

func (s *Service) post(ctx context.Context, c Channel, conf *tls.Config, address []byte, m message) error {
	u, ok := webhook(address)
	if !ok {
		return ErrInvalid
	}
	data, err := body(c.Kind, m)
	if err != nil {
		return fmt.Errorf("encoding a message: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(data))
	if err != nil {
		return ErrInvalid // the error would quote the address
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Lumarack")
	dialed := make(chan error, 1) // the dial can outlive the request
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true, TLSClientConfig: conf, ForceAttemptHTTP2: true, MaxResponseHeaderBytes: 64 << 10,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				conn, err := s.cfg.Guard.DialOutside(ctx, u.Hostname(), portOf(u), c.Internal)
				select {
				case dialed <- err:
				default:
				}
				return conn, err
			}},
	}
	res, err := client.Do(req) // #nosec G107 G704 -- the address an admin set, dialled through the guard
	if err != nil {
		select {
		case derr := <-dialed:
			if derr != nil {
				return derr
			}
		default:
		}
		return tlsError(err) // never err itself: it quotes the address
	}
	defer func() { _ = res.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	switch {
	case res.StatusCode >= 200 && res.StatusCode < 300:
		return nil
	case res.StatusCode >= 300 && res.StatusCode < 400:
		return errRedirect
	}
	return errRefused
}

func tlsError(err error) error {
	var v *tls.CertificateVerificationError
	if errors.As(err, &v) {
		return errTLS
	}
	return errAnswer
}

func (s *Service) mail(ctx context.Context, c Channel, conf *tls.Config, password []byte, m message) error {
	conf.ServerName = c.Mail.Host
	conn, err := s.cfg.Guard.DialOutside(ctx, c.Mail.Host, c.Mail.Port, c.Internal)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	limited := &boundedConn{Conn: conn, left: 256 << 10}
	var wire net.Conn = limited
	if c.Mail.Implicit {
		t := tls.Client(limited, conf)
		if err := t.HandshakeContext(ctx); err != nil {
			return tlsError(err)
		}
		wire = t
	}
	cl, err := smtp.NewClient(wire, c.Mail.Host)
	if err != nil {
		return errAnswer
	}
	defer func() { _ = cl.Close() }()
	if err := cl.Hello("lumarack.invalid"); err != nil {
		return errAnswer
	}
	if !c.Mail.Implicit {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return errNoTLS
		}
		if err := cl.StartTLS(conf); err != nil {
			return tlsError(err)
		}
	}
	if _, ok := cl.TLSConnectionState(); !ok && !c.Mail.Implicit {
		return errNoTLS
	}
	if c.Mail.Username != "" {
		ok, methods := cl.Extension("AUTH")
		if !ok {
			return errLogin
		}
		if err := cl.Auth(&login{user: c.Mail.Username, password: password, plain: strings.Contains(" "+strings.ToUpper(methods)+" ", " PLAIN ")}); err != nil {
			return errLogin
		}
	}
	if err := cl.Mail(c.Mail.From); err != nil {
		return refusal(err)
	}
	for _, to := range c.Mail.To {
		if err := cl.Rcpt(to); err != nil {
			return refusal(err)
		}
	}
	w, err := cl.Data()
	if err != nil {
		return refusal(err)
	}
	if _, err := w.Write(letter(c.Mail, m, s.cfg.Now())); err != nil {
		return errAnswer
	}
	if err := w.Close(); err != nil {
		return refusal(err)
	}
	_ = cl.Quit()
	return nil
}

func refusal(err error) error {
	var t *textproto.Error
	if errors.As(err, &t) {
		return errRefused
	}
	return errAnswer
}

// login offers PLAIN, or LOGIN where the server knows only that. It is used
// inside TLS only.
type login struct {
	user     string
	password []byte
	plain    bool
}

func (l *login) Start(*smtp.ServerInfo) (string, []byte, error) {
	if l.plain {
		return "PLAIN", []byte("\x00" + l.user + "\x00" + string(l.password)), nil
	}
	return "LOGIN", nil, nil
}

func (l *login) Next(from []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	switch ask := strings.ToLower(string(from)); {
	case l.plain:
	case strings.HasPrefix(ask, "user"):
		return []byte(l.user), nil
	case strings.HasPrefix(ask, "pass"):
		return bytes.Clone(l.password), nil
	}
	return nil, errLogin
}

// letter is a plain text mail. Every value in a header is encoded or was
// checked, so none can add a header.
func letter(to Mail, m message, now time.Time) []byte {
	var b bytes.Buffer
	var n [16]byte
	_, _ = rand.Read(n[:])
	_, domain, _ := strings.Cut(to.From, "@")
	header := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	header("From", "Lumarack <"+to.From+">")
	header("To", strings.Join(to.To, ", "))
	header("Subject", mime.QEncoding.Encode("utf-8", m.title))
	header("Date", now.UTC().Format(time.RFC1123Z))
	header("Message-ID", "<"+hex.EncodeToString(n[:])+"@"+domain+">")
	header("Auto-Submitted", "auto-generated")
	header("MIME-Version", "1.0")
	header("Content-Type", "text/plain; charset=utf-8")
	header("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")
	q := quotedprintable.NewWriter(&b)
	_, _ = io.WriteString(q, strings.Join(m.lines, "\r\n")+"\r\n\r\n-- \r\nSent by Lumarack, workspace "+m.workspace+"\r\n")
	_ = q.Close()
	return b.Bytes()
}

// boundedConn ends a server that never stops talking.
type boundedConn struct {
	net.Conn
	left int
}

func (c *boundedConn) Read(p []byte) (int, error) {
	if c.left <= 0 {
		return 0, io.ErrUnexpectedEOF
	}
	n, err := c.Conn.Read(p[:min(len(p), c.left)])
	c.left -= n
	return n, err
}
