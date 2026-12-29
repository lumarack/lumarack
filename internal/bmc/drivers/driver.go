package drivers

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/lumarack/lumarack/internal/core/credential"
)

// Errors a driver returns. They never wrap text from the BMC.
var (
	// ErrBadCredentials: the BMC refused the credential.
	ErrBadCredentials = errors.New("the BMC refused the credential")
	// ErrSessionLimit: the BMC has no free web session.
	ErrSessionLimit = errors.New("the BMC has no free session")
	// ErrSessionGone: the BMC no longer knows the session.
	ErrSessionGone = errors.New("the BMC session ended")
	// ErrBMC: any other refusal or unexpected answer.
	ErrBMC = errors.New("the BMC answered unexpectedly")
)

// Target is the BMC a driver talks to. Drivers build every URL from
// BaseURL; the client refuses any other host.
type Target struct {
	// BaseURL is https://<address>:<port>.
	BaseURL *url.URL
	// Host is the Host header the BMC expects, address[:port].
	Host string
}

// URL returns the target's URL for path, which starts with "/".
func (t Target) URL(path string) string {
	u := *t.BaseURL
	u.Path = path
	return u.String()
}

// Auth is a BMC web session. Login's cookies stay in the pool's jar;
// Headers are added to every request on the session, such as an
// X-Auth-Token. It never reaches the browser, a log or an event (G5): it
// formats and logs as redacted, as a value or a pointer. Never log its
// Headers on their own.
type Auth struct {
	Headers http.Header
	// Key is a session key that the driver puts into request bodies
	// (RequestRewriter) or an address (AddressTokens); empty for most.
	Key string
	// Ref names a second session on the card that Logout must end, such as
	// a Redfish session's ID; empty for most.
	Ref string
	// KeepAliveEvery, if set, replaces the pool's KeepAlive interval; the
	// pool clamps it.
	KeepAliveEvery time.Duration
}

const redacted = "drivers.Auth{REDACTED}"

func (Auth) String() string { return redacted }

// GoString implements fmt.GoStringer for %#v.
func (Auth) GoString() string { return redacted }

// Format writes the redacted form for every verb.
func (Auth) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, redacted) }

// LogValue implements slog.LogValuer.
func (Auth) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalJSON encodes the redacted form.
func (Auth) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// Driver logs in to one family of BMC web panels. Every method talks to
// the BMC only through c, a pinned tlslegacy client whose jar keeps the
// BMC's cookies server-side (G5, G7).
type Driver interface {
	// Name is the endpoint driver it serves, such as "idrac".
	Name() string
	// Login authenticates with cred and returns the session. It must not
	// keep cred or any part of it.
	Login(ctx context.Context, c *http.Client, t Target, cred credential.Credential) (*Auth, error)
	// KeepAlive refreshes the session; ErrSessionGone means the BMC
	// dropped it.
	KeepAlive(ctx context.Context, c *http.Client, t Target, a *Auth) error
	// Logout ends the session on the BMC.
	Logout(ctx context.Context, c *http.Client, t Target, a *Auth) error
	// LogoutRequest reports whether a browser request is the panel's own
	// logout, which the proxy answers itself so that one user cannot end
	// the session the others share.
	LogoutRequest(r *http.Request) bool
	// Console classifies a browser request for the console lock (T4.3b):
	// the console viewer's top-level page, its WebSocket stream, or
	// neither. It reads only the method, path and headers. The proxy
	// passes Console and LogoutRequest only canonical paths (no escapes,
	// empty or dot segments, ";" parameters or backslashes); a driver
	// still matches case-insensitively where its BMC does. ConsoleStream
	// is for WebSocket upgrades; any other console request is
	// ConsolePage, refused while another session holds the console.
	Console(r *http.Request) ConsoleKind

	// Detect reports whether the BMC at t is this driver's card (T4.4).
	// c has no jar and t carries no session, so Detect sends no
	// credential and no cookie (T31); the pool runs it only behind a
	// confirmed pin (G7). It reads only unauthenticated pages, makes at
	// most 2 requests and reads at most MaxDetectBody bytes of each.
	Detect(ctx context.Context, c *http.Client, t Target) (Detection, error)
	// Dropped reports whether the BMC's answer to r means it no longer
	// knows the session, such as a 401 on its API or a redirect to its
	// login page. It reads only the status and headers, never the body.
	Dropped(r *http.Request, resp *http.Response) bool
	// PanelLogin matches the panel's own login request, which the proxy
	// answers with the returned Answer and never forwards (T47). The
	// Answer holds no secret: the session's own headers are added to
	// upstream requests by the pool, never given to the browser (G5).
	PanelLogin(r *http.Request) (Answer, bool)
	// Rewrites reports whether the answer to r goes through
	// RewriteResponse; only those are buffered. It matches exact paths
	// of GET requests. A Picture passes without it.
	Rewrites(r *http.Request) bool
	// RewriteResponse returns the new body of an answer Rewrites chose,
	// at most MaxRewriteOut bytes. It changes the body only: the status
	// and headers stay the proxy's (G5, G6).
	RewriteResponse(r *http.Request, in Rewrite) ([]byte, error)
}

// Bounds on what drivers read and return (T30, T48).
const (
	// MaxDetectBody bounds each response Detect reads.
	MaxDetectBody = 64 << 10
	// MaxAnswerBody and MaxAnswerHeaders bound a PanelLogin Answer.
	MaxAnswerBody    = 4 << 10
	MaxAnswerHeaders = 4
	// MaxRewriteIn bounds a body the proxy buffers for RewriteResponse,
	// and MaxRewriteOut the body it returns.
	MaxRewriteIn  = 1 << 20
	MaxRewriteOut = MaxRewriteIn + 64<<10
	// maxDetected bounds Detection's strings.
	maxDetected = 64
)

// HeaderTrimmer is a Driver whose card gets some of the session's headers on
// some requests only, as its own pages send them.
type HeaderTrimmer interface {
	// TrimHeaders removes from r, which is about to be sent, the session's
	// headers that do not belong there. It adds none.
	TrimHeaders(r *http.Request)
}

// AddressTokens is a Driver whose card wants its session's tokens in the
// address of a page as well. The browser only has placeholders.
type AddressTokens interface {
	// AddTokens returns r's query with the session's tokens in place of the
	// placeholders, or the query as it is.
	AddTokens(r *http.Request, a *Auth) string
	// MaskTokens reports whether the answer to r may repeat the tokens of
	// Auth, which are then overwritten with zeros. Elsewhere an answer that
	// holds one is cut.
	MaskTokens(r *http.Request) bool
}

// Detection is what an unauthenticated look at a BMC found. Model and
// Firmware come from the BMC, which may be hostile (X4): they are for
// audit only, and Clean bounds them.
type Detection struct {
	Match           bool
	Model, Firmware string
}

// Clean returns d with Model and Firmware cut to printable ASCII of at
// most 64 bytes.
func (d Detection) Clean() Detection {
	d.Model, d.Firmware = cleanText(d.Model), cleanText(d.Firmware)
	return d
}

func cleanText(s string) string {
	b := make([]byte, 0, min(len(s), maxDetected))
	for i := 0; i < len(s) && len(b) < maxDetected; i++ {
		if c := s[i]; c >= 0x20 && c < 0x7f {
			b = append(b, c)
		}
	}
	return string(b)
}

// Answer is the proxy's own reply to a panel's login request. It holds
// constants only: never a credential, cookie or session header.
type Answer struct {
	Status      int
	ContentType string
	Body        []byte
	// Header holds at most MaxAnswerHeaders headers the panel's script
	// reads, such as a placeholder token. The proxy refuses security,
	// cookie, redirect and CORS headers.
	Header http.Header
}

// Rewrite is a buffered answer for RewriteResponse. It holds nothing
// secret: no Auth, no cookie, no credential.
type Rewrite struct {
	ContentType string
	Body        []byte
	// Origin is the proxy's own origin (scheme, host, port) the browser
	// sees, to put in place of the BMC's address.
	Origin *url.URL
}

// ConsoleKind is what a browser request is to a BMC's single-user console.
type ConsoleKind int

const (
	// ConsoleNone is any request but the console.
	ConsoleNone ConsoleKind = iota
	// ConsoleStream is a console WebSocket upgrade (video, input).
	ConsoleStream
	// ConsolePage is the console viewer's top-level page.
	ConsolePage
)

// Registry maps an endpoint's driver name, such as "idrac", to its
// family: the drivers of that vendor's generations, in the order Detect
// tries them (T4.4 Decision 1). A family never holds another vendor's
// driver. It is built once at startup and read-only afterwards.
type Registry map[string][]Driver

// Lookup returns the family for an endpoint's driver name, or nil.
func (r Registry) Lookup(name string) []Driver {
	if name == "" {
		return nil
	}
	return r[name]
}
