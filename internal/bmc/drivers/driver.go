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

// Registry maps endpoint driver names to drivers. It is built once at
// startup and read-only afterwards.
type Registry map[string]Driver

// Lookup returns the driver for an endpoint's driver name, or nil.
func (r Registry) Lookup(name string) Driver {
	if name == "" {
		return nil
	}
	return r[name]
}
