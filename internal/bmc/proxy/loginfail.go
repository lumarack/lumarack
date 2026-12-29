package proxy

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"time"
)

// clearStorage empties what a panel stored in the browser under its own
// origin: after a login by hand that may be a token of the card (T217).
const clearStorage = `"storage"`

// clearPanel makes the browser forget what a panel stored on this origin: its
// storage, and the cookie in which an iLO's page keeps its session key. The
// other cookies stay, since clearing them all would reach the app's.
func clearPanel(w http.ResponseWriter) {
	w.Header().Set("Clear-Site-Data", clearStorage)
	http.SetCookie(w, &http.Cookie{Name: "sessionKey", Path: "/", MaxAge: -1, Secure: true, SameSite: http.SameSiteStrictMode}) //nolint:gosec // G124: it only deletes the page's own cookie
}

// Reasons why an automatic login did not work, or its session stopped. They
// are constants: none holds anything a card said.
const (
	ReasonPassword    = "bad_credentials"
	ReasonFull        = "session_limit"
	ReasonUnsupported = "unsupported_secret"
	ReasonTimeout     = "timeout"
	ReasonBMC         = "bmc_error"
	ReasonCredential  = "credential"
	ReasonNewAddress  = "new_address"
	ReasonSecretType  = "wrong_secret_type"
	ReasonOtherCard   = "driver_mismatch"
	ReasonUnreadable  = "detect_failed"
	ReasonDropped     = "bmc_dropped"
	ReasonDroppedSoon = "dropped_after_login"
	ReasonLoop        = "login_loop"
	ReasonNoLogin     = "no_login"
)

// reasonText says each reason in plain words.
var reasonText = map[string]string{ // #nosec G101 -- texts
	ReasonPassword:    "The BMC refused the user name or password that is stored for it.",
	ReasonFull:        "The BMC has no free session. Close other sessions on it, or wait until they end.",
	ReasonUnsupported: "The stored user name or password has characters that this BMC's login cannot take.",
	ReasonTimeout:     "The BMC took too long to answer the login.",
	ReasonBMC:         "The BMC answered the login in a way Lumarack does not know. Perhaps it asks for a new password first.",
	ReasonCredential:  "The stored BMC login could not be read.",
	ReasonNewAddress:  "The stored password was not used at this address before. An admin must confirm the address first.",
	ReasonSecretType:  "The stored BMC login is not a password.",
	ReasonOtherCard:   "This is another kind of BMC than the one set for this address, so nothing was sent to it.",
	ReasonUnreadable:  "Lumarack could not find out what kind of BMC this is, so nothing was sent to it.",
	ReasonDropped:     "The BMC ended the session.",
	ReasonDroppedSoon: "The login worked, but the BMC ended the session shortly after it.",
	ReasonLoop:        "The login worked, but the panel keeps going back to its login page.",
}

// LoginFailure is an error of Upstreams.Open: Lumarack could not log in to
// the BMC by itself. The user chooses what to do instead.
type LoginFailure struct {
	// Reason is one of the constants above.
	Reason string
	// Until is when Lumarack tries again; zero for at once.
	Until time.Time
}

func (f *LoginFailure) Error() string { return ErrBMCLogin.Error() + ": " + f.Reason }

// Unwrap makes a LoginFailure one of the pool's refusals.
func (f *LoginFailure) Unwrap() error {
	if f.Reason == ReasonFull {
		return ErrBMCFull
	}
	return ErrBMCLogin
}

// LoginState is how the last automatic login to an endpoint went.
type LoginState struct {
	// Reason is "" after a login that worked and still holds.
	Reason string
	At     time.Time
	// Until is when Lumarack tries again.
	Until time.Time
}

// loginReporter is an Upstreams that remembers how its logins went.
type loginReporter interface {
	LoginState(workspaceID, hostID, endpointID string) (LoginState, bool)
}

// LoginState returns how the last automatic login to an endpoint went, or
// false when there was none since Lumarack started.
func (s *Service) LoginState(workspaceID, hostID, endpointID string) (LoginState, bool) {
	if lr, ok := s.cfg.Upstreams.(loginReporter); ok {
		return lr.LoginState(workspaceID, hostID, endpointID)
	}
	return LoginState{}, false
}

// A panel that comes back to its first page this often in this time takes
// its session for lost although the card does not.
const (
	maxBounces   = 5
	bounceWindow = 30 * time.Second
)

// bounced counts a visit to the panel's first page, and reports whether the
// panel goes in circles.
func (ps *session) bounced(now time.Time) bool {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	kept := ps.bounces[:0]
	for _, t := range ps.bounces {
		if now.Sub(t) < bounceWindow {
			kept = append(kept, t)
		}
	}
	ps.bounces = append(kept, now)
	if len(ps.bounces) < maxBounces {
		return false
	}
	ps.bounces = nil
	return true
}

// actionPrefix is where the links of the page about a failed login lead.
const actionPrefix = "/.lumarack/"

const (
	actionRetry  = "retry"
	actionManual = "manual"
	actionDirect = "direct"
)

var loginActions = map[string]bool{actionRetry: true, actionManual: true, actionDirect: true}

// loginAction follows a link of the page about a failed login. Only a click
// on this origin counts. A panel's own script could only do what the user can
// here: nothing is sent to the card, and the waiting times stay (T157, T218).
func (s *Service) loginAction(w http.ResponseWriter, r *http.Request, endpoint, action string) {
	if r.Method != http.MethodGet || !oneOf(r.Header, "Sec-Fetch-Site", "same-origin") || !navigation(r) ||
		!oneOf(r.Header, "Sec-Fetch-User", "?1") {
		s.page(w, http.StatusForbidden, msgFetchSite, "")
		return
	}
	ps := s.current(r, endpoint)
	if ps == nil {
		clearPanel(w)
		s.page(w, http.StatusForbidden, msgOpenFromApp, "")
		return
	}
	if !s.stillAllowed(w, r, ps) {
		return
	}
	if action == actionDirect {
		s.openDirect(w, r, ps)
		return
	}
	manual := action == actionManual
	ps.mu.Lock()
	changed := ps.manual != manual
	ps.manual, ps.bounces = manual, nil
	ps.mu.Unlock()
	if changed {
		ps.upMu.Lock()
		up := ps.up
		ps.upMu.Unlock()
		if up != nil {
			ps.dropUpstream(up)
		}
	}
	clearPanel(w)
	s.page(w, http.StatusOK, msgConnected, "/")
}

// ActionDirect is the audit action of opening a BMC's own address, past
// Lumarack.
const ActionDirect = "bmc.direct"

// DirectURL writes down that userID opens a management card's own address, and
// returns that address: https, the stored host and port, nothing else. The
// caller checked connect. The browser talks to the card without Lumarack
// then, so there is no pin and no stored login (T218).
func DirectURL(ctx context.Context, log AuditLog, userID, workspaceID, hostID, endpointID, address string, port int) (string, error) {
	ev := event(userID, workspaceID, hostID, endpointID, "success")
	ev.Action = ActionDirect
	ev.Details["address"], ev.Details["port"] = address, port
	actx, cancel := detach(ctx)
	defer cancel()
	if err := log.Append(actx, ev); err != nil {
		return "", fmt.Errorf("writing BMC direct event: %w", err)
	}
	return newTarget(address, port).origin + "/", nil
}

// openDirect leads the browser to the BMC's own address, after checking the
// right to it again and writing it down.
func (s *Service) openDirect(w http.ResponseWriter, r *http.Request, ps *session) {
	rd, err := s.cfg.Pins.Ready(r.Context(), ps.userID, ps.workspaceID, ps.hostID, ps.endpoint)
	if err != nil {
		s.upstreamFailed(w, r, ps, err)
		return
	}
	u, err := DirectURL(r.Context(), s.cfg.Audit, ps.userID, ps.workspaceID, ps.hostID, ps.endpoint, rd.Address, rd.Port)
	if err != nil {
		s.cfg.Logger.Error("opening a BMC directly", "session", ps.id, "err", err)
		s.page(w, http.StatusInternalServerError, msgServerError, "")
		return
	}
	h := w.Header()
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")
	h.Set("Location", u)
	w.WriteHeader(http.StatusSeeOther)
}

var failTemplate = template.Must(template.New("failed").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Lumarack BMC panel</title></head>
<body><h1>Lumarack could not log in to this BMC by itself</h1><p>{{.Why}}</p>{{if .Wait}}<p>{{.Wait}}</p>{{end}}
<p><a href="{{.Prefix}}retry">Try again</a></p>
<p><a href="{{.Prefix}}manual">Log in by hand</a>: the BMC's own login page, through Lumarack.</p>
<p><a href="{{.Prefix}}direct" rel="noreferrer">Open directly</a>: the BMC's own address, without Lumarack. You log in there yourself, and
your browser may warn about its certificate.</p></body></html>
`))

// loginFailed says why Lumarack could not log in, and what can be done.
func (s *Service) loginFailed(w http.ResponseWriter, ps *session, f *LoginFailure) {
	why := reasonText[f.Reason]
	if why == "" {
		why = "An administrator should check the BMC login that is stored for this host."
	}
	wait := ""
	if d := f.Until.Sub(s.cfg.Now()); !f.Until.IsZero() && d > 0 {
		wait = "To keep the BMC from locking the account, Lumarack does not try again for " + waitText(d) +
			". A changed login is tried at once."
	}
	ps.mu.Lock()
	ps.bounces = nil
	ps.mu.Unlock()
	status := http.StatusBadGateway
	if errors.Is(f, ErrBMCFull) {
		status = http.StatusServiceUnavailable
	}
	ownHeaders(w.Header())
	w.WriteHeader(status)
	_ = failTemplate.Execute(w, struct{ Why, Wait, Prefix string }{why, wait, actionPrefix})
}

// waitText is d in whole seconds or minutes.
func waitText(d time.Duration) string {
	if d <= 90*time.Second {
		return strconv.Itoa(int((d+time.Second-1)/time.Second)) + " seconds"
	}
	return strconv.Itoa(int((d+time.Minute-1)/time.Minute)) + " minutes"
}
