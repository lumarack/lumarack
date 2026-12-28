package sshx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/id"
)

// MaxJumpHosts is the most jump hosts in front of a target (T34).
const MaxJumpHosts = 4

// ActionConnect is the audit action for opening a connection.
const ActionConnect = "ssh.connect"

// Errors Connect returns besides the host key errors. ErrSealed is
// vault.ErrSealed.
var (
	ErrSealed       = vault.ErrSealed
	ErrAuthFailed   = errors.New("the device refused the credential")
	ErrJumpChain    = errors.New("the jump host chain is refused: a loop, more than 4 jump hosts, or a jump host without exactly one SSH endpoint")
	ErrNoCredential = errors.New("no usable SSH credential profile is set for the host")
)

// Hop is one host a connection passes through. IDs and fingerprints are
// public.
type Hop struct {
	HostID, EndpointID, ProfileID, Fingerprint string
}

// Client is an authenticated SSH connection to an endpoint, through its
// jump hosts. T3.2 and T3.3 open sessions on it; Close closes the whole
// chain. It holds no key material, and formats and logs as its IDs.
type Client struct {
	// ID names the connection in its ssh.connect event and in the events
	// of the sessions opened on it.
	ID                              string
	HostID, EndpointID, Fingerprint string
	// Hops are the jump hosts and then the target, in dial order.
	Hops   []Hop
	client *ssh.Client
	jumps  []*ssh.Client
	// actorID and workspaceID are whom and where Connect authenticated
	// for; RunCommand refuses a client of another user or workspace.
	actorID, workspaceID string
	// user is the login user on the target.
	user string
	// logins names each hop's address, profile, its revision and the user, for
	// sameLogin.
	logins []string
	// forHostID is the host the user was authorized to connect to, which
	// every recheck asks about (T10.1b2): HostID for Connect, the Telnet
	// target's host for DialThrough, whose chain ends at a jump host the
	// user may not see.
	forHostID string
}

// newSession opens a session on the target. It is unexported: only sshx
// starts sessions, so that no other package can run a command on a host
// (G11, T70; TestSessionCallers).
func (c *Client) newSession() (*ssh.Session, error) { return c.client.NewSession() }

// Close closes the target's connection, then each jump host's, nearest
// first.
func (c *Client) Close() error {
	if c.client == nil {
		return nil // NewTestClient
	}
	err := c.client.Close()
	for i := len(c.jumps) - 1; i >= 0; i-- {
		_ = c.jumps[i].Close()
	}
	return err
}

func (c *Client) String() string {
	return fmt.Sprintf("sshx.Client{ID:%s HostID:%s EndpointID:%s Fingerprint:%s Hops:%d}", c.ID, c.HostID,
		c.EndpointID, c.Fingerprint, len(c.Hops))
}

// GoString implements fmt.GoStringer for %#v.
func (c *Client) GoString() string { return c.String() }

// Format writes the String form for every verb.
func (c *Client) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, c.String()) }

// LogValue implements slog.LogValuer.
func (c *Client) LogValue() slog.Value {
	return slog.GroupValue(slog.String("connection", c.ID), slog.String("host", c.HostID), slog.String("endpoint", c.EndpointID),
		slog.String("fingerprint", c.Fingerprint), slog.Int("hops", len(c.Hops)))
}

// chainHost is a host of a jump chain with its resolved settings.
type chainHost struct {
	target
	settings org.ResolvedSettings
}

// jumpChain loads the jump hosts in front of hostID, nearest first: next
// (the host's resolved jump_host), then that host's own resolved jump_host,
// and so on. Every host is read with the workspace's ID (T12). A host that
// appears twice, the target included, more than MaxJumpHosts, a jump host
// that is not in the workspace, or one without exactly one SSH endpoint is
// ErrJumpChain (T34); the offending host is the last one returned. So is a
// jump host at the address and port of the target or of another jump host:
// the same device, a loop that host IDs do not show.
func (s *Service) jumpChain(ctx context.Context, workspaceID string, t target, next *string) ([]chainHost, error) {
	names := map[string]string{t.host.ID: ""}
	dests := map[string]bool{dest(t.ep): true}
	var out []chainHost
	for next != nil {
		id := *next
		if name, ok := names[id]; ok || len(out) == MaxJumpHosts {
			return append(out, chainHost{target: target{host: inventory.Host{ID: id, Name: name}}}), ErrJumpChain
		}
		hv, eps, err := s.inv.Host(ctx, workspaceID, id)
		if errors.Is(err, inventory.ErrNotFound) {
			return append(out, chainHost{target: target{host: inventory.Host{ID: id}}}), ErrJumpChain
		}
		if err != nil {
			return out, fmt.Errorf("reading jump host: %w", err)
		}
		names[id] = hv.Name
		ch := chainHost{target: target{host: hv.Host}}
		n := 0
		for _, e := range eps {
			if e.Kind == "ssh" {
				ch.ep, n = e, n+1
			}
		}
		if n != 1 || dests[dest(ch.ep)] {
			return append(out, ch), ErrJumpChain
		}
		dests[dest(ch.ep)] = true
		if _, ch.settings, err = s.inv.HostSettings(ctx, workspaceID, id); err != nil {
			return out, fmt.Errorf("resolving jump host settings: %w", err)
		}
		out = append(out, ch)
		next = ch.settings.JumpHost.Value
	}
	return out, nil
}

func dest(ep inventory.Endpoint) string {
	return net.JoinHostPort(strings.ToLower(ep.Address), strconv.Itoa(ep.Port))
}

// hop is one host to connect to, with everything checked before dialing.
type hop struct {
	target
	profile credential.Profile
	user    string
	// typed is a login being tried on the target (TestLogin): it is offered
	// instead of a stored one, which is then not looked up.
	typed *credential.Credential
	// missing: no login is stored for the target, and somebody can be asked.
	missing bool
	// used is true once the hop's credential was offered, unclear that the
	// handshake then ended without the server refusing it.
	used, unclear bool
	// turn, when set, is asked right before the credential is sent.
	turn LoginTurn
	// addrs are the checked addresses of the first hop; later hops are
	// dialed by the hop before them.
	addrs []netip.Addr
}

// LoginTurn waits until login (CheckPlan.Logins) may be sent to a host. done
// says how that went: accepted, refused, or neither when nobody knows.
type LoginTurn func(ctx context.Context, login string) (done func(accepted, refused bool), err error)

// account names h's saved login: one may serve many hosts.
func (h *hop) account() string {
	return strings.Join([]string{h.profile.ID, strconv.Itoa(h.profile.Revision), h.user}, ":")
}

// login names where and as whom h connects. It holds no secret.
func (h *hop) login() string {
	return strings.Join([]string{h.host.ID, h.ep.ID, dest(h.ep), h.profile.ID, strconv.Itoa(h.profile.Revision), h.user}, "\x00")
}

// sameLogin checks that a connection opened now would go to the same
// addresses, through the same jump hosts and with the same logins as c did
// (R0.16, T196). It dials nothing.
func (s *Service) sameLogin(ctx context.Context, workspaceID string, c *Client) error {
	t, err := s.target(ctx, workspaceID, c.HostID, c.EndpointID)
	if err != nil {
		return err
	}
	_, r, err := s.inv.HostSettings(ctx, workspaceID, c.HostID)
	if err != nil {
		return fmt.Errorf("resolving settings: %w", err)
	}
	jumps, err := s.jumpChain(ctx, workspaceID, t, r.JumpHost.Value)
	if err != nil {
		if errors.Is(err, ErrJumpChain) {
			return ErrLoginChanged
		}
		return err
	}
	slices.Reverse(jumps)
	chain := append(jumps, chainHost{target: t, settings: r})
	if len(chain) != len(c.logins) {
		return ErrLoginChanged
	}
	for i, ch := range chain {
		h, err := s.hop(ctx, workspaceID, ch)
		if errors.Is(err, ErrNoCredential) {
			return ErrLoginChanged
		}
		if err != nil {
			return err
		}
		if h.login() != c.logins[i] {
			return ErrLoginChanged
		}
	}
	return nil
}

// Way names how an endpoint is reached now: each address, confirmed host key,
// login profile and user on the way, jump hosts first. It holds no secret and
// stays the same when only a password changes. A schedule compares it with the
// one its owner confirmed (R0.17, T207).
func (s *Service) Way(ctx context.Context, workspaceID, hostID, endpointID string) (string, error) {
	t, err := s.target(ctx, workspaceID, hostID, endpointID)
	if err != nil {
		return "", err
	}
	_, r, err := s.inv.HostSettings(ctx, workspaceID, hostID)
	if err != nil {
		return "", fmt.Errorf("resolving settings: %w", err)
	}
	jumps, err := s.jumpChain(ctx, workspaceID, t, r.JumpHost.Value)
	if err != nil {
		return "", err
	}
	slices.Reverse(jumps)
	sum := sha256.New()
	for _, ch := range append(jumps, chainHost{target: t, settings: r}) {
		h, err := s.hop(ctx, workspaceID, ch)
		if err != nil {
			return "", err
		}
		p, err := loadPins(ctx, s.db, workspaceID, h.ep.ID)
		if err != nil {
			return "", err
		}
		if p.pinned == nil {
			return "", ErrHostKeyUnconfirmed
		}
		for _, v := range []string{h.host.ID, h.ep.ID, dest(h.ep), h.profile.ID, h.user, p.pinned.Fingerprint} {
			_, _ = fmt.Fprintf(sum, "%d:%s", len(v), v)
		}
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// Connect opens an authenticated SSH connection to an endpoint (connect),
// through its jump hosts (T34). Every host in the chain uses its own
// resolved credential profile and SSH user, and its key must match the pin
// a workspace admin confirmed before any credential is sent (G7, T32, T44).
// An unconfirmed or changed key is stored as pending and refuses the whole
// chain. Every outcome writes ssh.connect (G4, T18). Nothing dials while
// the vault is sealed (G9). The caller closes the returned client.
//
// The user needs connect on hostID (rbac.CheckHost, T10.1b2); a host
// hidden from a folder-scoped member answers ErrNotFound. The jump hosts
// in front of it are transit: the user needs no permission on them, and
// their credentials are used for this connection (T10.1 Decision 5).
func (s *Service) Connect(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (*Client, error) {
	return s.connect(ctx, actorID, workspaceID, hostID, hostID, endpointID, opening{})
}

// connect is Connect to hostID on behalf of forHostID, the host the user
// is authorized on: hostID itself, or for DialThrough the Telnet target's
// host, whose jump host hostID is.
func (s *Service) connect(ctx context.Context, actorID, workspaceID, forHostID, hostID, endpointID string, how opening) (*Client, error) {
	ev := newEvent(ActionConnect, actorID, workspaceID, endpointID)
	ev.Details["host"] = auditID(hostID)
	if forHostID != hostID {
		ev.Details["for_host"] = auditID(forHostID)
	}
	connID := id.New()
	ev.Details["connection"] = connID
	hops, err := s.planFor(ctx, actorID, workspaceID, forHostID, hostID, endpointID, &ev, how)
	if err != nil {
		return nil, s.auditFailure(ctx, ev, err)
	}
	if hops[len(hops)-1].typed != nil {
		// Whose login it is stands in no profile.
		ev.Details["login"], ev.Details["username"] = "typed", auditID(how.typed.Username)
	}
	c, failed, kc, err := s.dialChain(ctx, actorID, workspaceID, forHostID, hops, &ev)
	// The handshakes may have used up the request's deadline; the writes
	// below must still happen.
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if err != nil {
		// The refused key and its pin are the failed hop's, recorded in
		// that hop's details; the top-level fingerprint is the target's.
		ev.Details["failed_hop"] = failed
		_ = s.markUsed(wctx, workspaceID, hops[:failed])
		if kc != nil && kc.seen != nil && (errors.Is(err, ErrHostKeyUnconfirmed) || errors.Is(err, ErrHostKeyChanged)) {
			return nil, s.refuseKey(wctx, ev, err, actorID, hopVia(hops, failed), hops[failed].target, kc.seen)
		}
		return nil, s.auditFailure(ctx, ev, atHop(err, failed < len(hops)-1 || forHostID != hostID))
	}
	// A hop the server let in without asking for the credential is not
	// marked.
	if err := s.markUsed(wctx, workspaceID, hops); err != nil {
		_ = c.Close()
		return nil, s.auditFailure(ctx, ev, err)
	}
	if err := s.audit.Append(wctx, ev); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("writing audit event: %w", err)
	}
	c.ID = connID
	return c, nil
}

// plan does Connect's checks before any dial: permission, vault, the
// target, the jump chain, and every hop's profile, user and address. For a
// scan, the target needs no profile: nothing authenticates to it. A
// connection needs connect on forHostID (T10.1b2); a scan keeps the
// workspace-wide check, so folder-scoped members never scan host keys
// (T10.1 Decision 6).
func (s *Service) plan(ctx context.Context, actorID, workspaceID, forHostID, hostID, endpointID string, ev *auditEvent, scan bool) ([]hop, error) {
	return s.planned(ctx, actorID, workspaceID, forHostID, hostID, endpointID, ev, scan, opening{})
}

// planFor is plan for a connection that is opened as how says.
func (s *Service) planFor(ctx context.Context, actorID, workspaceID, forHostID, hostID, endpointID string, ev *auditEvent, how opening) ([]hop, error) {
	return s.planned(ctx, actorID, workspaceID, forHostID, hostID, endpointID, ev, false, how)
}

func (s *Service) planned(ctx context.Context, actorID, workspaceID, forHostID, hostID, endpointID string, ev *auditEvent, scan bool, how opening) ([]hop, error) {
	var err error
	if scan {
		err = s.authorize(ctx, actorID, rbac.PermConnect, workspaceID)
	} else {
		err = s.authorizeOpen(ctx, actorID, workspaceID, forHostID)
	}
	if err != nil {
		return nil, err
	}
	if err := s.unsealed(ctx); err != nil {
		return nil, err
	}
	t, err := s.target(ctx, workspaceID, hostID, endpointID)
	if err != nil {
		return nil, err
	}
	ev.Details["address"], ev.Details["port"] = t.ep.Address, t.ep.Port
	_, r, err := s.inv.HostSettings(ctx, workspaceID, hostID)
	if err != nil {
		return nil, fmt.Errorf("resolving settings: %w", err)
	}
	jumps, err := s.jumpChain(ctx, workspaceID, t, r.JumpHost.Value)
	if err != nil {
		ids := make([]string, len(jumps))
		for i, j := range jumps {
			ids[i] = auditID(j.host.ID)
		}
		ev.Details["jump_hosts"] = ids
		return nil, err
	}
	chain := make([]chainHost, 0, len(jumps)+1)
	for i := len(jumps) - 1; i >= 0; i-- {
		chain = append(chain, jumps[i])
	}
	chain = append(chain, chainHost{target: t, settings: r})

	hops := make([]hop, len(chain))
	details := make([]map[string]any, len(chain))
	ev.Details["hops"] = details
	for i, ch := range chain {
		details[i] = map[string]any{"host": auditID(ch.host.ID), "endpoint": auditID(ch.ep.ID)}
		h := hop{target: ch.target}
		last := i == len(chain)-1
		switch {
		case scan && last:
		default:
			h, err = s.hop(ctx, workspaceID, ch)
			if last && how.asking && errors.Is(err, ErrNoCredential) {
				// Its host key is looked at first, then it is asked for.
				h, err = hop{target: ch.target, missing: true, user: "lumarack"}, nil
				if how.typed != nil {
					h.missing, h.typed, h.user = false, how.typed, how.typed.Username
				}
			}
			if err == nil && last && how.typed != nil && h.typed == nil {
				return nil, ErrLoginStored
			}
			if err != nil {
				return nil, atHop(err, !last || forHostID != hostID)
			}
			if h.missing || h.typed != nil {
				break
			}
			details[i]["profile"] = auditID(h.profile.ID)
			// Known before anything is sent, so that a run over many hosts
			// does not call on them in vain.
			if !s.creds.KeyOpen(ctx, actorID, h.profile) {
				return nil, &KeyLockedError{ProfileID: h.profile.ID, Name: h.profile.Name}
			}
		}
		if i == 0 {
			if h.addrs, err = s.resolve(ctx, h.ep.Address); err != nil {
				return nil, err
			}
		} else if ip, err := netip.ParseAddr(h.ep.Address); err == nil && (ip.Zone() != "" || inventory.DeniedAddr(ip)) {
			// A name behind a jump host is resolved by the jump host
			// (decision 5); an IP literal is checked here.
			return nil, ErrDeniedAddress
		}
		hops[i] = h
	}
	return hops, nil
}

// RefusedError is an ErrAuthFailed with what the user needs to compare: the
// name, and the fingerprint of the key that was offered. It holds no secret
// and nothing the server wrote.
type RefusedError struct {
	User, Key string
	// SecondStep: the server took the login and wants another one as well.
	SecondStep bool
	// Password: it took the key, but refused the password after it.
	Password bool
	// Lost: the connection ended before the server said yes or no.
	Lost bool
}

func (e *RefusedError) Error() string { return ErrAuthFailed.Error() }

func (e *RefusedError) Unwrap() error { return ErrAuthFailed }

// atHop marks a missing, refused or unsuitable login of a jump host, so that nobody is
// asked to change the login of the host behind it. Every hop of DialThrough
// is a jump host.
func atHop(err error, jump bool) error {
	if jump && (errors.Is(err, ErrAuthFailed) || errors.Is(err, ErrNoCredential) || errors.Is(err, ErrNoPassword) || errors.Is(err, ErrNoKeyLogin)) {
		return &JumpHopError{Err: err}
	}
	return err
}

// hop reads ch's resolved SSH profile and user.
func (s *Service) hop(ctx context.Context, workspaceID string, ch chainHost) (hop, error) {
	h := hop{target: ch.target}
	if ch.settings.SSHCredentialProfile.Value == nil {
		return hop{}, ErrNoCredential
	}
	p, err := s.creds.Profile(ctx, workspaceID, *ch.settings.SSHCredentialProfile.Value)
	if errors.Is(err, credential.ErrNotFound) {
		return hop{}, ErrNoCredential
	}
	if err != nil {
		return hop{}, fmt.Errorf("reading profile: %w", err)
	}
	if p.Kind != credential.KindSSH {
		return hop{}, ErrNoCredential
	}
	h.profile, h.user = p, p.Username
	if u := ch.settings.SSHUser.Value; u != nil && *u != "" {
		h.user = *u
	}
	return h, nil
}

// dialChain connects to each hop in turn, each one behind the one before.
// On failure it closes what it opened and returns the failed hop's index
// and, if its handshake got that far, its key check.
func (s *Service) dialChain(ctx context.Context, actorID, workspaceID, forHostID string, hops []hop, ev *auditEvent) (*Client, int, *keyCheck, error) {
	details, _ := ev.Details["hops"].([]map[string]any)
	var clients []*ssh.Client
	fail := func(i int, kc *keyCheck, err error) (*Client, int, *keyCheck, error) {
		for j := len(clients) - 1; j >= 0; j-- {
			_ = clients[j].Close()
		}
		return nil, i, kc, err
	}
	out := &Client{HostID: hops[len(hops)-1].host.ID, EndpointID: hops[len(hops)-1].ep.ID, actorID: actorID,
		workspaceID: workspaceID, forHostID: forHostID, user: hops[len(hops)-1].user}
	for i := range hops {
		h := &hops[i]
		var conn net.Conn
		var dialed string
		var err error
		if i == 0 {
			conn, dialed, err = s.dialTCP(ctx, h.addrs, h.ep.Port)
		} else {
			dialed = net.JoinHostPort(h.ep.Address, strconv.Itoa(h.ep.Port))
			dctx, cancel := context.WithTimeout(ctx, DialTimeout)
			conn, err = clients[i-1].DialContext(dctx, "tcp", dialed)
			cancel()
			if err != nil {
				// The jump host's refusal text is not passed on.
				err = ErrUnreachable
			}
		}
		if err != nil {
			return fail(i, nil, err)
		}
		details[i]["dialed"] = dialed
		// The pin is read right before the handshake, so a pin an admin
		// reset while earlier hops connected is not used.
		p, err := loadPins(ctx, s.db, workspaceID, h.ep.ID)
		if err != nil {
			_ = conn.Close()
			return fail(i, nil, err)
		}
		kc := &keyCheck{pinned: p.pinned}
		a := &hopAuth{s: s, ctx: ctx, actorID: actorID, workspaceID: workspaceID, forHostID: forHostID,
			profileID: h.profile.ID, profile: h.profile.Name, typed: h.typed, missing: h.missing, user: h.user, hopEndpoint: h.ep.ID, saved: h.profile, kc: kc, address: h.ep.Address, port: h.ep.Port, turn: h.turn, login: h.account()}
		if i == 0 {
			a.endpoint = h.ep.ID
		}
		secretType := h.profile.SecretType
		if h.typed != nil {
			secretType = h.typed.SecretType
		}
		a.key = secretType == credential.SecretPrivateKey
		var b banner
		cfg := &ssh.ClientConfig{User: h.user, AuthCallback: a.next, Auth: a.methods(secretType), HostKeyCallback: kc.callback,
			HostKeyAlgorithms: hostKeyAlgorithms(p.pinned), BannerCallback: b.callback, ClientVersion: clientVersion}
		// The handshake's own error is not returned: it may hold server text.
		// Closing a channel through a jump host does not stop a read
		// that the jump host never answers; on timeout the first hop's
		// connection is closed too, which stops everything behind it.
		var stuck []io.Closer
		if i > 0 {
			stuck = append(stuck, clients[0])
		}
		a.until = time.Now().Add(HandshakeTimeout)
		c, herr := handshake(ctx, conn, dialed, cfg, stuck...)
		a.clear()
		h.used = a.used
		if a.secondDone != nil {
			a.secondKept = a.secondDone(herr == nil || a.secondTaken, a.passwordRefused(herr))
		}
		if a.done != nil {
			a.done(herr == nil, herr != nil && errors.Is(a.failure(kc, herr), ErrAuthFailed))
		}
		h.unclear = herr != nil && a.used && !refusedLogin(herr)
		if kc.seen != nil {
			details[i]["fingerprint"] = ssh.FingerprintSHA256(kc.seen)
		}
		if p.pinned != nil {
			details[i]["pinned_fingerprint"] = p.pinned.Fingerprint
		}
		if a.print != "" {
			details[i]["login_key"] = a.print
		}
		if a.partial {
			details[i]["second_step"] = true
		}
		if herr != nil {
			_ = conn.Close()
			return fail(i, kc, a.failure(kc, herr))
		}
		if h.missing {
			// A device that lets anybody in: under which name is the user's say.
			_ = c.Close()
			return fail(i, kc, ErrNoCredential)
		}
		clients = append(clients, c)
		fp := ssh.FingerprintSHA256(kc.seen)
		out.logins = append(out.logins, h.login())
		out.Hops = append(out.Hops, Hop{HostID: h.host.ID, EndpointID: h.ep.ID, ProfileID: h.profile.ID, Fingerprint: fp})
	}
	out.client, out.jumps = clients[len(clients)-1], clients[:len(clients)-1]
	out.Fingerprint = out.Hops[len(out.Hops)-1].Fingerprint
	ev.Details["fingerprint"] = out.Fingerprint
	return out, 0, nil, nil
}

// errAuthOnce stops a second request for a hop's credential.
var errAuthOnce = errors.New("credential already offered")

// hopAuth supplies one hop's credential to its handshake. x/crypto/ssh runs
// the host key callback during key exchange, before any authentication
// method, so credential.Use is called only once the server proved it holds
// the pinned key (G7, T32); the check here backs that up.
type hopAuth struct {
	s   *Service
	ctx context.Context //nolint:containedctx // lives for one handshake
	// forHostID is the host the connection is for: every hop's credential
	// is used on the user's connect permission there (T10.1b2).
	actorID, workspaceID, forHostID, profileID string
	profile                                    string // its name
	typed                                      *credential.Credential
	missing                                    bool
	key                                        bool // it offers a key, not a password
	asked                                      bool // the server was let ask for the password
	partial                                    bool // the server took the login and wants another one as well
	user, print                                string
	hopEndpoint                                string // the endpoint's ID, also behind a jump host
	saved                                      credential.Profile
	second                                     bool // it was let ask for a password after the key
	more                                       bool // and then wants yet another step
	secondDone                                 func(accepted, refused bool) (kept bool)
	secondKept                                 bool // the password is still held
	secondRefused                              bool
	secondTaken                                bool      // the server took it, and wants more
	until                                      time.Time // the handshake's end
	kc                                         *keyCheck
	address                                    string
	port                                       int
	used                                       bool
	err                                        error
	edKey                                      ed25519.PrivateKey
	endpoint                                   string // where it is dialled directly
	turn                                       LoginTurn
	login                                      string
	done                                       func(accepted, refused bool)
}

func (a *hopAuth) methods(t credential.SecretType) []ssh.AuthMethod {
	if t == credential.SecretPrivateKey {
		return []ssh.AuthMethod{ssh.PublicKeysCallback(a.signers)}
	}
	return []ssh.AuthMethod{ssh.PasswordCallback(a.password)}
}

// next picks the method instead of the order in methods only for a server that
// takes a password in answer to a question and in no other way, as PAM setups
// do. It is tried once, and a password that was sent is never sent again.
func (a *hopAuth) next(c *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
	if len(c.PartialSuccessMethods) > 0 {
		a.partial = true
		return a.nextAfterKey(c)
	}
	if a.key || a.used || a.asked || a.err != nil ||
		slices.Contains(c.AllowedMethods, "password") || !slices.Contains(c.AllowedMethods, "keyboard-interactive") {
		return nil, nil
	}
	a.asked = true
	return ssh.KeyboardInteractive(a.interactive), nil
}

// otherQuestion matches a question that clearly asks for something else than
// the password: a wrong answer would count as a refused login.
var otherQuestion = regexp.MustCompile(`(?i)\b(code|token|otp|totp|one-time|verification|passcode|pin|new|retype)\b`)

// loginName matches the user@host that some servers put into the question.
var loginName = regexp.MustCompile(`\S+@\S+`)

// nextAfterKey answers a server that took the key and wants a password as
// well (T226): one that was typed, once.
func (a *hopAuth) nextAfterKey(c *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
	plain := slices.Contains(c.AllowedMethods, "password")
	if len(c.PartialSuccessMethods) > 1 {
		a.more, a.secondTaken = true, a.secondDone != nil
	}
	if a.second && !a.more {
		// It asks again. A server may list the key again as well, which is not
		// to be offered twice.
		a.secondRefused = a.secondDone != nil
		return nil, errAuthOnce
	}
	if !a.key || a.second || a.err != nil || len(c.PartialSuccessMethods) > 1 ||
		!plain && !slices.Contains(c.AllowedMethods, "keyboard-interactive") {
		return nil, nil
	}
	a.second = true
	if plain {
		p, err := a.secondPassword()
		if err != nil {
			return nil, err
		}
		return ssh.Password(p), nil
	}
	return ssh.KeyboardInteractive(func(_, _ string, questions []string, echos []bool) ([]string, error) {
		switch {
		case len(questions) == 0:
			return nil, nil
		case a.secondDone != nil || !asksPassword(questions, echos):
			a.more = true
			return nil, errAuthOnce // a code, say: nothing Lumarack has
		}
		p, err := a.secondPassword()
		if err != nil {
			return nil, err
		}
		return []string{p}, nil
	}), nil
}

// secondPassword returns the password to send after the key.
func (a *hopAuth) secondPassword() (string, error) {
	if a.kc.seen == nil || a.kc.result != nil {
		a.err = ErrHostKeyUnconfirmed
		return "", a.err
	}
	if a.typed != nil {
		if len(a.typed.Second) == 0 {
			a.err = a.needsPassword(false)
			return "", a.err
		}
		a.secondDone = func(bool, bool) bool { return false }
		return string(a.typed.Second), nil
	}
	// It may wait for another connection that tries the same password first.
	ctx, cancel := context.WithDeadline(a.ctx, a.until)
	defer cancel()
	b, done, ok := a.s.creds.SecondPassword(ctx, a.actorID, a.saved,
		credential.PasswordPlace{User: a.user, Confirmed: a.kc.pinned.At, Address: credential.Address{Host: a.address, Port: a.port, Key: ssh.FingerprintSHA256(a.kc.seen), Endpoint: a.hopEndpoint}})
	if !ok && ctx.Err() != nil {
		a.err = ErrHandshake // the time is up, perhaps while another one tried it
		return "", a.err
	}
	if !ok {
		a.err = a.needsPassword(false)
		return "", a.err
	}
	a.secondDone = done
	defer clear(b)
	return string(b), nil
}

// passwordRefused says that the server refused the password after the key.
func (a *hopAuth) passwordRefused(err error) bool {
	return a.secondDone != nil && !a.more && err != nil && (a.secondRefused || refusedLogin(err))
}

func (a *hopAuth) needsPassword(refused bool) error {
	return &SecondPasswordError{ProfileID: a.profileID, Name: a.profile, EndpointID: a.hopEndpoint, Refused: refused}
}

// asksPassword says that a server asks one hidden question, and not clearly
// for something else than the password.
func asksPassword(questions []string, echos []bool) bool {
	return len(questions) == 1 && !echos[0] && !otherQuestion.MatchString(loginName.ReplaceAllString(questions[0], ""))
}

// interactive answers one hidden question with the password. Anything else,
// such as a question for a code as well, gets no answer.
func (a *hopAuth) interactive(_, _ string, questions []string, echos []bool) ([]string, error) {
	if len(questions) == 0 {
		return nil, nil // only a text to show
	}
	if a.used {
		return nil, errAuthOnce
	}
	if a.missing {
		a.err = ErrNoCredential
		return nil, a.err
	}
	if !asksPassword(questions, echos) {
		a.err = ErrNoPassword
		return nil, a.err
	}
	p, err := a.password()
	if err != nil {
		return nil, err
	}
	return []string{p}, nil
}

// credential returns the hop's credential, at most once per handshake.
func (a *hopAuth) credential() (credential.Credential, error) {
	if a.used {
		return credential.Credential{}, errAuthOnce
	}
	if a.kc.seen == nil || a.kc.result != nil {
		a.err = ErrHostKeyUnconfirmed
		return credential.Credential{}, a.err
	}
	if a.missing {
		a.err = ErrNoCredential
		return credential.Credential{}, a.err
	}
	if a.turn != nil {
		if a.done, a.err = a.turn(a.ctx, a.login); a.err != nil {
			a.done = nil
			return credential.Credential{}, a.err
		}
	}
	a.used = true
	if a.typed != nil {
		// A copy: the caller clears what the handshake used.
		c := *a.typed
		c.Secret, c.Second = bytes.Clone(c.Secret), nil
		return c, nil
	}
	c, err := a.s.creds.UseForHost(a.ctx, a.actorID, a.workspaceID, a.forHostID, a.profileID, credential.KindSSH,
		credential.Address{Host: a.address, Port: a.port, Key: ssh.FingerprintSHA256(a.kc.seen), Endpoint: a.endpoint})
	switch {
	case err == nil:
		return c, nil
	case errors.Is(err, credential.ErrNotFound), errors.Is(err, credential.ErrWrongKind),
		errors.Is(err, credential.ErrUnreadable):
		a.err = ErrNoCredential
	case errors.Is(err, ErrKeyLocked):
		a.err = &KeyLockedError{ProfileID: a.profileID, Name: a.profile}
	case errors.Is(err, vault.ErrSealed), errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember),
		errors.Is(err, credential.ErrNewAddress):
		a.err = err
	default:
		a.err = fmt.Errorf("using credential: %w", err)
	}
	return credential.Credential{}, a.err
}

// password returns the password as the string x/crypto/ssh needs. The
// plaintext bytes are cleared; the string stays until garbage collection
// (T10, see the brief's notes).
func (a *hopAuth) password() (string, error) {
	c, err := a.credential()
	if err != nil {
		return "", err
	}
	defer c.Clear()
	if c.SecretType != credential.SecretPassword {
		a.err = ErrNoCredential
		return "", a.err
	}
	return string(c.Secret), nil
}

// signers parses the private key. The PEM bytes are cleared at once, and
// an Ed25519 key when the handshake ends (clear). The library's decoded
// copies and an RSA key's numbers cannot be cleared and stay until garbage
// collection, like the password string (see the brief's notes).
func (a *hopAuth) signers() ([]ssh.Signer, error) {
	c, err := a.credential()
	if err != nil {
		return nil, err
	}
	defer c.Clear()
	if c.SecretType != credential.SecretPrivateKey {
		a.err = ErrNoCredential
		return nil, a.err
	}
	// The parse error is dropped: it may quote the key.
	key, err := ssh.ParseRawPrivateKey(c.Secret)
	if err != nil {
		a.err = ErrNoCredential
		return nil, a.err
	}
	switch k := key.(type) {
	case *ed25519.PrivateKey:
		a.edKey, key = *k, *k
	case ed25519.PrivateKey:
		a.edKey = k
	case *rsa.PrivateKey:
	default:
		a.err = ErrNoCredential
		return nil, a.err
	}
	sg, err := ssh.NewSignerFromKey(key)
	if err != nil {
		a.clear()
		a.err = ErrNoCredential
		return nil, a.err
	}
	a.print = ssh.FingerprintSHA256(sg.PublicKey())
	return []ssh.Signer{sg}, nil
}

// refusedLogin says that err, the end of a handshake after the login was
// sent, is the server refusing it, and not a lost connection.
func refusedLogin(err error) bool {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "unable to authenticate"):
		// A method the server accepted as a first factor is not listed.
		return !strings.Contains(msg, "attempted methods [none]")
	case strings.Contains(msg, "ssh: disconnect, reason 2:"), strings.Contains(msg, "ssh: disconnect, reason 14:"):
		return true // too many failures
	}
	return false
}

// clear overwrites a parsed Ed25519 key; the signer shares its bytes.
func (a *hopAuth) clear() { clear(a.edKey) }

// failure maps a failed handshake, which ended with err, to a constant error.
func (a *hopAuth) failure(kc *keyCheck, err error) error {
	switch {
	case kc.seen == nil:
		return early(err)
	case kc.result != nil:
		return kc.result
	case a.err != nil:
		return a.err
	case a.typed == nil && a.secondDone != nil && !a.more && !a.secondKept:
		return a.needsPassword(true)
	case a.used:
		step := a.partial && (a.secondDone == nil || a.more)
		return &RefusedError{User: a.user, Key: a.print, SecondStep: step, Password: a.passwordRefused(err), Lost: err != nil && !step && !a.passwordRefused(err) && !refusedLogin(err)}
	case a.missing:
		// The server does not even take the kind of login that stood in for
		// the missing one, such as a server that wants a key.
		return ErrNoCredential
	case a.asked:
		return ErrNoPassword // it asked nothing, and refused
	case err != nil && strings.Contains(err.Error(), "unable to authenticate"):
		if a.key {
			return ErrNoKeyLogin
		}
		return ErrNoPassword
	}
	return ErrHandshake
}

// early is the constant error of a handshake that ended before the server
// showed its key.
func early(err error) error {
	if _, ok := errors.AsType[*ssh.AlgorithmNegotiationError](err); ok {
		return ErrAlgorithms
	}
	return ErrHandshake
}

// first is the connection to the first hop, which every later hop runs
// over.
func (c *Client) first() *ssh.Client {
	if len(c.jumps) > 0 {
		return c.jumps[0]
	}
	return c.client
}
