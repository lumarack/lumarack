// Package api contains the HTTP server, its handlers, JSON schemas and
// WebSocket endpoints. Handlers call only the service interfaces exposed by
// the core packages.
package api

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/serialx"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/transfer"
)

const (
	// ShutdownTimeout bounds how long a graceful shutdown waits for
	// in-flight requests before the server is closed.
	ShutdownTimeout = 10 * time.Second

	readHeaderTimeout = 10 * time.Second
	idleTimeout       = 120 * time.Second
	// apiTimeout bounds one API request, including waiting for a password
	// hashing slot.
	apiTimeout = 30 * time.Second
)

// Config configures the server.
type Config struct {
	// Addr is the listen address.
	Addr string
	// TLSCertificate, when set, makes the server serve HTTPS only, with
	// TLS 1.2 or later and Go's default cipher suites, and send HSTS.
	TLSCertificate *tls.Certificate
	// TrustedProxies are the addresses of reverse proxies whose
	// X-Forwarded-For and X-Forwarded-Proto are believed. With any set,
	// the server accepts only https origins, and without TLSCertificate it
	// answers only requests from these addresses and loopback.
	TrustedProxies []netip.Prefix
	// AllowedHosts are the host or host:port values the server answers
	// for, in the Host header and in the Origin of state-changing
	// requests. A host without a port means the default port of the
	// accepted scheme.
	AllowedHosts []string
	Logger       *slog.Logger
	// UI is the root of the frontend build.
	UI   fs.FS
	Auth Auth
	// Vault is unsealed through the API; nil means no vault (tests).
	Vault Vault
	// VaultKeys changes the vault's passphrase and recovery key (R0.15); nil
	// answers 500 on its routes (tests).
	VaultKeys VaultKeys
	// RBAC decides every permission; nil denies every non-public route.
	RBAC Authorizer
	// Org manages workspaces and folders; nil answers 500 on its routes
	// (tests).
	Org Org
	// Inventory manages hosts and endpoints; nil answers 500 on its
	// routes (tests).
	Inventory Inventory
	// Credentials manages credential profiles; nil answers 500 on its
	// routes (tests).
	Credentials Credentials
	// Logins enters and tries the logins of hosts (R0.13); nil answers 500
	// on its routes and refuses logins with a new host (tests).
	Logins Logins
	// LoginAddresses confirms where saved passwords may go (R0.17); nil
	// answers 500 on its routes (tests).
	LoginAddresses LoginAddresses
	// HostKeys manages SSH host keys; nil answers 500 on its routes
	// (tests).
	HostKeys HostKeys
	// TLSPins manages the certificate pins of BMC and HTTPS endpoints;
	// nil answers 500 on its routes (tests).
	TLSPins TLSPins
	// Redfish reads the Redfish collector's cache; nil answers 500 on its
	// routes (tests).
	Redfish Redfish
	// Discovery runs CIDR scans and the one-click add; nil answers 500
	// on its routes (tests).
	Discovery Discovery
	// ImportExport imports and exports inventory; nil answers 500 on its
	// routes (tests).
	ImportExport ImportExport
	// Backups creates and lists plain database backups; nil answers 500
	// on its routes (tests).
	Backups Backups
	// SSHAsks opens locked SSH keys (T221).
	SSHAsks SSHAsks
	// Terminals opens SSH terminals; nil answers 500 on its route (tests).
	Terminals Terminals
	// Telnet serves the Telnet policy, targets and terminals (T9.7); nil
	// answers 500 on its routes (tests).
	Telnet Telnet
	// Recordings records terminals and plays recordings back (T8.D3);
	// nil records no terminal and answers 500 on its routes (tests).
	Recordings Recordings
	// RecordingsDir is where the recordings are stored, shown to instance
	// admins.
	RecordingsDir string
	// DesktopOpenFolder opens a folder of this computer in the file manager
	// (desktop mode only).
	DesktopOpenFolder func(dir string) error
	// ServerTools shows and changes a host's containers, services and cron
	// jobs (R0.15); nil answers 500 on its routes (tests).
	ServerTools ServerTools
	// Alerts, Channels and Schedules run without a user (R0.17); nil answers
	// 500 on their routes (tests).
	Alerts    Alerts
	Channels  Channels
	Schedules Schedules
	// Files opens SFTP connections; nil answers 500 on its routes (tests).
	Files FilesOpener
	// Runs previews and runs commands on many hosts (T9.3b); nil answers
	// 500 on its routes (tests).
	Runs Runs
	// Layouts keeps each user's saved window layouts (T9.2d); nil answers
	// 500 on its routes (tests).
	Layouts Layouts
	// Macros stores macros and snippets (T9.5a); nil answers 500 on its
	// routes, and refuses a line or run that names a macro (tests).
	Macros Macros
	// MacroPrefs keeps each user's macro state (T9.5); nil answers 500 on
	// its routes (tests).
	MacroPrefs MacroPrefs
	// Runbooks stores YAML runbooks and their files (T10.2a); nil answers 500
	// on its routes (tests).
	Runbooks Runbooks
	// RunbookRuns previews and starts runbooks (T10.2b); nil answers 500 on
	// its routes (tests).
	RunbookRuns RunbookRuns
	// HighlightRules keeps each user's keyword highlighting rules (T9.6);
	// nil answers 500 on its routes (tests).
	HighlightRules HighlightRules
	// Version is this build's version, shown to signed-in users (T183).
	Version string
	// UserPrefs keeps each user's settings and last session (R0.10).
	UserPrefs UserPrefs
	// DesktopOpenLink opens an http or https link from a terminal in the
	// default browser, after the user confirmed it; nil on the server.
	DesktopOpenLink func(url string) error
	// DesktopClipboard reads the clipboard's text for a paste with the right
	// mouse button, or answers ErrClipboardNotAsked; nil on the server.
	DesktopClipboard func(ctx context.Context) (string, error)
	// BMC is the BMC proxy, which serves its own hosts; nil means it is
	// off and the ticket route answers 503.
	BMC BMCProxy
	// BMCCertificate, when set with TLSCertificate, is served for the BMC
	// proxy hosts, chosen by SNI.
	BMCCertificate *tls.Certificate
	// Users manages accounts and instance admin rights; nil answers 500
	// on its routes (tests).
	Users Users
	// Members manages workspace memberships; nil answers 500 on its
	// routes (tests).
	Members Members
	// TwoFactor is the second factor of password logins (T1.8); nil
	// answers 500 on its routes (tests).
	TwoFactor TwoFactor
	// TOTPPolicy keeps the workspaces' two-factor requirement; nil answers
	// 500 on its routes (tests).
	TOTPPolicy TOTPPolicy
	// TOTPEnrolment allows users to enrol and admins to require TOTP. It
	// stays false until the web UI can complete a two-factor login (T1.8b);
	// it is not an operator setting.
	TOTPEnrolment bool
	// SSOProviders resolves the configured single sign-on providers for
	// linking identities; nil means none is configured (T10.3a).
	SSOProviders SSOProviders
	// OIDC serves OpenID Connect sign-in (T10.3b); nil means none is
	// configured and its routes are absent. Never set in desktop mode.
	OIDC OIDC
	// Directory signs users in with an LDAP directory (R0.13); nil answers
	// 503 on its routes, as does nil GroupMappings.
	Directory     Directory
	GroupMappings GroupMappings
	// Audit receives auth events and authorization denials; nil writes
	// them to Logger only, which is for tests.
	Audit AuditLog
	// UsernameKey keys the hash of submitted usernames in auth events and
	// throttling; nil uses a random per-process key.
	UsernameKey []byte
	// AuthEvents receives every login and setup attempt; nil writes them
	// to Audit.
	AuthEvents AuthEvents
	// Now is the clock for rate limiting; nil means time.Now.
	Now func() time.Time
	// RequestTimeout bounds one API request, including reading its body
	// and waiting for a password hashing slot; zero means 30 seconds.
	RequestTimeout time.Duration
	// Requests, when set, counts requests by side (app or BMC proxy) for
	// the metrics listener (T7.1b).
	Requests *RequestCounts
	// Desktop, when set, turns on desktop mode for the desktop shell
	// (T8.D1): Handler is served in process to the WebView only and
	// answers DesktopHost over http; Serve serves the loopback listener
	// (T8.D2), which answers ticketed WebSocket upgrades for DesktopHost
	// and the BMC proxy hosts. Addr, TLSCertificate, TrustedProxies and
	// AllowedHosts are ignored. The server never sets it.
	Desktop Desktop
	// DesktopOpen opens a BMC panel's redeem URL in the default browser
	// (desktop mode, T8.D2 Decision 3); nil answers 503 on the ticket
	// route in desktop mode.
	DesktopOpen func(url string) error
	// DesktopOpenBMC opens a management card's own https address in the
	// default browser (desktop mode).
	DesktopOpenBMC func(url string) error
	// DesktopOrigin is the origin the desktop's WebView loads the app
	// from, scheme and host only: "http://wails.localhost" (the default,
	// Windows) or what Wails reports on WebKit, for instance
	// "wails://wails". The server accepts exactly this Origin and Host.
	DesktopOrigin string
	// DesktopDirectSockets is set on macOS and Linux, where WebKit cannot
	// map a host name to the loopback listener: the page opens terminal
	// sockets on ws://127.0.0.1:<port>, a cross-site upgrade accepted only
	// with a socket ticket bound to the session, the path and DesktopOrigin
	// (T91).
	DesktopDirectSockets bool
	// DesktopSaveDialog opens the native Save panel for downloads on macOS
	// and Linux, where the WebView has no showSaveFilePicker (T10.4); nil
	// answers 503 on the route.
	DesktopSaveDialog SaveDialog
	// Team is the desktop's client of team servers (R0.12); desktop mode
	// only.
	Team Team
	// DesktopWindows opens the desktop's secondary windows (desktop mode,
	// T9.2c); nil answers 503 on the window route.
	DesktopWindows DesktopWindows
	// Forwards opens local port forwards and DesktopListen their loopback
	// listeners (desktop mode only, T8.D2 Decision 4); nil answers 500 on
	// the forward routes.
	Forwards      Forwards
	DesktopListen ListenFunc
	// Serial serves the serial console of this computer (desktop mode only,
	// T10.5, T94); the server never sets it, and its routes are then absent.
	Serial Serial
	// LocalTerminal serves the shells of this computer (desktop build and
	// mode only, R0.11); nil leaves the routes out.
	LocalTerminal LocalTerminal
	// LocalFiles serves this computer's side of the file view (desktop
	// build and mode only).
	LocalFiles LocalFiles
	// Remote opens VNC and RDP endpoints (R0.11).
	Remote Remote
	// Assistant proposes commands and explains text (R0.12); nil answers 503
	// on its routes.
	Assistant Assistant
	// RDPClient starts this computer's Remote Desktop client (desktop mode
	// only); nil leaves the route out.
	RDPClient RDPClient
	// SerialPrefs keeps each user's remembered serial ports (T10.5b2); nil
	// answers 500 on its routes (tests).
	SerialPrefs SerialPrefs
	// Updates, when set, serves the desktop's update notice (T8.D6); the
	// server never sets it, and its routes are then absent.
	Updates Updates

	// terminalCheckInterval and terminalPingInterval shorten the
	// terminals' rechecks and pings in tests.
	terminalCheckInterval, terminalPingInterval time.Duration
	// terminalAttachTimeout shortens the detached terminals' deadline.
	terminalAttachTimeout time.Duration
	// terminalAttachOver, once closed, is that deadline for every detached
	// terminal, so that a test need not race a clock.
	terminalAttachOver <-chan struct{}
	// filesCheckInterval, filesIdle and transferStall shorten the SFTP
	// connections' checks, idle time and stall limit in tests.
	filesCheckInterval, filesIdle, transferStall time.Duration
	// forwardCheckInterval shortens the forwards' rechecks in tests.
	forwardCheckInterval time.Duration
}

// Server is the Lumarack HTTP server.
type Server struct {
	cfg     Config
	origins origins
	logger  *slog.Logger
	srv     *http.Server
	// apiRoutes lists every API route and its access declaration.
	apiRoutes []route
	// terminals are the open browser terminals, ended on shutdown.
	terminals *terminalRegistry
	asked     *askedLogins
	// files are the held SFTP connections, closed on shutdown.
	files *filesRegistry
	// jobs are the file view's transfers.
	jobs *transfer.Jobs
	// health caches the vault state for /healthz and /readyz.
	health healthCache
	// handler is what Handler returns: in desktop mode the in-process
	// handler, while srv serves the loopback listener.
	handler http.Handler
	// confirmed are the sessions whose user just proved again who they are.
	confirmed *confirmations
	// dropRekey forgets the answer of a new data key that nobody fetched.
	dropRekey func()
	// endRekey does so for one session, at its logout.
	endRekey func(session string)
	// tickets are the desktop's socket tickets (T8.D2).
	tickets *socketTickets
	// forwards are the desktop's running port forwards (T8.D2).
	forwards *forwardRegistry
	// handoffs hold reattach tickets moving between desktop windows
	// (T9.2c).
	handoffs *handoffs
	// saves are the desktop's open Save panels.
	saves saveHandlers
	// loopback is the loopback listener's address once Serve runs.
	loopback atomic.Pointer[string]
}

// NewServer returns a server for cfg.
func NewServer(cfg Config) *Server {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Audit == nil {
		cfg.Audit = logOnlyAudit{logger: cfg.Logger}
	}
	if cfg.AuthEvents == nil {
		cfg.AuthEvents = auditAuthEvents{audit: cfg.Audit, logger: cfg.Logger}
	}
	if cfg.RequestTimeout == 0 {
		cfg.RequestTimeout = apiTimeout
	}
	if cfg.Vault == nil {
		cfg.Vault = noVault{}
	}
	if cfg.RBAC == nil {
		cfg.RBAC = denyAll{}
	}
	if cfg.Desktop != nil {
		cfg.TLSCertificate, cfg.BMCCertificate, cfg.TrustedProxies = nil, nil, nil
		cfg.AllowedHosts = []string{DesktopHost}
	}
	scheme := "http"
	if cfg.Desktop != nil && cfg.DesktopOrigin != "" {
		// A malformed origin accepts nothing (empty scheme and host).
		var host string
		scheme, host = parseDesktopOrigin(cfg.DesktopOrigin)
		cfg.AllowedHosts = []string{host}
	}
	s := &Server{cfg: cfg, origins: newOrigins(originScheme(cfg, scheme), cfg.AllowedHosts), logger: cfg.Logger,
		confirmed: newConfirmations(cfg.Now), terminals: newTerminalRegistry(), asked: newAskedLogins(), files: newFilesRegistry(), jobs: transfer.NewJobs(logJob(cfg.Logger)), tickets: newSocketTickets(cfg.Now),
		forwards: newForwardRegistry(cfg.Logger), handoffs: newHandoffs(cfg.Now)}
	served := s.routes()
	if cfg.Desktop == nil {
		s.handler = served
	}
	s.srv = &http.Server{
		Handler:           served,
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		ErrorLog:          slog.NewLogLogger(cfg.Logger.Handler(), slog.LevelWarn),
		TLSConfig:         serverTLSConfig(cfg.TLSCertificate, cfg.BMCCertificate, cfg.BMC),
	}
	return s
}

// originScheme is the one scheme the server accepts in an Origin: https
// with TLS or a trusted proxy, http only on a loopback listen address
// without either, and none otherwise (T1.7b).
func originScheme(cfg Config, desktopScheme string) string {
	if cfg.Desktop != nil {
		return desktopScheme // answered in process
	}
	if cfg.TLSCertificate != nil || len(cfg.TrustedProxies) > 0 {
		return "https"
	}
	host, _, err := net.SplitHostPort(cfg.Addr)
	if err != nil {
		return ""
	}
	if ip := net.ParseIP(host); host == "localhost" || (ip != nil && ip.IsLoopback()) {
		return "http"
	}
	return ""
}

// parseDesktopOrigin splits "scheme://host" (nothing else) into its parts,
// or returns empty ones.
func parseDesktopOrigin(o string) (scheme, host string) {
	u, err := url.Parse(o)
	if err != nil || u.Scheme == "" || !validDesktopHost(u.Host) || u.Opaque != "" || u.User != nil || u.Path != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(o, "?") || strings.Contains(o, "#") {
		return "", ""
	}
	return u.Scheme, u.Host
}

// validDesktopHost accepts a DNS-style name without a port: never an IP
// literal or a loopback name (the default browser can produce those; T91),
// except Windows' wails.localhost.
func validDesktopHost(h string) bool {
	if h == DesktopHost {
		return true
	}
	if h == "" || len(h) > 253 || net.ParseIP(h) != nil || h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		edge := i == 0 || i == len(h)-1
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case (c == '-' || c == '.') && !edge:
		default:
			return false
		}
	}
	return true
}

// serverTLSConfig is the application's own HTTPS configuration: modern
// defaults only. Legacy protocols and ciphers live in internal/bmc/tlslegacy
// and never apply here (architecture rule 5). Nil without a certificate.
// With a BMC certificate, names under the BMC domain get it by SNI; every
// other name gets cert.
func serverTLSConfig(cert, bmcCert *tls.Certificate, bmc BMCProxy) *tls.Config {
	if cert == nil {
		return nil
	}
	c := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{*cert},
	}
	if bmcCert != nil && bmc != nil {
		c.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if bmc.Covers(hello.ServerName) {
				return bmcCert, nil
			}
			return nil, nil // Certificates
		}
	}
	return c
}

// Handler returns the server's HTTP handler; in desktop mode, the
// in-process handler for the WebView.
func (s *Server) Handler() http.Handler {
	return s.handler
}

func (s *Server) routes() http.Handler {
	rt := newRouter(s.cfg.Auth, s.cfg.RBAC, s.cfg.Audit, s.logger, s.cfg.Now)
	rt.origins = s.origins
	rt.desktop = s.cfg.Desktop != nil
	ah := newAuthHandlers(s.cfg.Auth, s.logger, s.cfg.AuthEvents, s.cfg.UsernameKey, s.cfg.Now)
	ah.onRenew = func(ref string) { s.endRekey(ref) }
	ah.onLogout = func(ref string) {
		s.endAsked(ref)
		if s.cfg.ServerTools != nil {
			go s.cfg.ServerTools.EndSession(ref)
		}
		s.confirmed.drop(ref)
		s.endRekey(ref)
		s.terminals.closeSession(ref)
		s.endAssistant(ref)
		wait := s.jobs.EndSession(ref)
		if s.cfg.BMC != nil {
			s.cfg.BMC.EndAppSession(context.Background(), ref)
		}
		wait()
		s.files.closeSession(ref)
	}
	ah.authz = s.cfg.RBAC
	ah.register(rt)
	vh := newVaultHandlers(s.cfg.Vault, s.cfg.Audit, s.logger, ah.inFlight, s.cfg.Now)
	vh.keys = s.cfg.VaultKeys
	vh.register(rt)
	s.dropRekey, s.endRekey = vh.rekeys.drop, vh.rekeys.dropSession
	tf := newTOTPHandlers(s.cfg.TwoFactor, s.cfg.TOTPPolicy, s.cfg.TOTPEnrolment, ah, vh, s.cfg.RBAC, s.logger, s.cfg.Now)
	ah.secondFactor = tf.challenge
	tf.register(rt)
	if s.cfg.OIDC != nil && s.cfg.Desktop == nil {
		oidcH := newOIDCHandlers(s.cfg.OIDC, ah, s.logger, s.cfg.Now)
		oidcH.totp, oidcH.confirmed = tf, s.confirmed
		oidcH.register(rt)
	}
	(&directoryHandlers{d: s.cfg.Directory, groups: s.cfg.GroupMappings, sso: s.cfg.OIDC, auth: ah, totp: tf,
		logger: s.logger}).register(rt)
	newAdminHandlers(s.cfg.Auth, s.logger).register(rt)
	objects, _ := s.cfg.RBAC.(objectAuthorizer)
	oh := newOrgHandlers(s.cfg.Org, s.logger)
	oh.names = s.cfg.Credentials
	oh.authz = s.cfg.RBAC
	oh.objects = objects
	if d, ok := s.cfg.Desktop.(interface {
		EnsureWorkspaces(ctx context.Context) error
	}); ok {
		// The desktop has no membership routes: its one user becomes an admin
		// of what they create, as at every start (T8.D4 Decision 1).
		oh.join = d.EnsureWorkspaces
	}
	oh.register(rt)
	ih := newInventoryHandlers(s.cfg.Inventory, s.logger)
	ih.names = s.cfg.Credentials
	if s.cfg.Org != nil {
		ih.folders = s.cfg.Org
	}
	ih.objects = objects
	ih.logins = s.cfg.Logins
	ih.register(rt)
	ch := newCredentialHandlers(s.cfg.Credentials, s.logger)
	ch.confirm = &confirmer{desktop: s.cfg.Desktop != nil, grants: s.confirmed, vault: vh, auth: ah, totp: tf,
		logger: s.logger}
	if s.cfg.Desktop == nil {
		ch.confirm.oidc = s.cfg.OIDC
		ch.confirm.starts = newLimiter(oidcStartPerIP, oidcStartEvery, limiterKeys, s.cfg.Now)
		ch.confirm.register(rt)
	}
	if s.cfg.Inventory != nil {
		ch.users = s.cfg.Inventory
	}
	ch.register(rt)
	(&loginAddressHandlers{s: s.cfg.LoginAddresses, confirm: ch.confirm, logger: s.logger}).register(rt)
	lh := newLoginHandlers(s.cfg.Logins, ih, s.logger, s.cfg.Now)
	lh.register(rt)
	(&askHandlers{ssh: s.cfg.SSHAsks, logins: s.asked, logger: s.logger,
		perUser: newLimiter(askedPerUser, askedWindow, limiterKeys, s.cfg.Now)}).register(rt)
	newHostKeyHandlers(s.cfg.HostKeys, s.cfg.RBAC, s.cfg.Members, s.logger, s.cfg.Now).register(rt)
	newTLSPinHandlers(s.cfg.TLSPins, s.cfg.RBAC, s.cfg.Members, s.logger, s.cfg.Now).register(rt)
	uh := newUserHandlers(s.cfg.Users, s.cfg.Members, s.cfg.SSOProviders, s.logger)
	uh.groups = s.cfg.GroupMappings
	uh.register(rt)
	newRedfishHandlers(s.cfg.Redfish, s.logger).register(rt)
	(&discoveryHandlers{d: s.cfg.Discovery, logger: s.logger}).register(rt)
	(&importExportHandlers{s: s.cfg.ImportExport, logger: s.logger}).register(rt)
	newBackupHandlers(s.cfg.Backups, ch.confirm, s.logger).register(rt)
	auditH := newAuditHandlers(s.cfg.Audit, s.cfg.RBAC, s.cfg.Now, s.logger)
	auditH.register(rt)
	(&reportHandlers{auditHandlers: auditH, hosts: s.cfg.Inventory, profiles: s.cfg.Credentials}).register(rt)
	th := newTerminalHandlers(s.cfg.Terminals, s.terminals, s.logger, s.cfg.Now)
	th.asked, th.tries = s.asked, lh
	th.icons = s.cfg.Inventory
	th.rec = s.cfg.Recordings
	th.mx.authz, th.mx.audit, th.mx.macros = s.cfg.RBAC, s.cfg.Audit, s.cfg.Macros
	if s.cfg.Inventory != nil {
		th.mx.hosts = s.cfg.Inventory
	}
	recH := &recordingHandlers{rec: s.cfg.Recordings, logger: s.logger, dir: s.cfg.RecordingsDir}
	if s.cfg.Desktop != nil {
		recH.open = s.cfg.DesktopOpenFolder
	}
	recH.register(rt)
	(&layoutHandlers{layouts: s.cfg.Layouts, logger: s.logger}).register(rt)
	(&runHandlers{runs: s.cfg.Runs, macros: s.cfg.Macros, logger: s.logger}).register(rt)
	(&macroHandlers{macros: s.cfg.Macros, prefs: s.cfg.MacroPrefs, logger: s.logger}).register(rt)
	(&runbookHandlers{runbooks: s.cfg.Runbooks, logger: s.logger}).register(rt)
	(&runbookRunHandlers{runs: s.cfg.RunbookRuns, logger: s.logger}).register(rt)
	(&highlightHandlers{rules: s.cfg.HighlightRules, logger: s.logger}).register(rt)
	(&userPrefHandlers{prefs: s.cfg.UserPrefs, hosts: s.cfg.Inventory, logger: s.logger}).register(rt)
	rt.handle("GET /api/about", authenticated(), s.about)
	if s.cfg.Desktop != nil && s.cfg.DesktopOpenLink != nil {
		(&linkHandlers{open: s.cfg.DesktopOpenLink, logger: s.logger}).register(rt)
	}
	if s.cfg.Desktop != nil && s.cfg.DesktopClipboard != nil {
		newClipboardHandlers(s.cfg.DesktopClipboard, s.logger, s.cfg.Now).register(rt)
	}
	if s.cfg.terminalCheckInterval > 0 {
		th.checkIn = s.cfg.terminalCheckInterval
	}
	if s.cfg.terminalPingInterval > 0 {
		th.pingIn = s.cfg.terminalPingInterval
	}
	if s.cfg.terminalAttachTimeout > 0 {
		th.attachIn = s.cfg.terminalAttachTimeout
	}
	th.attachOver = s.cfg.terminalAttachOver
	th.register(rt)
	(&telnetHandlers{t: s.cfg.Telnet, th: th, logger: s.logger}).register(rt)
	(&assistantHandlers{s: s.cfg.Assistant, logger: s.logger}).register(rt)
	(&remoteHandlers{s: s.cfg.Remote, rdp: s.cfg.RDPClient, th: th, logger: s.logger}).register(rt, s.cfg.Desktop != nil)
	fh := newSFTPHandlers(s.cfg.Files, s.files, s.logger, s.cfg.Now)
	fh.asked, fh.tries = s.asked, lh
	if s.cfg.filesCheckInterval > 0 {
		fh.checkIn = s.cfg.filesCheckInterval
	}
	if s.cfg.filesIdle > 0 {
		fh.idle = s.cfg.filesIdle
	}
	if s.cfg.transferStall > 0 {
		fh.stall = s.cfg.transferStall
	}
	fh.register(rt)
	newServerToolHandlers(s.cfg.ServerTools, s.logger, s.cfg.Now).register(rt)
	(&alertHandlers{alerts: s.cfg.Alerts, channels: s.cfg.Channels, logger: s.logger}).register(rt)
	(&scheduleHandlers{s: s.cfg.Schedules, logger: s.logger, now: s.cfg.Now}).register(rt)
	files := &fileHandlers{sftp: fh, jobs: s.jobs, authz: s.cfg.RBAC}
	s.registerLocalFiles(rt, files)
	files.register(rt)
	bh := newBMCTicketHandlers(s.cfg.BMC, s.cfg.Auth, s.cfg.Inventory, s.cfg.Members, s.logger, s.cfg.Now)
	bh.audit = s.cfg.Audit
	if s.cfg.Desktop != nil {
		bh.desktop, bh.openBMC = true, s.cfg.DesktopOpenBMC
		bh.open = s.cfg.DesktopOpen
		if bh.open == nil {
			bh.proxy = nil // no browser to open panels in
		}
	}
	bh.register(rt)
	if s.cfg.Desktop != nil {
		dh := &desktopHandlers{d: s.cfg.Desktop, logger: s.logger, tickets: s.tickets, onLock: s.endLocal, vault: vh,
			isWebSocketRoute: rt.isWebSocketRoute}
		if s.cfg.DesktopDirectSockets {
			dh.direct = func() string {
				if a := s.loopback.Load(); a != nil {
					return "ws://" + *a
				}
				return ""
			}
		}
		dh.register(rt)
		s.saves.dialog, s.saves.logger = s.cfg.DesktopSaveDialog, s.logger
		s.saves.register(rt)
		(&forwardHandlers{fw: s.cfg.Forwards, listen: s.cfg.DesktopListen, reg: s.forwards, logger: s.logger,
			checkIn: s.cfg.forwardCheckInterval}).register(rt)
		(&desktopWindowHandlers{windows: s.cfg.DesktopWindows, handoffs: s.handoffs, logger: s.logger}).register(rt)
		s.registerLocalTerminal(rt, th)
		if s.cfg.Serial != nil {
			(&serialHandlers{s: s.cfg.Serial, th: th, hosts: s.cfg.Inventory, authz: s.cfg.RBAC, prefs: s.cfg.SerialPrefs, logger: s.logger}).register(rt)
		}
	}
	if s.cfg.Team != nil && s.cfg.Desktop != nil {
		(&teamHandlers{team: s.cfg.Team, windows: s.cfg.DesktopWindows, open: s.cfg.DesktopOpenLink,
			logger: s.logger}).register(rt)
	}
	if s.cfg.Updates != nil {
		(&updateHandlers{u: s.cfg.Updates, logger: s.logger}).register(rt)
	}
	rt.notFound()
	s.apiRoutes = rt.routes

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /readyz", s.handleReadyz)
	mux.Handle("/api/", apiGuard(s.cfg.RequestTimeout, time.Now,
		http.TimeoutHandler(rt, s.cfg.RequestTimeout, `{"error":"The request took too long."}`)))
	// WebSocket routes cannot run inside TimeoutHandler, which does not
	// hand over the connection; router.websocket bounds the upgrade and
	// each handler its connection.
	for _, p := range rt.wsRoutes {
		mux.Handle(p, rt)
	}
	// Streaming downloads and uploads cannot run inside TimeoutHandler,
	// which buffers the whole response; router.stream sets their
	// deadlines.
	for _, p := range rt.streamRoutes {
		mux.Handle(p, rt)
	}
	// OIDC navigations (T10.3b) are outside /api/ and its guards, which
	// refuse the provider's cross-site redirect. Their outbound requests
	// each have the OIDC client's own 10-second bound, which a
	// TimeoutHandler would only cut short.
	for _, p := range rt.navRoutes {
		mux.Handle(p, rt)
	}
	mux.Handle("/", staticHandler(s.cfg.UI))
	var local http.Handler = mux
	if s.cfg.Desktop != nil && s.cfg.DesktopWindows != nil {
		local = teamWindowGuard(s.cfg.DesktopWindows, mux)
	}
	app := securityHeaders(hsts(originGuard(s.origins, fetchSiteGuard(local))))
	if s.cfg.Desktop != nil {
		app = desktopSession(s.cfg.Desktop, s.logger, app)
	}
	var bmc http.Handler
	if s.cfg.BMC != nil {
		// The proxy sets its own security headers (T4.2).
		bmc = hsts(s.cfg.BMC)
	}
	if c := s.cfg.Requests; c != nil {
		app = countRequests(&c.app, app)
		if bmc != nil {
			bmc = countRequests(&c.bmc, bmc)
		}
	}
	if s.cfg.Desktop != nil {
		// In process: the app only; BMC hosts never reach Wails' handler.
		// The loopback listener: ticketed upgrades and the BMC proxy.
		s.handler = desktopRecover(s.logger, forwardedClient(nil, hostDispatch(s.origins, nil, app, nil)))
		return forwardedClient(nil, loopbackHandler(app, rt.isWebSocketRoute, s.tickets, s.cfg.BMC, bmc, s.cfg.DesktopDirectSockets))
	}
	h := forwardedClient(s.cfg.TrustedProxies, hostDispatch(s.origins, s.cfg.BMC, app, bmc))
	if s.cfg.TLSCertificate == nil && len(s.cfg.TrustedProxies) > 0 {
		// Plain HTTP behind a proxy: only the proxy (and loopback) is served.
		h = proxyOnly(s.cfg.TrustedProxies, h)
	}
	return h
}

// endLocal ends everything the desktop's session ref holds open, at lock
// (T8.D2 Decision 6): terminals, SFTP connections, port forwards and BMC
// proxy sessions at once, rather than at their next recheck. The
// secondary windows close, and the tickets moving between windows are
// dropped (T9.2c).
func (s *Server) endLocal(ref string) {
	s.endAsked(desktopKeySession)
	s.asked.closeSession("")
	s.confirmed.drop(ref)
	s.dropRekey()
	s.closeTools(ref)
	if s.tickets != nil {
		s.tickets.clear()
	}
	s.handoffs.clear()
	placed := s.saves.lock()
	s.endAssistant(ref)
	if s.cfg.Team != nil {
		// No session on another server outlives the lock. Beside the rest, so
		// that an unreachable one delays nothing here.
		go s.cfg.Team.CloseAll()
	}
	wait := s.jobs.EndSession(ref)
	s.forwards.closeSession(ref)
	if s.cfg.Serial != nil {
		// Lock releases every port at once, before the terminals end by themselves,
		// so the sessions end as locked.
		if err := s.cfg.Serial.CloseAll(serialx.EndLocked); err != nil {
			s.logger.Error("closing serial ports", "err", err)
		}
	}
	if s.cfg.LocalTerminal != nil {
		s.cfg.LocalTerminal.CloseAll("locked")
	}
	if s.cfg.RDPClient != nil {
		s.cfg.RDPClient.CloseAll()
	}
	s.terminals.closeSession(ref)
	if s.cfg.BMC != nil {
		s.cfg.BMC.EndAppSession(context.Background(), ref)
	}
	if s.cfg.DesktopWindows != nil {
		s.cfg.DesktopWindows.CloseAll()
	}
	// Last, so that a transfer's cleanup holds nothing else open.
	wait()
	placed()
	s.files.closeSession(ref)
	if s.cfg.LocalFiles != nil {
		s.cfg.LocalFiles.CloseAll()
	}
}

// endAsked forgets what a session was asked for: the keys it opened, and
// logins that wait for their connection.
func (s *Server) endAsked(ref string) {
	s.asked.closeSession(ref)
	if s.cfg.Credentials != nil {
		s.cfg.Credentials.EndKeySession(ref)
	}
}

// closeTools ends the server tools' connections of a session at Lock.
func (s *Server) closeTools(ref string) {
	if s.cfg.ServerTools != nil {
		go s.cfg.ServerTools.CloseSession(ref)
	}
}

// endAssistant stops the assistant requests of a session that ended.
func (s *Server) endAssistant(ref string) {
	if s.cfg.Assistant != nil {
		s.cfg.Assistant.EndSession(ref)
	}
}

// denyAll is the Authorizer used when none is configured.
type denyAll struct{}

func (denyAll) Authorize(context.Context, string, rbac.Permission, string) error {
	return rbac.ErrForbidden
}

// healthBody is the whole answer of /healthz and /readyz: one status and
// the vault's state, nothing else (T7.1 Decisions 1-3, T54).
type healthBody struct {
	Status string `json:"status"`
	Vault  string `json:"vault"`
}

// vaultHealth reads the vault's state as "sealed" or "unsealed". An
// uninitialized vault is "sealed", so the answer never says whether setup
// is complete.
//
// The answer is cached for healthCacheFor, so unauthenticated probes cost
// at most one database read a second, and a failure is logged only when
// the state changes, so probes cannot flood the log (T54).
func (s *Server) vaultHealth(ctx context.Context) (string, bool) {
	h := &s.health
	h.mu.Lock()
	defer h.mu.Unlock()
	now := s.cfg.Now()
	if !h.at.IsZero() && now.Sub(h.at) < healthCacheFor && !now.Before(h.at) {
		return h.state, h.ok
	}
	state, ok := "sealed", true
	st, err := s.cfg.Vault.Status(ctx)
	switch {
	case err != nil:
		state, ok = "unknown", false
		if h.ok || h.at.IsZero() {
			s.logger.Warn("health check could not read the vault status", "err", err)
		}
	case st.State == vault.StateUnsealed:
		state = "unsealed"
	}
	h.state, h.ok, h.at = state, ok, now
	return state, ok
}

// healthCacheFor is how long a health answer is reused.
const healthCacheFor = time.Second

// healthCache holds the last health answer.
type healthCache struct {
	mu    sync.Mutex
	at    time.Time
	state string
	ok    bool
}

// handleHealthz is liveness: 200 while the server runs and can read its
// database, sealed or not, since a restart would not unseal it.
func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	state, ok := s.vaultHealth(r.Context())
	if !ok {
		writeHealth(w, http.StatusServiceUnavailable, healthBody{Status: "error", Vault: state})
		return
	}
	writeHealth(w, http.StatusOK, healthBody{Status: "ok", Vault: state})
}

// handleReadyz is readiness: 200 only while the vault is unsealed.
func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	state, ok := s.vaultHealth(r.Context())
	switch {
	case !ok:
		writeHealth(w, http.StatusServiceUnavailable, healthBody{Status: "error", Vault: state})
	case state != "unsealed":
		writeHealth(w, http.StatusServiceUnavailable, healthBody{Status: "sealed", Vault: state})
	default:
		writeHealth(w, http.StatusOK, healthBody{Status: "ready", Vault: state})
	}
}

func writeHealth(w http.ResponseWriter, code int, b healthBody) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, code, b)
}

// RequestCounts counts the requests the server answered, by side. Only
// fixed sides exist, so the metric's cardinality is bounded (T55).
type RequestCounts struct {
	app, bmc atomic.Uint64
}

// App returns the number of requests for the app's own host names.
func (c *RequestCounts) App() uint64 { return c.app.Load() }

// BMC returns the number of requests for BMC proxy host names.
func (c *RequestCounts) BMC() uint64 { return c.bmc.Load() }

func countRequests(n *atomic.Uint64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		next.ServeHTTP(w, r)
	})
}

// Run listens on the configured address and serves until ctx is cancelled.
func (s *Server) Run(ctx context.Context) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.cfg.Addr)
	if err != nil {
		return fmt.Errorf("listening on %s: %w", s.cfg.Addr, err)
	}
	return s.Serve(ctx, ln)
}

// Serve serves on ln until ctx is cancelled, then shuts down gracefully
// within ShutdownTimeout. It returns nil after a clean shutdown.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	// Decide once, before serving: net/http sets up HTTP/2 on the server
	// (and its TLS config) inside Serve, so reading those fields afterwards
	// would race.
	useTLS := s.cfg.TLSCertificate != nil
	if s.cfg.Desktop != nil {
		a := ln.Addr().String()
		s.loopback.Store(&a)
	}
	errCh := make(chan error, 1)
	go func() {
		if useTLS {
			errCh <- s.srv.ServeTLS(ln, "", "")
			return
		}
		errCh <- s.srv.Serve(ln)
	}()
	s.logger.Info("server started", "addr", ln.Addr().String(), "tls", useTLS)
	bmcCtx, stopBMC := context.WithCancel(ctx)
	defer stopBMC()
	if s.cfg.BMC != nil {
		go s.cfg.BMC.Run(bmcCtx)
	}

	select {
	case err := <-errCh:
		return fmt.Errorf("serving: %w", err)
	case <-ctx.Done():
	}

	s.logger.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ShutdownTimeout)
	defer cancel()
	// Shutdown does not wait for hijacked connections: end the terminals
	// and wait for their end events.
	s.terminals.closeAll()
	defer s.terminals.wait(shutdownCtx)
	s.jobs.Close(shutdownCtx)
	s.files.closeAll()
	defer s.files.wait(shutdownCtx)
	s.forwards.closeAll()
	defer s.forwards.wait(shutdownCtx)
	if s.cfg.BMC != nil {
		stopBMC()
		s.cfg.BMC.Close(shutdownCtx)
		defer s.cfg.BMC.Wait(shutdownCtx)
	}
	if err := s.srv.Shutdown(shutdownCtx); err != nil {
		_ = s.srv.Close()
		return fmt.Errorf("shutting down: %w", err)
	}
	if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serving: %w", err)
	}
	s.logger.Info("server stopped")
	return nil
}
