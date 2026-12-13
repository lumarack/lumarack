// Package vmedia serves virtual media images to BMCs (T9.9a; T78): a
// library of image files from operator-configured directories, and a
// separate listener that serves one image to one BMC address through a
// tokenised, time-bound, read-only URL.
//
// The package checks no permissions: the Redfish service that issues and
// revokes tokens does that (T9.9b). The listener uses no secret and keeps
// serving while the vault is sealed (G9). Tokens, their hashes and URLs
// that carry them are never logged, audited or put in errors.
package vmedia

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
)

// Auditor writes audit events.
type Auditor interface {
	Append(ctx context.Context, e audit.Event) error
}

// Endpoints reads a BMC endpoint's current address, for no user. It
// returns ErrEndpointGone (or an error wrapping a not-found sentinel the
// caller maps to it) when the endpoint no longer exists.
type Endpoints interface {
	BMCEndpointAddress(ctx context.Context, workspaceID, endpointID string) (string, error)
}

// ErrEndpointGone is what an Endpoints lookup returns, wrapped or not, for
// an endpoint that no longer exists. Config.Gone names the inventory's own
// sentinel.
var ErrEndpointGone = errors.New("endpoint not found")

// Resolver resolves an endpoint's DNS name once, when a token is issued.
type Resolver func(ctx context.Context, host string) ([]netip.Addr, error)

// Config configures the service.
type Config struct {
	DB        *sql.DB
	Audit     Auditor
	Endpoints Endpoints
	// Gone is the Endpoints sentinel for a missing endpoint; nil means
	// ErrEndpointGone.
	Gone error
	// Dirs are the image directories, absolute and already checked by the
	// operator configuration (T9 rules).
	Dirs []string
	// Scheme is "https" or "http"; PublicHost and Port build the URLs.
	Scheme     string
	PublicHost string
	Port       int
	// Resolve is net.DefaultResolver.LookupNetIP when nil.
	Resolve Resolver
	Logger  *slog.Logger
	// Now is time.Now when nil.
	Now func() time.Time
}

// Limits (T9.9 Decision 3).
const (
	DefaultTTL = 4 * time.Hour
	MinTTL     = time.Minute
	MaxTTL     = 24 * time.Hour
	// MaxTokens bounds live tokens across the server.
	MaxTokens = 10_000
	// maxSources bounds the addresses one endpoint name may resolve to.
	maxSources = 8
	// maxDirs bounds the configured directories.
	MaxDirs = 16
	// perTokenStreams and serverStreams bound concurrent reads.
	perTokenStreams = 4
	serverStreams   = 16
	// stallLimit ends a read whose client takes no data for this long.
	stallLimit = 60 * time.Second
	// sweepInterval is how often expired and orphaned tokens are revoked.
	sweepInterval = time.Minute
	// resolveTimeout bounds resolving an endpoint name at issue.
	resolveTimeout = 5 * time.Second
	// dbTimeout bounds each store write made outside a caller's context.
	dbTimeout = 5 * time.Second
)

// Refusal reasons counted in lumarack_vmedia_refused_total: a fixed list.
const (
	ReasonMethod  = "method"
	ReasonPath    = "path"
	ReasonSource  = "source"
	ReasonToken   = "token"
	ReasonExpired = "expired"
	ReasonRange   = "range"
	ReasonGone    = "gone"
	ReasonBusy    = "busy"
)

// Reasons lists the refusal reasons in a fixed order.
var Reasons = []string{ReasonMethod, ReasonPath, ReasonSource, ReasonToken, ReasonExpired, ReasonRange, ReasonGone,
	ReasonBusy}

// Service is the image library, the token store and the listener's
// handler.
type Service struct {
	cfg    Config
	dirs   []string
	logger *slog.Logger
	now    func() time.Time

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	hashMu  sync.Mutex
	hashes  map[file]hashState
	hashing map[file]bool
	hashSem chan struct{}

	mu      sync.Mutex
	byHash  map[[32]byte]*token
	byID    map[string]*token
	sources map[netip.Addr]int // live tokens per source address
	// pending holds revoked tokens whose row is not yet deleted and audited,
	// by ID; Sweep retries them (T9.9b review L3).
	pending map[string]*pendingRevoke

	streams atomic.Int64
	refused map[string]*atomic.Uint64
	// stall is the per-write limit (stallLimit; shorter in tests).
	stall time.Duration
	// closed is set by Close; reqWG counts requests in flight.
	closed bool
	reqWG  sync.WaitGroup
}

// New loads the live tokens from the store, revoking those that expired
// while the server was down, and returns the service. Run starts its
// expiry sweep; Close stops it.
func New(ctx context.Context, cfg Config) (*Service, error) {
	if cfg.DB == nil || cfg.Audit == nil || cfg.Endpoints == nil {
		return nil, errors.New("vmedia: DB, Audit and Endpoints are required")
	}
	if cfg.Scheme != "https" && cfg.Scheme != "http" {
		return nil, fmt.Errorf("vmedia: invalid scheme %q", cfg.Scheme)
	}
	if cfg.PublicHost == "" || cfg.Port < 1 || cfg.Port > 65535 {
		return nil, errors.New("vmedia: a public host and port are required")
	}
	if len(cfg.Dirs) == 0 || len(cfg.Dirs) > MaxDirs {
		return nil, fmt.Errorf("vmedia: want 1 to %d image directories", MaxDirs)
	}
	dirs := make([]string, 0, len(cfg.Dirs))
	for _, d := range cfg.Dirs {
		if !filepath.IsAbs(d) {
			return nil, fmt.Errorf("vmedia: image directory %q is not absolute", d)
		}
		dirs = append(dirs, filepath.Clean(d))
	}
	if cfg.Resolve == nil {
		cfg.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	if cfg.Gone == nil {
		cfg.Gone = ErrEndpointGone
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	sctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	s := &Service{
		cfg: cfg, dirs: dirs, logger: logger, now: cfg.Now, ctx: sctx, cancel: cancel,
		hashes: map[file]hashState{}, hashing: map[file]bool{}, hashSem: make(chan struct{}, hashWorkers),
		byHash: map[[32]byte]*token{}, byID: map[string]*token{}, sources: map[netip.Addr]int{},
		pending: map[string]*pendingRevoke{}, refused: map[string]*atomic.Uint64{}, stall: stallLimit,
	}
	for _, r := range Reasons {
		s.refused[r] = &atomic.Uint64{}
	}
	if err := s.load(ctx); err != nil {
		cancel()
		return nil, err
	}
	return s, nil
}

// Scheme is the listener's scheme: "https", or "http" when the operator
// opted into plain HTTP. The insert dialog warns about "http" (T9.9c).
func (s *Service) Scheme() string { return s.cfg.Scheme }

// Run revokes expired and orphaned tokens every minute until ctx ends or
// Close is called.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(sweepInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.ctx.Done():
			return
		case <-t.C:
			s.Sweep(ctx)
		}
	}
}

// Close refuses new requests, stops reads in flight and background
// hashing, and waits for both; call it after the listener has shut down.
func (s *Service) Close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.cancel() // every token's context derives from s.ctx
	s.reqWG.Wait()
	s.wg.Wait()
}

// Refused returns the refused-request counts by reason, for metrics.
func (s *Service) Refused() map[string]uint64 {
	out := make(map[string]uint64, len(s.refused))
	for r, c := range s.refused {
		out[r] = c.Load()
	}
	return out
}

func (s *Service) refuse(reason string) { s.refused[reason].Add(1) }

// url builds the image URL for a token: the only place the token appears
// outside the request path.
func (s *Service) url(tokenText, name string) string {
	return s.cfg.Scheme + "://" + net.JoinHostPort(s.cfg.PublicHost, strconv.Itoa(s.cfg.Port)) + "/vm/" + tokenText +
		"/" + name
}
