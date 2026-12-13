package vmedia

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/id"
)

// Audit actions (T9.9 Decision 7). Details never hold a token, its hash
// or a prefix of either, nor a URL that carries one.
const (
	ActionToken = "vmedia.token"
	ActionFetch = "vmedia.fetch"
)

// Revocation reasons recorded in vmedia.token events.
const (
	RevokeEject           = "eject"
	RevokeEndpoint        = "endpoint"
	RevokeExpired         = "expired"
	RevokeEndpointDeleted = "endpoint_deleted"
	RevokeEndpointMoved   = "endpoint_moved"
	// RevokeInsertFailed: the InsertMedia call that was to mount the
	// token's URL failed (T9.9b), so the token goes.
	RevokeInsertFailed = "insert_failed"
	// RevokeSlotReused: a new token was issued for the token's slot,
	// which the BMC showed empty (T9.9b).
	RevokeSlotReused = "slot_reused"
)

// maxEndpointTokens bounds one endpoint's live tokens, so one endpoint
// cannot fill MaxTokens (T9.9b review L2).
const maxEndpointTokens = 8

// maxSlot bounds a token's slot key.
const maxSlot = 129

// Sentinel errors callers branch on.
var (
	ErrNoImage   = errors.New("image not in the library")
	ErrTTL       = errors.New("token lifetime out of range")
	ErrAddress   = errors.New("endpoint address cannot be served")
	ErrEndpoint  = errors.New("BMC endpoint not found")
	ErrTooMany   = errors.New("too many live virtual media tokens")
	ErrNoToken   = errors.New("virtual media token not found")
	errBadRecord = errors.New("invalid token record")
)

// tokenBytes is the token length before base64url encoding.
const tokenBytes = 32

// SecretURL is an image URL that carries a token. It prints as
// "[redacted]" in logs, errors and JSON; Reveal returns the URL, for the
// Redfish insert call only (T9.9 Decision 5, M6).
type SecretURL struct{ s string }

// Reveal returns the URL with its token.
func (u SecretURL) Reveal() string { return u.s }

// String redacts the URL.
func (SecretURL) String() string { return "[redacted]" }

// GoString redacts the URL.
func (SecretURL) GoString() string { return "[redacted]" }

// LogValue redacts the URL.
func (SecretURL) LogValue() slog.Value { return slog.StringValue("[redacted]") }

// MarshalJSON redacts the URL.
func (SecretURL) MarshalJSON() ([]byte, error) { return []byte(`"[redacted]"`), nil }

// MarshalText redacts the URL.
func (SecretURL) MarshalText() ([]byte, error) { return []byte("[redacted]"), nil }

// IssueRequest asks for a token for one BMC endpoint of the workspace and
// one library image. The caller has checked the user's permission
// (T9.9b). The endpoint's address is read from inventory: an IP literal,
// or a DNS name resolved once here.
type IssueRequest struct {
	UserID, WorkspaceID, EndpointID string
	Image                           string
	// Slot is the slot the image is for, as "<system>/<slot>": an eject
	// of that slot revokes it (T9.9b).
	Slot string
	// TTL is the token's lifetime; 0 means DefaultTTL.
	TTL time.Duration
}

// Issued is a new token: ID is the random ID of its store row, not
// derived from the token, and safe to show and audit.
type Issued struct {
	ID      string
	URL     SecretURL
	Image   Image
	Scheme  string
	Expires time.Time
}

// token is a live token in memory.
type token struct {
	id, workspaceID, endpointID, endpointAddr, slot string
	sources                                         []netip.Addr
	f                                               file
	expires                                         time.Time
	hash                                            [32]byte
	streams                                         int
	fetched, firstPending                           bool
	bytes                                           atomic.Int64
	ctx                                             context.Context
	cancel                                          context.CancelFunc
}

// Issue creates a token for req and returns its URL. The image must be in
// the library now; the token is bound to its current size and
// modification time.
func (s *Service) Issue(ctx context.Context, req IssueRequest) (Issued, error) {
	ttl := req.TTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	if ttl < MinTTL || ttl > MaxTTL {
		return Issued{}, ErrTTL
	}
	if req.WorkspaceID == "" || req.EndpointID == "" || req.UserID == "" || len(req.Slot) > maxSlot {
		return Issued{}, errors.New("vmedia: user, workspace and endpoint are required")
	}
	im, ok := s.image(req.Image)
	if !ok {
		return Issued{}, ErrNoImage
	}
	address, err := s.cfg.Endpoints.BMCEndpointAddress(ctx, req.WorkspaceID, req.EndpointID)
	if errors.Is(err, s.cfg.Gone) || errors.Is(err, ErrEndpointGone) {
		return Issued{}, ErrEndpoint
	}
	if err != nil {
		return Issued{}, fmt.Errorf("issuing virtual media token: %w", err)
	}
	sources, err := s.resolve(ctx, address)
	if err != nil {
		return Issued{}, err
	}
	s.mu.Lock()
	full := len(s.byID) >= MaxTokens
	n := 0
	for _, t := range s.byID {
		if t.workspaceID == req.WorkspaceID && t.endpointID == req.EndpointID {
			n++
		}
	}
	full = full || n >= maxEndpointTokens
	s.mu.Unlock()
	if full {
		return Issued{}, ErrTooMany
	}

	var raw [tokenBytes]byte
	// crypto/rand.Read never returns an error; it crashes the program if
	// the system's randomness source fails.
	_, _ = rand.Read(raw[:])
	text := base64.RawURLEncoding.EncodeToString(raw[:])
	now := s.now().UTC()
	tok := &token{id: id.New(), workspaceID: req.WorkspaceID, endpointID: req.EndpointID, slot: req.Slot,
		endpointAddr: address, sources: sources, f: im.file(), expires: now.Add(ttl),
		hash: sha256.Sum256(raw[:])}
	clear(raw[:])

	tx, err := s.cfg.DB.BeginTx(ctx, nil)
	if err != nil {
		return Issued{}, fmt.Errorf("issuing virtual media token: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `INSERT INTO vmedia_tokens (id, token_hash, workspace_id, endpoint_id,
		endpoint_address, sources, dir, image, size, mtime_ns, created_by, created_at, expires_at, slot)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		tok.id, tok.hash[:], tok.workspaceID, tok.endpointID, tok.endpointAddr, joinAddrs(sources), tok.f.dir,
		tok.f.name, tok.f.size, tok.f.mtime, req.UserID, now.Format(time.RFC3339Nano),
		tok.expires.Format(time.RFC3339Nano), tok.slot); err != nil {
		return Issued{}, fmt.Errorf("issuing virtual media token: %w", err)
	}
	details := s.tokenDetails(tok, "issue")
	details["size"] = im.Size
	if im.SHA256 != "" {
		details["image_sha256"] = im.SHA256
	}
	if err := s.appendTx(ctx, tx, audit.Event{UserID: req.UserID, WorkspaceID: tok.workspaceID,
		Target: "endpoint:" + tok.endpointID, Action: ActionToken, Result: "success", Details: details}); err != nil {
		return Issued{}, err
	}
	if err := tx.Commit(); err != nil {
		return Issued{}, fmt.Errorf("issuing virtual media token: %w", err)
	}
	s.add(tok)
	return Issued{ID: tok.id, URL: SecretURL{s.url(text, tok.f.name)}, Image: im, Scheme: s.cfg.Scheme,
		Expires: tok.expires}, nil
}

// tokenDetails is a vmedia.token event's details: never the token.
func (s *Service) tokenDetails(tok *token, phase string) map[string]any {
	return map[string]any{"phase": phase, "token_id": tok.id, "endpoint_id": tok.endpointID,
		"image": tok.f.name, "scheme": s.cfg.Scheme, "expires_at": tok.expires.Format(time.RFC3339), "slot": tok.slot}
}

func (s *Service) appendTx(ctx context.Context, tx *sql.Tx, e audit.Event) error {
	if a, ok := s.cfg.Audit.(interface {
		AppendTx(context.Context, *sql.Tx, audit.Event) error
	}); ok {
		return a.AppendTx(ctx, tx, e)
	}
	return s.cfg.Audit.Append(ctx, e)
}

// add puts a committed token in memory.
func (s *Service) add(tok *token) {
	tok.ctx, tok.cancel = context.WithCancel(s.ctx)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byHash[tok.hash] = tok
	s.byID[tok.id] = tok
	for _, a := range tok.sources {
		s.sources[a]++
	}
}

// resolve turns an endpoint address into the source addresses a fetch
// must come from: the IP literal, or the name resolved once. Addresses
// that inventory.DeniedAddr refuses (loopback, unspecified, link-local,
// multicast and the like) are never accepted as a source.
func (s *Service) resolve(ctx context.Context, address string) ([]netip.Addr, error) {
	if address == "" {
		return nil, ErrAddress
	}
	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(address); err == nil {
		addrs = []netip.Addr{ip}
	} else {
		rctx, cancel := context.WithTimeout(ctx, resolveTimeout)
		defer cancel()
		if addrs, err = s.cfg.Resolve(rctx, address); err != nil {
			return nil, fmt.Errorf("%w: resolving the endpoint name failed", ErrAddress)
		}
	}
	var out []netip.Addr
	for _, a := range addrs {
		a = a.WithZone("").Unmap()
		if !a.IsValid() || inventory.DeniedAddr(a) {
			return nil, ErrAddress
		}
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	if len(out) == 0 || len(out) > maxSources {
		return nil, ErrAddress
	}
	return out, nil
}

func joinAddrs(addrs []netip.Addr) string {
	parts := make([]string, len(addrs))
	for i, a := range addrs {
		parts[i] = a.String()
	}
	return strings.Join(parts, ",")
}

// Revoke revokes a token of the workspace, as eject does. The caller has
// checked the user's permission (T9.9b).
func (s *Service) Revoke(ctx context.Context, userID, workspaceID, tokenID string) error {
	s.mu.Lock()
	tok := s.byID[tokenID]
	s.mu.Unlock()
	if tok == nil || tok.workspaceID != workspaceID {
		return ErrNoToken
	}
	return s.revoke(ctx, tok, userID, RevokeEject)
}

// RevokeEndpoint revokes every token of an endpoint of the workspace and
// returns how many it revoked.
func (s *Service) RevokeEndpoint(ctx context.Context, userID, workspaceID, endpointID string) (int, error) {
	n := 0
	for _, tok := range s.match(func(t *token) bool { return t.workspaceID == workspaceID && t.endpointID == endpointID }) {
		if err := s.revoke(ctx, tok, userID, RevokeEndpoint); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// RevokeSlot revokes every live token issued for slot ("<system>/<slot>")
// of an endpoint of the workspace, with reason, and returns their IDs.
func (s *Service) RevokeSlot(ctx context.Context, userID, workspaceID, endpointID, slot, reason string) ([]string, error) {
	var ids []string
	if slot == "" {
		return nil, nil
	}
	for _, tok := range s.match(func(t *token) bool {
		return t.workspaceID == workspaceID && t.endpointID == endpointID && t.slot == slot
	}) {
		if err := s.revoke(ctx, tok, userID, reason); err != nil {
			return ids, err
		}
		ids = append(ids, tok.id)
	}
	return ids, nil
}

// match returns the live tokens f selects.
func (s *Service) match(f func(*token) bool) []*token {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*token
	for _, t := range s.byID {
		if f(t) {
			out = append(out, t)
		}
	}
	return out
}

// revoke removes tok from memory, so no new fetch matches it and reads in
// flight stop, then deletes its row and records the revocation, with the
// total bytes served when it was fetched. A token already revoked is left
// alone.
func (s *Service) revoke(ctx context.Context, tok *token, userID, reason string) error {
	s.mu.Lock()
	if s.byID[tok.id] != tok {
		s.mu.Unlock()
		return nil
	}
	s.forget(tok)
	bytes := tok.bytes.Load()
	fetched := tok.fetched || tok.firstPending || bytes > 0
	s.mu.Unlock()
	tok.cancel()
	return s.recordRevoke(ctx, tok, userID, reason, fetched, bytes)
}

// forget removes tok from the maps. Called with mu held.
func (s *Service) forget(tok *token) {
	delete(s.byHash, tok.hash)
	delete(s.byID, tok.id)
	for _, a := range tok.sources {
		if s.sources[a]--; s.sources[a] <= 0 {
			delete(s.sources, a)
		}
	}
}

// recordRevoke deletes the token's row and writes its events. It runs to
// completion even when ctx is cancelled, so a revocation is always
// recorded.
func (s *Service) recordRevoke(ctx context.Context, tok *token, userID, reason string, fetched bool, bytes int64) error {
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), dbTimeout)
	defer cancel()
	tx, err := s.cfg.DB.BeginTx(wctx, nil)
	if err != nil {
		return fmt.Errorf("revoking virtual media token: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(wctx, `DELETE FROM vmedia_tokens WHERE id = ? AND workspace_id = ?`, tok.id,
		tok.workspaceID); err != nil {
		return fmt.Errorf("revoking virtual media token: %w", err)
	}
	details := s.tokenDetails(tok, "revoke")
	details["reason"] = reason
	ev := audit.Event{UserID: userID, WorkspaceID: tok.workspaceID, Target: "endpoint:" + tok.endpointID,
		Action: ActionToken, Result: "success", Details: details}
	if err := s.appendTx(wctx, tx, ev); err != nil {
		return err
	}
	if fetched {
		if err := s.appendTx(wctx, tx, audit.Event{WorkspaceID: tok.workspaceID, Target: "endpoint:" + tok.endpointID,
			Action: ActionFetch, Result: "success", Details: map[string]any{"phase": "total", "token_id": tok.id,
				"endpoint_id": tok.endpointID, "image": tok.f.name, "bytes": bytes}}); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("revoking virtual media token: %w", err)
	}
	return nil
}

// Sweep revokes tokens that expired, and tokens whose endpoint is gone or
// now has another address. Run calls it every minute.
func (s *Service) Sweep(ctx context.Context) {
	now := s.now()
	for _, tok := range s.match(func(*token) bool { return true }) {
		if ctx.Err() != nil {
			return
		}
		if !now.Before(tok.expires) {
			s.logRevokeErr(s.revoke(ctx, tok, "", RevokeExpired))
			continue
		}
		s.endpointCurrent(ctx, tok)
	}
}

// endpointCurrent reports whether tok's endpoint still exists with the
// address it had at issue; otherwise it revokes tok. A failed lookup
// fails closed without revoking.
func (s *Service) endpointCurrent(ctx context.Context, tok *token) bool {
	addr, err := s.cfg.Endpoints.BMCEndpointAddress(ctx, tok.workspaceID, tok.endpointID)
	switch {
	case errors.Is(err, s.cfg.Gone) || errors.Is(err, ErrEndpointGone):
		s.logRevokeErr(s.revoke(ctx, tok, "", RevokeEndpointDeleted))
		return false
	case err != nil:
		return false
	case addr != tok.endpointAddr:
		s.logRevokeErr(s.revoke(ctx, tok, "", RevokeEndpointMoved))
		return false
	}
	return true
}

func (s *Service) logRevokeErr(err error) {
	if err != nil {
		s.logger.Error("virtual media: recording a token revocation", "err", err)
	}
}

// load reads the live tokens from the store at startup, revoking those
// that expired while the server was down.
func (s *Service) load(ctx context.Context) error {
	// A system read across workspaces: every token is loaded with its own
	// workspace, and each later statement on it is scoped to that.
	rows, err := s.cfg.DB.QueryContext(ctx, `SELECT id, token_hash, workspace_id, endpoint_id, endpoint_address,
		sources, dir, image, size, mtime_ns, expires_at, first_fetch_at IS NOT NULL, bytes_served, slot
		FROM vmedia_tokens ORDER BY id LIMIT ?`, MaxTokens)
	if err != nil {
		return fmt.Errorf("loading virtual media tokens: %w", err)
	}
	var toks []*token
	for rows.Next() {
		var (
			t                token
			hash             []byte
			sources, expires string
			served           int64
		)
		if err := rows.Scan(&t.id, &hash, &t.workspaceID, &t.endpointID, &t.endpointAddr, &sources, &t.f.dir,
			&t.f.name, &t.f.size, &t.f.mtime, &expires, &t.fetched, &served, &t.slot); err != nil {
			_ = rows.Close()
			return fmt.Errorf("loading virtual media tokens: %w", err)
		}
		if err := t.parse(hash, sources, expires); err != nil {
			// A row this code did not write: drop it without serving it.
			s.logger.Warn("virtual media: dropping an invalid token row", "token_id", t.id)
			t.expires = time.Time{}
		}
		t.bytes.Store(served)
		toks = append(toks, &t)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("loading virtual media tokens: %w", err)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("loading virtual media tokens: %w", err)
	}
	now := s.now()
	for _, t := range toks {
		if !now.Before(t.expires) {
			t.ctx, t.cancel = context.WithCancel(s.ctx)
			if err := s.recordRevoke(ctx, t, "", RevokeExpired, t.fetched, t.bytes.Load()); err != nil {
				return err
			}
			t.cancel()
			continue
		}
		s.add(t)
	}
	return nil
}

// parse fills the fields read as text.
func (t *token) parse(hash []byte, sources, expires string) error {
	if len(hash) != len(t.hash) {
		return errBadRecord
	}
	copy(t.hash[:], hash)
	for _, p := range strings.Split(sources, ",") {
		a, err := netip.ParseAddr(p)
		if err != nil || inventory.DeniedAddr(a) {
			return errBadRecord
		}
		t.sources = append(t.sources, a)
	}
	exp, err := time.Parse(time.RFC3339Nano, expires)
	if err != nil {
		return errBadRecord
	}
	t.expires = exp
	if len(t.sources) == 0 || len(t.sources) > maxSources || !ValidImageName(t.f.name) {
		return errBadRecord
	}
	return nil
}

// recordFirst writes the token's vmedia.fetch event with phase first,
// with the source and the bytes written so far, at the first body bytes
// of its first successful GET. The event is written even when the token
// was revoked meanwhile; a failed write is retried at the next read.
func (s *Service) recordFirst(tok *token, src netip.Addr) {
	s.mu.Lock()
	if tok.fetched || tok.firstPending {
		s.mu.Unlock()
		return
	}
	tok.firstPending = true
	s.mu.Unlock()
	ok := s.writeFirst(tok, src)
	s.mu.Lock()
	tok.firstPending = false
	if ok {
		tok.fetched = true
	}
	s.mu.Unlock()
}

func (s *Service) writeFirst(tok *token, src netip.Addr) bool {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), dbTimeout)
	defer cancel()
	tx, err := s.cfg.DB.BeginTx(ctx, nil)
	if err != nil {
		s.logger.Warn("virtual media: recording a fetch", "token_id", tok.id, "err", err)
		return false
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `UPDATE vmedia_tokens SET first_fetch_at = coalesce(first_fetch_at, ?)
		WHERE id = ? AND workspace_id = ?`, s.now().UTC().Format(time.RFC3339Nano), tok.id, tok.workspaceID); err != nil {
		s.logger.Warn("virtual media: recording a fetch", "token_id", tok.id, "err", err)
		return false
	}
	if err := s.appendTx(ctx, tx, audit.Event{WorkspaceID: tok.workspaceID, Target: "endpoint:" + tok.endpointID,
		Action: ActionFetch, Result: "success", Details: map[string]any{"phase": "first", "token_id": tok.id,
			"endpoint_id": tok.endpointID, "image": tok.f.name, "source": src.String(),
			"bytes": tok.bytes.Load()}}); err != nil {
		s.logger.Warn("virtual media: recording a fetch", "token_id", tok.id, "err", err)
		return false
	}
	if err := tx.Commit(); err != nil {
		s.logger.Warn("virtual media: recording a fetch", "token_id", tok.id, "err", err)
		return false
	}
	return true
}

// persistBytes adds a finished read's bytes to the token's row, so the
// total survives a restart. The in-memory total is counted per write.
func (s *Service) persistBytes(tok *token, n int64) {
	if n <= 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(s.ctx), dbTimeout)
	defer cancel()
	if _, err := s.cfg.DB.ExecContext(ctx, `UPDATE vmedia_tokens SET bytes_served = bytes_served + ?
		WHERE id = ? AND workspace_id = ?`, n, tok.id, tok.workspaceID); err != nil {
		s.logger.Warn("virtual media: recording bytes served", "token_id", tok.id, "err", err)
	}
}
