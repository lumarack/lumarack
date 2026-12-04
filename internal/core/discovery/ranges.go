package discovery

import (
	"context"
	"database/sql"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Range is a CIDR range a workspace admin allowed discovery to scan
// (T5.3 Decision 4).
type Range struct {
	CIDR      netip.Prefix
	CreatedAt time.Time
	CreatedBy string
}

// ParseRange parses an allowed range: a canonical prefix of IPv4 /8 to
// /32 or IPv6 /32 to /128 whose first and last addresses
// inventory.DeniedAddr does not refuse. So loopback, link-local,
// multicast and 0.0.0.0/8 ranges, and 0.0.0.0/0, are impossible.
func ParseRange(s string) (netip.Prefix, error) {
	p, err := ParseCIDR(s)
	if err != nil {
		return netip.Prefix{}, ErrInvalidRange
	}
	if p.Addr().Is4() && p.Bits() < 8 || p.Addr().Is6() && p.Bits() < 32 ||
		inventory.DeniedAddr(p.Addr()) || inventory.DeniedAddr(lastOf(p)) {
		return netip.Prefix{}, ErrInvalidRange
	}
	return p, nil
}

// lastOf is the highest address of p, IPv4 or IPv6.
func lastOf(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// Ranges lists the workspace's allowed ranges for a user with edit, so
// operators know what they may scan.
func (s *Service) Ranges(ctx context.Context, actorID, workspaceID string) ([]Range, error) {
	if err := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermEdit, workspaceID); err != nil {
		return nil, err
	}
	return s.ranges(ctx, workspaceID)
}

func (s *Service) ranges(ctx context.Context, workspaceID string) ([]Range, error) {
	rows, err := s.cfg.DB.QueryContext(ctx, `SELECT cidr, created_at, created_by FROM discovery_ranges
		WHERE workspace_id = ? ORDER BY created_at, cidr`, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("listing ranges: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Range{}
	for rows.Next() {
		var c string
		var at sql.NullString
		var r Range
		if err := rows.Scan(&c, &at, &r.CreatedBy); err != nil {
			return nil, fmt.Errorf("listing ranges: %w", err)
		}
		if r.CIDR, err = netip.ParsePrefix(c); err != nil {
			continue
		}
		r.CreatedAt = parseStamp(at)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing ranges: %w", err)
	}
	return out, nil
}

// AddRange allows cidr for the workspace's scans. Only a workspace admin
// (manage_workspace) may; every attempt is audited as discovery.range.add.
func (s *Service) AddRange(ctx context.Context, actorID, workspaceID, cidr string) (Range, error) {
	ev := event(ActionRangeAdd, actorID, workspaceID, "workspace:")
	p, perr := ParseRange(cidr)
	if perr == nil {
		ev.Details["cidr"] = p.String()
	}
	if validID(workspaceID) {
		ev.Target += workspaceID
	}
	if reason, err := s.authorize(ctx, actorID, workspaceID, rbac.PermManageWorkspace, &ev); err != nil {
		return Range{}, s.refused(ctx, ev, reason, err)
	}
	if perr != nil {
		return Range{}, s.refused(ctx, ev, "invalid", perr)
	}
	r := Range{CIDR: p, CreatedAt: s.cfg.Now().UTC(), CreatedBy: actorID}
	err := s.rangeTx(ctx, func(tx *sql.Tx) (string, error) {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM discovery_ranges WHERE workspace_id = ?`,
			workspaceID).Scan(&n); err != nil {
			return "error", fmt.Errorf("counting ranges: %w", err)
		}
		if n >= MaxRanges {
			return "too_many", ErrTooManyRanges
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO discovery_ranges (workspace_id, cidr, created_at, created_by)
			VALUES (?, ?, ?, ?)`, workspaceID, p.String(), stamp(r.CreatedAt), actorID); err != nil {
			if strings.Contains(err.Error(), "UNIQUE") {
				return "exists", ErrRangeExists
			}
			return "error", fmt.Errorf("adding range: %w", err)
		}
		return "", nil
	}, ev)
	if err != nil {
		return Range{}, err
	}
	return r, nil
}

// RemoveRange removes an allowed range. A scan in flight goes on. Only a
// workspace admin may; every attempt is audited.
func (s *Service) RemoveRange(ctx context.Context, actorID, workspaceID, cidr string) error {
	ev := event(ActionRangeRemove, actorID, workspaceID, "workspace:")
	p, perr := ParseCIDR(cidr)
	if perr == nil {
		ev.Details["cidr"] = p.String()
	}
	if validID(workspaceID) {
		ev.Target += workspaceID
	}
	if reason, err := s.authorize(ctx, actorID, workspaceID, rbac.PermManageWorkspace, &ev); err != nil {
		return s.refused(ctx, ev, reason, err)
	}
	if perr != nil {
		return s.refused(ctx, ev, "not_found", ErrNotFound)
	}
	return s.rangeTx(ctx, func(tx *sql.Tx) (string, error) {
		res, err := tx.ExecContext(ctx, `DELETE FROM discovery_ranges WHERE workspace_id = ? AND cidr = ?`,
			workspaceID, p.String())
		if err != nil {
			return "error", fmt.Errorf("removing range: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return "not_found", ErrNotFound
		}
		return "", nil
	}, ev)
}

// rangeTx runs fn and commits it with ev as a success, or audits the
// failure with fn's reason.
func (s *Service) rangeTx(ctx context.Context, fn func(*sql.Tx) (string, error), ev audit.Event) error {
	tx, err := s.cfg.DB.BeginTx(ctx, nil)
	if err != nil {
		return s.record(ctx, ev, "error", fmt.Errorf("starting transaction: %w", err))
	}
	defer func() { _ = tx.Rollback() }()
	if reason, err := fn(tx); err != nil {
		_ = tx.Rollback()
		return s.record(ctx, ev, reason, err)
	}
	ev.Result = "success"
	return s.commit(ctx, tx, ev)
}
