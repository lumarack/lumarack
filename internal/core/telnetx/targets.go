package telnetx

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/id"
)

// Target is one Telnet target of a host.
type Target struct {
	ID, HostID string
	Address    string
	Port       int
	CreatedAt  string
}

// TargetUpdate holds the fields to change; nil leaves a field as it is.
type TargetUpdate struct {
	Address *string
	Port    *int
}

// checkAddress cleans addr as inventory does for endpoints (an IP address
// that DeniedAddr allows or a DNS name, never a URL, port or user name)
// and refuses an IP address of the server itself. A name is checked again
// on every dial, after resolution.
func (s *Service) checkAddress(ctx context.Context, addr string) (string, error) {
	clean, err := inventory.CleanAddress(addr)
	if err != nil {
		return "", ErrInvalidAddress
	}
	if ip, err := netip.ParseAddr(clean); err == nil {
		self, err := s.selfAddrs(ctx)
		if err != nil {
			return "", err
		}
		if self(ip) {
			return "", ErrDeniedAddress
		}
	}
	return clean, nil
}

// selfAddrs returns a test for the server's own addresses: its interface
// addresses (Own) exactly, and every address inside a Reserved prefix (the
// configured listen and advertised addresses, trusted proxies and, in a
// container, the default gateway). Addresses are compared unmapped and
// without zones.
func (s *Service) selfAddrs(ctx context.Context) (func(netip.Addr) bool, error) {
	if s.cfg.Own == nil {
		return nil, errors.New("listing interface addresses: not configured")
	}
	prefixes, err := s.cfg.Own()
	if err != nil {
		return nil, fmt.Errorf("listing interface addresses: %w", err)
	}
	own := make(map[netip.Addr]bool, len(prefixes))
	for _, p := range prefixes {
		own[p.Addr().WithZone("").Unmap()] = true
	}
	var reserved []netip.Prefix
	if s.cfg.Reserved != nil {
		got, err := s.cfg.Reserved(ctx)
		if err != nil {
			return nil, fmt.Errorf("listing reserved addresses: %w", err)
		}
		for _, p := range got {
			reserved = append(reserved, unmapPrefix(p))
		}
	}
	return func(a netip.Addr) bool {
		a = a.WithZone("").Unmap()
		if own[a] {
			return true
		}
		for _, p := range reserved {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}, nil
}

// unmapPrefix returns p masked, with an IPv4-mapped address as IPv4.
func unmapPrefix(p netip.Prefix) netip.Prefix {
	a := p.Addr().WithZone("")
	if a.Is4In6() {
		return netip.PrefixFrom(a.Unmap(), max(p.Bits()-96, 0)).Masked()
	}
	return netip.PrefixFrom(a, p.Bits()).Masked()
}

func validPort(p int) bool { return p >= 1 && p <= 65535 }

func targetDetails(ev *audit.Event, t Target) {
	ev.Details["host"], ev.Details["address"], ev.Details["port"] = auditID(t.HostID), t.Address, t.Port
}

// CreateTarget adds a Telnet target to a host of the workspace. Only
// workspace admins may (manage_workspace, T9.7 Decision 1), and only while
// the policy is on. Port 0 means 23. Audited as telnet.target.create,
// refusals included.
func (s *Service) CreateTarget(ctx context.Context, actorID, workspaceID, hostID, address string, port int) (Target, error) {
	t := Target{ID: id.New(), HostID: hostID, Port: port}
	if t.Port == 0 {
		t.Port = DefaultPort
	}
	ev := newEvent(ActionTargetCreate, actorID, workspaceID, "telnet:"+t.ID)
	ev.Details["host"] = auditID(hostID)
	if err := s.authorize(ctx, actorID, rbac.PermManageWorkspace, workspaceID); err != nil {
		return Target{}, s.failure(ctx, ev, err)
	}
	if !validPort(t.Port) {
		return Target{}, s.failure(ctx, ev, ErrInvalidPort)
	}
	var err error
	if t.Address, err = s.checkAddress(ctx, address); err != nil {
		return Target{}, s.failure(ctx, ev, err)
	}
	if err := s.hostExists(ctx, workspaceID, hostID); err != nil {
		return Target{}, s.failure(ctx, ev, err)
	}
	t.CreatedAt = s.now()
	err = s.write(ctx, ev, func(tx *sql.Tx, ev *audit.Event) error {
		targetDetails(ev, t)
		if err := s.enabled(ctx, tx, workspaceID); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM telnet_endpoints WHERE workspace_id = ? AND host_id = ?`,
			workspaceID, hostID).Scan(&n); err != nil {
			return fmt.Errorf("counting telnet targets: %w", err)
		}
		if n >= MaxTargets {
			return ErrTooManyTargets
		}
		// The composite foreign key refuses a host of another workspace.
		if _, err := tx.ExecContext(ctx, `INSERT INTO telnet_endpoints (id, workspace_id, host_id, address, port, created_at)
			VALUES (?, ?, ?, ?, ?, ?)`, t.ID, workspaceID, hostID, t.Address, t.Port, t.CreatedAt); err != nil {
			return fmt.Errorf("creating telnet target: %w", err)
		}
		return nil
	})
	if err != nil {
		return Target{}, err
	}
	return t, nil
}

// hostExists refuses with ErrNotFound unless hostID is a host of the
// workspace.
func (s *Service) hostExists(ctx context.Context, workspaceID, hostID string) error {
	_, _, err := s.cfg.Inventory.Host(ctx, workspaceID, hostID)
	if errors.Is(err, inventory.ErrNotFound) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("reading host: %w", err)
	}
	return nil
}

// UpdateTarget changes a target's address or port (manage_workspace),
// only while the policy is on. Audited as telnet.target.update with the
// old and new address and port.
func (s *Service) UpdateTarget(ctx context.Context, actorID, workspaceID, hostID, targetID string, u TargetUpdate) (Target, error) {
	ev := newEvent(ActionTargetUpdate, actorID, workspaceID, "telnet:"+auditID(targetID))
	ev.Details["host"] = auditID(hostID)
	if err := s.authorize(ctx, actorID, rbac.PermManageWorkspace, workspaceID); err != nil {
		return Target{}, s.failure(ctx, ev, err)
	}
	var addr string
	if u.Address != nil {
		var err error
		if addr, err = s.checkAddress(ctx, *u.Address); err != nil {
			return Target{}, s.failure(ctx, ev, err)
		}
	}
	if u.Port != nil && !validPort(*u.Port) {
		return Target{}, s.failure(ctx, ev, ErrInvalidPort)
	}
	var t Target
	err := s.write(ctx, ev, func(tx *sql.Tx, ev *audit.Event) error {
		if err := s.enabled(ctx, tx, workspaceID); err != nil {
			return err
		}
		var err error
		if t, err = target(ctx, tx, workspaceID, hostID, targetID); err != nil {
			return err
		}
		ev.Details["old_address"], ev.Details["old_port"] = t.Address, t.Port
		if u.Address != nil {
			t.Address = addr
		}
		if u.Port != nil {
			t.Port = *u.Port
		}
		targetDetails(ev, t)
		if _, err := tx.ExecContext(ctx, `UPDATE telnet_endpoints SET address = ?, port = ?
			WHERE id = ? AND workspace_id = ? AND host_id = ?`, t.Address, t.Port, t.ID, workspaceID, hostID); err != nil {
			return fmt.Errorf("updating telnet target: %w", err)
		}
		return nil
	})
	if err != nil {
		return Target{}, err
	}
	return t, nil
}

// DeleteTarget deletes a target (manage_workspace), also while the policy
// is off. Audited as telnet.target.delete.
func (s *Service) DeleteTarget(ctx context.Context, actorID, workspaceID, hostID, targetID string) error {
	ev := newEvent(ActionTargetDelete, actorID, workspaceID, "telnet:"+auditID(targetID))
	ev.Details["host"] = auditID(hostID)
	if err := s.authorize(ctx, actorID, rbac.PermManageWorkspace, workspaceID); err != nil {
		return s.failure(ctx, ev, err)
	}
	return s.write(ctx, ev, func(tx *sql.Tx, ev *audit.Event) error {
		t, err := target(ctx, tx, workspaceID, hostID, targetID)
		if err != nil {
			return err
		}
		targetDetails(ev, t)
		if _, err := tx.ExecContext(ctx, `DELETE FROM telnet_endpoints WHERE id = ? AND workspace_id = ? AND host_id = ?`,
			t.ID, workspaceID, hostID); err != nil {
			return fmt.Errorf("deleting telnet target: %w", err)
		}
		return nil
	})
}

// Targets lists a host's Telnet targets. The caller checks view.
func (s *Service) Targets(ctx context.Context, workspaceID, hostID string) ([]Target, error) {
	rows, err := s.cfg.DB.QueryContext(ctx, `SELECT id, host_id, address, port, created_at FROM telnet_endpoints
		WHERE workspace_id = ? AND host_id = ? ORDER BY address, port, id`, workspaceID, hostID)
	if err != nil {
		return nil, fmt.Errorf("listing telnet targets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Target{}
	for rows.Next() {
		var t Target
		if err := rows.Scan(&t.ID, &t.HostID, &t.Address, &t.Port, &t.CreatedAt); err != nil {
			return nil, fmt.Errorf("listing telnet targets: %w", err)
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing telnet targets: %w", err)
	}
	return out, nil
}

// Target reads one target of a host of the workspace. The caller checks
// view.
func (s *Service) Target(ctx context.Context, workspaceID, hostID, targetID string) (Target, error) {
	return target(ctx, s.cfg.DB, workspaceID, hostID, targetID)
}

type queryRower interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func target(ctx context.Context, q queryRower, workspaceID, hostID, targetID string) (Target, error) {
	var t Target
	err := q.QueryRowContext(ctx, `SELECT id, host_id, address, port, created_at FROM telnet_endpoints
		WHERE id = ? AND workspace_id = ? AND host_id = ?`, targetID, workspaceID, hostID).
		Scan(&t.ID, &t.HostID, &t.Address, &t.Port, &t.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Target{}, ErrNotFound
	}
	if err != nil {
		return Target{}, fmt.Errorf("reading telnet target: %w", err)
	}
	return t, nil
}
