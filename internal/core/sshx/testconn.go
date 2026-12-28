package sshx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Testing a connection before a host is saved (R0.10, T107). The address is
// checked like an endpoint's, the connection is opened, and for SSH the
// host key is read in a handshake that stops before authentication. No
// credential is offered to the address, and nothing is pinned or stored: the
// admin's confirmation after saving stays the only way to trust a key.

// ActionConnectionTest is the audit action of a connection test.
const ActionConnectionTest = "ssh.connection.test"

// maxKnownPins bounds the pinned keys compared with a tested address.
const maxKnownPins = 16

// TestRequest names what to test. SSH asks for the host key; JumpHostID, if
// set, is a host of the workspace to go through, as the new host would.
type TestRequest struct {
	Address    string
	Port       int
	SSH        bool
	JumpHostID string
}

// TestResult is what was found. Fingerprint and KeyType are empty unless
// SSH. SameKeyAs and OtherKeyThan name hosts of the workspace that have the
// same address and port pinned with this key, or with another one.
type TestResult struct {
	Fingerprint, KeyType    string
	SameKeyAs, OtherKeyThan []string
}

// TestConnection opens a connection to an address that is not saved yet. It
// needs connect and edit on the whole workspace, so folder-scoped members
// never probe, and an unsealed vault, since a jump host authenticates (G9).
// Jump hosts are connected as for any session: each one's pinned key before
// its credential (G7). Every outcome is audited.
func (s *Service) TestConnection(ctx context.Context, actorID, workspaceID string, req TestRequest) (TestResult, error) {
	ev := newEvent(ActionConnectionTest, actorID, workspaceID, "")
	ev.Target = "workspace:" + auditID(workspaceID)
	res, err := s.testConnection(ctx, actorID, workspaceID, req, &ev)
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if err != nil {
		return TestResult{}, s.auditFailure(ctx, ev, err)
	}
	if aerr := s.audit.Append(wctx, ev); aerr != nil {
		return TestResult{}, fmt.Errorf("writing audit event: %w", aerr)
	}
	return res, nil
}

func (s *Service) testConnection(ctx context.Context, actorID, workspaceID string, req TestRequest, ev *auditEvent) (TestResult, error) {
	for _, perm := range []rbac.Permission{rbac.PermConnect, rbac.PermEdit} {
		if err := s.authorize(ctx, actorID, perm, workspaceID); err != nil {
			return TestResult{}, err
		}
	}
	address, err := inventory.CleanAddress(req.Address)
	if err != nil || req.Port < 1 || req.Port > 65535 {
		return TestResult{}, ErrDeniedAddress
	}
	ev.Details["address"], ev.Details["port"] = address, req.Port
	if err := s.unsealed(ctx); err != nil {
		return TestResult{}, err
	}
	target := net.JoinHostPort(address, strconv.Itoa(req.Port))
	var conn net.Conn
	var also []io.Closer
	if req.JumpHostID == "" {
		addrs, err := s.resolve(ctx, address)
		if err != nil {
			return TestResult{}, err
		}
		var dialed string
		if conn, dialed, err = s.dialTCP(ctx, addrs, req.Port); err != nil {
			return TestResult{}, err
		}
		ev.Details["dialed"] = dialed
	} else {
		if ip, err := netip.ParseAddr(address); err == nil && (ip.Zone() != "" || inventory.DeniedAddr(ip)) {
			return TestResult{}, ErrDeniedAddress
		}
		ev.Details["jump_host"] = auditID(req.JumpHostID)
		jc, err := s.connectHost(ctx, actorID, workspaceID, req.JumpHostID)
		if err != nil {
			return TestResult{}, err
		}
		defer func() { _ = jc.Close() }()
		dctx, cancel := context.WithTimeout(ctx, DialTimeout)
		conn, err = jc.client.DialContext(dctx, "tcp", target)
		cancel()
		if err != nil {
			return TestResult{}, ErrUnreachable
		}
		also = append(also, jc.first())
	}
	if !req.SSH {
		_ = conn.Close()
		return TestResult{}, nil
	}
	kc := s.probe(ctx, conn, target, nil, also...)
	if kc.seen == nil {
		return TestResult{}, early(kc.ended)
	}
	if errors.Is(kc.result, ErrHostKeyType) {
		return TestResult{}, ErrHostKeyType
	}
	res := TestResult{Fingerprint: ssh.FingerprintSHA256(kc.seen), KeyType: kc.seen.Type()}
	ev.Details["fingerprint"], ev.Details["key_type"] = res.Fingerprint, res.KeyType
	if res.SameKeyAs, res.OtherKeyThan, err = s.compareKey(ctx, workspaceID, address, req.Port, kc.seen.Marshal()); err != nil {
		return TestResult{}, err
	}
	return res, nil
}

// connectHost opens a session on a host with exactly one SSH endpoint, to
// go through it.
func (s *Service) connectHost(ctx context.Context, actorID, workspaceID, hostID string) (*Client, error) {
	_, eps, err := s.inv.Host(ctx, workspaceID, hostID)
	if errors.Is(err, inventory.ErrNotFound) {
		return nil, ErrJumpChain
	}
	if err != nil {
		return nil, fmt.Errorf("reading jump host: %w", err)
	}
	endpointID, n := "", 0
	for _, e := range eps {
		if e.Kind == "ssh" {
			endpointID, n = e.ID, n+1
		}
	}
	if n != 1 {
		return nil, ErrJumpChain
	}
	return s.connect(ctx, actorID, workspaceID, hostID, hostID, endpointID, opening{})
}

// compareKey names the workspace's hosts whose confirmed key at address and
// port is, or is not, the key seen.
func (s *Service) compareKey(ctx context.Context, workspaceID, address string, port int, key []byte) (same, other []string, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT h.name, k.pinned_key FROM ssh_host_keys k
		JOIN endpoints e ON e.id = k.endpoint_id JOIN hosts h ON h.id = e.host_id
		WHERE h.workspace_id = ? AND e.address = ? AND e.port = ? AND k.pinned_key IS NOT NULL
		ORDER BY host_order(h.name) LIMIT ?`, workspaceID, address, port, maxKnownPins)
	if err != nil {
		return nil, nil, fmt.Errorf("reading host keys: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var name string
		var pinned []byte
		if err := rows.Scan(&name, &pinned); err != nil {
			return nil, nil, fmt.Errorf("reading host keys: %w", err)
		}
		if keysEqual(pinned, key) {
			same = append(same, name)
		} else {
			other = append(other, name)
		}
	}
	return same, other, rows.Err()
}
