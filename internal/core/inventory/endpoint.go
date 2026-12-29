package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/id"
)

// Endpoint is one way to reach a host. TLSFingerprint is the pinned
// certificate or host key; it is never set through this service and is
// cleared when the address or port changes.
type Endpoint struct {
	ID             string
	HostID         string
	Kind           string
	Address        string
	Port           int
	Driver         string
	TLSFingerprint string
	// ExperimentalLogin lets a driver that no real card has been tried with
	// log in to this BMC (T173).
	ExperimentalLogin bool
	// Former is the pin the endpoint had before its address or port changed.
	Former *FormerPin
	Remote
}

// FormerPin is the confirmed key or certificate of an endpoint's earlier
// address. It is information for whoever confirms the new one and is never
// trusted by itself (R0.13, T161).
type FormerPin struct {
	Fingerprint string
	Address     string
	Port        int
	RemovedAt   time.Time
}

// NewEndpoint describes an endpoint to create. Port 0 means the kind's
// default port.
type NewEndpoint struct {
	Kind    string
	Address string
	Port    int
	Driver  string
	Remote
}

// EndpointUpdate holds the fields to change; nil leaves a field as it is.
// The kind cannot change.
type EndpointUpdate struct {
	Address *string
	Port    *int
	Driver  *string
	// Via, Username, Domain and Share change a VNC or RDP endpoint.
	Via      *string
	Username *string
	Domain   *string
	Share    *Share
	// Credential and CredentialUnverified change a VNC endpoint's stored
	// password assignment; they need manage_credentials.
	Credential           *string
	CredentialUnverified *bool
	// ExperimentalLogin changes a BMC endpoint's switch, which decides where
	// a stored password goes: it needs manage_credentials.
	ExperimentalLogin *bool
}

// experimentalDrivers are the drivers that need the switch.
var experimentalDrivers = []string{"idrac", "ilo", "supermicro"}

// Endpoint kinds and their default ports.
var defaultPorts = map[string]int{"ssh": 22, "bmc": 443, "https": 443, KindVNC: 5900, KindRDP: 3389}

// BMCDrivers are the drivers a BMC endpoint may name; empty means detect.
var BMCDrivers = []string{"", "idrac", "ilo", "supermicro", "redfish"}

// Audit actions for endpoints.
const (
	ActionEndpointCreate = "endpoint.create"
	ActionEndpointUpdate = "endpoint.update"
	ActionEndpointDelete = "endpoint.delete"
)

var (
	dnsLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	// numericLabel matches labels that some resolvers read as part of an
	// IPv4 address ("2130706433", "0x7f.1").
	numericLabel = regexp.MustCompile(`^([0-9]+|0[xX][0-9A-Fa-f]*)$`)
)

// maxAddressLen is the longest DNS name.
const maxAddressLen = 253

// cleanAddress checks an endpoint address and returns it in canonical
// form. It accepts an IP address without zone that DeniedAddr allows, or
// a DNS name of letters, digits and hyphens other than "localhost" and
// names that read as a number. URLs, ports, user names and brackets are
// refused. Names are checked again, after resolution, when connecting
// (T3.1, T4.2).
func cleanAddress(addr string) (string, error) {
	if addr == "" || len(addr) > maxAddressLen {
		return "", ErrInvalidAddress
	}
	if ip, err := netip.ParseAddr(addr); err == nil {
		if ip.Zone() != "" || DeniedAddr(ip) {
			return "", ErrInvalidAddress
		}
		return ip.Unmap().String(), nil
	}
	labels := strings.Split(addr, ".")
	numeric := true
	for _, l := range labels {
		if !dnsLabel.MatchString(l) {
			return "", ErrInvalidAddress
		}
		numeric = numeric && numericLabel.MatchString(l)
	}
	name := strings.ToLower(addr)
	if numeric || name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return "", ErrInvalidAddress
	}
	return name, nil
}

// deniedPrefixes are addresses an endpoint may never point at, besides
// the classes DeniedAddr checks: cloud metadata services that are not
// link-local, and the limited broadcast address.
var deniedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.100.100.200/32"), // Alibaba Cloud metadata
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("fd00:ec2::254/128"), // AWS IPv6 metadata
}

// embeddedV4 are IPv6 prefixes whose last 32 bits carry an IPv4 address
// that some stacks reach: IPv4-compatible, IPv4-translated and NAT64.
var embeddedV4 = []netip.Prefix{
	netip.MustParsePrefix("::/96"),
	netip.MustParsePrefix("::ffff:0:0:0/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
}

// EmbeddedV4 returns the IPv4 address that ip carries, if it does.
func EmbeddedV4(ip netip.Addr) (netip.Addr, bool) {
	if ip.Is6() && ip != netip.IPv6Unspecified() {
		for _, p := range embeddedV4 {
			if p.Contains(ip) {
				b := ip.As16()
				return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
			}
		}
	}
	return netip.Addr{}, false
}

// DeniedAddr reports whether ip points at the server itself, its local
// link or a metadata service: loopback, unspecified, link-local,
// multicast, 0.0.0.0/8, broadcast and known metadata addresses, also when
// embedded in an IPv6 address. Endpoint writes use it, and the connect-time
// checks of T3.1 and T4.2 must use it on resolved addresses.
func DeniedAddr(ip netip.Addr) bool {
	ip = ip.WithZone("").Unmap()
	if v4, ok := EmbeddedV4(ip); ok && DeniedAddr(v4) {
		return true
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsMulticast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() {
		return true
	}
	for _, p := range deniedPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func validDriver(kind, driver string) bool {
	if kind == "bmc" {
		return slices.Contains(BMCDrivers, driver)
	}
	return driver == ""
}

func endpointDetails(details map[string]any, hostID string, e Endpoint) {
	details["host"], details["kind"], details["address"], details["port"], details["driver"] =
		hostID, e.Kind, e.Address, e.Port, e.Driver
}

// CreateEndpoint adds an endpoint to a host of the workspace.
func (s *Service) CreateEndpoint(ctx context.Context, actorID, workspaceID, hostID string, in NewEndpoint) (Endpoint, error) {
	e := Endpoint{ID: id.New(), HostID: hostID, Kind: in.Kind, Port: in.Port, Driver: in.Driver, Remote: in.Remote}
	ev := newEvent(ActionEndpointCreate, actorID, workspaceID, "endpoint:"+e.ID)
	ev.Details["host"] = auditID(hostID)
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := org.AuthorizeHostEdit(ctx, s.authz, actorID, workspaceID, hostID, ErrNotFound); err != nil {
			return err
		}
		return s.createEndpoint(ctx, tx, actorID, workspaceID, &e, in.Address, ev.Details)
	})
	if err != nil {
		return Endpoint{}, err
	}
	return e, nil
}

// CreateEndpointTx is CreateEndpoint inside tx (T6.1b): the same checks,
// and its event appended in tx with details added. The endpoint starts
// without a pin. A refusal is returned, not audited.
func (s *Service) CreateEndpointTx(ctx context.Context, tx *sql.Tx, actorID, workspaceID, hostID string, in NewEndpoint,
	details map[string]any) (Endpoint, error) {
	e := Endpoint{ID: id.New(), HostID: hostID, Kind: in.Kind, Port: in.Port, Driver: in.Driver, Remote: in.Remote}
	ev := newEvent(ActionEndpointCreate, actorID, workspaceID, "endpoint:"+e.ID)
	ev.Details["host"] = auditID(hostID)
	maps.Copy(ev.Details, details)
	if err := s.createEndpoint(ctx, tx, actorID, workspaceID, &e, in.Address, ev.Details); err != nil {
		return Endpoint{}, err
	}
	if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
		return Endpoint{}, err
	}
	return e, nil
}

// createEndpoint checks and inserts e with address, recording it in
// details.
func (s *Service) createEndpoint(ctx context.Context, tx *sql.Tx, actorID, workspaceID string, e *Endpoint, address string, details map[string]any) error {
	def, ok := defaultPorts[e.Kind]
	if !ok {
		return ErrInvalidKind
	}
	details["kind"] = e.Kind
	if e.Port == 0 {
		e.Port = def
	}
	if e.Port < 1 || e.Port > 65535 {
		return ErrInvalidPort
	}
	if !validDriver(e.Kind, e.Driver) {
		return ErrInvalidDriver
	}
	if IsRemoteKind(e.Kind) {
		if err := checkRemote(e, address); err != nil {
			return err
		}
	} else {
		if e.Remote != (Remote{}) {
			return ErrInvalidVia
		}
		var err error
		if e.Address, err = cleanAddress(address); err != nil {
			return err
		}
	}
	endpointDetails(details, e.HostID, *e)
	remoteDetails(details, *e)
	if _, _, err := host(ctx, tx, workspaceID, e.HostID); err != nil {
		return err
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM endpoints
		WHERE host_id = ?1 AND host_id IN (SELECT id FROM hosts WHERE workspace_id = ?2))
		+ (SELECT count(*) FROM remote_endpoints WHERE host_id = ?1 AND workspace_id = ?2)`, e.HostID, workspaceID).Scan(&count); err != nil {
		return fmt.Errorf("counting endpoints: %w", err)
	}
	if count >= MaxEndpoints {
		return ErrTooManyEndpoints
	}
	if IsRemoteKind(e.Kind) {
		e.CredentialPath = ""
		if e.Credential != "" {
			if err := s.assignCredential(ctx, tx, actorID, workspaceID, *e, details); err != nil {
				return err
			}
			path, err := pathNow(ctx, tx, workspaceID, *e)
			if err != nil {
				return err
			}
			e.CredentialPath = path
			details["credential_path"] = path
		}
		return insertRemote(ctx, tx, workspaceID, *e)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO endpoints (id, host_id, kind, address, port, driver)
		VALUES (?, ?, ?, ?, ?, ?)`, e.ID, e.HostID, e.Kind, e.Address, e.Port, e.Driver); err != nil {
		return fmt.Errorf("creating endpoint: %w", err)
	}
	return nil
}

// readPins reads what the other packages keep for an endpoint.
func (s *Service) readPins(ctx context.Context, tx *sql.Tx, endpointID string) (pinned, pending []string, err error) {
	for _, read := range s.pins {
		p, q, err := read(ctx, tx, endpointID)
		if err != nil {
			return nil, nil, fmt.Errorf("reading pins: %w", err)
		}
		if p != "" {
			pinned = append(pinned, p)
		}
		if q != "" {
			pending = append(pending, q)
		}
	}
	return pinned, pending, nil
}

// UpdateEndpoint changes an endpoint's address, port or driver. A new
// address or port clears the pinned fingerprint, so that the device behind
// it needs a confirmed first pin before credentials are sent (G7, T44).
func (s *Service) UpdateEndpoint(ctx context.Context, actorID, workspaceID, hostID, endpointID string, u EndpointUpdate) (Endpoint, error) {
	var e Endpoint
	ev := newEvent(ActionEndpointUpdate, actorID, workspaceID, "endpoint:"+auditID(endpointID))
	ev.Details["host"] = auditID(hostID)
	err := s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := org.AuthorizeHostEdit(ctx, s.authz, actorID, workspaceID, hostID, ErrNotFound); err != nil {
			return err
		}
		var err error
		if e, err = endpoint(ctx, tx, workspaceID, hostID, endpointID); err != nil {
			return err
		}
		oldAddress, oldPort := e.Address, e.Port
		if IsRemoteKind(e.Kind) {
			was := map[string]any{}
			remoteDetails(was, e)
			ev.Details["was"] = was
			wasCredential, wasUnverified, wasVia := e.Credential, e.CredentialUnverified, e.Via
			if err := changeRemote(&e, u); err != nil {
				return err
			}
			// A new destination is not the one the assignment was made for
			// (T44, T45): it goes, unless this request makes it anew.
			moved := e.Address != oldAddress || e.Port != oldPort || e.Via != wasVia
			switch {
			case moved && u.Credential == nil:
				e.Credential, e.CredentialUnverified, e.CredentialPath = "", false, ""
				if wasCredential != "" {
					ev.Details["credential_cleared"] = true
				}
			case u.Credential != nil || u.CredentialUnverified != nil:
				path := ""
				if e.Credential != "" {
					var err error
					if path, err = pathNow(ctx, tx, workspaceID, e); err != nil {
						return err
					}
				}
				// Consent was for one destination and path: elsewhere it
				// counts only if this request gives it again.
				if (moved || path != e.CredentialPath) && (u.CredentialUnverified == nil || !*u.CredentialUnverified) {
					e.CredentialUnverified = false
				}
				// The same choice on the same path changes nothing.
				if moved || e.Credential != wasCredential || e.CredentialUnverified != wasUnverified ||
					path != e.CredentialPath {
					if err := s.assignCredential(ctx, tx, actorID, workspaceID, e, ev.Details); err != nil {
						return err
					}
					e.CredentialPath = path
				}
			}
			if e.Credential != "" {
				ev.Details["credential_path"] = e.CredentialPath
			}
			endpointDetails(ev.Details, hostID, e)
			remoteDetails(ev.Details, e)
			if e.Address != oldAddress || e.Port != oldPort {
				ev.Details["old_address"], ev.Details["old_port"] = oldAddress, oldPort
			}
			// Read before the update: its trigger removes the certificate
			// of an RDP endpoint (T44), which the event names (T18).
			removed, pending, err := s.readPins(ctx, tx, e.ID)
			if err != nil {
				return err
			}
			if err := updateRemote(ctx, tx, workspaceID, e); err != nil || !moved {
				return err
			}
			if len(removed) > 0 {
				ev.Details["removed_pins"] = removed
			}
			if len(pending) > 0 {
				ev.Details["removed_pending"] = pending
			}
			return nil
		}
		if u.Via != nil || u.Username != nil || u.Domain != nil || u.Share != nil || u.Credential != nil ||
			u.CredentialUnverified != nil {
			return ErrInvalidVia
		}
		wasDriver, wasExperimental := e.Driver, e.ExperimentalLogin
		moved := false
		if u.Address != nil {
			addr, err := cleanAddress(*u.Address)
			if err != nil {
				return err
			}
			moved = addr != e.Address
			e.Address = addr
		}
		if u.Port != nil {
			if *u.Port < 1 || *u.Port > 65535 {
				return ErrInvalidPort
			}
			moved = moved || *u.Port != e.Port
			e.Port = *u.Port
		}
		if u.Driver != nil {
			if !validDriver(e.Kind, *u.Driver) {
				return ErrInvalidDriver
			}
			e.Driver = *u.Driver
		}
		// The switch was for the device and driver it was turned on with.
		if moved || e.Driver != wasDriver {
			e.ExperimentalLogin = false
		}
		if u.ExperimentalLogin != nil {
			if *u.ExperimentalLogin && !slices.Contains(experimentalDrivers, e.Driver) {
				return ErrInvalidDriver
			}
			// Asked for anew, or turned off by hand.
			if *u.ExperimentalLogin != e.ExperimentalLogin {
				if err := org.AuthorizeAssignment(ctx, s.authz, actorID, workspaceID, []string{"experimental_login"},
					ev.Details); err != nil {
					return err
				}
			}
			e.ExperimentalLogin = *u.ExperimentalLogin
		}
		if e.ExperimentalLogin || wasExperimental {
			ev.Details["experimental_login"], ev.Details["was_experimental_login"] = e.ExperimentalLogin, wasExperimental
		}
		endpointDetails(ev.Details, hostID, e)
		// Pins the move removes, recorded only once the update succeeded:
		// a failed move's event must not name pins that are still there.
		var removed, pending []string
		hadColumn := e.TLSFingerprint != ""
		if moved {
			ev.Details["old_address"], ev.Details["old_port"] = oldAddress, oldPort
			// Read before the update: its triggers remove the SSH host keys
			// and the TLS pin (T44), which the event names (T18).
			if removed, pending, err = s.readPins(ctx, tx, e.ID); err != nil {
				return err
			}
			e.TLSFingerprint = ""
			// The cached Redfish state is the old device's.
			if _, err := tx.ExecContext(ctx, `DELETE FROM redfish_cache WHERE endpoint_id = ?`, e.ID); err != nil {
				return fmt.Errorf("clearing redfish cache: %w", err)
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE endpoints SET address = ?, port = ?, driver = ?, tls_fingerprint = ?,
			experimental_login = ?
			WHERE id = ? AND host_id = ? AND host_id IN (SELECT id FROM hosts WHERE workspace_id = ?)`,
			e.Address, e.Port, e.Driver, e.TLSFingerprint, e.ExperimentalLogin, e.ID, hostID, workspaceID); err != nil {
			return fmt.Errorf("updating endpoint: %w", err)
		}
		if moved {
			// The endpoints column predates tls_pins and stays unused, but a
			// value there is still cleared.
			ev.Details["fingerprint_cleared"] = len(removed) > 0 || hadColumn
			if len(removed) > 0 {
				ev.Details["removed_pins"] = removed
				// An endpoint has one kind of pin.
				now := time.Now().UTC().Truncate(time.Second)
				if _, err := tx.ExecContext(ctx, `INSERT INTO endpoint_former_pins (endpoint_id, fingerprint, address, port, removed_at)
					VALUES (?, ?, ?, ?, ?) ON CONFLICT (endpoint_id) DO UPDATE SET fingerprint = excluded.fingerprint,
					address = excluded.address, port = excluded.port, removed_at = excluded.removed_at`,
					e.ID, removed[0], oldAddress, oldPort, now.Unix()); err != nil {
					return fmt.Errorf("remembering the former pin: %w", err)
				}
				e.Former = &FormerPin{Fingerprint: removed[0], Address: oldAddress, Port: oldPort, RemovedAt: now}
			}
			if len(pending) > 0 {
				ev.Details["removed_pending"] = pending
			}
		}
		return nil
	})
	if err != nil {
		return Endpoint{}, err
	}
	return e, nil
}

// changeRemote applies u to a VNC or RDP endpoint and checks the result as
// a whole: an address allowed through SSH may not be one on the network.
func changeRemote(e *Endpoint, u EndpointUpdate) error {
	if u.Driver != nil && *u.Driver != "" || u.ExperimentalLogin != nil && *u.ExperimentalLogin {
		return ErrInvalidDriver
	}
	address := e.Address
	if u.Address != nil {
		address = *u.Address
	}
	if u.Port != nil {
		if *u.Port < 1 || *u.Port > 65535 {
			return ErrInvalidPort
		}
		e.Port = *u.Port
	}
	if u.Via != nil {
		e.Via = *u.Via
	}
	if u.Username != nil {
		e.Username = *u.Username
	}
	if u.Domain != nil {
		e.Domain = *u.Domain
	}
	if u.Share != nil {
		e.Share = *u.Share
	}
	if u.Credential != nil {
		e.Credential = *u.Credential
		if e.Credential == "" {
			e.CredentialUnverified = false
		}
	}
	if u.CredentialUnverified != nil {
		e.CredentialUnverified = *u.CredentialUnverified
	}
	return checkRemote(e, address)
}

// DeleteEndpoint deletes an endpoint of a host of the workspace.
func (s *Service) DeleteEndpoint(ctx context.Context, actorID, workspaceID, hostID, endpointID string) error {
	ev := newEvent(ActionEndpointDelete, actorID, workspaceID, "endpoint:"+auditID(endpointID))
	ev.Details["host"] = auditID(hostID)
	return s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := org.AuthorizeHostEdit(ctx, s.authz, actorID, workspaceID, hostID, ErrNotFound); err != nil {
			return err
		}
		e, err := endpoint(ctx, tx, workspaceID, hostID, endpointID)
		if err != nil {
			return err
		}
		endpointDetails(ev.Details, hostID, e)
		remoteDetails(ev.Details, e)
		query := `DELETE FROM endpoints
			WHERE id = ? AND host_id = ? AND host_id IN (SELECT id FROM hosts WHERE workspace_id = ?)`
		if IsRemoteKind(e.Kind) {
			query = `DELETE FROM remote_endpoints WHERE id = ? AND host_id = ? AND workspace_id = ?`
		}
		if _, err := tx.ExecContext(ctx, query, e.ID, hostID, workspaceID); err != nil {
			return fmt.Errorf("deleting endpoint: %w", err)
		}
		return nil
	})
}

// Endpoints returns the endpoints of a host of the workspace.
func (s *Service) Endpoints(ctx context.Context, workspaceID, hostID string) ([]Endpoint, error) {
	if _, _, err := host(ctx, s.db, workspaceID, hostID); err != nil {
		return nil, err
	}
	return endpoints(ctx, s.db, workspaceID, hostID)
}

// EndpointAddresses returns the IP addresses of every endpoint of the
// workspace, unmapped and without zones; DNS names are left out. Discovery
// marks results already in inventory with it (T5.3).
func (s *Service) EndpointAddresses(ctx context.Context, workspaceID string) (map[netip.Addr]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT e.address FROM endpoints e JOIN hosts h ON h.id = e.host_id
		WHERE h.workspace_id = ?`, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("listing endpoint addresses: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := map[netip.Addr]bool{}
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, fmt.Errorf("listing endpoint addresses: %w", err)
		}
		if ip, err := netip.ParseAddr(a); err == nil {
			out[ip.WithZone("").Unmap()] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing endpoint addresses: %w", err)
	}
	return out, nil
}

type querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// endpoints lists a host's endpoints. endpoints has no workspace_id, so
// every query joins hosts and filters there (T12).
func endpoints(ctx context.Context, q querier, workspaceID, hostID string) ([]Endpoint, error) {
	rows, err := q.QueryContext(ctx, `SELECT e.id, e.host_id, e.kind, e.address, e.port, e.driver, e.tls_fingerprint, e.experimental_login,
		f.fingerprint, f.address, f.port, f.removed_at
		FROM endpoints e JOIN hosts h ON h.id = e.host_id LEFT JOIN endpoint_former_pins f ON f.endpoint_id = e.id
		WHERE h.workspace_id = ? AND e.host_id = ? ORDER BY e.kind, e.address, e.id`, workspaceID, hostID)
	if err != nil {
		return nil, fmt.Errorf("listing endpoints: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []Endpoint{}
	for rows.Next() {
		var e Endpoint
		var former, address sql.NullString
		var port, removed sql.NullInt64
		if err := rows.Scan(&e.ID, &e.HostID, &e.Kind, &e.Address, &e.Port, &e.Driver, &e.TLSFingerprint, &e.ExperimentalLogin,
			&former, &address, &port, &removed); err != nil {
			return nil, fmt.Errorf("listing endpoints: %w", err)
		}
		if former.Valid {
			e.Former = &FormerPin{Fingerprint: former.String, Address: address.String, Port: int(port.Int64),
				RemovedAt: time.Unix(removed.Int64, 0).UTC()}
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing endpoints: %w", err)
	}
	remote, err := remoteEndpoints(ctx, q, workspaceID, hostID)
	if err != nil {
		return nil, err
	}
	return append(out, remote...), nil
}

// endpoint reads one endpoint of a host of the workspace.
func endpoint(ctx context.Context, q queryRower, workspaceID, hostID, endpointID string) (Endpoint, error) {
	var e Endpoint
	err := q.QueryRowContext(ctx, `SELECT e.id, e.host_id, e.kind, e.address, e.port, e.driver, e.tls_fingerprint, e.experimental_login
		FROM endpoints e JOIN hosts h ON h.id = e.host_id
		WHERE h.workspace_id = ? AND e.host_id = ? AND e.id = ?`, workspaceID, hostID, endpointID).
		Scan(&e.ID, &e.HostID, &e.Kind, &e.Address, &e.Port, &e.Driver, &e.TLSFingerprint, &e.ExperimentalLogin)
	if errors.Is(err, sql.ErrNoRows) {
		return remoteEndpoint(ctx, q, workspaceID, hostID, endpointID)
	}
	if err != nil {
		return Endpoint{}, fmt.Errorf("reading endpoint: %w", err)
	}
	return e, nil
}

// BMCEndpoint is a BMC endpoint with its workspace, for the Redfish
// collector.
type BMCEndpoint struct {
	WorkspaceID, HostID, EndpointID string
	Address                         string
	Port                            int
}

// MaxBMCEndpoints bounds BMCEndpoints, so a runaway inventory cannot grow
// the collector's cache without limit.
const MaxBMCEndpoints = 100_000

// MaxWorkspaceBMCEndpoints bounds one workspace's share of BMCEndpoints.
const MaxWorkspaceBMCEndpoints = 10_000

// BMCEndpoints lists every BMC endpoint of every workspace, for the Redfish
// collector, which acts for no user (T5.1 item 7). It is read-only and
// returns each row with its own workspace, read from its host; every
// later read the collector makes is scoped to that workspace (T12).
func (s *Service) BMCEndpoints(ctx context.Context) ([]BMCEndpoint, error) {
	return s.bmcEndpoints(ctx, MaxWorkspaceBMCEndpoints, MaxBMCEndpoints)
}

// bmcEndpoints is BMCEndpoints with its caps as parameters, for tests.
func (s *Service) bmcEndpoints(ctx context.Context, perWorkspace, total int) ([]BMCEndpoint, error) {
	// Each workspace gets at most perWorkspace, so one cannot push the
	// others out of the set.
	rows, err := s.db.QueryContext(ctx, `SELECT workspace_id, host_id, id, address, port FROM (
		SELECT h.workspace_id, e.host_id, e.id, e.address, e.port,
			row_number() OVER (PARTITION BY h.workspace_id ORDER BY e.host_id, e.id) AS n
		FROM endpoints e JOIN hosts h ON h.id = e.host_id WHERE e.kind = 'bmc')
		WHERE n <= ? ORDER BY workspace_id, host_id, id LIMIT ?`, perWorkspace, total)
	if err != nil {
		return nil, fmt.Errorf("listing BMC endpoints: %w", err)
	}
	defer func() { _ = rows.Close() }()
	out := []BMCEndpoint{}
	for rows.Next() {
		var e BMCEndpoint
		if err := rows.Scan(&e.WorkspaceID, &e.HostID, &e.EndpointID, &e.Address, &e.Port); err != nil {
			return nil, fmt.Errorf("listing BMC endpoints: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing BMC endpoints: %w", err)
	}
	return out, nil
}

var errActionsOff = errors.New("BMC actions are off for this host")

// BMCEndpointAddress returns the address of a BMC endpoint of the
// workspace, or ErrNotFound when it is gone. It acts for no user: the
// virtual media listener uses it to revoke tokens whose endpoint was
// deleted or moved (T9.9a, T78). It is read-only and scoped to the
// workspace (T12). While BMC actions are off for the host it answers with an
// error that is not ErrNotFound: no image is served then (T219).
func (s *Service) BMCEndpointAddress(ctx context.Context, workspaceID, endpointID string) (string, error) {
	var addr, hostID string
	err := s.db.QueryRowContext(ctx, `SELECT e.address, h.id FROM endpoints e JOIN hosts h ON h.id = e.host_id
		WHERE h.workspace_id = ? AND e.id = ? AND e.kind = 'bmc'`, workspaceID, endpointID).Scan(&addr, &hostID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("reading endpoint address: %w", err)
	}
	_, r, err := s.HostSettings(ctx, workspaceID, hostID)
	if err != nil {
		return "", err
	}
	if !r.BMCActionsOn() {
		return "", errActionsOff
	}
	return addr, nil
}

// CleanAddress is cleanAddress for other packages: it checks an endpoint
// address as CreateEndpoint does and returns its canonical form.
func CleanAddress(addr string) (string, error) { return cleanAddress(addr) }

// CleanRemoteAddress is CleanAddress for a VNC or RDP endpoint reached via
// via: through the host's SSH connection its loopback is allowed.
func CleanRemoteAddress(addr, via string) (string, error) { return cleanRemoteAddress(addr, via) }

// ValidKind reports whether kind is an endpoint kind.
func ValidKind(kind string) bool {
	_, ok := defaultPorts[kind]
	return ok
}

// ValidDriver reports whether driver is allowed for an endpoint of kind.
func ValidDriver(kind, driver string) bool { return ValidKind(kind) && validDriver(kind, driver) }
