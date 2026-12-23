package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/org"
)

// VNC and RDP targets (R0.11) are endpoints of a host, stored in their own
// table (migration 0029) so that nothing that handles pins, host keys or
// credentials ever reads one.

// Remote endpoint kinds, and how Lumarack reaches them.
const (
	KindVNC = "vnc"
	KindRDP = "rdp"

	// ViaNetwork is through the host's jump host when it has one, else
	// directly.
	ViaNetwork = "network"
	// ViaSSH is through the host's own SSH connection: the address is as
	// the host sees it, and may be its loopback.
	ViaSSH = "ssh"
)

// MaxUsername is the longest user name an RDP target holds.
const MaxUsername = 104

// Errors of a remote target's own fields.
var (
	ErrInvalidVia      = errors.New("invalid connection path")
	ErrInvalidUsername = errors.New("invalid user name")
	ErrInvalidDomain   = errors.New("invalid domain")
)

var domainName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,255}$`)

// Share is what an RDP session shares of the user's computer. Everything is
// off unless chosen (T123).
type Share struct {
	Drives    bool `json:"drives,omitempty"`
	Printers  bool `json:"printers,omitempty"`
	Clipboard bool `json:"clipboard,omitempty"`
}

// Remote holds what only VNC and RDP endpoints have.
type Remote struct {
	// Via is ViaNetwork or ViaSSH.
	Via string
	// Username, Domain and Share are RDP's. No password is ever stored.
	Username string
	Domain   string
	Share    Share
	// Credential is a VNC endpoint's credential profile ("" for none), and
	// CredentialUnverified an admin's consent to use it on a path that does
	// not prove who the server is (R0.12, T138). Changing either needs
	// manage_credentials.
	Credential           string
	CredentialUnverified bool
	// CredentialPath is the path that consent was given for (see
	// CredentialPath); the service sets it.
	CredentialPath string
}

// IsRemoteKind reports whether kind is stored as a remote endpoint.
func IsRemoteKind(kind string) bool { return kind == KindVNC || kind == KindRDP }

// ValidRemoteUsername reports whether u may be stored and written into an
// .rdp file: no control or format character, no backslash (the domain has
// its own field) and no space at either end (T122).
func ValidRemoteUsername(u string) bool {
	if u == "" {
		return true
	}
	if utf8.RuneCountInString(u) > MaxUsername || !utf8.ValidString(u) || strings.TrimSpace(u) != u {
		return false
	}
	for _, r := range u {
		if !unicode.IsLetter(r) && !unicode.IsNumber(r) && !strings.ContainsRune(" ._-@$'#", r) {
			return false
		}
	}
	return true
}

// ValidRemoteDomain reports whether d is a domain an RDP target may name.
func ValidRemoteDomain(d string) bool { return d == "" || domainName.MatchString(d) }

// cleanRemoteAddress is cleanAddress, but through the host's own SSH
// connection the address is the host's own, and may be its loopback.
func cleanRemoteAddress(addr, via string) (string, error) {
	if via == ViaSSH {
		if strings.EqualFold(addr, "localhost") {
			return "localhost", nil
		}
		if ip, err := netip.ParseAddr(addr); err == nil && ip.Zone() == "" && ip.Unmap().IsLoopback() {
			return ip.Unmap().String(), nil
		}
	}
	return cleanAddress(addr)
}

// checkRemote validates e's own fields and canonicalizes its address.
func checkRemote(e *Endpoint, address string) error {
	if e.Via == "" {
		e.Via = ViaNetwork
	}
	if e.Via != ViaNetwork && e.Via != ViaSSH {
		return ErrInvalidVia
	}
	if e.Kind != KindRDP && (e.Username != "" || e.Domain != "" || e.Share != Share{}) {
		return ErrInvalidUsername
	}
	if !ValidRemoteUsername(e.Username) {
		return ErrInvalidUsername
	}
	if !ValidRemoteDomain(e.Domain) {
		return ErrInvalidDomain
	}
	if e.Kind != KindVNC && e.Credential != "" || e.Credential == "" && e.CredentialUnverified {
		return ErrInvalidCredential
	}
	var err error
	e.Address, err = cleanRemoteAddress(address, e.Via)
	return err
}

// ErrInvalidCredential means that the profile is not a VNC profile of the workspace,
// or the endpoint takes none.
var ErrInvalidCredential = errors.New("not a VNC credential profile of this workspace")

// assignCredential is the check of a new or changed VNC assignment, inside
// the write's transaction: manage_credentials (T45), and a profile of kind
// vnc of the workspace (T12).
func (s *Service) assignCredential(ctx context.Context, tx *sql.Tx, actorID, workspaceID string, e Endpoint,
	details map[string]any) error {
	if err := org.AuthorizeAssignment(ctx, s.authz, actorID, workspaceID, []string{"vnc_credential_profile"}, details); err != nil {
		return err
	}
	if e.Credential == "" {
		return nil
	}
	var kind string
	err := tx.QueryRowContext(ctx, `SELECT kind FROM credential_profiles WHERE workspace_id = ? AND id = ?`,
		workspaceID, e.Credential).Scan(&kind)
	if errors.Is(err, sql.ErrNoRows) || err == nil && kind != org.ProfileKindVNC {
		return ErrInvalidCredential
	}
	if err != nil {
		return fmt.Errorf("checking the credential profile: %w", err)
	}
	return nil
}

// CredentialPath names how an endpoint is reached: "ssh", "direct" or
// "jump:" and the jump host's ID.
func CredentialPath(via, jumpHost string) string {
	switch {
	case via == ViaSSH:
		return "ssh"
	case jumpHost != "":
		return "jump:" + jumpHost
	}
	return "direct"
}

// pathNow is e's path under the host's settings as they are in tx.
func pathNow(ctx context.Context, tx *sql.Tx, workspaceID string, e Endpoint) (string, error) {
	h, raw, err := host(ctx, tx, workspaceID, e.HostID)
	if err != nil {
		return "", err
	}
	own, err := storedOverrides(raw)
	if err != nil {
		return "", err
	}
	r, err := org.ResolveIn(ctx, tx, workspaceID, h.FolderID, own)
	if err != nil {
		return "", err
	}
	jump := ""
	if r.JumpHost.Value != nil {
		jump = *r.JumpHost.Value
	}
	return CredentialPath(e.Via, jump), nil
}

func remoteDetails(details map[string]any, e Endpoint) {
	if !IsRemoteKind(e.Kind) {
		return
	}
	details["via"] = e.Via
	if e.Credential != "" {
		details["credential"], details["credential_unverified"] = auditID(e.Credential), e.CredentialUnverified
	}
	if e.Kind == KindRDP {
		details["username"], details["domain"] = e.Username, e.Domain
		details["share_drives"], details["share_printers"], details["share_clipboard"] =
			e.Share.Drives, e.Share.Printers, e.Share.Clipboard
	}
}

func insertRemote(ctx context.Context, tx *sql.Tx, workspaceID string, e Endpoint) error {
	if _, err := tx.ExecContext(ctx, `INSERT INTO remote_endpoints (id, workspace_id, host_id, kind, address, port,
		via, username, domain, share_drives, share_printers, share_clipboard, credential_profile, credential_unverified,
		credential_path) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, workspaceID, e.HostID, e.Kind, e.Address, e.Port, e.Via, e.Username, e.Domain,
		e.Share.Drives, e.Share.Printers, e.Share.Clipboard, e.Credential, e.CredentialUnverified, e.CredentialPath); err != nil {
		return fmt.Errorf("creating endpoint: %w", err)
	}
	return nil
}

func updateRemote(ctx context.Context, tx *sql.Tx, workspaceID string, e Endpoint) error {
	if _, err := tx.ExecContext(ctx, `UPDATE remote_endpoints SET address = ?, port = ?, via = ?, username = ?,
		domain = ?, share_drives = ?, share_printers = ?, share_clipboard = ?, credential_profile = ?,
		credential_unverified = ?, credential_path = ?
		WHERE id = ? AND host_id = ? AND workspace_id = ?`, e.Address, e.Port, e.Via, e.Username, e.Domain,
		e.Share.Drives, e.Share.Printers, e.Share.Clipboard, e.Credential, e.CredentialUnverified,
		e.CredentialPath, e.ID, e.HostID, workspaceID); err != nil {
		return fmt.Errorf("updating endpoint: %w", err)
	}
	return nil
}

const remoteColumns = `id, host_id, kind, address, port, via, username, domain, share_drives, share_printers, share_clipboard, credential_profile, credential_unverified, credential_path`

func scanRemote(row interface{ Scan(...any) error }) (Endpoint, error) {
	var e Endpoint
	err := row.Scan(&e.ID, &e.HostID, &e.Kind, &e.Address, &e.Port, &e.Via, &e.Username, &e.Domain,
		&e.Share.Drives, &e.Share.Printers, &e.Share.Clipboard, &e.Credential, &e.CredentialUnverified, &e.CredentialPath)
	return e, err
}

// remoteEndpoints lists a host's VNC and RDP endpoints.
func remoteEndpoints(ctx context.Context, q querier, workspaceID, hostID string) ([]Endpoint, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+remoteColumns+` FROM remote_endpoints
		WHERE workspace_id = ? AND host_id = ? ORDER BY kind, address, id`, workspaceID, hostID)
	if err != nil {
		return nil, fmt.Errorf("listing endpoints: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Endpoint
	for rows.Next() {
		e, err := scanRemote(rows)
		if err != nil {
			return nil, fmt.Errorf("listing endpoints: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("listing endpoints: %w", err)
	}
	return out, nil
}

func remoteEndpoint(ctx context.Context, q queryRower, workspaceID, hostID, endpointID string) (Endpoint, error) {
	e, err := scanRemote(q.QueryRowContext(ctx, `SELECT `+remoteColumns+` FROM remote_endpoints
		WHERE workspace_id = ? AND host_id = ? AND id = ?`, workspaceID, hostID, endpointID))
	if errors.Is(err, sql.ErrNoRows) {
		return Endpoint{}, ErrNotFound
	}
	if err != nil {
		return Endpoint{}, fmt.Errorf("reading endpoint: %w", err)
	}
	return e, nil
}
