package inventory

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// ActionHostLogin is the audit action of assigning a login to a host, or
// from a host to its folder (R0.13).
const ActionHostLogin = "host.login"

// ErrInvalidLogin refuses a login for something that takes none: a VNC
// login without its endpoint or for a folder, or a folder login of a host
// outside any folder.
var ErrInvalidLogin = errors.New("this login cannot be assigned here")

// LoginError is a refusal of the login itself by the service that keeps
// logins. Its text is that service's constant one, so it may be audited.
type LoginError struct{ Err error }

func (e *LoginError) Error() string { return e.Err.Error() }
func (e *LoginError) Unwrap() error { return e.Err }

func profileKey(kind string) string { return kind + "_credential_profile" }

// checkSetupLogin checks l against the setup it comes with, and the right
// to assign it (T45, T154).
func (s *Service) checkSetupLogin(ctx context.Context, actorID, workspaceID string, in HostSetup, l SetupLogin,
	details map[string]any) error {
	if l.Make == nil {
		return ErrInvalidLogin
	}
	switch l.Kind {
	case org.ProfileKindSSH, org.ProfileKindBMC:
		if l.ForFolder && in.Host.FolderID == "" {
			return ErrInvalidLogin
		}
		named := in.Settings != nil && (l.Kind == org.ProfileKindSSH && in.Settings.SSHCredentialProfile != nil ||
			l.Kind == org.ProfileKindBMC && in.Settings.BMCCredentialProfile != nil)
		if named {
			return ErrInvalidLogin // two logins for one purpose
		}
	case org.ProfileKindVNC:
		if l.ForFolder || l.Endpoint < 0 || l.Endpoint >= len(in.Endpoints) || in.Endpoints[l.Endpoint].Kind != KindVNC ||
			in.Endpoints[l.Endpoint].Credential != "" {
			return ErrInvalidLogin
		}
	default:
		return ErrInvalidLogin
	}
	return org.AuthorizeAssignment(ctx, s.authz, actorID, workspaceID, []string{profileKey(l.Kind)}, details)
}

// setupLogin makes l and names it where the parts that follow assign it:
// in's settings or endpoint, or at once in the folder.
func (s *Service) setupLogin(ctx context.Context, tx *sql.Tx, actorID, workspaceID string, in *HostSetup, l SetupLogin,
	h Host) error {
	profileID, username, err := l.Make(ctx, tx, h.ID, h.Name)
	if err != nil {
		return err
	}
	if l.Kind == org.ProfileKindVNC {
		// The caller's slice stays as it is.
		in.Endpoints = slices.Clone(in.Endpoints)
		in.Endpoints[l.Endpoint].Credential = profileID
		return nil
	}
	if l.ForFolder {
		return org.SetFolderLoginTx(ctx, tx, s.audit, s.authz, actorID, workspaceID, h.FolderID, l.Kind, profileID, username)
	}
	st := org.Settings{}
	if in.Settings != nil {
		st = *in.Settings
	}
	above, err := org.ResolveIn(ctx, tx, workspaceID, h.FolderID, org.Settings{})
	if err != nil {
		return err
	}
	if st, err = st.WithLogin(l.Kind, profileID, username, above); err != nil {
		return err
	}
	in.Settings = &st
	return nil
}

// LoginChange assigns a login to an existing host.
type LoginChange struct {
	Kind string
	// EndpointID is the VNC endpoint, for that kind.
	EndpointID string
	// ForFolder assigns it to the host's folder; the host then inherits it.
	ForFolder bool
	// Unverified allows a VNC login on a path that does not prove who the
	// server is (T138).
	Unverified bool
	// Make returns the login; nil removes the host's own, which then
	// inherits its folder's.
	Make MakeLogin
}

// SetHostLogin assigns a login to a host, its folder or a VNC endpoint, in
// one transaction with the profile that Make creates. It checks what the
// separate changes check: edit on the host (and on the folder, for a folder
// login) and manage_credentials.
func (s *Service) SetHostLogin(ctx context.Context, actorID, workspaceID, hostID string, c LoginChange) error {
	ev := newEvent(ActionHostLogin, actorID, workspaceID, "host:"+auditID(hostID))
	ev.Details["kind"] = auditID(c.Kind)
	return s.write(ctx, &ev, func(tx *sql.Tx) error {
		if err := org.AuthorizeHostEdit(ctx, s.authz, actorID, workspaceID, hostID, ErrNotFound); err != nil {
			return err
		}
		// Before anything is looked up or made (T45).
		if err := org.AuthorizeAssignment(ctx, s.authz, actorID, workspaceID, []string{profileKey(auditID(c.Kind))}, ev.Details); err != nil {
			return err
		}
		h, raw, err := host(ctx, tx, workspaceID, hostID)
		if err != nil {
			return err
		}
		if c.Kind == org.ProfileKindVNC && c.ForFolder || c.Kind != org.ProfileKindVNC && c.EndpointID != "" ||
			c.ForFolder && (h.FolderID == "" || c.Make == nil) || profileKey(c.Kind) != "ssh_credential_profile" &&
			profileKey(c.Kind) != "bmc_credential_profile" && c.Kind != org.ProfileKindVNC {
			return ErrInvalidLogin
		}
		if c.ForFolder {
			if err := org.AuthorizeFolderEdit(ctx, s.authz, actorID, workspaceID, h.FolderID, ErrNotFound); err != nil {
				return err
			}
			ev.Details["folder"] = h.FolderID
		}
		profileID, username := "", ""
		if c.Make != nil {
			if profileID, username, err = c.Make(ctx, tx, h.ID, h.Name); err != nil {
				return err
			}
			ev.Details["profile"] = auditID(profileID)
		}
		if c.Kind == org.ProfileKindVNC {
			return s.setVNCLogin(ctx, tx, actorID, workspaceID, h.ID, c, profileID, ev.Details)
		}
		own, err := storedOverrides(raw)
		if err != nil {
			return err
		}
		above, err := org.ResolveIn(ctx, tx, workspaceID, h.FolderID, org.Settings{})
		if err != nil {
			return err
		}
		if c.ForFolder {
			if err := org.SetFolderLoginTx(ctx, tx, s.audit, s.authz, actorID, workspaceID, h.FolderID, c.Kind, profileID,
				username); err != nil {
				return err
			}
			// The host itself follows the folder from now on.
			profileID, username = "", ""
		}
		st, err := own.WithLogin(c.Kind, profileID, username, above)
		if err != nil {
			return err
		}
		if st.JumpHost != nil {
			// One the caller may not view is not one they name.
			probe := st
			probe.JumpHost = nil
			org.KeepHiddenJumpHost(ctx, s.authz, actorID, workspaceID, own, &probe)
			if probe.JumpHost != nil {
				st.JumpHost = nil
			}
		}
		return s.SetHostSettingsTx(ctx, tx, actorID, workspaceID, h.ID, st, nil)
	})
}

// setVNCLogin assigns profileID to a VNC endpoint for the path it takes now.
func (s *Service) setVNCLogin(ctx context.Context, tx *sql.Tx, actorID, workspaceID, hostID string, c LoginChange,
	profileID string, details map[string]any) error {
	e, err := remoteEndpoint(ctx, tx, workspaceID, hostID, c.EndpointID)
	if err != nil {
		return err
	}
	if e.Kind != KindVNC {
		return ErrInvalidLogin
	}
	details["endpoint"] = e.ID
	e.Credential, e.CredentialUnverified, e.CredentialPath = profileID, c.Unverified && profileID != "", ""
	if profileID != "" {
		if e.CredentialPath, err = pathNow(ctx, tx, workspaceID, e); err != nil {
			return err
		}
		details["credential_path"], details["credential_unverified"] = e.CredentialPath, e.CredentialUnverified
	}
	if err := s.assignCredential(ctx, tx, actorID, workspaceID, e, details); err != nil {
		return err
	}
	return updateRemote(ctx, tx, workspaceID, e)
}

// LoginHost is a host that logs in with a profile.
type LoginHost struct {
	ID, Name string
	// Inherited says that a folder names the profile, not the host.
	Inherited bool
	// Environment is the host's own or its nearest folder's; empty without one.
	Environment string
}

// MaxLoginHosts bounds the hosts LoginHosts lists; the total counts all.
const MaxLoginHosts = 1000

// hostLogins is a host with the profiles it logs in with. An inherited one
// is named by a folder.
type hostLogins struct {
	LoginHost
	ssh, bmc                   string
	sshInherited, bmcInherited bool
	vnc                        []string
}

// loginsOf calls fn for every host of the workspace, in no order.
func (s *Service) loginsOf(ctx context.Context, workspaceID string, fn func(hostLogins)) error {
	type folder struct {
		parent   string
		ssh, bmc string
		env      string
	}
	folders := map[string]folder{}
	err := s.each(ctx, `SELECT id, coalesce(parent_id, ''), coalesce(json_extract(settings, '$.ssh_credential_profile'), ''),
		coalesce(json_extract(settings, '$.bmc_credential_profile'), ''), coalesce(json_extract(settings, '$.environment'), '') FROM folders WHERE workspace_id = ?`,
		func(rows *sql.Rows) error {
			var id string
			var f folder
			if err := rows.Scan(&id, &f.parent, &f.ssh, &f.bmc, &f.env); err != nil {
				return err
			}
			folders[id] = f
			return nil
		}, workspaceID)
	if err != nil {
		return err
	}
	vnc := map[string][]string{}
	err = s.each(ctx, `SELECT host_id, credential_profile FROM remote_endpoints WHERE workspace_id = ? AND coalesce(credential_profile, '') <> ''`,
		func(rows *sql.Rows) error {
			var host, profile string
			if err := rows.Scan(&host, &profile); err != nil {
				return err
			}
			vnc[host] = append(vnc[host], profile)
			return nil
		}, workspaceID)
	if err != nil {
		return err
	}
	// The nearest folder that sets one wins; the walk is bounded by the
	// number of folders, so a loop in the data ends it.
	nearest := func(id string, of func(folder) string) string {
		for range len(folders) {
			f, ok := folders[id]
			if !ok {
				return ""
			}
			if p := of(f); p != "" {
				return p
			}
			id = f.parent
		}
		return ""
	}
	return s.each(ctx, `SELECT h.id, h.name, coalesce(h.folder_id, ''),
		coalesce(json_extract(h.setting_overrides, '$.ssh_credential_profile'), ''),
		coalesce(json_extract(h.setting_overrides, '$.bmc_credential_profile'), ''),
		coalesce(json_extract(h.setting_overrides, '$.environment'), '')
		FROM hosts h WHERE h.workspace_id = ?`,
		func(rows *sql.Rows) error {
			var h hostLogins
			var folderID string
			if err := rows.Scan(&h.ID, &h.Name, &folderID, &h.ssh, &h.bmc, &h.Environment); err != nil {
				return err
			}
			if h.Environment == "" {
				h.Environment = nearest(folderID, func(f folder) string { return f.env })
			}
			if h.ssh == "" {
				h.ssh, h.sshInherited = nearest(folderID, func(f folder) string { return f.ssh }), true
			}
			if h.bmc == "" {
				h.bmc, h.bmcInherited = nearest(folderID, func(f folder) string { return f.bmc }), true
			}
			h.vnc = vnc[h.ID]
			fn(h)
			return nil
		}, workspaceID)
}

// uses calls fn once for every profile h logs in with; own says that the
// host itself names it.
func (h hostLogins) uses(fn func(profileID string, own bool)) {
	own := map[string]bool{}
	add := func(p string, o bool) {
		if p != "" {
			own[p] = own[p] || o
		}
	}
	add(h.ssh, !h.sshInherited)
	add(h.bmc, !h.bmcInherited)
	for _, p := range h.vnc {
		add(p, true)
	}
	for p, o := range own {
		fn(p, o)
	}
}

func sortLoginHosts(hosts []LoginHost) {
	slices.SortFunc(hosts, func(a, b LoginHost) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.ID, b.ID))
	})
}

// LoginHosts lists the hosts of the workspace that resolve profileID, by
// name: those that name it and those that inherit it. It reads the whole
// workspace, so the caller needs view on all of it.
func (s *Service) LoginHosts(ctx context.Context, workspaceID, profileID string) (hosts []LoginHost, total int, err error) {
	use, err := s.LoginUse(ctx, workspaceID)
	if err != nil {
		return nil, 0, err
	}
	if hosts = use[profileID]; hosts == nil {
		hosts = []LoginHost{}
	}
	total = len(hosts)
	return hosts[:min(total, MaxLoginHosts)], total, nil
}

// LoginUse is LoginHosts for every profile that is used, by profile ID.
func (s *Service) LoginUse(ctx context.Context, workspaceID string) (map[string][]LoginHost, error) {
	use := map[string][]LoginHost{}
	err := s.loginsOf(ctx, workspaceID, func(h hostLogins) {
		h.uses(func(p string, own bool) {
			x := h.LoginHost
			x.Inherited = !own
			use[p] = append(use[p], x)
		})
	})
	if err != nil {
		return nil, err
	}
	for _, hosts := range use {
		sortLoginHosts(hosts)
	}
	return use, nil
}

// LoginGap is a host with endpoints that nothing is saved for.
type LoginGap struct {
	ID, Name, Environment string
	// Kinds are the kinds of login that are missing: "ssh", "bmc", "vnc".
	Kinds []string
}

// HostsWithoutLogin lists the hosts vis shows whose SSH, BMC or VNC
// endpoints have no saved login, their own or inherited, by name. It names
// no profile: a folder-scoped member may not see what their folders inherit.
func (s *Service) HostsWithoutLogin(ctx context.Context, vis rbac.VisibleSet) ([]LoginGap, error) {
	logins := map[string]hostLogins{}
	if err := s.loginsOf(ctx, vis.WorkspaceID(), func(h hostLogins) { logins[h.ID] = h }); err != nil {
		return nil, err
	}
	remote := map[string]bool{}
	err := s.each(ctx, `SELECT DISTINCT host_id FROM remote_endpoints WHERE workspace_id = ? AND kind = 'vnc' AND coalesce(credential_profile, '') = ''`,
		func(rows *sql.Rows) error {
			var id string
			if err := rows.Scan(&id); err != nil {
				return err
			}
			remote[id] = true
			return nil
		}, vis.WorkspaceID())
	if err != nil {
		return nil, err
	}
	out := []LoginGap{}
	for q := (HostQuery{Limit: MaxPage}); ; {
		page, err := s.Hosts(ctx, vis, q)
		if err != nil {
			return nil, err
		}
		for _, h := range page.Hosts {
			l, ok := logins[h.ID]
			if !ok {
				continue // created since
			}
			var kinds []string
			has := func(kind string) bool {
				return slices.ContainsFunc(h.Endpoints, func(e EndpointRef) bool { return e.Kind == kind })
			}
			if has("ssh") && l.ssh == "" {
				kinds = append(kinds, "ssh")
			}
			if has("bmc") && l.bmc == "" {
				kinds = append(kinds, "bmc")
			}
			if remote[h.ID] {
				kinds = append(kinds, "vnc")
			}
			if len(kinds) > 0 {
				out = append(out, LoginGap{ID: h.ID, Name: h.Name, Environment: l.Environment, Kinds: kinds})
			}
		}
		if page.Next == "" {
			return out, nil
		}
		q.Cursor = page.Next
	}
}

func (s *Service) each(ctx context.Context, query string, fn func(*sql.Rows) error, args ...any) error {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("reading who uses a login: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		if err := fn(rows); err != nil {
			return fmt.Errorf("reading who uses a login: %w", err)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("reading who uses a login: %w", err)
	}
	return nil
}
