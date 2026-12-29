package inventory

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/id"
)

// HostSetup is a host to create together with its endpoints, own tags and
// own settings, all or nothing (U1). Nil Tags and Settings set nothing.
type HostSetup struct {
	Host      NewHost
	Endpoints []NewEndpoint
	Tags      []string
	Settings  *org.Settings
	// AsCopy takes the next free copy name, "name (copy)", when the name
	// is taken ("Add as copy"); From is the host this one duplicates, for
	// the audit event.
	AsCopy bool
	From   string
	// Logins are assigned with the host (R0.13).
	Logins []SetupLogin
	// actionsOff turns the BMC's power actions off for a duplicate. It only
	// takes away, so it needs no right (T219).
	actionsOff bool
}

// MakeLogin returns, inside the transaction, the credential profile to
// assign and its user name: a new one, or one that exists.
type MakeLogin func(ctx context.Context, tx *sql.Tx, hostID, hostName string) (profileID, username string, err error)

// SetupLogin is a login entered with a new host.
type SetupLogin struct {
	// Kind is org.ProfileKindSSH, ProfileKindBMC or ProfileKindVNC.
	Kind string
	// ForFolder assigns it to the host's folder instead of the host.
	ForFolder bool
	// Endpoint is the index of the VNC endpoint it is for.
	Endpoint int
	Make     MakeLogin
}

// CreatedHost is what CreateHostSetup created.
type CreatedHost struct {
	Host      Host
	Endpoints []Endpoint
	Tags      []string
}

// PartError is a refusal of one part of a HostSetup: "settings", "tags" or
// "endpoints[i]" (0-based). It wraps the part's own refusal, so callers
// branch on that as for the separate calls.
type PartError struct {
	Part string
	Err  error
}

func (e *PartError) Error() string { return e.Part + ": " + e.Err.Error() }
func (e *PartError) Unwrap() error { return e.Err }

// CreateHostSetup creates a host with its endpoints, own tags and own
// settings in one transaction. Each part runs the same checks and appends
// the same event as its separate call (host.create, host.settings,
// host.tags, endpoint.create, in that order), and the settings come first
// so that a refused profile assignment (T45) is reported before anything
// else. Any refusal rolls back every part and is audited as one
// host.create failure whose error names the part.
func (s *Service) CreateHostSetup(ctx context.Context, actorID, workspaceID string, in HostSetup) (CreatedHost, error) {
	out := CreatedHost{Host: Host{ID: id.New(), WorkspaceID: workspaceID, FolderID: in.Host.FolderID, Notes: in.Host.Notes,
		Icon: in.Host.Icon}}
	ev := newEvent(ActionHostCreate, actorID, workspaceID, "host:"+out.Host.ID)
	ev.Details["folder"] = auditID(out.Host.FolderID)
	ev.Details["endpoints"] = len(in.Endpoints)
	if in.From != "" {
		ev.Details["duplicated_from"] = auditID(in.From)
	}
	if in.Settings != nil {
		ev.Details["settings"] = true
	}
	if in.Tags != nil {
		ev.Details["tags"] = len(in.Tags)
	}
	if len(in.Logins) > 0 {
		ev.Details["logins"] = len(in.Logins)
	}
	// Bounded before any work: the 17th endpoint would be refused anyway.
	if len(in.Endpoints) > MaxEndpoints || len(in.Logins) > MaxEndpoints {
		return CreatedHost{}, s.auditFailure(ctx, ev, &PartError{Part: "endpoints", Err: ErrTooManyEndpoints})
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return CreatedHost{}, fmt.Errorf("starting transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := s.createSetup(ctx, tx, actorID, workspaceID, in, &out, ev); err != nil {
		// Release the write lock before the failure event takes it.
		_ = tx.Rollback()
		if errors.Is(err, audit.ErrInvalidEvent) {
			// Recorded as an internal failure without details, as write does.
			ev.Details = map[string]any{}
		}
		return CreatedHost{}, s.auditFailure(ctx, ev, err)
	}
	if err := tx.Commit(); err != nil {
		return CreatedHost{}, fmt.Errorf("committing: %w", err)
	}
	return out, nil
}

// createSetup runs every part of in inside tx, filling out. ev is the
// host.create event; it is appended once the host row exists.
func (s *Service) createSetup(ctx context.Context, tx *sql.Tx, actorID, workspaceID string, in HostSetup,
	out *CreatedHost, ev audit.Event) error {
	// The folder first, as in CreateHost: a hidden one answers as a
	// missing one (T10.1).
	if err := org.AuthorizeFolderEdit(ctx, s.authz, actorID, workspaceID, in.Host.FolderID, ErrNotFound); err != nil {
		return err
	}
	// T45 next: on a new host every profile it names is a change, so an
	// operator's attempt is refused and audited with profile_keys before
	// any other part can fail, and before CheckRefs looks the IDs up.
	if in.Settings != nil {
		var keys []string
		if in.Settings.BMCCredentialProfile != nil {
			keys = append(keys, "bmc_credential_profile")
		}
		if in.Settings.SSHCredentialProfile != nil {
			keys = append(keys, "ssh_credential_profile")
		}
		if err := org.AuthorizeAssignment(ctx, s.authz, actorID, workspaceID, keys, ev.Details); err != nil {
			return &PartError{Part: "settings", Err: err}
		}
	}
	// The same for logins entered here: refused before anything is made.
	for i, l := range in.Logins {
		if slices.ContainsFunc(in.Logins[:i], func(o SetupLogin) bool {
			return o.Kind == l.Kind && (l.Kind != org.ProfileKindVNC || o.Endpoint == l.Endpoint)
		}) {
			return &PartError{Part: fmt.Sprintf("logins[%d]", i), Err: ErrInvalidLogin}
		}
		if err := s.checkSetupLogin(ctx, actorID, workspaceID, in, l, ev.Details); err != nil {
			return &PartError{Part: fmt.Sprintf("logins[%d]", i), Err: err}
		}
	}
	name := in.Host.Name
	if in.AsCopy {
		var err error
		if name, err = freeName(ctx, tx, workspaceID, name); err != nil {
			return err
		}
	}
	// createHost records the name in the failure event's details too.
	if err := createHost(ctx, tx, &out.Host, name, ev.Details); err != nil {
		return err
	}
	if in.actionsOff {
		ev.Details["bmc_actions"] = false
	}
	if err := s.audit.AppendTx(ctx, tx, ev); err != nil {
		return err
	}
	hostID := out.Host.ID
	for i, l := range in.Logins {
		if err := s.setupLogin(ctx, tx, actorID, workspaceID, &in, l, out.Host); err != nil {
			return &PartError{Part: fmt.Sprintf("logins[%d]", i), Err: err}
		}
	}
	if in.Settings != nil {
		if err := s.SetHostSettingsTx(ctx, tx, actorID, workspaceID, hostID, *in.Settings, nil); err != nil {
			// The T45 refusal's keys go into the failure event.
			if ae, ok := errors.AsType[*org.AssignmentError](err); ok {
				ev.Details["profile_keys"] = ae.Keys
			}
			return &PartError{Part: "settings", Err: err}
		}
	}
	if in.actionsOff {
		if _, err := tx.ExecContext(ctx, `UPDATE hosts SET setting_overrides = json_set(COALESCE(NULLIF(setting_overrides, ''), '{}'),
			'$.bmc_actions', json('false')) WHERE workspace_id = ? AND id = ?`, workspaceID, hostID); err != nil {
			return fmt.Errorf("writing settings: %w", err)
		}
	}
	out.Tags = []string{}
	if in.Tags != nil {
		tags, err := s.SetHostTagsTx(ctx, tx, actorID, workspaceID, hostID, in.Tags, nil)
		if err != nil {
			return &PartError{Part: "tags", Err: err}
		}
		out.Tags = tags
	}
	out.Endpoints = make([]Endpoint, 0, len(in.Endpoints))
	for i, e := range in.Endpoints {
		created, err := s.CreateEndpointTx(ctx, tx, actorID, workspaceID, hostID, e, nil)
		if err != nil {
			return &PartError{Part: fmt.Sprintf("endpoints[%d]", i), Err: err}
		}
		out.Endpoints = append(out.Endpoints, created)
	}
	return nil
}

// freeName is name if the workspace has no host of it, else its next free
// copy name.
func freeName(ctx context.Context, tx *sql.Tx, workspaceID, name string) (string, error) {
	name, err := cleanName(name)
	if err != nil {
		return "", err
	}
	switch err := hostNameFree(ctx, tx, workspaceID, "", name); {
	case err == nil:
		return name, nil
	case !errors.Is(err, ErrNameTaken):
		return "", err
	}
	// The names are read once: the transaction holds the write lock.
	names, err := nameSet(ctx, tx, workspaceID)
	if err != nil {
		return "", err
	}
	return org.CopyName(name, func(n string) (bool, error) { return names[strings.ToLower(n)], nil })
}

// nameSet is the workspace's host names, in lower case.
func nameSet(ctx context.Context, tx *sql.Tx, workspaceID string) (map[string]bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT name FROM hosts WHERE workspace_id = ?`, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("reading host names: %w", err)
	}
	defer func() { _ = rows.Close() }()
	names := map[string]bool{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, fmt.Errorf("reading host names: %w", err)
		}
		names[strings.ToLower(n)] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("reading host names: %w", err)
	}
	return names, nil
}
