package inventory

import (
	"context"
	"errors"
	"slices"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Editing several hosts at once (R0.10, T104). Each host goes through the
// same checks and writes the same audit event as the single change; one
// refused host does not stop the others, and the result says which.

// MaxBulkHosts bounds the hosts of one bulk edit.
const MaxBulkHosts = 500

// The bulk actions.
const (
	BulkMove        = "move"
	BulkTags        = "tags"
	BulkEnvironment = "environment"
	BulkSSHProfile  = "sshProfile"
	BulkBMCProfile  = "bmcProfile"
	BulkDelete      = "delete"
)

// BulkConfirmProd is what must be typed to delete prod hosts.
const BulkConfirmProd = "prod"

// Errors of a bulk edit as a whole.
var (
	ErrInvalidBulk = errors.New("bulk edit is not valid")
	// ErrBulkConfirm means prod hosts would be deleted and the
	// confirmation was not typed.
	ErrBulkConfirm = errors.New("deleting prod hosts needs the confirmation")
)

// BulkEdit is one change to apply to every listed host.
type BulkEdit struct {
	Action string
	// Folder is BulkMove's destination, empty for outside any folder.
	Folder string
	// Add and Remove are BulkTags' tags.
	Add, Remove []string
	// Value is the host's own environment or profile to set; empty
	// inherits.
	Value string
	// Confirm is BulkConfirmProd when prod hosts are deleted.
	Confirm string
}

func (e BulkEdit) valid() bool {
	switch e.Action {
	case BulkMove:
		return true
	case BulkTags:
		return len(e.Add)+len(e.Remove) > 0 && ValidHostTags(e.Add) && ValidHostTags(e.Remove)
	case BulkEnvironment:
		return e.Value == "" || slices.Contains(org.Environments, e.Value)
	case BulkSSHProfile, BulkBMCProfile:
		return len(e.Value) <= 64
	case BulkDelete:
		return true
	}
	return false
}

// BulkHost is one host of a preview or a result. Name and Environment are
// empty for a host the caller cannot see. Error is why the host is, or
// would be, left as it is.
type BulkHost struct {
	ID          string
	Name        string
	Environment string
	Error       error
}

func checkBulk(hostIDs []string, e BulkEdit) ([]string, error) {
	if !e.valid() || len(hostIDs) == 0 || len(hostIDs) > MaxBulkHosts {
		return nil, ErrInvalidBulk
	}
	seen := make(map[string]bool, len(hostIDs))
	for _, h := range hostIDs {
		if h == "" || len(h) > 64 || seen[h] {
			return nil, ErrInvalidBulk
		}
		seen[h] = true
	}
	return hostIDs, nil
}

// bulkHost reads one host the caller may edit, with its resolved
// environment.
func (s *Service) bulkHost(ctx context.Context, actorID, workspaceID, hostID string) (BulkHost, Host, org.Settings, error) {
	b := BulkHost{ID: hostID}
	if err := org.AuthorizeHostEdit(ctx, s.authz, actorID, workspaceID, hostID, ErrNotFound); err != nil {
		return b, Host{}, org.Settings{}, err
	}
	h, raw, err := host(ctx, s.db, workspaceID, hostID)
	if err != nil {
		return b, Host{}, org.Settings{}, err
	}
	own, err := storedOverrides(raw)
	if err != nil {
		return b, Host{}, org.Settings{}, err
	}
	r, err := org.ResolveIn(ctx, s.db, workspaceID, h.FolderID, own)
	if err != nil {
		return b, Host{}, org.Settings{}, err
	}
	b.Name = h.Name
	if r.Environment.Value != nil {
		b.Environment = *r.Environment.Value
	}
	return b, h, own, nil
}

// BulkPreview says what a bulk edit would meet, host by host, without
// changing anything.
func (s *Service) BulkPreview(ctx context.Context, actorID, workspaceID string, hostIDs []string, e BulkEdit) ([]BulkHost, error) {
	ids, err := checkBulk(hostIDs, e)
	if err != nil {
		return nil, err
	}
	var profileErr error
	if e.Action == BulkSSHProfile || e.Action == BulkBMCProfile {
		profileErr = s.authz.Authorize(ctx, actorID, rbac.PermManageCredentials, workspaceID)
		if profileErr != nil && !errors.Is(profileErr, rbac.ErrForbidden) && !errors.Is(profileErr, rbac.ErrNotMember) {
			return nil, profileErr
		}
		if profileErr != nil {
			profileErr = org.ErrProfileAssignment
		}
	}
	var folderErr error
	if e.Action == BulkMove {
		folderErr = org.AuthorizeFolderEdit(ctx, s.authz, actorID, workspaceID, e.Folder, ErrNotFound)
	}
	out := make([]BulkHost, 0, len(ids))
	for _, hostID := range ids {
		b, _, _, err := s.bulkHost(ctx, actorID, workspaceID, hostID)
		switch {
		case err != nil:
			b.Error = err
		case profileErr != nil:
			b.Error = profileErr
		case folderErr != nil:
			b.Error = folderErr
		}
		out = append(out, b)
	}
	return out, nil
}

// BulkApply makes the change host by host. Deleting prod hosts needs
// Confirm, judged by the environments at the time of the call.
func (s *Service) BulkApply(ctx context.Context, actorID, workspaceID string, hostIDs []string, e BulkEdit) ([]BulkHost, error) {
	ids, err := checkBulk(hostIDs, e)
	if err != nil {
		return nil, err
	}
	out := make([]BulkHost, len(ids))
	hosts := make([]Host, len(ids))
	owns := make([]org.Settings, len(ids))
	prod := false
	for i, hostID := range ids {
		b, h, own, err := s.bulkHost(ctx, actorID, workspaceID, hostID)
		b.Error = err
		out[i], hosts[i], owns[i] = b, h, own
		prod = prod || (err == nil && b.Environment == BulkConfirmProd)
	}
	if e.Action == BulkDelete {
		if prod && e.Confirm != BulkConfirmProd {
			return nil, ErrBulkConfirm
		}
		s.bulkDelete(ctx, actorID, workspaceID, out)
		return out, nil
	}
	for i := range out {
		// A host that could not be read is still tried, so that a refusal
		// is audited as for a single change.
		if err := ctx.Err(); err != nil {
			return out, err
		}
		out[i].Error = s.bulkOne(ctx, actorID, workspaceID, ids[i], out[i].Error, hosts[i], owns[i], e)
	}
	return out, nil
}

func (s *Service) bulkOne(ctx context.Context, actorID, workspaceID, hostID string, readErr error, h Host,
	own org.Settings, e BulkEdit) error {
	switch e.Action {
	case BulkMove:
		if readErr == nil && h.FolderID == e.Folder {
			return nil
		}
		_, err := s.MoveHost(ctx, actorID, workspaceID, hostID, e.Folder)
		return err
	case BulkTags:
		if readErr != nil {
			_, err := s.SetHostTags(ctx, actorID, workspaceID, hostID, e.Add)
			return errors.Join(readErr, err)
		}
		tags, err := ownTags(ctx, s.db, workspaceID, hostID)
		if err != nil {
			return err
		}
		next := slices.DeleteFunc(slices.Clone(tags), func(t string) bool { return slices.Contains(e.Remove, t) })
		for _, t := range e.Add {
			if !slices.Contains(next, t) {
				next = append(next, t)
			}
		}
		if slices.Equal(next, tags) {
			return nil
		}
		_, err = s.SetHostTags(ctx, actorID, workspaceID, hostID, next)
		return err
	default:
		if readErr != nil {
			return readErr
		}
		var v *string
		if e.Value != "" {
			x := e.Value
			v = &x
		}
		st := own
		switch e.Action {
		case BulkEnvironment:
			st.Environment = v
		case BulkSSHProfile:
			st.SSHCredentialProfile = v
		case BulkBMCProfile:
			st.BMCCredentialProfile = v
		}
		if st == own {
			return nil
		}
		return s.SetHostSettings(ctx, actorID, workspaceID, hostID, st)
	}
}

// bulkDelete deletes in passes, so that a selected jump host goes once the
// selected hosts behind it are gone.
func (s *Service) bulkDelete(ctx context.Context, actorID, workspaceID string, out []BulkHost) {
	todo := make([]int, len(out))
	for i := range todo {
		todo[i] = i
	}
	for len(todo) > 0 {
		var again []int
		for _, i := range todo {
			err := s.DeleteHost(ctx, actorID, workspaceID, out[i].ID)
			out[i].Error = err
			if errors.Is(err, ErrInUse) {
				again = append(again, i)
			}
		}
		if len(again) == len(todo) {
			return
		}
		todo = again
	}
}
