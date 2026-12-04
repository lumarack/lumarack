package discovery

import (
	"context"
	"errors"
	"net/netip"
	"strconv"

	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// AddItem names one address of a run to add, and optionally the host's
// name. The client names nothing else: the endpoint's kind, port and
// driver come from the stored run row (T5.3 Decision 7).
type AddItem struct {
	Address, Name string
}

// Add outcomes, per item.
const (
	OutcomeAdded     = "added"
	OutcomeExists    = "exists"
	OutcomeNameTaken = "name_taken"
	OutcomeInvalid   = "invalid"
	OutcomeNotInRun  = "not_in_run"
	OutcomeLimit     = "limit"
)

// AddResult is one item's outcome; HostID is set when a host was made.
type AddResult struct {
	Address, Outcome, HostID string
}

// Add creates a host with the suggested endpoint for each item of a
// finished run, in folderID ("" for unfiled), for a user with edit. Each
// item commits on its own through the inventory service, which checks the
// address, the driver and MaxHosts and writes host.create and
// endpoint.create. No credential profile is assigned and no pin is made:
// the endpoint starts unconfirmed (T31, T44, T45). One discovery.add event
// holds the run, the folder and the counts per outcome.
func (s *Service) Add(ctx context.Context, actorID, workspaceID, runID, folderID string, items []AddItem) ([]AddResult, error) {
	ev := event(ActionAdd, actorID, workspaceID, "discovery_run:")
	if validID(runID) {
		ev.Target += runID
	}
	if validID(folderID) {
		ev.Details["folder"] = folderID
	}
	if reason, err := s.authorize(ctx, actorID, workspaceID, rbac.PermEdit, &ev); err != nil {
		return nil, s.refused(ctx, ev, reason, err)
	}
	if len(items) == 0 || len(items) > MaxAddItems || folderID != "" && !validID(folderID) {
		return nil, s.refused(ctx, ev, "invalid", ErrInvalidAdd)
	}
	run, err := s.stored(ctx, workspaceID, runID, true)
	if errors.Is(err, ErrNotFound) {
		return nil, s.refused(ctx, ev, "not_found", err)
	}
	if err != nil {
		return nil, s.record(ctx, ev, "error", err)
	}
	if run.Status == StatusRunning {
		return nil, s.refused(ctx, ev, "running", ErrRunning)
	}
	rows := make(map[string]Row, len(run.Rows))
	for _, r := range run.Rows {
		rows[r.Address] = r.Row
	}
	s.adding.Lock()
	defer s.adding.Unlock()
	have, err := s.cfg.Inventory.EndpointAddresses(ctx, workspaceID)
	if err != nil {
		return nil, s.record(ctx, ev, "error", err)
	}
	counts := map[string]any{}
	out := make([]AddResult, 0, len(items))
	for _, it := range items {
		res, err := s.addOne(ctx, actorID, workspaceID, folderID, it, rows, have)
		if err != nil {
			ev.Details["counts"] = counts
			reason := "error"
			if errors.Is(err, inventory.ErrNotFound) {
				reason, err = "folder_not_found", ErrNotFound
			}
			return out, s.record(ctx, ev, reason, err)
		}
		n, _ := counts[res.Outcome].(int)
		counts[res.Outcome] = n + 1
		out = append(out, res)
	}
	ev.Result, ev.Details["counts"] = "success", counts
	return out, s.record(ctx, ev, "", nil)
}

// addOne adds one item, or returns an error that ends the add: a missing
// folder or a failure that is not a refusal.
func (s *Service) addOne(ctx context.Context, actorID, workspaceID, folderID string, it AddItem, rows map[string]Row,
	have map[netip.Addr]bool) (AddResult, error) {
	res := AddResult{Address: Clean(it.Address)}
	a, err := netip.ParseAddr(it.Address)
	if err != nil || a.String() != it.Address {
		res.Outcome = OutcomeInvalid
		return res, nil
	}
	row, ok := rows[it.Address]
	switch {
	case !ok:
		res.Outcome = OutcomeNotInRun
		return res, nil
	case have[a]:
		res.Outcome = OutcomeExists
		return res, nil
	case row.Suggest == nil:
		res.Outcome = OutcomeInvalid
		return res, nil
	}
	base := it.Name
	if base == "" {
		base = it.Address
	}
	var h inventory.Host
	for i := 1; i <= 9; i++ {
		name := base
		if i > 1 {
			name += "-" + strconv.Itoa(i)
		}
		h, err = s.cfg.Inventory.CreateHost(ctx, actorID, workspaceID, inventory.NewHost{FolderID: folderID, Name: name})
		if !errors.Is(err, inventory.ErrNameTaken) {
			break
		}
	}
	switch {
	case errors.Is(err, inventory.ErrNotAudited):
		return res, err
	case errors.Is(err, inventory.ErrNameTaken):
		res.Outcome = OutcomeNameTaken
		return res, nil
	case errors.Is(err, inventory.ErrTooManyHosts):
		res.Outcome = OutcomeLimit
		return res, nil
	case errors.Is(err, inventory.ErrInvalidName):
		res.Outcome = OutcomeInvalid
		return res, nil
	case err != nil:
		return res, err
	}
	res.HostID = h.ID
	if _, err := s.cfg.Inventory.CreateEndpoint(ctx, actorID, workspaceID, h.ID, inventory.NewEndpoint{
		Kind: row.Suggest.Kind, Address: row.Address, Port: row.Suggest.Port, Driver: row.Suggest.Driver}); err != nil {
		if errors.Is(err, inventory.ErrNotAudited) || !endpointRefusal(err) {
			return res, err
		}
		// The host stays: nothing is rolled back, so a partial add is
		// visible.
		res.Outcome = OutcomeInvalid
		return res, nil
	}
	have[a] = true
	res.Outcome = OutcomeAdded
	return res, nil
}

// endpointRefusal reports whether err is the inventory refusing the
// endpoint itself, rather than failing.
func endpointRefusal(err error) bool {
	for _, e := range []error{inventory.ErrInvalidKind, inventory.ErrInvalidAddress, inventory.ErrInvalidPort,
		inventory.ErrInvalidDriver, inventory.ErrTooManyEndpoints} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}
