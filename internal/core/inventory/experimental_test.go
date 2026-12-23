package inventory

import (
	"errors"
	"testing"

	"github.com/lumarack/lumarack/internal/core/org"
)

// The switch for untried BMC drivers needs manage_credentials, fits the
// drivers that have one, and goes off with the address, port or driver it
// was turned on for (T173).
func TestExperimentalLogin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	ctx := t.Context()
	h, err := e.s.CreateHost(ctx, "u", ws, NewHost{Name: "h"})
	if err != nil {
		t.Fatal(err)
	}
	ep, err := e.s.CreateEndpoint(ctx, "u", ws, h.ID, NewEndpoint{Kind: "bmc", Address: "192.0.2.1", Driver: "idrac"})
	if err != nil || ep.ExperimentalLogin {
		t.Fatalf("new endpoint: %+v, %v", ep, err)
	}
	set := func(actor string, u EndpointUpdate) (bool, error) {
		t.Helper()
		if _, err := e.s.UpdateEndpoint(ctx, actor, ws, h.ID, ep.ID, u); err != nil {
			return false, err
		}
		eps, err := e.s.Endpoints(ctx, ws, h.ID)
		if err != nil {
			t.Fatal(err)
		}
		return eps[0].ExperimentalLogin, nil
	}
	on, off := EndpointUpdate{ExperimentalLogin: ptr(true)}, EndpointUpdate{ExperimentalLogin: ptr(false)}
	if _, err := set("op", on); !errors.Is(err, org.ErrProfileAssignment) {
		t.Fatalf("an editor: %v", err)
	}
	if got, err := set("op", off); err != nil || got {
		t.Fatalf("no change by an editor: %v", err)
	}
	for name, u := range map[string]EndpointUpdate{"address": {Address: ptr("192.0.2.2")}, "port": {Port: ptr(8443)}, "driver": {Driver: ptr("ilo")}} {
		if got, err := set("u", on); err != nil || !got {
			t.Fatalf("on: %t, %v", got, err)
		}
		if got, err := set("op", EndpointUpdate{Address: nil}); err != nil || !got {
			t.Fatalf("an update of nothing: %t, %v", got, err)
		}
		if _, err := set("op", off); !errors.Is(err, org.ErrProfileAssignment) {
			t.Fatalf("an editor turns it off: %v", err)
		}
		if got, err := set("op", u); err != nil || got {
			t.Fatalf("a new %s: %t, %v", name, got, err)
		}
	}
	if got, err := set("u", EndpointUpdate{Address: ptr("192.0.2.9"), ExperimentalLogin: ptr(true)}); err != nil || !got {
		t.Fatalf("a new address with it: %t, %v", got, err)
	}
	if d, err := e.s.DuplicateHost(ctx, "u", ws, h.ID); err != nil || d.Endpoints[0].ExperimentalLogin {
		t.Fatalf("a copy has it: %v", err)
	}
	if _, err := set("u", EndpointUpdate{Driver: ptr("redfish"), ExperimentalLogin: ptr(true)}); !errors.Is(err, ErrInvalidDriver) {
		t.Fatalf("redfish: %v", err)
	}
}
