package inventory

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
)

// A moved endpoint's event names the pins its triggers remove, read through
// the pin readers before the update; a failing reader refuses the move
// (T3.1a and T4.1b follow-ups, T18).
func TestEndpointMoveNamesRemovedPins(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	calls := 0
	var fail error
	read := func(_ context.Context, tx *sql.Tx, endpointID string) (string, string, error) {
		calls++
		if tx == nil || endpointID == "" {
			t.Error("reader called without a transaction or endpoint")
		}
		return "SHA256:pinned", "SHA256:pending", fail
	}
	none := func(context.Context, *sql.Tx, string) (string, string, error) { return "", "", nil }
	e.s = New(e.db.DB, audit.New(e.db.DB), admins{"actor": true, "u": true}, WithPinReaders(none, read))
	ws := e.workspace(t, "A")
	h := e.host(t, ws, "", "db-01")
	ep, err := e.s.CreateEndpoint(t.Context(), "u", ws, h.ID, NewEndpoint{Kind: "ssh", Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := e.s.UpdateEndpoint(t.Context(), "u", ws, h.ID, ep.ID, EndpointUpdate{Port: ptr(22)}); err != nil || calls != 0 {
		t.Fatalf("unmoved update read pins: %d %v", calls, err)
	}
	if _, err := e.s.UpdateEndpoint(t.Context(), "u", ws, h.ID, ep.ID, EndpointUpdate{Address: ptr("10.0.0.2")}); err != nil {
		t.Fatal(err)
	}
	ev := e.wantEvent(t, ActionEndpointUpdate, "success")
	pins, _ := ev.details["removed_pins"].([]any)
	pending, _ := ev.details["removed_pending"].([]any)
	if ev.details["fingerprint_cleared"] != true || len(pins) != 1 || pins[0] != "SHA256:pinned" ||
		len(pending) != 1 || pending[0] != "SHA256:pending" {
		t.Fatalf("event %+v", ev.details)
	}

	e.s = New(e.db.DB, audit.New(e.db.DB), admins{"actor": true, "u": true}, WithPinReaders(none))
	if _, err := e.s.UpdateEndpoint(t.Context(), "u", ws, h.ID, ep.ID, EndpointUpdate{Address: ptr("10.0.0.3")}); err != nil {
		t.Fatal(err)
	}
	if ev := e.wantEvent(t, ActionEndpointUpdate, "success"); ev.details["fingerprint_cleared"] != false ||
		ev.details["removed_pins"] != nil || ev.details["removed_pending"] != nil {
		t.Fatalf("no pins: %+v", ev.details)
	}

	fail = errors.New("broken")
	e.s = New(e.db.DB, audit.New(e.db.DB), admins{"actor": true, "u": true}, WithPinReaders(read))
	if _, err := e.s.UpdateEndpoint(t.Context(), "u", ws, h.ID, ep.ID, EndpointUpdate{Address: ptr("10.0.0.4")}); err == nil {
		t.Fatal("move with a failing pin reader")
	}
	e.wantEvent(t, ActionEndpointUpdate, "failure")
	list, err := e.s.Endpoints(t.Context(), ws, h.ID)
	if err != nil || len(list) != 1 || list[0].Address != "10.0.0.3" {
		t.Fatalf("refused move applied: %+v %v", list, err)
	}
}

// Moving an RDP endpoint names the certificate its trigger removes (T18).
func TestMoveRemoteEndpointReportsPins(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "ops")
	e.s = New(e.db.DB, audit.New(e.db.DB), admins{"actor": true, "u": true},
		WithPinReaders(func(context.Context, *sql.Tx, string) (string, string, error) { return "PINNED", "PENDING", nil }))
	h := e.host(t, ws, "", "win-01")
	ep, err := e.s.CreateEndpoint(t.Context(), "u", ws, h.ID, NewEndpoint{Kind: KindRDP, Address: "10.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		u     EndpointUpdate
		named bool
	}{{EndpointUpdate{Username: ptr("ada")}, false}, {EndpointUpdate{Port: ptr(3390)}, true}} {
		if _, err := e.s.UpdateEndpoint(t.Context(), "u", ws, h.ID, ep.ID, c.u); err != nil {
			t.Fatal(err)
		}
		ev := e.wantEvent(t, ActionEndpointUpdate, "success")
		pins, _ := ev.details["removed_pins"].([]any)
		pending, _ := ev.details["removed_pending"].([]any)
		if (len(pins) == 1 && pins[0] == "PINNED" && len(pending) == 1 && pending[0] == "PENDING") != c.named {
			t.Errorf("event %+v", ev.details)
		}
	}
}
