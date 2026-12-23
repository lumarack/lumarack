package inventory

import (
	"errors"
	"testing"
)

func TestRemoteAddresses(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		addr, via, want string
	}{
		{"127.0.0.1", ViaSSH, "127.0.0.1"},
		{"::1", ViaSSH, "::1"},
		{"LocalHost", ViaSSH, "localhost"},
		{"127.0.0.1", ViaNetwork, ""},
		{"localhost", ViaNetwork, ""},
		{"169.254.169.254", ViaSSH, ""},
		{"0.0.0.0", ViaSSH, ""},
		{"10.0.0.5", ViaNetwork, "10.0.0.5"},
	} {
		got, err := CleanRemoteAddress(tc.addr, tc.via)
		if got != tc.want || (err == nil) != (tc.want != "") {
			t.Errorf("%s via %s: %q %v", tc.addr, tc.via, got, err)
		}
	}
}

func TestCheckRemote(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		e    Endpoint
		want error
	}{
		{"vnc", Endpoint{Kind: KindVNC}, nil},
		{"rdp", Endpoint{Kind: KindRDP, Remote: Remote{Username: "Anna Maria", Domain: "CORP"}}, nil},
		{"vnc with a user", Endpoint{Kind: KindVNC, Remote: Remote{Username: "x"}}, ErrInvalidUsername},
		{"vnc sharing", Endpoint{Kind: KindVNC, Remote: Remote{Share: Share{Drives: true}}}, ErrInvalidUsername},
		{"line break", Endpoint{Kind: KindRDP, Remote: Remote{Username: "a\r\nb"}}, ErrInvalidUsername},
		{"backslash", Endpoint{Kind: KindRDP, Remote: Remote{Username: `d\a`}}, ErrInvalidUsername},
		{"domain", Endpoint{Kind: KindRDP, Remote: Remote{Domain: "a b"}}, ErrInvalidDomain},
		{"via", Endpoint{Kind: KindVNC, Remote: Remote{Via: "proxy"}}, ErrInvalidVia},
	} {
		if err := checkRemote(&tc.e, "10.0.0.1"); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}

// VNC and RDP targets behave as other endpoints: listed with the host,
// duplicated, changed and deleted, and counted against the same limit.
func TestRemoteEndpoints(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	src, err := e.s.CreateHostSetup(t.Context(), "u", ws, HostSetup{Host: NewHost{Name: "win"}, Endpoints: []NewEndpoint{
		{Kind: KindVNC, Address: "127.0.0.1", Remote: Remote{Via: ViaSSH}},
		{Kind: KindRDP, Address: "10.0.0.9", Remote: Remote{Username: "admin", Share: Share{Clipboard: true}}},
		{Kind: "ssh", Address: "10.0.0.9"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	dup, err := e.s.DuplicateHost(t.Context(), "u", ws, src.Host.ID)
	if err != nil {
		t.Fatal(err)
	}
	eps, err := e.s.Endpoints(t.Context(), ws, dup.Host.ID)
	if err != nil || len(eps) != 3 {
		t.Fatalf("%+v %v", eps, err)
	}
	byKind := map[string]Endpoint{}
	for _, ep := range eps {
		byKind[ep.Kind] = ep
	}
	vnc, rdp := byKind[KindVNC], byKind[KindRDP]
	if vnc.Port != 5900 || vnc.Via != ViaSSH || rdp.Port != 3389 || rdp.Username != "admin" || !rdp.Share.Clipboard ||
		rdp.Share.Drives {
		t.Fatalf("vnc %+v rdp %+v", vnc, rdp)
	}
	// Back on the network, the loopback address no longer holds.
	via := ViaNetwork
	if _, err := e.s.UpdateEndpoint(t.Context(), "u", ws, dup.Host.ID, vnc.ID, EndpointUpdate{Via: &via}); !errors.Is(err, ErrInvalidAddress) {
		t.Errorf("loopback on the network: %v", err)
	}
	// Another workspace's host or a wrong host does not reach it.
	if _, err := e.s.UpdateEndpoint(t.Context(), "u", e.workspace(t, "B"), dup.Host.ID, rdp.ID, EndpointUpdate{}); err == nil {
		t.Error("changed from another workspace")
	}
	if err := e.s.DeleteEndpoint(t.Context(), "u", ws, src.Host.ID, rdp.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleted through another host: %v", err)
	}
	if err := e.s.DeleteEndpoint(t.Context(), "u", ws, dup.Host.ID, rdp.ID); err != nil {
		t.Fatal(err)
	}
	records, _, err := e.s.HostRecords(t.Context(), ws, "", 10)
	if err != nil || len(records) != 2 || len(records[0].Endpoints) != 3 {
		t.Fatalf("records %+v %v", records, err)
	}
}
