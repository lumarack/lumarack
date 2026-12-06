package inventory

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/org"
)

// actions lists the actions and results of every audit event after seq, in
// order.
func (e env) actions(t *testing.T, after int64) []string {
	t.Helper()
	rows, err := e.db.QueryContext(t.Context(), `SELECT action, result FROM audit_events WHERE seq > ? ORDER BY seq`, after)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var a, r string
		if err := rows.Scan(&a, &r); err != nil {
			t.Fatal(err)
		}
		out = append(out, a+"/"+r)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func (e env) lastSeq(t *testing.T) int64 {
	t.Helper()
	var seq int64
	if err := e.db.QueryRowContext(t.Context(), `SELECT coalesce(max(seq), 0) FROM audit_events`).Scan(&seq); err != nil {
		t.Fatal(err)
	}
	return seq
}

// TestCreateHostSetup (U1): a host with endpoints, tags and settings is
// created in one transaction, each part with its own event, in order.
func TestCreateHostSetup(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	f := e.folder(t, ws, "", "Frankfurt", org.Settings{Environment: ptr("prod")})
	jump := e.host(t, ws, "", "bastion")
	ssh := e.profile(t, ws, "ssh")
	seq := e.lastSeq(t)

	got, err := e.s.CreateHostSetup(t.Context(), "u", ws, HostSetup{
		Host:      NewHost{FolderID: f, Name: "web-01", Notes: "rack A12"},
		Endpoints: []NewEndpoint{{Kind: "ssh", Address: "10.0.0.5"}, {Kind: "bmc", Address: "10.0.1.5", Driver: "idrac"}},
		Tags:      []string{"role:web"},
		Settings: &org.Settings{SSHCredentialProfile: &ssh, JumpHost: &jump.ID, SSHUser: ptr("root"),
			TerminalFontSize: ptr(18)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Host.Name != "web-01" || got.Host.FolderID != f || len(got.Endpoints) != 2 ||
		got.Endpoints[0].Port != 22 || got.Endpoints[1].Port != 443 || !slices.Equal(got.Tags, []string{"role:web"}) {
		t.Fatalf("created %+v", got)
	}
	want := []string{"host.create/success", "host.settings/success", "host.tags/success",
		"endpoint.create/success", "endpoint.create/success"}
	if a := e.actions(t, seq); !slices.Equal(a, want) {
		t.Fatalf("events %v, want %v", a, want)
	}
	own, r, err := e.s.HostSettings(t.Context(), ws, got.Host.ID)
	if err != nil {
		t.Fatal(err)
	}
	if own.Environment != nil || *own.SSHUser != "root" || *r.Environment.Value != "prod" ||
		r.Environment.Source.Kind != org.SourceFolder || *r.TerminalFontSize.Value != 18 {
		t.Fatalf("settings %+v resolved %+v", own, r)
	}

	// Without settings and tags: nothing is set, inherited values are not copied.
	plain, err := e.s.CreateHostSetup(t.Context(), "op", ws, HostSetup{Host: NewHost{FolderID: f, Name: "web-02"},
		Endpoints: []NewEndpoint{{Kind: "https", Address: "web-02.example.net", Port: 8443}}})
	if err != nil {
		t.Fatal(err)
	}
	if own, _, _ := e.s.HostSettings(t.Context(), ws, plain.Host.ID); own != (org.Settings{}) || len(plain.Tags) != 0 {
		t.Fatalf("plain host has %+v %v", own, plain.Tags)
	}
}

// TestCreateHostSetupRollback (U1): any refused part leaves no host,
// endpoint, tag or settings, and writes one host.create failure naming
// the part.
func TestCreateHostSetupRollback(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	other := e.workspace(t, "B")
	foreignHost := e.host(t, other, "", "elsewhere")
	foreignProfile := e.profile(t, other, "ssh")
	bmc := e.profile(t, ws, "bmc")
	e.host(t, ws, "", "taken")
	good := NewEndpoint{Kind: "ssh", Address: "10.0.0.5"}
	many := make([]NewEndpoint, MaxEndpoints+1)
	for i := range many {
		many[i] = good
	}

	tests := []struct {
		name  string
		in    HostSetup
		want  error
		part  string
		actor string
	}{
		{"bad endpoint address", HostSetup{Endpoints: []NewEndpoint{good, {Kind: "ssh", Address: "127.0.0.1"}}},
			ErrInvalidAddress, "endpoints[1]", "u"},
		{"bad endpoint port", HostSetup{Endpoints: []NewEndpoint{{Kind: "ssh", Address: "10.0.0.5", Port: 70000}}},
			ErrInvalidPort, "endpoints[0]", "u"},
		{"bad driver", HostSetup{Endpoints: []NewEndpoint{{Kind: "ssh", Address: "10.0.0.5", Driver: "idrac"}}},
			ErrInvalidDriver, "endpoints[0]", "u"},
		{"too many endpoints", HostSetup{Endpoints: many}, ErrTooManyEndpoints, "endpoints", "u"},
		{"bad tag", HostSetup{Tags: []string{"no-colon"}, Endpoints: []NewEndpoint{good}}, ErrInvalidTags, "tags", "u"},
		{"bad setting", HostSetup{Settings: &org.Settings{Environment: ptr("dev")}}, org.ErrInvalidSettings, "settings", "u"},
		{"font too small", HostSetup{Settings: &org.Settings{TerminalFontSize: ptr(7)}}, org.ErrInvalidSettings, "settings", "u"},
		{"font too large", HostSetup{Settings: &org.Settings{TerminalFontSize: ptr(33)}}, org.ErrInvalidSettings, "settings", "u"},
		{"other workspace's jump host", HostSetup{Settings: &org.Settings{JumpHost: &foreignHost.ID}},
			org.ErrUnknownRef, "settings", "u"},
		{"other workspace's profile", HostSetup{Settings: &org.Settings{SSHCredentialProfile: &foreignProfile}},
			org.ErrUnknownRef, "settings", "u"},
		{"profile of the wrong kind", HostSetup{Settings: &org.Settings{SSHCredentialProfile: &bmc}},
			org.ErrUnknownRef, "settings", "u"},
		{"operator names a profile", HostSetup{Settings: &org.Settings{BMCCredentialProfile: &bmc},
			Endpoints: []NewEndpoint{good}}, org.ErrProfileAssignment, "settings", "op"},
		{"name taken", HostSetup{Host: NewHost{Name: "TAKEN"}, Endpoints: []NewEndpoint{good}}, ErrNameTaken, "", "u"},
		// T45 is checked before anything else: before the name and before the IDs are looked up.
		{"operator names a profile with a taken name", HostSetup{Host: NewHost{Name: "TAKEN"},
			Settings: &org.Settings{BMCCredentialProfile: &bmc}}, org.ErrProfileAssignment, "settings", "op"},
		{"operator names another workspace's profile", HostSetup{Settings: &org.Settings{BMCCredentialProfile: &foreignProfile}},
			org.ErrProfileAssignment, "settings", "op"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.in.Host.Name == "" {
				tc.in.Host.Name = "new-host"
			}
			hosts := e.count(t, `SELECT count(*) FROM hosts WHERE workspace_id = ?`, ws)
			eps := e.count(t, `SELECT count(*) FROM endpoints`)
			tags := e.count(t, `SELECT count(*) FROM tags WHERE workspace_id = ?`, ws)
			seq := e.lastSeq(t)

			_, err := e.s.CreateHostSetup(t.Context(), tc.actor, ws, tc.in)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err %v, want %v", err, tc.want)
			}
			pe, isPart := errors.AsType[*PartError](err)
			if (tc.part == "") == isPart || (isPart && pe.Part != tc.part) {
				t.Fatalf("err %v, want part %q", err, tc.part)
			}
			if h := e.count(t, `SELECT count(*) FROM hosts WHERE workspace_id = ?`, ws); h != hosts {
				t.Fatalf("hosts %d, want %d", h, hosts)
			}
			if n := e.count(t, `SELECT count(*) FROM endpoints`); n != eps {
				t.Fatalf("endpoints %d, want %d", n, eps)
			}
			if n := e.count(t, `SELECT count(*) FROM tags WHERE workspace_id = ?`, ws); n != tags {
				t.Fatalf("tags %d, want %d", n, tags)
			}
			if a := e.actions(t, seq); !slices.Equal(a, []string{"host.create/failure"}) {
				t.Fatalf("events %v", a)
			}
			ev := e.lastEvent(t)
			if ev.details["error"] != err.Error() || (tc.part != "" && !strings.HasPrefix(err.Error(), tc.part+": ")) {
				t.Fatalf("failure event %+v", ev.details)
			}
			if errors.Is(err, org.ErrProfileAssignment) && fmt.Sprint(ev.details["profile_keys"]) != "[bmc_credential_profile]" {
				t.Fatalf("failure event %+v", ev.details)
			}
		})
	}
}

// TestCreateHostSetupAdminProfiles (T45): a workspace admin may name
// profiles when creating a host.
func TestCreateHostSetupAdminProfiles(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	ssh, bmc := e.profile(t, ws, "ssh"), e.profile(t, ws, "bmc")
	got, err := e.s.CreateHostSetup(t.Context(), "actor", ws, HostSetup{Host: NewHost{Name: "h"},
		Settings: &org.Settings{SSHCredentialProfile: &ssh, BMCCredentialProfile: &bmc}})
	if err != nil {
		t.Fatal(err)
	}
	ev := e.wantEvent(t, ActionHostSettings, "success")
	if ev.details["ssh_credential_profile"] != ssh || ev.details["bmc_credential_profile"] != bmc {
		t.Fatalf("event %+v", ev.details)
	}
	if own, _, _ := e.s.HostSettings(t.Context(), ws, got.Host.ID); *own.BMCCredentialProfile != bmc {
		t.Fatalf("own %+v", own)
	}
}
