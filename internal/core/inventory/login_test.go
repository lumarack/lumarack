package inventory

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/id"
)

// mk stores a profile inside the transaction, as the login service does.
func mk(ws, kind, user string, made *string) MakeLogin {
	return func(ctx context.Context, tx *sql.Tx, _, _ string) (string, string, error) {
		p := id.New()
		if made != nil {
			*made = p
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO credential_profiles (id, workspace_id, name, kind, username) VALUES (?, ?, ?, ?, ?)`,
			p, ws, "p-"+p, kind, user)
		return p, user, err
	}
}

func (e env) profiles(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM credential_profiles`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (e env) resolved(t *testing.T, ws, host string) org.ResolvedSettings {
	t.Helper()
	_, r, err := e.s.HostSettings(t.Context(), ws, host)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestSetupLogin: a new host gets its logins with it or not at all, and an
// inherited user name does not replace the one typed (T154, T155).
func TestSetupLogin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx, ws := t.Context(), e.workspace(t, "w1")
	f := e.folder(t, ws, "", "DC1", org.Settings{SSHUser: ptr("deploy")})
	var ssh, bmc, vnc string
	in := HostSetup{Host: NewHost{FolderID: f, Name: "web-01"},
		Endpoints: []NewEndpoint{{Kind: "ssh", Address: "10.0.0.5"}, {Kind: KindVNC, Address: "127.0.0.1", Remote: Remote{Via: ViaSSH}}},
		Logins: []SetupLogin{{Kind: org.ProfileKindSSH, Make: mk(ws, "ssh", "root", &ssh)},
			{Kind: org.ProfileKindBMC, ForFolder: true, Make: mk(ws, "bmc", "ADMIN", &bmc)},
			{Kind: org.ProfileKindVNC, Endpoint: 1, Make: mk(ws, "vnc", "", &vnc)}}}
	h, err := e.s.CreateHostSetup(ctx, "actor", ws, in)
	if err != nil {
		t.Fatal(err)
	}
	r := e.resolved(t, ws, h.Host.ID)
	if *r.SSHCredentialProfile.Value != ssh || *r.SSHUser.Value != "root" || *r.BMCCredentialProfile.Value != bmc {
		t.Fatalf("resolved %+v", r)
	}
	own, _, _ := e.s.HostSettings(ctx, ws, h.Host.ID)
	if own.BMCCredentialProfile != nil {
		t.Fatal("the folder's login was set on the host too")
	}
	_, eps, _ := e.s.Host(ctx, ws, h.Host.ID)
	found := false
	for _, ep := range eps {
		found = found || ep.Kind == KindVNC && ep.Credential == vnc
	}
	if !found || in.Endpoints[1].Credential != "" {
		t.Fatalf("VNC login: %+v, input %+v", eps, in.Endpoints[1])
	}

	hosts, profiles := func() (n int) {
		_ = e.db.QueryRowContext(ctx, `SELECT count(*) FROM hosts`).Scan(&n)
		return
	}, e.profiles(t)
	before := hosts()
	refusal := errors.New("refused by the keeper")
	for name, tc := range map[string]struct {
		actor string
		in    HostSetup
		want  error
	}{
		"operator": {"oper", HostSetup{Host: NewHost{Name: "a"}, Logins: []SetupLogin{{Kind: "ssh", Make: mk(ws, "ssh", "x", nil)}}},
			org.ErrProfileAssignment},
		"two for one purpose": {"actor", HostSetup{Host: NewHost{Name: "a"}, Settings: &org.Settings{SSHCredentialProfile: &ssh},
			Logins: []SetupLogin{{Kind: "ssh", Make: mk(ws, "ssh", "x", nil)}}}, ErrInvalidLogin},
		"folder login without a folder": {"actor", HostSetup{Host: NewHost{Name: "a"},
			Logins: []SetupLogin{{Kind: "ssh", ForFolder: true, Make: mk(ws, "ssh", "x", nil)}}}, ErrInvalidLogin},
		"no such endpoint": {"actor", HostSetup{Host: NewHost{Name: "a"}, Logins: []SetupLogin{{Kind: "vnc", Endpoint: 3,
			Make: mk(ws, "vnc", "", nil)}}}, ErrInvalidLogin},
		"a later part fails": {"actor", HostSetup{Host: NewHost{Name: "a"}, Endpoints: []NewEndpoint{{Kind: "ssh", Address: "127.0.0.1"}},
			Logins: []SetupLogin{{Kind: "ssh", Make: mk(ws, "ssh", "x", nil)}}}, ErrInvalidAddress},
		"the keeper refuses": {"actor", HostSetup{Host: NewHost{Name: "a"}, Logins: []SetupLogin{{Kind: "ssh",
			Make: func(context.Context, *sql.Tx, string, string) (string, string, error) {
				return "", "", &LoginError{Err: refusal}
			}}}}, refusal},
	} {
		if _, err := e.s.CreateHostSetup(ctx, tc.actor, ws, tc.in); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		e.wantEvent(t, ActionHostCreate, "failure")
	}
	if hosts() != before || e.profiles(t) != profiles {
		t.Fatal("a refused setup left something behind")
	}
}

// TestSetHostLogin: a login for the host alone, for its folder, and back to
// the inherited one.
func TestSetHostLogin(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx, ws := t.Context(), e.workspace(t, "w1")
	f := e.folder(t, ws, "", "DC1", org.Settings{SSHUser: ptr("deploy"), Environment: ptr("prod")})
	h, other, loose := e.host(t, ws, f, "web-01"), e.host(t, ws, f, "web-02"), e.host(t, ws, "", "loose")
	var own, shared string
	if err := e.s.SetHostLogin(ctx, "actor", ws, h.ID, LoginChange{Kind: "ssh", Make: mk(ws, "ssh", "root", &own)}); err != nil {
		t.Fatal(err)
	}
	if ev := e.wantEvent(t, ActionHostLogin, "success"); ev.details["profile"] != own {
		t.Fatalf("event %+v", ev.details)
	}
	if r := e.resolved(t, ws, h.ID); *r.SSHCredentialProfile.Value != own || *r.SSHUser.Value != "root" {
		t.Fatalf("own login: %+v", r)
	}
	if r := e.resolved(t, ws, other.ID); r.SSHCredentialProfile.Value != nil {
		t.Fatal("another host changed too")
	}
	if err := e.s.SetHostLogin(ctx, "actor", ws, h.ID, LoginChange{Kind: "ssh", ForFolder: true,
		Make: mk(ws, "ssh", "ops", &shared)}); err != nil {
		t.Fatal(err)
	}
	for _, x := range []string{h.ID, other.ID} {
		if r := e.resolved(t, ws, x); *r.SSHCredentialProfile.Value != shared || r.SSHUser.Value != nil && *r.SSHUser.Value != "ops" {
			t.Fatalf("folder login on %s: %+v", x, r)
		}
	}
	list, total, err := e.s.LoginHosts(ctx, ws, shared)
	if err != nil || total != 2 || list[0].Name != "web-01" || !list[0].Inherited || list[0].Environment != "prod" {
		t.Fatalf("users of the folder's login: %+v %d %v", list, total, err)
	}
	if err := e.s.SetHostLogin(ctx, "actor", ws, h.ID, LoginChange{Kind: "ssh", Make: mk(ws, "ssh", "root", &own)}); err != nil {
		t.Fatal(err)
	}
	if list, total, _ = e.s.LoginHosts(ctx, ws, shared); total != 1 || list[0].ID != other.ID {
		t.Fatalf("after an own login: %+v", list)
	}
	if err := e.s.SetHostLogin(ctx, "actor", ws, h.ID, LoginChange{Kind: "ssh"}); err != nil {
		t.Fatal(err)
	}
	if r := e.resolved(t, ws, h.ID); *r.SSHCredentialProfile.Value != shared {
		t.Fatal("the host does not inherit again")
	}
	profiles := e.profiles(t)
	for name, tc := range map[string]struct {
		actor, host string
		c           LoginChange
		want        error
	}{
		"operator":           {"oper", h.ID, LoginChange{Kind: "ssh", Make: mk(ws, "ssh", "x", nil)}, org.ErrProfileAssignment},
		"unknown kind":       {"actor", h.ID, LoginChange{Kind: "telnet", Make: mk(ws, "ssh", "x", nil)}, ErrInvalidLogin},
		"no folder":          {"actor", loose.ID, LoginChange{Kind: "ssh", ForFolder: true, Make: mk(ws, "ssh", "x", nil)}, ErrInvalidLogin},
		"other workspace":    {"actor", id.New(), LoginChange{Kind: "ssh", Make: mk(ws, "ssh", "x", nil)}, ErrNotFound},
		"endpoint for SSH":   {"actor", h.ID, LoginChange{Kind: "ssh", EndpointID: "e", Make: mk(ws, "ssh", "x", nil)}, ErrInvalidLogin},
		"a profile not here": {"actor", h.ID, LoginChange{Kind: "ssh", Make: mk(ws, "bmc", "x", nil)}, org.ErrUnknownRef},
	} {
		if err := e.s.SetHostLogin(ctx, tc.actor, ws, tc.host, tc.c); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		e.wantEvent(t, ActionHostLogin, "failure")
	}
	if e.profiles(t) != profiles {
		t.Fatal("a refused change left a profile")
	}
}
