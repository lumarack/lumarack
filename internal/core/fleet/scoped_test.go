package fleet

import (
	"context"
	"errors"
	"io"
	"slices"
	"testing"

	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// scopedFix is a folder-scoped member with an operator grant (run_fleet) on
// FA, a viewer grant on FV and no grant on FB, and one host in each folder.
// The host names share a prefix, so one filter selects all three.
type scopedFix struct {
	user       string
	fa, fv, fb string
	a, v, b    string
}

// missingHost is a well-formed host ID that exists nowhere.
const missingHost = "00000000-0000-0000-0000-000000000000"

// folder adds a top-level folder to the workspace.
func (e *env) folder(t *testing.T, name string) string {
	t.Helper()
	f, err := org.New(e.db.DB, e.log, e.authz).CreateFolder(t.Context(), "u-admin", e.ws, org.NewFolder{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	return f.ID
}

// hostIn adds a host with one SSH endpoint in folder, with the workspace's
// profile, as mkHost does in the root.
func (e *env) hostIn(t *testing.T, folder, name string) string {
	t.Helper()
	ctx := t.Context()
	h, err := e.inv.CreateHost(ctx, "u-admin", e.ws, inventory.NewHost{FolderID: folder, Name: name})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.inv.CreateEndpoint(ctx, "u-admin", e.ws, h.ID, inventory.NewEndpoint{Kind: "ssh", Address: "198.51.100.20"}); err != nil {
		t.Fatal(err)
	}
	if err := e.inv.SetHostSettings(ctx, "u-admin", e.ws, h.ID, org.Settings{SSHCredentialProfile: &e.profile}); err != nil {
		t.Fatal(err)
	}
	return h.ID
}

// scopedFixture builds scopedFix in the env's workspace.
func (e *env) scopedFixture(t *testing.T) scopedFix {
	t.Helper()
	ctx := t.Context()
	fx := scopedFix{user: "u-scoped"}
	if _, err := e.db.ExecContext(ctx, `INSERT INTO users (id, username) VALUES (?, ?)`, fx.user, fx.user); err != nil {
		t.Fatal(err)
	}
	fx.fa, fx.fv, fx.fb = e.folder(t, "FA"), e.folder(t, "FV"), e.folder(t, "FB")
	if err := e.authz.SetScopedMembership(ctx, "u-root", fx.user, e.ws, rbac.RoleNone); err != nil {
		t.Fatal(err)
	}
	if err := e.authz.SetGrant(ctx, "u-root", fx.user, e.ws, fx.fa, rbac.RoleOperator, true); err != nil {
		t.Fatal(err)
	}
	if err := e.authz.SetGrant(ctx, "u-root", fx.user, e.ws, fx.fv, rbac.RoleViewer, false); err != nil {
		t.Fatal(err)
	}
	fx.a = e.hostIn(t, fx.fa, "fx-a")
	fx.v = e.hostIn(t, fx.fv, "fx-v")
	fx.b = e.hostIn(t, fx.fb, "fx-b")
	return fx
}

// TestScopedPreview (T10.1b2c): a folder-scoped member previews on the hosts
// under their run_fleet grant. A host they may only view, a hidden host and
// a missing one are skipped as not_permitted; the hidden and the missing
// answer alike and name nothing; a filter lists visible hosts only. A
// workspace operator sees the same hosts as before.
func TestScopedPreview(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	fx := e.scopedFixture(t)
	ctx := t.Context()
	f, err := inventory.ParseFilter([]byte(`{"field":"name","op":"prefix","value":"fx-"}`))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		user    string
		targets Targets
		hosts   []string
		skipped map[string]string
	}{
		{"explicit", fx.user, Targets{HostIDs: []string{fx.a, fx.v, fx.b, missingHost}}, []string{fx.a},
			map[string]string{fx.v: ReasonNotPermitted, fx.b: ReasonNotPermitted, missingHost: ReasonNotPermitted}},
		{"filter", fx.user, Targets{Filter: &f}, []string{fx.a}, map[string]string{fx.v: ReasonNotPermitted}},
		{"workspace operator", "u-ops", Targets{HostIDs: []string{fx.a, fx.b}}, []string{fx.a, fx.b}, map[string]string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p, err := e.svc.Preview(ctx, e.caller(tc.user), e.ws, "uptime", tc.targets, Options{})
			if err != nil {
				t.Fatalf("preview: %v", err)
			}
			var got []string
			for _, h := range p.Hosts {
				got = append(got, h.HostID)
			}
			if !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(tc.hosts))) {
				t.Errorf("hosts %v, want %v", got, tc.hosts)
			}
			skipped := map[string]string{}
			for _, s := range p.Skipped {
				skipped[s.HostID] = s.Reason
				// A hidden or missing host names nothing; fx-v is visible to the
				// member, so it may show its details.
				if (s.HostID == fx.b || s.HostID == missingHost) && (s.HostName != "" || s.EndpointID != "") {
					t.Errorf("hidden or missing %s names the host: %+v", s.HostID, s)
				}
			}
			if len(skipped) != len(tc.skipped) {
				t.Errorf("skipped %v, want %v", skipped, tc.skipped)
			}
			for id, reason := range tc.skipped {
				if skipped[id] != reason {
					t.Errorf("skipped %s: %q, want %q", id, skipped[id], reason)
				}
			}
		})
	}
	// Hidden and missing hosts answer the same refusal (no existence oracle).
	for _, ids := range [][]string{{fx.b}, {missingHost}} {
		_, err := e.svc.Preview(ctx, e.caller(fx.user), e.ws, "uptime", Targets{HostIDs: ids}, Options{})
		if !errors.Is(err, ErrNoRunnableHosts) {
			t.Fatalf("%v: %v", ids, err)
		}
	}
}

// TestScopedStartRefusesRevoked (T10.1b2c): a grant removed after the preview
// changes the targets, so the start is refused with ErrTargetsChanged and
// nothing runs.
func TestScopedStartRefusesRevoked(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	fx := e.scopedFixture(t)
	ctx := t.Context()
	p, err := e.svc.Preview(ctx, e.caller(fx.user), e.ws, "uptime", Targets{HostIDs: []string{fx.a}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.authz.RemoveGrant(ctx, "u-root", fx.user, e.ws, fx.fa); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Start(ctx, e.caller(fx.user), e.ws, p.ID, Confirm{}); !errors.Is(err, ErrTargetsChanged) {
		t.Fatalf("start after revoke: %v", err)
	}
	if n := e.execs.Load(); n != 0 {
		t.Fatalf("%d hosts ran", n)
	}
}

// TestScopedRevokedMidRun (T10.1b2c): a grant removed while a run is going
// ends the run at the next check, as a revoked role does: the host that ran
// is kept, the rest end as revoked, and nothing else starts.
func TestScopedRevokedMidRun(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	fx := e.scopedFixture(t)
	a2 := e.hostIn(t, fx.fa, "fx-a2")
	e.setExec(func(ctx context.Context, _ string, _ io.Writer, connected func(string)) (int, error) {
		connected("c")
		if err := e.authz.RemoveGrant(ctx, "u-root", fx.user, e.ws, fx.fa); err != nil {
			t.Error(err)
		}
		return 0, nil
	})
	p, err := e.svc.Preview(t.Context(), e.caller(fx.user), e.ws, "true", Targets{HostIDs: []string{fx.a, a2}},
		Options{Concurrency: 1})
	if err != nil {
		t.Fatal(err)
	}
	id, err := e.svc.Start(t.Context(), e.caller(fx.user), e.ws, p.ID, Confirm{})
	if err != nil {
		t.Fatal(err)
	}
	if s := e.wait(t, id); s != StatusRevoked {
		t.Fatalf("status %s", s)
	}
	if n := e.execs.Load(); n != 1 {
		t.Fatalf("%d hosts ran, want 1", n)
	}
}

// TestScopedOwnRuns (T10.1b2c, Decision 6): a folder-scoped member lists and
// reads their own runs, including after the grant that let them run is gone,
// and no run of another user.
func TestScopedOwnRuns(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	fx := e.scopedFixture(t)
	ctx := t.Context()
	theirs := e.run(t, "u-ops", "uptime", Confirm{}, fx.a)
	mine := e.run(t, fx.user, "uptime", Confirm{}, fx.a)
	check := func(stage string) {
		t.Helper()
		runs, err := e.svc.List(ctx, fx.user, e.ws)
		if err != nil {
			t.Fatalf("%s: list: %v", stage, err)
		}
		if len(runs) != 1 || runs[0].ID != mine {
			t.Fatalf("%s: list %v, want only %s", stage, runs, mine)
		}
		if _, err := e.svc.Get(ctx, fx.user, e.ws, mine); err != nil {
			t.Fatalf("%s: own run: %v", stage, err)
		}
		if _, err := e.svc.Get(ctx, fx.user, e.ws, theirs); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: other's run: %v", stage, err)
		}
	}
	check("granted")
	if err := e.authz.RemoveGrant(ctx, "u-root", fx.user, e.ws, fx.fa); err != nil {
		t.Fatal(err)
	}
	check("revoked")
}

// TestScopedCancelOwnRun (T10.1b2c): a folder-scoped member cancels their own
// running run; another user's cancel of it answers not_found.
func TestScopedCancelOwnRun(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	fx := e.scopedFixture(t)
	started := make(chan struct{})
	e.setExec(func(ctx context.Context, _ string, _ io.Writer, connected func(string)) (int, error) {
		connected("c")
		close(started)
		<-ctx.Done()
		return 0, ctx.Err()
	})
	ctx := t.Context()
	p, err := e.svc.Preview(ctx, e.caller(fx.user), e.ws, "sleep 60", Targets{HostIDs: []string{fx.a}}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	id, err := e.svc.Start(ctx, e.caller(fx.user), e.ws, p.ID, Confirm{})
	if err != nil {
		t.Fatal(err)
	}
	<-started
	if err := e.svc.Cancel(ctx, "u-ops", e.ws, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another user's cancel: %v", err)
	}
	if err := e.svc.Cancel(ctx, fx.user, e.ws, id); err != nil {
		t.Fatalf("own cancel: %v", err)
	}
	if s := e.wait(t, id); s != StatusCancelled {
		t.Fatalf("status %s", s)
	}
}
