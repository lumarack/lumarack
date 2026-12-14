package inventory

import (
	"errors"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/id"
)

// TestScopedHostWrites (T10.1b1b): a folder-scoped member creates and
// moves hosts only with edit on every folder the change touches, a hidden
// folder answers exactly as a missing one, and choosing a jump host,
// directly, in the New host dialog or by a move, needs connect on it
// (TestScopedJumpHostChoice, review H1).
func TestScopedHostWrites(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	ws := e.workspace(t, "W")
	// R > A > A1, R > B, R > V, R > D; the member is operator on A and D
	// and viewer on V.
	r := e.folder(t, ws, "", "R", org.Settings{})
	a := e.folder(t, ws, r, "A", org.Settings{})
	a1 := e.folder(t, ws, a, "A1", org.Settings{})
	b := e.folder(t, ws, r, "B", org.Settings{})
	v := e.folder(t, ws, r, "V", org.Settings{})
	d := e.folder(t, ws, r, "D", org.Settings{})
	ha := e.host(t, ws, a, "ha")
	hv := e.host(t, ws, v, "hv")
	ja, jb, jv := e.host(t, ws, a, "ja").ID, e.host(t, ws, b, "jb").ID, e.host(t, ws, v, "jv").ID
	e.scopedSet(t, ws, "scoped", a, d)
	rb := rbac.New(e.db.DB, audit.New(e.db.DB))
	if err := rb.SetGrant(ctx, "actor", "scoped", ws, v, rbac.RoleViewer, false); err != nil {
		t.Fatal(err)
	}
	s := New(e.db.DB, audit.New(e.db.DB), rb)
	missing := id.New()
	jump := func(h string) org.Settings { return org.Settings{JumpHost: &h} }
	setup := func(folder string, st *org.Settings) error {
		_, err := s.CreateHostSetup(ctx, "scoped", ws, HostSetup{Host: NewHost{FolderID: folder, Name: "set-" + id.New()[:8]}, Settings: st})
		return err
	}
	j := func(h string) *org.Settings { st := jump(h); return &st }

	for _, tc := range []struct {
		name string
		err  error
		want error
	}{
		{"create in a hidden folder", ret(s.CreateHost(ctx, "scoped", ws, NewHost{FolderID: b, Name: "x"})), ErrNotFound},
		{"create in a missing folder", ret(s.CreateHost(ctx, "scoped", ws, NewHost{FolderID: missing, Name: "x"})), ErrNotFound},
		{"create outside any folder", ret(s.CreateHost(ctx, "scoped", ws, NewHost{Name: "x"})), org.ErrFolderPermission},
		{"create in a viewer grant", ret(s.CreateHost(ctx, "scoped", ws, NewHost{FolderID: v, Name: "x"})), org.ErrFolderPermission},
		{"set up in a hidden folder", setup(b, nil), ErrNotFound},
		{"set up with a hidden jump host", setup(a, j(jb)), org.ErrUnknownRef},
		{"set up with a jump host seen without connect", setup(a, j(jv)), org.ErrJumpHostPermission},
		{"move into a hidden folder", ret(s.MoveHost(ctx, "scoped", ws, ha.ID, b)), ErrNotFound},
		{"move into a missing folder", ret(s.MoveHost(ctx, "scoped", ws, ha.ID, missing)), ErrNotFound},
		{"move out of any folder", ret(s.MoveHost(ctx, "scoped", ws, ha.ID, "")), org.ErrFolderPermission},
		{"move into a viewer grant", ret(s.MoveHost(ctx, "scoped", ws, ha.ID, v)), org.ErrFolderPermission},
		{"move out of a viewer grant", ret(s.MoveHost(ctx, "scoped", ws, hv.ID, a)), org.ErrFolderPermission},
		{"choose a hidden jump host", s.SetHostSettings(ctx, "scoped", ws, ha.ID, jump(jb)), org.ErrUnknownRef},
		{"choose a missing jump host", s.SetHostSettings(ctx, "scoped", ws, ha.ID, jump(missing)), org.ErrUnknownRef},
		{"choose a jump host seen without connect", s.SetHostSettings(ctx, "scoped", ws, ha.ID, jump(jv)), org.ErrJumpHostPermission},
	} {
		if !errors.Is(tc.err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, tc.err, tc.want)
		}
	}
	hidden := ret(s.CreateHost(ctx, "scoped", ws, NewHost{FolderID: b, Name: "x"}))
	gone := ret(s.CreateHost(ctx, "scoped", ws, NewHost{FolderID: missing, Name: "x"}))
	if hidden.Error() != gone.Error() {
		t.Fatalf("hidden %q, missing %q", hidden, gone)
	}
	hiddenJump := s.SetHostSettings(ctx, "scoped", ws, ha.ID, jump(jb))
	goneJump := s.SetHostSettings(ctx, "scoped", ws, ha.ID, jump(missing))
	if hiddenJump.Error() != goneJump.Error() {
		t.Fatalf("hidden jump host %q, missing %q", hiddenJump, goneJump)
	}

	// Inside the grants everything works.
	if _, err := s.CreateHost(ctx, "scoped", ws, NewHost{FolderID: a1, Name: "new"}); err != nil {
		t.Fatalf("create in a granted folder: %v", err)
	}
	if err := setup(a, j(ja)); err != nil {
		t.Fatalf("set up with a visible jump host: %v", err)
	}
	if _, err := s.MoveHost(ctx, "scoped", ws, ha.ID, d); err != nil {
		t.Fatalf("move between two grants: %v", err)
	}
	if err := s.SetHostSettings(ctx, "scoped", ws, ha.ID, jump(ja)); err != nil {
		t.Fatalf("choose a visible jump host: %v", err)
	}

	// A move that makes a host inherit a hidden jump host is choosing it.
	hn := e.host(t, ws, a, "hn")
	if err := e.org.SetFolderSettings(ctx, "actor", ws, d, jump(jb)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MoveHost(ctx, "scoped", ws, hn.ID, d); !errors.Is(err, org.ErrUnknownRef) {
		t.Fatalf("move under a hidden jump host: %v", err)
	}
	// A host that sets its own jump host resolves no new one by the move.
	if _, err := s.MoveHost(ctx, "scoped", ws, ha.ID, a); err != nil {
		t.Fatalf("move a host with its own jump host: %v", err)
	}
	if err := e.org.SetFolderSettings(ctx, "actor", ws, d, jump(ja)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MoveHost(ctx, "scoped", ws, hn.ID, d); err != nil {
		t.Fatalf("move under a visible jump host: %v", err)
	}

	// The member's settings write keeps the own jump host they cannot see;
	// a workspace member clears it.
	if err := e.s.SetHostSettings(ctx, "actor", ws, ha.ID, jump(jb)); err != nil {
		t.Fatal(err)
	}
	user := "root"
	if err := s.SetHostSettings(ctx, "scoped", ws, ha.ID, org.Settings{SSHUser: &user}); err != nil {
		t.Fatalf("settings with a hidden own jump host: %v", err)
	}
	own, _, err := s.HostSettings(ctx, ws, ha.ID)
	if err != nil || own.JumpHost == nil || *own.JumpHost != jb || own.SSHUser == nil {
		t.Fatalf("own settings after the member's write: %+v, %v", own, err)
	}
	// Naming the stored hidden jump host answers as naming a missing one:
	// no oracle for its ID.
	if err := s.SetHostSettings(ctx, "scoped", ws, ha.ID, jump(jb)); !errors.Is(err, org.ErrUnknownRef) {
		t.Fatalf("naming the stored hidden jump host: %v", err)
	}
	// A stored jump host the member sees without connect saves back
	// unchanged, but cannot be chosen anew (above).
	if err := e.s.SetHostSettings(ctx, "actor", ws, ha.ID, jump(jv)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetHostSettings(ctx, "scoped", ws, ha.ID, jump(jv)); err != nil {
		t.Fatalf("saving back a visible jump host: %v", err)
	}
	if err := e.s.SetHostSettings(ctx, "actor", ws, ha.ID, jump(jb)); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SetHostSettings(ctx, "actor", ws, ha.ID, org.Settings{}); err != nil {
		t.Fatal(err)
	}
	if own, _, _ := s.HostSettings(ctx, ws, ha.ID); own.JumpHost != nil {
		t.Fatalf("a workspace member's write kept the jump host")
	}

	// Clearing an own jump host makes the object inherit one from above:
	// a choice too (review M1). R now sets the hidden jb.
	og := org.New(e.db.DB, audit.New(e.db.DB), rb)
	if err := e.org.SetFolderSettings(ctx, "actor", ws, r, jump(jb)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetHostSettings(ctx, "scoped", ws, ha.ID, jump(ja)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetHostSettings(ctx, "scoped", ws, ha.ID, org.Settings{}); !errors.Is(err, org.ErrUnknownRef) {
		t.Fatalf("clearing a host's jump host under a hidden one: %v", err)
	}
	if err := og.SetFolderSettings(ctx, "scoped", ws, a1, jump(ja)); err != nil {
		t.Fatal(err)
	}
	if err := og.SetFolderSettings(ctx, "scoped", ws, a1, org.Settings{}); !errors.Is(err, org.ErrUnknownRef) {
		t.Fatalf("clearing a folder's jump host under a hidden one: %v", err)
	}

	// The host writes check the host again inside their transaction
	// (review L4): a hidden host answers as a missing one.
	name := "x"
	for what, err := range map[string]error{
		"rename":          ret(s.UpdateHost(ctx, "scoped", ws, jb, HostUpdate{Name: &name})),
		"delete":          s.DeleteHost(ctx, "scoped", ws, jb),
		"settings":        s.SetHostSettings(ctx, "scoped", ws, jb, org.Settings{}),
		"tags":            ret(s.SetHostTags(ctx, "scoped", ws, jb, []string{})),
		"endpoint create": ret(s.CreateEndpoint(ctx, "scoped", ws, jb, NewEndpoint{Kind: "ssh", Address: "192.0.2.1", Port: 22})),
		"rename seen":     ret(s.UpdateHost(ctx, "scoped", ws, hv.ID, HostUpdate{Name: &name})),
	} {
		want := ErrNotFound
		if what == "rename seen" {
			want = org.ErrFolderPermission
		}
		if !errors.Is(err, want) {
			t.Errorf("%s: %v, want %v", what, err, want)
		}
	}
}

// ret returns a call's error, dropping its value.
func ret[T any](_ T, err error) error { return err }
