package inventory

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

type denyAll struct{}

func (denyAll) Authorize(context.Context, string, rbac.Permission, string) error {
	return rbac.ErrForbidden
}

func TestBulkRefusalsAreAudited(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	f := e.folder(t, ws, "", "f", org.Settings{})
	h := e.host(t, ws, f, "h1")
	denied := New(e.db.DB, e.s.audit, denyAll{})
	for action, edit := range map[string]BulkEdit{
		ActionHostTags:     {Action: BulkTags, Remove: []string{"role:web"}},
		ActionHostSettings: {Action: BulkEnvironment, Value: "lab"},
		ActionHostMove:     {Action: BulkMove},
		ActionHostDelete:   {Action: BulkDelete},
	} {
		out, err := denied.BulkApply(t.Context(), "nobody", ws, []string{h.ID}, edit)
		if err != nil || out[0].Error == nil || out[0].Name != "" {
			t.Fatalf("%s: %+v, %v", action, out, err)
		}
		e.wantEvent(t, action, "failure")
	}
}

// A host whose environment cannot be read may be prod, and nothing is
// written over tags that could not be read.
func TestBulkUnreadableHost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	h := e.host(t, ws, "", "h1")
	if _, err := e.s.SetHostTags(t.Context(), "u", ws, h.ID, []string{"role:web"}); err != nil {
		t.Fatal(err)
	}
	e.exec(t, `UPDATE hosts SET setting_overrides = '{"environment":"nonsense"}' WHERE id = ?`, h.ID)
	out, err := e.s.BulkApply(t.Context(), "u", ws, []string{h.ID}, BulkEdit{Action: BulkTags, Remove: []string{"role:db"}})
	if err != nil || out[0].Error == nil {
		t.Fatalf("tags: %+v, %v", out, err)
	}
	if n := e.count(t, `SELECT count(*) FROM host_tags WHERE host_id = ?`, h.ID); n != 1 {
		t.Fatalf("%d tags left", n)
	}
	if _, err := e.s.BulkApply(t.Context(), "u", ws, []string{h.ID}, BulkEdit{Action: BulkDelete}); !errors.Is(err, ErrBulkConfirm) {
		t.Fatalf("delete: %v", err)
	}
	// The word typed for one host does not cover one that became prod since.
	late := e.host(t, ws, "", "h2")
	e.exec(t, `UPDATE hosts SET setting_overrides = '{"environment":"prod"}'`)
	both, typed := []string{h.ID, late.ID}, BulkEdit{Action: BulkDelete, Confirm: BulkConfirmProd, Prod: []string{h.ID}}
	if _, err := e.s.BulkApply(t.Context(), "u", ws, both, typed); !errors.Is(err, ErrBulkConfirm) || e.count(t, `SELECT count(*) FROM hosts`) != 2 {
		t.Fatalf("a host that was not shown as prod: %v", err)
	}
	typed.Prod = both
	if _, err := e.s.BulkApply(t.Context(), "u", ws, both, typed); err != nil || e.count(t, `SELECT count(*) FROM hosts`) != 0 {
		t.Fatalf("confirmed: %v", err)
	}
}

func TestDeleteOrder(t *testing.T) {
	t.Parallel()
	ref := func(s string) org.Settings { return org.Settings{JumpHost: &s} }
	// c names b names a; d and e name each other.
	out := []BulkHost{{ID: "a"}, {ID: "b"}, {ID: "c"}, {ID: "d"}, {ID: "e"}}
	owns := []org.Settings{{}, ref("a"), ref("b"), ref("e"), ref("d")}
	if got := deleteOrder(out, owns); !slices.Equal(got, []int{2, 1, 0, 3, 4}) {
		t.Fatalf("order %v", got)
	}
}
