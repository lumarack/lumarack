package recording

import (
	"errors"
	"testing"

	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/id"
)

// TestScopedReads (T10.1b2c, Decision 6): a folder-scoped member lists no
// recording of another user and reads none (ErrNotFound, as for any
// recording they may not see).
func TestScopedReads(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.setMode(t, ModeAll)
	ctx := t.Context()
	theirs := e.record(t, e.oper, e.lab, "hello")
	u := "u-" + id.New()
	if _, err := e.db.ExecContext(ctx, `INSERT INTO users (id, username) VALUES (?, ?)`, u, u); err != nil {
		t.Fatal(err)
	}
	if err := e.rbac.SetScopedMembership(ctx, "actor", u, e.ws, rbac.RoleNone); err != nil {
		t.Fatal(err)
	}
	if l, err := e.s.List(ctx, u, e.ws); err != nil || len(l) != 0 {
		t.Errorf("scoped list = %d, %v; want none", len(l), err)
	}
	if _, data, err := e.s.Read(ctx, u, e.ws, theirs, UsePlay); !errors.Is(err, ErrNotFound) || data != nil {
		t.Errorf("scoped read of another user's recording = %v, want ErrNotFound", err)
	}
}
