package tlslegacy

import (
	"crypto/elliptic"
	"errors"
	"testing"

	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/id"
)

// scopedMember makes a folder-scoped member of the environment's workspace
// with an optional grant of role on folder.
func (e *pinEnv) scopedMember(t *testing.T, folder string, grant rbac.Role) string {
	t.Helper()
	u := "u-" + id.New()
	if _, err := e.db.ExecContext(t.Context(), `INSERT INTO users (id, username) VALUES (?, ?)`, u, u); err != nil {
		t.Fatal(err)
	}
	if err := e.rbac.SetScopedMembership(t.Context(), "actor", u, e.ws, rbac.RoleNone); err != nil {
		t.Fatal(err)
	}
	if grant != "" {
		if err := e.rbac.SetGrant(t.Context(), "actor", u, e.ws, folder, grant, false); err != nil {
			t.Fatal(err)
		}
	}
	return u
}

// TestScopedReady (T10.1b2b): the BMC redeem and recheck need connect on the
// endpoint's host. A host the member may not see answers ErrNotFound, as a
// missing one does; a visible host with only view answers ErrForbidden.
func TestScopedReady(t *testing.T) {
	t.Parallel()
	e := newPinEnv(t)
	e.serve(selfSigned(t, ecKey(t, elliptic.P256()), 1), "tls13")
	e.pin(t)
	f2, err := e.org.CreateFolder(t.Context(), "actor", e.ws, org.NewFolder{Name: "DC2"})
	if err != nil {
		t.Fatal(err)
	}
	hidden, hiddenEP := e.hostIn(t, f2.ID)
	for _, tc := range []struct {
		name    string
		user    string
		host    string
		ep      string
		wantErr error
	}{
		{"operator of the folder", e.scopedMember(t, e.folder, rbac.RoleOperator), e.host.ID, e.ep.ID, nil},
		{"viewer of the folder", e.scopedMember(t, e.folder, rbac.RoleViewer), e.host.ID, e.ep.ID, rbac.ErrForbidden},
		{"no grant", e.scopedMember(t, "", ""), e.host.ID, e.ep.ID, ErrNotFound},
		{"host of another folder", e.scopedMember(t, e.folder, rbac.RoleOperator), hidden.ID, hiddenEP.ID, ErrNotFound},
		{"missing host", e.scopedMember(t, e.folder, rbac.RoleOperator), "h-none", e.ep.ID, ErrNotFound},
		{"workspace operator", e.oper, e.host.ID, e.ep.ID, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := e.s.Ready(t.Context(), tc.user, e.ws, tc.host, tc.ep)
			if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && err != nil) {
				t.Fatalf("Ready: %v, want %v", err, tc.wantErr)
			}
		})
	}
}

// hostIn makes a BMC host with an endpoint in folder, for the environment's
// workspace.
func (e *pinEnv) hostIn(t *testing.T, folder string) (inventory.Host, inventory.Endpoint) {
	t.Helper()
	h, err := e.inv.CreateHost(t.Context(), "actor", e.ws, inventory.NewHost{FolderID: folder, Name: "bmc-02"})
	if err != nil {
		t.Fatal(err)
	}
	ep, err := e.inv.CreateEndpoint(t.Context(), "actor", e.ws, h.ID, inventory.NewEndpoint{Kind: "bmc", Address: "198.51.100.11"})
	if err != nil {
		t.Fatal(err)
	}
	return h, ep
}
