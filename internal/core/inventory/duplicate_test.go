package inventory

import (
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// TestDuplicateHost: a copy takes the next free name, the endpoints, tags,
// settings and icon; a pin never; a profile only for who may assign it
// (T45, T105).
func TestDuplicateHost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	f := e.folder(t, ws, "", "F", org.Settings{})
	ssh := e.profile(t, ws, "ssh")
	src, err := e.s.CreateHostSetup(t.Context(), "u", ws, HostSetup{
		Host:      NewHost{FolderID: f, Name: "db", Notes: "n", Icon: "debian"},
		Endpoints: []NewEndpoint{{Kind: "ssh", Address: "10.0.0.5", Port: 2222}},
		Tags:      []string{"role:db"},
		Settings:  &org.Settings{SSHCredentialProfile: &ssh, SSHUser: ptr("root"), BMCActions: ptr(false)},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.exec(t, `UPDATE endpoints SET tls_fingerprint = 'pin' WHERE host_id = ?`, src.Host.ID)

	for _, tt := range []struct {
		actor, name string
		skipped     bool
	}{{"u", "db (copy)", false}, {"operator", "db (copy 2)", true}} {
		got, err := e.s.DuplicateHost(t.Context(), tt.actor, ws, src.Host.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Host.Name != tt.name || got.SkippedProfiles != tt.skipped || got.Host.Icon != "debian" ||
			got.Host.Notes != "n" || got.Host.FolderID != f || len(got.Endpoints) != 1 || got.Endpoints[0].Port != 2222 ||
			len(got.Tags) != 1 {
			t.Fatalf("%s: %+v", tt.actor, got)
		}
		own, _, err := e.s.HostSettings(t.Context(), ws, got.Host.ID)
		if err != nil || own.SSHUser == nil || own.BMCActions == nil || *own.BMCActions || (own.SSHCredentialProfile != nil) == tt.skipped {
			t.Fatalf("%s: settings %+v %v", tt.actor, own, err)
		}
		var pins int
		if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM endpoints WHERE host_id = ?
			AND tls_fingerprint IS NOT NULL AND tls_fingerprint <> ''`, got.Host.ID).Scan(&pins); err != nil || pins != 0 {
			t.Fatalf("copied pins: %d %v", pins, err)
		}
	}
	// Another workspace's host answers as missing.
	other := e.workspace(t, "B")
	if _, err := e.s.DuplicateHost(t.Context(), "u", other, src.Host.ID); err == nil {
		t.Fatal("duplicated a host of another workspace")
	}
}

// TestIcons: only listed names are stored, and a banner yields only those.
func TestIcons(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	if _, err := e.s.CreateHostSetup(t.Context(), "u", ws, HostSetup{Host: NewHost{Name: "x", Icon: "<svg>"}}); err == nil {
		t.Fatal("stored an unlisted icon")
	}
	h := e.host(t, ws, "", "h")
	for banner, want := range map[string]string{
		"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13":   "ubuntu",
		"SSH-2.0-OpenSSH_for_Windows_9.5":          "windows",
		"SSH-2.0-OpenSSH_9.2p1 Raspbian-2+deb12u3": "raspberry",
		"SSH-2.0-OpenSSH_9.9":                      "",
		"SSH-2.0-\"><script>alert(1)</script>":     "",
	} {
		if got := IconFromBanner(banner); got != want || !validIcon(got) {
			t.Errorf("IconFromBanner(%q) = %q, want %q", banner, got, want)
		}
	}
	if err := e.s.DetectIcon(t.Context(), ws, h.ID, "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3"); err != nil {
		t.Fatal(err)
	}
	other := e.workspace(t, "B")
	if err := e.s.DetectIcon(t.Context(), other, h.ID, "SSH-2.0-x FreeBSD"); err != nil {
		t.Fatal(err)
	}
	got, _, err := e.s.Host(t.Context(), ws, h.ID)
	if err != nil || got.DetectedIcon != "ubuntu" || got.Icon != "" {
		t.Fatalf("host %+v %v", got.Host, err)
	}
}

// A folder-scoped member may duplicate a host whose own jump host they may
// not choose: the copy is made without it and says so (R0.11).
func TestDuplicateHiddenJumpHost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	ws := e.workspace(t, "W")
	mine := e.folder(t, ws, "", "Mine", org.Settings{})
	hidden := e.folder(t, ws, "", "Hidden", org.Settings{})
	jump, err := e.s.CreateHostSetup(ctx, "u", ws, HostSetup{Host: NewHost{FolderID: hidden, Name: "jump"}})
	if err != nil {
		t.Fatal(err)
	}
	src, err := e.s.CreateHostSetup(ctx, "u", ws, HostSetup{Host: NewHost{FolderID: mine, Name: "db"},
		Settings: &org.Settings{JumpHost: ptr(jump.Host.ID), SSHUser: ptr("root")}})
	if err != nil {
		t.Fatal(err)
	}
	e.scopedSet(t, ws, "scoped", mine)
	log := audit.New(e.db.DB)
	s := New(e.db.DB, log, rbac.New(e.db.DB, log))
	got, err := s.DuplicateHost(ctx, "scoped", ws, src.Host.ID)
	if err != nil || !got.SkippedJumpHost {
		t.Fatalf("%+v %v", got, err)
	}
	own, _, err := e.s.HostSettings(ctx, ws, got.Host.ID)
	if err != nil || own.JumpHost != nil || own.SSHUser == nil {
		t.Fatalf("copy's settings %+v %v", own, err)
	}
	// Whoever may choose it keeps it.
	if got, err := e.s.DuplicateHost(ctx, "u", ws, src.Host.ID); err != nil || got.SkippedJumpHost {
		t.Fatalf("%+v %v", got, err)
	}
}
