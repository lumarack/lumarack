package org

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/id"
)

func ptr[T any](v T) *T { return &v }

func (e env) setSettings(t *testing.T, ws, folderID string, st Settings) {
	t.Helper()
	if err := e.s.SetFolderSettings(t.Context(), "actor", ws, folderID, st); err != nil {
		t.Fatalf("set settings: %v", err)
	}
}

// TestInheritanceFromRoot is the acceptance check: only the top-level
// folder sets the environment, and the leaf shows it with its source.
func TestInheritanceFromRoot(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	w := e.workspace(t, "A")
	fra := e.folder(t, w.ID, "", "Frankfurt")
	dc1 := e.folder(t, w.ID, fra.ID, "DC1")
	rack := e.folder(t, w.ID, dc1.ID, "Rack A12")
	e.setSettings(t, w.ID, fra.ID, Settings{Environment: ptr("prod")})

	own, r, err := e.s.FolderSettings(t.Context(), w.ID, rack.ID)
	if err != nil {
		t.Fatal(err)
	}
	if own != (Settings{}) {
		t.Errorf("own settings %+v", own)
	}
	if r.Environment.Value == nil || *r.Environment.Value != "prod" || r.Environment.Source.Kind != SourceFolder ||
		r.Environment.Source.FolderID != fra.ID || !slices.Equal(r.Environment.Source.Path, []string{"Frankfurt"}) {
		t.Fatalf("environment %+v", r.Environment)
	}
	if r.SSHPort.Value != nil || r.SSHPort.Source.Kind != SourceDefault || r.JumpHost.Source.Kind != SourceDefault {
		t.Fatalf("unset settings %+v %+v", r.SSHPort, r.JumpHost)
	}
}

func TestNearestWinsThenHostOverrides(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	w := e.workspace(t, "A")
	fra := e.folder(t, w.ID, "", "Frankfurt")
	dc1 := e.folder(t, w.ID, fra.ID, "DC1 / Hall 2")
	rack := e.folder(t, w.ID, dc1.ID, "Rack A12")
	e.setSettings(t, w.ID, fra.ID, Settings{Environment: ptr("prod"), SSHPort: ptr(22), SSHUser: ptr("root"),
		DefaultTags: &[]string{"site:fra"}})
	e.setSettings(t, w.ID, dc1.ID, Settings{Environment: ptr("staging")})
	e.setSettings(t, w.ID, rack.ID, Settings{DefaultTags: &[]string{}})

	r, err := e.s.Resolve(t.Context(), w.ID, rack.ID, Settings{SSHPort: ptr(2222)})
	if err != nil {
		t.Fatal(err)
	}
	if *r.Environment.Value != "staging" || r.Environment.Source.FolderID != dc1.ID ||
		!slices.Equal(r.Environment.Source.Path, []string{"Frankfurt", "DC1 / Hall 2"}) {
		t.Errorf("environment %+v", r.Environment)
	}
	if *r.SSHPort.Value != 2222 || r.SSHPort.Source.Kind != SourceHost || r.SSHPort.Source.Path != nil {
		t.Errorf("port %+v", r.SSHPort)
	}
	if *r.SSHUser.Value != "root" || r.SSHUser.Source.FolderID != fra.ID {
		t.Errorf("user %+v", r.SSHUser)
	}
	if len(*r.DefaultTags.Value) != 0 || r.DefaultTags.Source.FolderID != rack.ID ||
		!slices.Equal(r.DefaultTags.Source.Path, []string{"Frankfurt", "DC1 / Hall 2", "Rack A12"}) {
		t.Errorf("an empty tag list must override: %+v", r.DefaultTags)
	}

	// A host outside any folder has only its overrides.
	r, err = e.s.Resolve(t.Context(), w.ID, "", Settings{Environment: ptr("lab")})
	if err != nil || *r.Environment.Value != "lab" || r.SSHUser.Source.Kind != SourceDefault {
		t.Fatalf("no folder: %+v %v", r, err)
	}
	if _, err := e.s.Resolve(t.Context(), w.ID, "", Settings{SSHPort: ptr(0)}); !errors.Is(err, ErrInvalidSettings) {
		t.Fatalf("invalid overrides: %v", err)
	}
}

func TestSettingsValidation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	w := e.workspace(t, "A")
	f := e.folder(t, w.ID, "", "F")
	tooMany := make([]string, MaxDefaultTags+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("k:%d", i)
	}
	for name, tc := range map[string]struct {
		st  Settings
		key string
	}{
		"environment":         {Settings{Environment: ptr("dev")}, "environment"},
		"port zero":           {Settings{SSHPort: ptr(0)}, "ssh_port"},
		"port too high":       {Settings{SSHPort: ptr(65536)}, "ssh_port"},
		"font too small":      {Settings{TerminalFontSize: ptr(MinTerminalFontSize - 1)}, "terminal_font_size"},
		"font too large":      {Settings{TerminalFontSize: ptr(MaxTerminalFontSize + 1)}, "terminal_font_size"},
		"user option":         {Settings{SSHUser: ptr("-oProxyCommand=x")}, "ssh_user"},
		"user space":          {Settings{SSHUser: ptr("a b")}, "ssh_user"},
		"profile not an ID":   {Settings{SSHCredentialProfile: ptr("../x")}, "ssh_credential_profile"},
		"jump host empty":     {Settings{JumpHost: ptr("")}, "jump_host"},
		"jump host address":   {Settings{JumpHost: ptr("10.0.0.7")}, "jump_host"},
		"jump host name":      {Settings{JumpHost: ptr("bastion.example.com")}, "jump_host"},
		"jump host with port": {Settings{JumpHost: ptr("10.0.0.7:22")}, "jump_host"},
		"too many tags":       {Settings{DefaultTags: &tooMany}, "default_tags"},
		"duplicate tag":       {Settings{DefaultTags: &[]string{"a:b", "a:b"}}, "default_tags"},
		"tag without value":   {Settings{DefaultTags: &[]string{"a:"}}, "default_tags"},
		"tag control":         {Settings{DefaultTags: &[]string{"a:b\u202e"}}, "default_tags"},
		"tag value too long": {Settings{DefaultTags: &[]string{"a:" + strings.Repeat("x", maxTagValueLen+1)}},
			"default_tags"},
	} {
		err := e.s.SetFolderSettings(t.Context(), "actor", w.ID, f.ID, tc.st)
		if !errors.Is(err, ErrInvalidSettings) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		ev := e.lastEvent(t)
		if ev.action != ActionFolderSettings || ev.result != "failure" || ev.details["error"] != "settings are not valid: "+tc.key {
			t.Errorf("%s: event %+v", name, ev)
		}
	}
	e.setSettings(t, w.ID, f.ID, Settings{SSHUser: ptr("svc.backup_01"), SSHPort: ptr(65535),
		DefaultTags: &[]string{"role:db", "cluster:percona-1", "note:a:b"}})
}

func TestSettingsReferencesStayInWorkspace(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, b := e.workspace(t, "A"), e.workspace(t, "B")
	fa := e.folder(t, a.ID, "", "F")
	profA, profB, bmcA, hostA, hostB := id.New(), id.New(), id.New(), id.New(), id.New()
	for _, p := range []struct{ id, ws, kind string }{{profA, a.ID, "ssh"}, {profB, b.ID, "ssh"}, {bmcA, a.ID, "bmc"}} {
		e.exec(t, `INSERT INTO credential_profiles (id, workspace_id, name, kind) VALUES (?, ?, ?, ?)`, p.id, p.ws, p.id, p.kind)
	}
	for _, h := range []struct{ id, ws string }{{hostA, a.ID}, {hostB, b.ID}} {
		e.exec(t, `INSERT INTO hosts (id, workspace_id, name) VALUES (?, ?, 'h')`, h.id, h.ws)
	}
	for name, st := range map[string]Settings{
		"ssh_credential_profile": {SSHCredentialProfile: &profB},
		"bmc_credential_profile": {BMCCredentialProfile: &profB},
		"jump_host":              {JumpHost: &hostB},
		"missing jump host":      {JumpHost: ptr(id.New())},
		"BMC profile as SSH":     {SSHCredentialProfile: &bmcA},
		"SSH profile as BMC":     {BMCCredentialProfile: &profA},
		"host as profile":        {SSHCredentialProfile: &hostA},
		"profile as jump host":   {JumpHost: &profA},
	} {
		if err := e.s.SetFolderSettings(t.Context(), "actor", a.ID, fa.ID, st); !errors.Is(err, ErrUnknownRef) {
			t.Errorf("%s: %v", name, err)
		}
	}

	e.setSettings(t, a.ID, fa.ID, Settings{SSHCredentialProfile: &profA, BMCCredentialProfile: &bmcA, JumpHost: &hostA,
		Environment: ptr("prod"), SSHUser: ptr("secretish"), SSHPort: ptr(22)})
	ev := e.lastEvent(t)
	want := []any{"bmc_credential_profile", "environment", "jump_host", "ssh_credential_profile", "ssh_port", "ssh_user"}
	if ev.result != "success" || fmt.Sprint(ev.details["changed"]) != fmt.Sprint(want) ||
		ev.details["jump_host"] != hostA || ev.details["environment"] != "prod" {
		t.Fatalf("event %+v", ev)
	}
	if _, ok := ev.details["ssh_user"]; ok {
		t.Fatalf("free-text value audited: %+v", ev.details)
	}

	// Only the changed keys are listed; a removed key counts as changed.
	e.setSettings(t, a.ID, fa.ID, Settings{SSHCredentialProfile: &profA, BMCCredentialProfile: &bmcA, JumpHost: &hostA,
		Environment: ptr("lab"), SSHPort: ptr(22)})
	if ev := e.lastEvent(t); fmt.Sprint(ev.details["changed"]) != "[environment ssh_user]" || ev.details["jump_host"] != nil {
		t.Fatalf("second event %+v", ev.details)
	}

	// A's folder cannot be read or written through B.
	if err := e.s.SetFolderSettings(t.Context(), "actor", b.ID, fa.ID, Settings{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("set through B: %v", err)
	}
	if _, _, err := e.s.FolderSettings(t.Context(), b.ID, fa.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("read through B: %v", err)
	}
	if _, err := e.s.Resolve(t.Context(), b.ID, fa.ID, Settings{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("resolve through B: %v", err)
	}
}

func TestParseSettings(t *testing.T) {
	t.Parallel()
	for in, ok := range map[string]bool{
		`{}`:                                   true,
		`{"environment":"prod","ssh_port":22}`: true,
		`{"default_tags":null}`:                true,
		`{"environment":"dev"}`:                false,
		`{"colour":"red"}`:                     false,
		`{} {}`:                                false,
		`[]`:                                   false,
		`{"ssh_port":22.5}`:                    false,
		`{"default_tags":["a:` + strings.Repeat("x", MaxSettingsBytes) + `"]}`: false,
	} {
		_, err := ParseSettings([]byte(in))
		if (err == nil) != ok || (err != nil && !errors.Is(err, ErrInvalidSettings)) {
			t.Errorf("%.40s: %v", in, err)
		}
	}
}

// TestStoredSettingsAreRevalidated: settings changed outside the service
// are reported as corrupt (a server fault), not used, and can be replaced
// through the audited API.
func TestStoredSettingsAreRevalidated(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	w := e.workspace(t, "A")
	root := e.folder(t, w.ID, "", "Root")
	leaf := e.folder(t, w.ID, root.ID, "Leaf")
	for _, raw := range []string{`{"environment":"dev"}`, `{"unknown":1}`, `{"ssh_port":"22"}`} {
		e.exec(t, `UPDATE folders SET settings = ? WHERE id = ?`, raw, root.ID)
		_, _, err := e.s.FolderSettings(t.Context(), w.ID, leaf.ID)
		if !errors.Is(err, ErrCorruptSettings) || errors.Is(err, ErrInvalidSettings) {
			t.Errorf("%s: %v", raw, err)
		}
		if err := e.s.SetFolderSettings(t.Context(), "actor", w.ID, root.ID, Settings{Environment: ptr("lab")}); err != nil {
			t.Errorf("repair %s: %v", raw, err)
		}
		if ev := e.lastEvent(t); ev.result != "success" || ev.details["previous"] != "corrupt" ||
			fmt.Sprint(ev.details["changed"]) != "[*]" || ev.details["environment"] != "lab" {
			t.Errorf("%s: event %+v", raw, ev)
		}
		if _, r, err := e.s.FolderSettings(t.Context(), w.ID, leaf.ID); err != nil || *r.Environment.Value != "lab" {
			t.Errorf("after repair of %s: %+v %v", raw, r.Environment, err)
		}
	}
}

// TestMoveRecordsInheritedChanges: a move that changes what the subtree
// inherits says so in its event (T2.1b review).
func TestMoveRecordsInheritedChanges(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	w := e.workspace(t, "A")
	prod := e.folder(t, w.ID, "", "Prod")
	lab := e.folder(t, w.ID, "", "Lab")
	moved := e.folder(t, w.ID, prod.ID, "Rack")
	e.setSettings(t, w.ID, prod.ID, Settings{Environment: ptr("prod"), SSHUser: ptr("root")})
	e.setSettings(t, w.ID, lab.ID, Settings{Environment: ptr("lab"), SSHUser: ptr("root")})

	if _, err := e.s.MoveFolder(t.Context(), "u", w.ID, moved.ID, lab.ID, nil); err != nil {
		t.Fatal(err)
	}
	ev := e.lastEvent(t)
	changed, _ := ev.details["inherited_changed"].([]any)
	values, _ := ev.details["inherited"].(map[string]any)
	if len(changed) != 1 || changed[0] != "environment" || values["environment"] != "lab" || len(values) != 1 {
		t.Fatalf("event %+v", ev.details)
	}

	// Corrupt settings do not block a move.
	e.exec(t, `UPDATE folders SET settings = '{"ssh_port": 0}' WHERE id = ?`, lab.ID)
	if _, err := e.s.MoveFolder(t.Context(), "u", w.ID, moved.ID, prod.ID, nil); err != nil {
		t.Fatal(err)
	}
	if ev := e.lastEvent(t); ev.details["inherited_changed"] != "unknown" {
		t.Fatalf("corrupt: %+v", ev.details)
	}
}
