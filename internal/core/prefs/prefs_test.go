package prefs

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

func newTestService(t *testing.T) (*Service, *store.DB) {
	t.Helper()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	for _, q := range []string{
		`INSERT INTO workspaces (id, name) VALUES ('ws-a', 'A'), ('ws-b', 'B')`,
		`INSERT INTO users (id, username) VALUES ('u-1', 'alice'), ('u-2', 'bob')`,
	} {
		if _, err := db.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	return New(db.DB), db
}

func pane(host string) *Node {
	return &Node{Pane: &PaneRef{Host: host, Endpoint: "e-" + host, Kind: KindTerminal}}
}

func doc() Document {
	return Document{Windows: []Window{
		{Tabs: []Tab{{Root: Node{Dir: "row", Ratio: 0.5, A: pane("h1"), B: pane("h2")}}}},
		{Place: &Placement{Screen: 1, X: 10, Y: 20, Width: 1280, Height: 800}, Tabs: []Tab{{Root: *pane("h3")}}},
	}}
}

func ptr[T any](v T) *T { return &v }

func TestLayoutsLifecycle(t *testing.T) {
	t.Parallel()
	s, _ := newTestService(t)
	ctx := t.Context()

	if all, err := s.Layouts(ctx, "u-1", "ws-a"); err != nil || len(all) != 0 {
		t.Fatalf("empty list: %v %v", all, err)
	}
	a, err := s.CreateLayout(ctx, "u-1", "ws-a", LayoutChange{Name: ptr("Two screens"), Doc: ptr(doc()), OpenAtStart: ptr(true)})
	if err != nil {
		t.Fatal(err)
	}
	if !ValidLayoutID(a.ID) || !a.OpenAtStart || a.UpdatedAt == "" {
		t.Fatalf("created %+v", a)
	}
	b, err := s.CreateLayout(ctx, "u-1", "ws-a", LayoutChange{Name: ptr("Night"), Doc: ptr(doc())})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateLayout(ctx, "u-1", "ws-a", LayoutChange{Name: ptr("night"), Doc: ptr(doc())}); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("duplicate name: %v", err)
	}
	// Open at start moves to b.
	if _, err := s.UpdateLayout(ctx, "u-1", "ws-a", b.ID, LayoutChange{OpenAtStart: ptr(true), Name: ptr("Night shift")}); err != nil {
		t.Fatal(err)
	}
	all, err := s.Layouts(ctx, "u-1", "ws-a")
	if err != nil || len(all) != 2 || all[0].OpenAtStart || !all[1].OpenAtStart || all[1].Name != "Night shift" {
		t.Fatalf("after update: %+v %v", all, err)
	}
	// Renaming to its own name in another case is not a clash.
	if _, err := s.UpdateLayout(ctx, "u-1", "ws-a", b.ID, LayoutChange{Name: ptr("NIGHT SHIFT")}); err != nil {
		t.Fatalf("own name: %v", err)
	}
	got, err := s.Layout(ctx, "u-1", "ws-a", a.ID)
	if err != nil || len(got.Doc.Windows) != 2 || got.Doc.Windows[1].Place.Screen != 1 {
		t.Fatalf("get: %+v %v", got, err)
	}
	if err := s.DeleteLayout(ctx, "u-1", "ws-a", a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Layout(ctx, "u-1", "ws-a", a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted: %v", err)
	}
	if err := s.DeleteLayout(ctx, "u-1", "ws-a", a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete twice: %v", err)
	}
}

// TestLayoutsPrivate: another user's and another workspace's layouts are
// unreachable (T12).
func TestLayoutsPrivate(t *testing.T) {
	t.Parallel()
	s, _ := newTestService(t)
	ctx := t.Context()
	a, err := s.CreateLayout(ctx, "u-1", "ws-a", LayoutChange{Name: ptr("Mine"), Doc: ptr(doc())})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ user, ws string }{{"u-2", "ws-a"}, {"u-1", "ws-b"}, {"u-2", "ws-b"}} {
		if all, err := s.Layouts(ctx, c.user, c.ws); err != nil || len(all) != 0 {
			t.Errorf("%v list: %v %v", c, all, err)
		}
		if _, err := s.Layout(ctx, c.user, c.ws, a.ID); !errors.Is(err, ErrNotFound) {
			t.Errorf("%v get: %v", c, err)
		}
		if _, err := s.UpdateLayout(ctx, c.user, c.ws, a.ID, LayoutChange{Name: ptr("x")}); !errors.Is(err, ErrNotFound) {
			t.Errorf("%v update: %v", c, err)
		}
		if err := s.DeleteLayout(ctx, c.user, c.ws, a.ID); !errors.Is(err, ErrNotFound) {
			t.Errorf("%v delete: %v", c, err)
		}
	}
	// A layout of the same name elsewhere is no clash.
	if _, err := s.CreateLayout(ctx, "u-2", "ws-a", LayoutChange{Name: ptr("Mine"), Doc: ptr(doc())}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Layout(ctx, "u-1", "ws-a", a.ID); err != nil || got.Name != "Mine" {
		t.Fatalf("still mine: %+v %v", got, err)
	}
}

func TestLayoutsBounded(t *testing.T) {
	t.Parallel()
	s, _ := newTestService(t)
	ctx := t.Context()
	for i := range MaxLayouts {
		if _, err := s.CreateLayout(ctx, "u-1", "ws-a", LayoutChange{Name: ptr(fmt.Sprintf("L%d", i)), Doc: ptr(doc())}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.CreateLayout(ctx, "u-1", "ws-a", LayoutChange{Name: ptr("one more"), Doc: ptr(doc())}); !errors.Is(err, ErrTooMany) {
		t.Fatalf("21st: %v", err)
	}
	for _, name := range []string{"", " x", "x ", strings.Repeat("a", MaxNameRunes+1), "a\nb", "a\u202eb", "\xff"} {
		if _, err := s.CreateLayout(ctx, "u-1", "ws-b", LayoutChange{Name: ptr(name), Doc: ptr(doc())}); !errors.Is(err, ErrInvalid) {
			t.Errorf("name %q: %v", name, err)
		}
	}
	if _, err := s.CreateLayout(ctx, "u-1", "ws-b", LayoutChange{Name: ptr(strings.Repeat("ä", MaxNameRunes)), Doc: ptr(doc())}); err != nil {
		t.Errorf("64 characters: %v", err)
	}
	if _, err := s.CreateLayout(ctx, "u-1", "ws-b", LayoutChange{Name: ptr("x")}); !errors.Is(err, ErrInvalid) {
		t.Errorf("no document: %v", err)
	}
	if _, err := s.CreateLayout(ctx, "u-1", "", LayoutChange{Name: ptr("x"), Doc: ptr(doc())}); !errors.Is(err, ErrInvalid) {
		t.Errorf("no workspace: %v", err)
	}
}

func TestParseDocument(t *testing.T) {
	t.Parallel()
	good, _ := json.Marshal(doc())
	if _, err := ParseDocument(good); err != nil {
		t.Fatalf("good: %v", err)
	}
	p := `{"pane":{"host":"h","endpoint":"e","kind":"terminal"}}`
	split := func(a, b string) string { return `{"dir":"row","ratio":0.5,"a":` + a + `,"b":` + b + `}` }
	win := func(root string) string { return `{"windows":[{"tabs":[{"root":` + root + `}]}]}` }
	bad := map[string]string{
		"not json":         `{`,
		"two values":       win(p) + `{}`,
		"unknown field":    `{"windows":[{"tabs":[{"root":{"pane":{"host":"h","endpoint":"e","kind":"terminal","ticket":"x"}}}]}]}`,
		"unknown top":      `{"windows":[{"tabs":[{"root":` + p + `}]}],"secret":1}`,
		"no windows":       `{"windows":[]}`,
		"empty":            `{"windows":[{"tabs":[]}]}`,
		"bad kind":         win(`{"pane":{"host":"h","endpoint":"e","kind":"kvm"}}`),
		"bad host":         win(`{"pane":{"host":"../h","endpoint":"e","kind":"terminal"}}`),
		"pane and split":   win(`{"pane":{"host":"h","endpoint":"e","kind":"terminal"},"dir":"row"}`),
		"bad dir":          win(`{"dir":"diag","ratio":0.5,"a":` + p + `,"b":` + p + `}`),
		"low ratio":        win(`{"dir":"row","ratio":0.1,"a":` + p + `,"b":` + p + `}`),
		"half split":       win(`{"dir":"row","ratio":0.5,"a":` + p + `}`),
		"nine panes":       win(split(split(split(p, p), split(p, p)), split(split(p, p), split(p, split(p, p))))),
		"too deep":         win(split(p, split(p, split(p, split(p, split(p, split(p, split(p, split(p, p))))))))),
		"empty pop-out":    `{"windows":[{"tabs":[{"root":` + p + `}]},{"tabs":[]}]}`,
		"main placed":      `{"windows":[{"place":{"screen":0,"x":0,"y":0,"width":10,"height":10},"tabs":[{"root":` + p + `}]}]}`,
		"bad screen":       `{"windows":[{"tabs":[]},{"place":{"screen":16,"x":0,"y":0,"width":10,"height":10},"tabs":[{"root":` + p + `}]}]}`,
		"zero width":       `{"windows":[{"tabs":[]},{"place":{"screen":0,"x":0,"y":0,"width":0,"height":10},"tabs":[{"root":` + p + `}]}]}`,
		"too large":        `{"windows":[{"tabs":[{"root":` + p + `}]}]}` + strings.Repeat(" ", MaxLayoutBytes),
		"nine windows":     `{"windows":[` + strings.Repeat(`{"tabs":[{"root":`+p+`}]},`, 8) + `{"tabs":[{"root":` + p + `}]}]}`,
		"thirty-three":     `{"windows":[{"tabs":[` + strings.Repeat(`{"root":`+p+`},`, 32) + `{"root":` + p + `}]}]}`,
		"string in number": win(`{"dir":"row","ratio":"0.5","a":` + p + `,"b":` + p + `}`),
	}
	for name, in := range bad {
		if _, err := ParseDocument([]byte(in)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, in := range map[string]string{
		"four panes":     win(split(split(p, p), split(p, p))),
		"main empty":     `{"windows":[{"tabs":[]},{"tabs":[{"root":` + p + `}]}]}`,
		"pop-out placed": `{"windows":[{"tabs":[]},{"place":{"screen":2,"x":-5,"y":0,"width":960,"height":600},"tabs":[{"root":` + p + `}]}]}`,
		"files pane":     win(`{"pane":{"host":"h","endpoint":"e","kind":"sftp"}}`),
	} {
		if _, err := ParseDocument([]byte(in)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// TestUserPrefsSchema: the partial unique indexes keep one row per user,
// workspace and key, global keys included, and rows go with their
// workspace or user.
func TestUserPrefsSchema(t *testing.T) {
	t.Parallel()
	s, db := newTestService(t)
	ctx := t.Context()
	ins := `INSERT INTO user_prefs (user_id, workspace_id, key, value, updated_at) VALUES (?, ?, 'k', '{}', 't')`
	if _, err := db.ExecContext(ctx, ins, "u-1", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, ins, "u-1", nil); err == nil {
		t.Error("second global row accepted")
	}
	if _, err := db.ExecContext(ctx, ins, "u-1", "ws-a"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, ins, "u-1", "ws-a"); err == nil {
		t.Error("second workspace row accepted")
	}
	if _, err := db.ExecContext(ctx, ins, "u-1", "ws-none"); err == nil {
		t.Error("unknown workspace accepted")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO user_prefs (user_id, key, value, updated_at) VALUES ('u-2', 'k', '{bad', 't')`); err == nil {
		t.Error("invalid JSON accepted")
	}

	if _, err := s.CreateLayout(ctx, "u-1", "ws-b", LayoutChange{Name: ptr("x"), Doc: ptr(doc())}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateLayout(ctx, "u-1", "ws-b", LayoutChange{Name: ptr("y"), Doc: ptr(doc())}); err != nil {
		t.Fatal(err)
	}
	count := func(q string, args ...any) int {
		var n int
		if err := db.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(`SELECT count(*) FROM user_prefs WHERE workspace_id = 'ws-b'`); n != 1 {
		t.Fatalf("rows for two layouts: %d", n)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM workspaces WHERE id = 'ws-b'`); err != nil {
		t.Fatal(err)
	}
	if n := count(`SELECT count(*) FROM user_prefs WHERE workspace_id = 'ws-b'`); n != 0 {
		t.Fatalf("rows after workspace delete: %d", n)
	}
	if _, err := db.ExecContext(ctx, `DELETE FROM users WHERE id = 'u-1'`); err != nil {
		t.Fatal(err)
	}
	if n := count(`SELECT count(*) FROM user_prefs WHERE user_id = 'u-1'`); n != 0 {
		t.Fatalf("rows after user delete: %d", n)
	}
}

// TestLayoutsCorrupt: a stored value that does not validate is refused on
// read, never returned, and replaced by the next save.
func TestLayoutsCorrupt(t *testing.T) {
	t.Parallel()
	s, db := newTestService(t)
	ctx := t.Context()
	if _, err := db.ExecContext(ctx, `INSERT INTO user_prefs (user_id, workspace_id, key, value, updated_at)
		VALUES ('u-1', 'ws-a', 'layouts', '{"layouts":[{"id":"zz","name":"x","openAtStart":false,"updatedAt":"","layout":{"windows":[]}}]}', 't')`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Layouts(ctx, "u-1", "ws-a"); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("read corrupt: %v", err)
	}
	if _, err := s.CreateLayout(ctx, "u-1", "ws-a", LayoutChange{Name: ptr("fresh"), Doc: ptr(doc())}); err != nil {
		t.Fatal(err)
	}
	if all, err := s.Layouts(ctx, "u-1", "ws-a"); err != nil || len(all) != 1 || all[0].Name != "fresh" {
		t.Fatalf("after save: %+v %v", all, err)
	}
	// The last layout's delete removes the row.
	if err := s.DeleteLayout(ctx, "u-1", "ws-a", mustLayouts(t, s)[0].ID); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = db.QueryRowContext(ctx, `SELECT count(*) FROM user_prefs`).Scan(&n)
	if n != 0 {
		t.Fatalf("rows: %d", n)
	}
}

func mustLayouts(t *testing.T, s *Service) []Layout {
	t.Helper()
	all, err := s.Layouts(t.Context(), "u-1", "ws-a")
	if err != nil {
		t.Fatal(err)
	}
	return all
}

func TestUnknownKey(t *testing.T) {
	t.Parallel()
	s, _ := newTestService(t)
	err := s.update(t.Context(), "u-1", "ws-a", Key("other"), func([]byte) ([]byte, error) { return []byte(`{}`), nil })
	if !errors.Is(err, errUnknownKey) {
		t.Fatalf("unknown key: %v", err)
	}
	if _, err := get(t.Context(), s.db, "u-1", "", KeyLayouts); !errors.Is(err, ErrInvalid) {
		t.Fatalf("layouts without workspace: %v", err)
	}
}

func TestMacroPrefs(t *testing.T) {
	t.Parallel()
	s, _ := newTestService(t)
	ctx := t.Context()
	const id = "0190c0de-0000-7000-8000-000000000001"
	p, err := s.MacroPrefs(ctx, "u-1", "ws-a")
	if err != nil || len(p.Sent) != 0 || p.Pinned == nil {
		t.Fatalf("empty %+v %v", p, err)
	}
	want := MacroPrefs{Sent: map[string]int{id: 4}, Shortcuts: map[string]string{id: "Ctrl+Alt+9"}, Pinned: []string{id}}
	if err := s.SetMacroPrefs(ctx, "u-1", "ws-a", want); err != nil {
		t.Fatal(err)
	}
	if p, err = s.MacroPrefs(ctx, "u-1", "ws-a"); err != nil || p.Sent[id] != 4 || p.Shortcuts[id] != "Ctrl+Alt+9" || p.Pinned[0] != id {
		t.Fatalf("read %+v %v", p, err)
	}
	// Another user and another workspace have their own.
	for _, k := range [][2]string{{"u-2", "ws-a"}, {"u-1", "ws-b"}} {
		if p, err := s.MacroPrefs(ctx, k[0], k[1]); err != nil || len(p.Sent) != 0 {
			t.Fatalf("%v: %+v %v", k, p, err)
		}
	}
	tooMany := map[string]int{}
	for i := range MaxSentMacros + 1 {
		tooMany[fmt.Sprintf("0190c0de-0000-7000-8000-%012d", i)] = 1
	}
	for name, bad := range map[string]MacroPrefs{
		"bad id":             {Sent: map[string]int{"x": 1}},
		"zero revision":      {Sent: map[string]int{id: 0}},
		"too many":           {Sent: tooMany},
		"bad shortcut":       {Shortcuts: map[string]string{id: "Alt+K"}},
		"duplicate shortcut": {Shortcuts: map[string]string{id: "Ctrl+Alt+K", "0190c0de-0000-7000-8000-000000000002": "Ctrl+Alt+K"}},
		"duplicate pin":      {Pinned: []string{id, id}},
	} {
		if err := s.SetMacroPrefs(ctx, "u-1", "ws-a", bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Empty preferences delete the row.
	if err := s.SetMacroPrefs(ctx, "u-1", "ws-a", MacroPrefs{}); err != nil {
		t.Fatal(err)
	}
	if p, err := s.MacroPrefs(ctx, "u-1", "ws-a"); err != nil || len(p.Sent) != 0 {
		t.Fatalf("after clearing %+v %v", p, err)
	}
}

func TestSerialPrefs(t *testing.T) {
	t.Parallel()
	s, _ := newTestService(t)
	ctx := t.Context()
	const host = "0190c0de-0000-7000-8000-000000000001"
	set := SerialSettings{Baud: 115200, DataBits: 8, Parity: "none", StopBits: 1, Flow: "rtscts"}
	good := func(h string) SerialPort { return SerialPort{Settings: set, Host: h, Target: "../../ttyUSB0"} }
	p, err := s.SerialPrefs(ctx, "u-1", "ws-a")
	if err != nil || p.Ports == nil || len(p.Ports) != 0 {
		t.Fatalf("empty %+v %v", p, err)
	}
	want := SerialPrefs{Ports: map[string]SerialPort{"usb-FTDI_0001-if00-port0": good(host), "COM3": good("")}}
	if err := s.SetSerialPrefs(ctx, "u-1", "ws-a", want); err != nil {
		t.Fatal(err)
	}
	if p, err = s.SerialPrefs(ctx, "u-1", "ws-a"); err != nil || p.Ports["COM3"] != good("") || p.Ports["usb-FTDI_0001-if00-port0"].Host != host {
		t.Fatalf("read %+v %v", p, err)
	}
	// Another user and another workspace have their own.
	for _, k := range [][2]string{{"u-2", "ws-a"}, {"u-1", "ws-b"}} {
		if p, err := s.SerialPrefs(ctx, k[0], k[1]); err != nil || len(p.Ports) != 0 {
			t.Fatalf("%v: %+v %v", k, p, err)
		}
	}
	tooMany := map[string]SerialPort{}
	for i := range MaxSerialPorts + 1 {
		tooMany[fmt.Sprintf("COM%d", i)] = good("")
	}
	with := func(f func(*SerialPort)) SerialPrefs {
		v := good(host)
		f(&v)
		return SerialPrefs{Ports: map[string]SerialPort{"COM3": v}}
	}
	for name, bad := range map[string]SerialPrefs{
		"nil map":        {},
		"too many":       {Ports: tooMany},
		"empty label":    {Ports: map[string]SerialPort{"": good("")}},
		"long label":     {Ports: map[string]SerialPort{strings.Repeat("a", MaxSerialLabelRunes+1): good("")}},
		"control label":  {Ports: map[string]SerialPort{"COM\x003": good("")}},
		"bad host":       with(func(p *SerialPort) { p.Host = "../h" }),
		"long target":    with(func(p *SerialPort) { p.Target = strings.Repeat("a", MaxSerialTargetRunes+1) }),
		"control target": with(func(p *SerialPort) { p.Target = "a\nb" }),
		"baud":           with(func(p *SerialPort) { p.Settings.Baud = 1234 }),
		"data bits":      with(func(p *SerialPort) { p.Settings.DataBits = 5 }),
		"parity":         with(func(p *SerialPort) { p.Settings.Parity = "mark" }),
		"stop bits":      with(func(p *SerialPort) { p.Settings.StopBits = 3 }),
		"flow":           with(func(p *SerialPort) { p.Settings.Flow = "dtr" }),
	} {
		if err := s.SetSerialPrefs(ctx, "u-1", "ws-a", bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, raw := range map[string]string{
		"unknown field": `{"ports":{},"x":1}`,
		"nested field":  `{"ports":{"COM3":{"settings":{"baud":9600,"data_bits":8,"parity":"none","stop_bits":1,"flow":"none","x":1},"host":"","target":""}}}`,
		"trailing":      `{"ports":{}} {}`,
		"not json":      `[`,
	} {
		if _, err := ParseSerialPrefs([]byte(raw)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := ParseSerialPrefs(make([]byte, maxSerialValue+1)); !errors.Is(err, ErrInvalid) {
		t.Errorf("oversized: %v", err)
	}
	// The workspace key needs a workspace, and an empty set deletes the row.
	if _, err := s.SerialPrefs(ctx, "u-1", ""); !errors.Is(err, ErrInvalid) {
		t.Errorf("no workspace: %v", err)
	}
	if err := s.SetSerialPrefs(ctx, "u-1", "ws-a", SerialPrefs{Ports: map[string]SerialPort{}}); err != nil {
		t.Fatal(err)
	}
	if p, err := s.SerialPrefs(ctx, "u-1", "ws-a"); err != nil || len(p.Ports) != 0 {
		t.Fatalf("after clearing %+v %v", p, err)
	}
}
