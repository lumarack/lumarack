package inventory

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func mustFilter(t *testing.T, raw string) Filter {
	t.Helper()
	f, err := ParseFilter([]byte(raw))
	if err != nil {
		t.Fatalf("%s: %v", raw, err)
	}
	return f
}

// TestParseFilterCanonical: the decoder matches keys ignoring case and
// keeps the last of a repeated key; the canonical form says what runs.
func TestParseFilterCanonical(t *testing.T) {
	t.Parallel()
	a, b := cond("name", "eq", "a"), cond("name", "eq", "b")
	cases := []struct{ name, in, want string }{
		{"key case", `{"ALL":[` + a + `]}`, `{"all":[` + a + `]}`},
		{"repeated key", `{"all":[` + a + `],"ALL":[` + b + `]}`, `{"all":[` + b + `]}`},
		{"repeated condition key", `{"field":"tag","op":"has_key","value":"x","Field":"name","OP":"eq","value":"b"}`, b},
		{"whitespace and escapes", "{ \"not\" :\n{\"field\":\"name\",\"op\":\"eq\",\"value\":\"\\u0061<&>\"} }",
			`{"not":{"field":"name","op":"eq","value":"a<&>"}}`},
		{"one value in", `{"field":"environment","op":"in","value":["lab"]}`, `{"field":"environment","op":"in","value":["lab"]}`},
	}
	for _, c := range cases {
		got, err := mustFilter(t, c.in).Canonical()
		if err != nil || string(got) != c.want {
			t.Errorf("%s: got %s %v, want %s", c.name, got, err, c.want)
		}
	}
	if _, err := (Filter{}).Canonical(); !errors.Is(err, ErrInvalidFilter) {
		t.Fatalf("zero filter: %v", err)
	}
}

func (e env) storedFilter(t *testing.T, id string) string {
	t.Helper()
	var raw string
	if err := e.db.QueryRowContext(t.Context(), `SELECT filter FROM smart_folders WHERE id = ?`, id).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	return raw
}

func (e filterEnv) smartHosts(t *testing.T, ws, id string) []string {
	t.Helper()
	page, err := e.s.SmartFolderHosts(t.Context(), e.all(t, ws), id, HostQuery{})
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, h := range page.Hosts {
		names = append(names, h.Name)
	}
	return names
}

// TestSmartFolderAcceptance: the brief's smart folder lists exactly the
// prod iDRAC hosts of its own workspace.
func TestSmartFolderAcceptance(t *testing.T) {
	t.Parallel()
	e := newFilterEnv(t)
	raw := `{"all": [{"field": "environment", "op": "eq", "value": "prod"}, {"field": "driver", "op": "eq", "value": "idrac"}]}`
	sf, err := e.s.CreateSmartFolder(t.Context(), "u", e.a, "Prod iDRAC", mustFilter(t, raw))
	if err != nil {
		t.Fatal(err)
	}
	if got := e.smartHosts(t, e.a, sf.ID); !slices.Equal(got, []string{"db-01", "loose"}) {
		t.Fatalf("hosts: %q", got)
	}
	ev := e.wantEvent(t, ActionSmartFolderCreate, "success")
	stored := e.storedFilter(t, sf.ID)
	if ev.details["name"] != "Prod iDRAC" || ev.details["filter_bytes"] != float64(len(stored)) || strings.Contains(stored, " ") {
		t.Fatalf("event %+v, stored %s", ev.details, stored)
	}
	// Another workspace's smart folder is not found from this one.
	if _, err := e.s.SmartFolderHosts(t.Context(), e.all(t, e.b), sf.ID, HostQuery{}); !errors.Is(err, ErrSmartFolderNotFound) {
		t.Fatalf("from B: %v", err)
	}
}

func TestSmartFolderCRUD(t *testing.T) {
	t.Parallel()
	e := newFilterEnv(t)
	ctx := t.Context()
	name := mustFilter(t, cond("name", "prefix", "db-"))
	sf, err := e.s.CreateSmartFolder(ctx, "u", e.a, "  DB  ", name)
	if err != nil || sf.Name != "DB" {
		t.Fatalf("create: %+v %v", sf, err)
	}
	for _, c := range []struct {
		name string
		f    Filter
		want error
	}{
		{"db", name, ErrSmartFolderNameTaken},
		{"", name, ErrInvalidName},
		{"a\u202eb", name, ErrInvalidName},
		{"ok", Filter{}, ErrInvalidFilter},
	} {
		if _, err := e.s.CreateSmartFolder(ctx, "u", e.a, c.name, c.f); !errors.Is(err, c.want) {
			t.Errorf("create %q: %v, want %v", c.name, err, c.want)
		}
		e.wantEvent(t, ActionSmartFolderCreate, "failure")
	}
	// Names are unique per workspace only.
	if _, err := e.s.CreateSmartFolder(ctx, "u", e.b, "DB", name); err != nil {
		t.Fatal(err)
	}
	other, err := e.s.CreateSmartFolder(ctx, "u", e.a, "Other", name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.UpdateSmartFolder(ctx, "u", e.a, other.ID, SmartFolderUpdate{Name: ptr("db")}); !errors.Is(err, ErrSmartFolderNameTaken) {
		t.Fatalf("rename to taken: %v", err)
	}
	lab := mustFilter(t, `{"ANY":[`+cond("environment", "eq", "lab")+`]}`)
	up, err := e.s.UpdateSmartFolder(ctx, "u", e.a, sf.ID, SmartFolderUpdate{Name: ptr("Lab"), Filter: &lab})
	if err != nil || up.Name != "Lab" {
		t.Fatalf("update: %+v %v", up, err)
	}
	ev := e.wantEvent(t, ActionSmartFolderUpdate, "success")
	if ev.details["old_name"] != "DB" || ev.details["name"] != "Lab" || ev.details["filter_bytes"] == nil {
		t.Fatalf("update event %+v", ev.details)
	}
	if got := e.storedFilter(t, sf.ID); got != `{"any":[`+cond("environment", "eq", "lab")+`]}` {
		t.Fatalf("stored %s", got)
	}
	if got := e.smartHosts(t, e.a, sf.ID); !slices.Equal(got, []string{"lab-01"}) {
		t.Fatalf("hosts after update: %q", got)
	}
	list, err := e.s.SmartFolders(ctx, e.all(t, e.a))
	if err != nil || len(list) != 2 || list[0].Name != "Lab" || list[1].Name != "Other" || list[0].Corrupt {
		t.Fatalf("list: %+v %v", list, err)
	}
	if err := e.s.DeleteSmartFolder(ctx, "u", e.a, sf.ID); err != nil {
		t.Fatal(err)
	}
	if ev := e.wantEvent(t, ActionSmartFolderDelete, "success"); ev.details["name"] != "Lab" {
		t.Fatalf("delete event %+v", ev.details)
	}
	if err := e.s.DeleteSmartFolder(ctx, "u", e.a, sf.ID); !errors.Is(err, ErrSmartFolderNotFound) {
		t.Fatalf("delete again: %v", err)
	}
	e.wantEvent(t, ActionSmartFolderDelete, "failure")
}

// TestSmartFolderCrossWorkspace (T12): another workspace's smart folder
// cannot be read, changed or deleted, and every attempt is audited.
func TestSmartFolderCrossWorkspace(t *testing.T) {
	t.Parallel()
	e := newFilterEnv(t)
	ctx := t.Context()
	f := mustFilter(t, cond("name", "eq", "db-01"))
	sf, err := e.s.CreateSmartFolder(ctx, "u", e.a, "A only", f)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.UpdateSmartFolder(ctx, "u", e.b, sf.ID, SmartFolderUpdate{Name: ptr("x")}); !errors.Is(err, ErrSmartFolderNotFound) {
		t.Fatalf("update from B: %v", err)
	}
	if ev := e.wantEvent(t, ActionSmartFolderUpdate, "failure"); ev.workspace != e.b {
		t.Fatalf("event workspace %s", ev.workspace)
	}
	if err := e.s.DeleteSmartFolder(ctx, "u", e.b, sf.ID); !errors.Is(err, ErrSmartFolderNotFound) {
		t.Fatalf("delete from B: %v", err)
	}
	if list, err := e.s.SmartFolders(ctx, e.all(t, e.b)); err != nil || len(list) != 0 {
		t.Fatalf("B lists %+v %v", list, err)
	}
	if list, err := e.s.SmartFolders(ctx, e.all(t, e.a)); err != nil || len(list) != 1 || list[0].Name != "A only" {
		t.Fatalf("A's smart folder changed: %+v %v", list, err)
	}
	// A smart folder in B naming A's folder matches nothing.
	under, err := e.s.CreateSmartFolder(ctx, "u", e.b, "A's folder", mustFilter(t, cond("folder", "under", e.frankfurt)))
	if err != nil {
		t.Fatal(err)
	}
	if got := e.smartHosts(t, e.b, under.ID); len(got) != 0 {
		t.Fatalf("B sees %q", got)
	}
}

// TestSmartFolderDeletedFolder: a filter naming a deleted folder matches
// nothing under it.
func TestSmartFolderDeletedFolder(t *testing.T) {
	t.Parallel()
	e := newFilterEnv(t)
	sf, err := e.s.CreateSmartFolder(t.Context(), "u", e.a, "Lab", mustFilter(t, cond("folder", "under", e.labF)))
	if err != nil {
		t.Fatal(err)
	}
	if got := e.smartHosts(t, e.a, sf.ID); !slices.Equal(got, []string{"lab-01"}) {
		t.Fatalf("before: %q", got)
	}
	page, err := e.s.FilterHosts(t.Context(), e.all(t, e.a), mustFilter(t, cond("name", "eq", "lab-01")), HostQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.MoveHost(t.Context(), "u", e.a, page.Hosts[0].ID, ""); err != nil {
		t.Fatal(err)
	}
	if err := e.org.DeleteFolder(t.Context(), "u", e.a, e.labF); err != nil {
		t.Fatal(err)
	}
	if got := e.smartHosts(t, e.a, sf.ID); len(got) != 0 {
		t.Fatalf("after: %q", got)
	}
}

// TestSmartFolderCorrupt: a stored filter is re-validated when read; a
// corrupt one answers an error, not all hosts, and can be replaced.
func TestSmartFolderCorrupt(t *testing.T) {
	t.Parallel()
	e := newFilterEnv(t)
	sf, err := e.s.CreateSmartFolder(t.Context(), "u", e.a, "Broken", mustFilter(t, cond("name", "eq", "db-01")))
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{`{}`, `{"all":[]}`, cond("address", "eq", "x"), nest(6, cond("name", "eq", "x")),
		`{"field":"name","op":"eq","value":"` + strings.Repeat("a", MaxFilterBytes) + `"}`} {
		e.exec(t, `UPDATE smart_folders SET filter = ? WHERE id = ?`, raw, sf.ID)
		if _, err := e.s.SmartFolderHosts(t.Context(), e.all(t, e.a), sf.ID, HostQuery{}); !errors.Is(err, ErrCorruptFilter) {
			t.Errorf("%.40s: hosts %v", raw, err)
		}
		list, err := e.s.SmartFolders(t.Context(), e.all(t, e.a))
		if err != nil || len(list) != 1 || !list[0].Corrupt {
			t.Errorf("%.40s: list %+v %v", raw, list, err)
		}
	}
	// A rename keeps the corrupt filter; a new filter repairs it.
	if up, err := e.s.UpdateSmartFolder(t.Context(), "u", e.a, sf.ID, SmartFolderUpdate{Name: ptr("Still broken")}); err != nil || !up.Corrupt {
		t.Fatalf("rename: %+v %v", up, err)
	}
	fix := mustFilter(t, cond("name", "eq", "db-01"))
	if _, err := e.s.UpdateSmartFolder(t.Context(), "u", e.a, sf.ID, SmartFolderUpdate{Filter: &fix}); err != nil {
		t.Fatal(err)
	}
	if got := e.smartHosts(t, e.a, sf.ID); !slices.Equal(got, []string{"db-01"}) {
		t.Fatalf("repaired: %q", got)
	}
}

func TestTooManySmartFolders(t *testing.T) {
	t.Parallel()
	e := newFilterEnv(t)
	for i := range MaxSmartFolders {
		e.exec(t, `INSERT INTO smart_folders (id, workspace_id, name, filter) VALUES (?, ?, ?, '{}')`,
			fmt.Sprintf("sf-%d", i), e.a, fmt.Sprintf("n%d", i))
	}
	f := mustFilter(t, cond("name", "eq", "x"))
	if _, err := e.s.CreateSmartFolder(t.Context(), "u", e.a, "one more", f); !errors.Is(err, ErrTooManySmartFolders) {
		t.Fatalf("201st: %v", err)
	}
	e.wantEvent(t, ActionSmartFolderCreate, "failure")
	if _, err := e.s.CreateSmartFolder(t.Context(), "u", e.b, "one more", f); err != nil {
		t.Fatalf("other workspace: %v", err)
	}
}
