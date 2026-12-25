package inventory

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/org"
)

func cond(field, op, value string) string {
	return fmt.Sprintf(`{"field":%q,"op":%q,"value":%q}`, field, op, value)
}

func nest(depth int, inner string) string {
	for range depth {
		inner = `{"not":` + inner + `}`
	}
	return inner
}

func repeat(n int, item string) string { return strings.TrimSuffix(strings.Repeat(item+",", n), ",") }

func TestParseFilterBounds(t *testing.T) {
	t.Parallel()
	name := cond("name", "eq", "db")
	padded := func(n int) string { return name + strings.Repeat(" ", n-len(name)) }
	cases := []struct {
		name, filter string
		ok           bool
	}{
		{"4096 bytes", padded(MaxFilterBytes), true},
		{"4097 bytes", padded(MaxFilterBytes + 1), false},
		{"depth 5", nest(5, name), true},
		{"depth 6", nest(6, name), false},
		{"32 conditions", `{"all":[` + repeat(32, name) + `]}`, true},
		{"33 conditions", `{"all":[` + repeat(16, name) + `,{"any":[` + repeat(17, name) + `]}]}`, false},
		{"33 group entries", `{"any":[` + repeat(33, name) + `]}`, false},
		{"32 values", `{"field":"environment","op":"in","value":[` + repeat(32, `"lab"`) + `]}`, true},
		{"33 values", `{"field":"environment","op":"in","value":[` + repeat(33, `"lab"`) + `]}`, false},
		{"empty in", `{"field":"environment","op":"in","value":[]}`, false},
		{"empty all", `{"all":[]}`, false},
		{"null all", `{"all":null}`, false},
		{"null", `null`, false},
		{"array", `[]`, false},
		{"string", `"x"`, false},
		{"empty object", `{}`, false},
		{"trailing data", name + `{}`, false},
		{"two kinds", `{"all":[` + name + `],"not":` + name + `}`, false},
		{"group and condition", `{"all":[` + name + `],"field":"name","op":"eq","value":"x"}`, false},
		{"unknown key", `{"field":"name","op":"eq","value":"x","or":1}`, false},
		{"missing value", `{"field":"name","op":"eq"}`, false},
		{"null value", `{"field":"name","op":"eq","value":null}`, false},
		{"number value", `{"field":"name","op":"eq","value":1}`, false},
		{"list for eq", `{"field":"name","op":"eq","value":["x"]}`, false},
		{"unknown field", cond("address", "eq", "x"), false},
		{"unknown op", cond("name", "like", "x"), false},
		{"op of another field", cond("name", "has", "x"), false},
		{"name 128 bytes", cond("name", "contains", strings.Repeat("a", 128)), true},
		{"name 129 bytes", cond("name", "contains", strings.Repeat("a", 129)), false},
		{"name with control", cond("name", "eq", "a\nb"), false},
		{"name with bidi", cond("name", "eq", "a"+string(rune(0x202e))+"b"), false},
		{"name with space around", cond("name", "prefix", " a"), false},
		{"tag", cond("tag", "has", "role:db"), true},
		{"tag without value", cond("tag", "has", "role"), false},
		{"tag key", cond("tag", "has_key", "role"), true},
		{"tag key with colon", cond("tag", "has_key", "role:db"), false},
		{"tag key with quote", cond("tag", "has_key", "ro'le"), false},
		{"environment", cond("environment", "eq", "prod"), true},
		{"unknown environment", cond("environment", "eq", "qa"), false},
		{"environment case", cond("environment", "eq", "PROD"), false},
		{"folder id 64 bytes", cond("folder", "under", strings.Repeat("f", 64)), true},
		{"folder id 65 bytes", cond("folder", "under", strings.Repeat("f", 65)), false},
		{"kind", cond("endpoint", "has_kind", "bmc"), true},
		{"unknown kind", cond("endpoint", "has_kind", "ftp"), false},
		{"driver", cond("driver", "eq", "idrac"), true},
		{"empty driver", cond("driver", "eq", ""), false},
		{"driver case", cond("driver", "eq", "iDRAC"), false},
	}
	for _, c := range cases {
		_, err := ParseFilter([]byte(c.filter))
		if c.ok && err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		if !c.ok && !errors.Is(err, ErrInvalidFilter) {
			t.Errorf("%s: got %v, want ErrInvalidFilter", c.name, err)
		}
	}
}

// injections are values that would change a query formatted into SQL.
var injections = []string{
	`x' OR '1'='1`,
	`x"); DROP TABLE hosts; --`,
	`?1) OR (1=1`,
	`%' OR 1=1 /*`,
	`\%_\`,
	`x' UNION SELECT id FROM users --`,
}

// filterTemplates are a filter for every field and op whose values can
// carry text, as a format with %[1]s for the value.
var filterTemplates = []string{
	`{"field":"name","op":"eq","value":"%[1]s"}`,
	`{"field":"name","op":"contains","value":"%[1]s"}`,
	`{"field":"name","op":"prefix","value":"%[1]s"}`,
	`{"field":"text","op":"contains","value":"%[1]s"}`,
	`{"field":"tag","op":"has","value":"k:%[1]s"}`,
	`{"field":"folder","op":"under","value":"%[1]s"}`,
	`{"not":{"any":[{"field":"name","op":"eq","value":"%[1]s"},{"field":"tag","op":"has","value":"k:%[1]s"}]}}`,
}

// withValue fills a filter template with v as JSON string content.
func withValue(tmpl, v string) string {
	data, _ := json.Marshal(v) // a string, cannot fail
	return fmt.Sprintf(tmpl, data[1:len(data)-1])
}

func TestFilterSQLCarriesNoInput(t *testing.T) {
	t.Parallel()
	for _, tmpl := range filterTemplates {
		base, err := ParseFilter([]byte(withValue(tmpl, "plain")))
		if err != nil {
			t.Fatalf("%s: %v", tmpl, err)
		}
		want, _ := base.compile(hostsQueryParams + 1)
		for _, inj := range injections {
			raw := withValue(tmpl, inj)
			f, err := ParseFilter([]byte(raw))
			if err != nil {
				t.Fatalf("%s: %v", raw, err)
			}
			got, args := f.compile(hostsQueryParams + 1)
			if got != want {
				t.Errorf("%s: SQL depends on the value:\n%s", raw, got)
			}
			if strings.Contains(got, inj) {
				t.Errorf("%s: value in SQL", raw)
			}
			if len(args) == 0 {
				t.Errorf("%s: no arguments", raw)
			}
		}
	}
	// Fields, ops and allowlisted values refuse injection outright.
	for _, inj := range injections {
		for _, raw := range []string{cond(inj, "eq", "x"), cond("name", inj, "x"),
			cond("environment", "eq", inj), cond("endpoint", "has_kind", inj), cond("driver", "eq", inj),
			cond("tag", "has_key", inj), `{"field":"environment","op":"in","value":["prod",` + fmt.Sprintf("%q", inj) + `]}`,
			`{` + fmt.Sprintf("%q", inj) + `:[` + cond("name", "eq", "x") + `]}`} {
			if _, err := ParseFilter([]byte(raw)); !errors.Is(err, ErrInvalidFilter) {
				t.Errorf("%s accepted: %v", raw, err)
			}
		}
	}
}

// filterEnv is a workspace with hosts across folders, tags and endpoints,
// and a second workspace whose hosts match the same filters.
type filterEnv struct {
	env
	a, b                 string
	frankfurt, dc1, labF string
	otherFolder          string
}

func newFilterEnv(t *testing.T) filterEnv {
	t.Helper()
	e := filterEnv{env: newEnv(t)}
	ctx := t.Context()
	e.a, e.b = e.workspace(t, "A"), e.workspace(t, "B")
	e.frankfurt = e.folder(t, e.a, "", "Frankfurt", org.Settings{Environment: ptr("prod"), DefaultTags: &[]string{"site:fra"}})
	e.dc1 = e.folder(t, e.a, e.frankfurt, "DC1", org.Settings{})
	e.labF = e.folder(t, e.a, "", "Lab", org.Settings{Environment: ptr("lab")})
	e.otherFolder = e.folder(t, e.b, "", "Frankfurt", org.Settings{Environment: ptr("prod"), DefaultTags: &[]string{"site:fra"}})
	add := func(ws, folder, name, kind, driver string, tags []string, envOverride *string) {
		h := e.host(t, ws, folder, name)
		if kind != "" {
			if _, err := e.s.CreateEndpoint(ctx, "u", ws, h.ID, NewEndpoint{Kind: kind, Address: "10.0.0.9", Driver: driver}); err != nil {
				t.Fatal(err)
			}
		}
		if tags != nil {
			if _, err := e.s.SetHostTags(ctx, "u", ws, h.ID, tags); err != nil {
				t.Fatal(err)
			}
		}
		if envOverride != nil {
			if err := e.s.SetHostSettings(ctx, "u", ws, h.ID, org.Settings{Environment: envOverride}); err != nil {
				t.Fatal(err)
			}
		}
	}
	add(e.a, e.dc1, "db-01", "bmc", "idrac", []string{"role:db"}, nil)
	add(e.a, e.dc1, "web-01", "bmc", "ilo", []string{"role:web"}, nil)
	add(e.a, e.dc1, "db-02", "bmc", "idrac", nil, ptr("staging"))
	add(e.a, e.labF, "lab-01", "bmc", "idrac", nil, nil)
	add(e.a, "", "loose", "bmc", "idrac", nil, ptr("prod"))
	add(e.a, "", "bare", "ssh", "", nil, nil)
	add(e.a, "", `odd%_\name`, "", "", nil, nil)
	e.exec(t, `INSERT INTO remote_endpoints (id, workspace_id, host_id, kind, address, port) SELECT 'r1', workspace_id, id, 'vnc', '192.0.2.7', 5900 FROM hosts WHERE name = 'loose'`)
	e.exec(t, `INSERT INTO telnet_endpoints (id, workspace_id, host_id, address, created_at) SELECT 't1', workspace_id, id, 'switch.example.com', '' FROM hosts WHERE name LIKE 'odd%'`)
	add(e.b, e.otherFolder, "db-01", "bmc", "idrac", []string{"role:db"}, nil)
	add(e.b, "", "b-prod", "bmc", "idrac", nil, ptr("prod"))
	return e
}

func (e filterEnv) match(t *testing.T, ws, filter string) []string {
	t.Helper()
	f, err := ParseFilter([]byte(filter))
	if err != nil {
		t.Fatalf("%s: %v", filter, err)
	}
	page, err := e.s.FilterHosts(t.Context(), e.all(t, ws), f, HostQuery{})
	if err != nil {
		t.Fatalf("%s: %v", filter, err)
	}
	names := []string{}
	for _, h := range page.Hosts {
		if h.WorkspaceID != ws {
			t.Fatalf("%s: host of workspace %s", filter, h.WorkspaceID)
		}
		names = append(names, h.Name)
	}
	return names
}

func TestFilterHosts(t *testing.T) {
	t.Parallel()
	e := newFilterEnv(t)
	cases := []struct {
		filter string
		want   []string
	}{
		// The brief's acceptance check: exactly the prod iDRAC hosts.
		{`{"all":[` + cond("environment", "eq", "prod") + `,` + cond("driver", "eq", "idrac") + `]}`, []string{"db-01", "loose"}},
		{cond("name", "eq", "DB-01"), []string{"db-01"}},
		{cond("name", "prefix", "DB-"), []string{"db-01", "db-02"}},
		{cond("name", "contains", "-0"), []string{"db-01", "db-02", "lab-01", "web-01"}},
		{cond("name", "contains", "%"), []string{`odd%_\name`}},
		{cond("name", "contains", "_"), []string{`odd%_\name`}},
		{cond("name", "contains", `\`), []string{`odd%_\name`}},
		{cond("tag", "has", "site:fra"), []string{"db-01", "db-02", "web-01"}},
		{cond("tag", "has", "role:db"), []string{"db-01"}},
		{cond("tag", "has_key", "role"), []string{"db-01", "web-01"}},
		{cond("tag", "has_key", "site"), []string{"db-01", "db-02", "web-01"}},
		{`{"field":"environment","op":"in","value":["lab","staging"]}`, []string{"db-02", "lab-01"}},
		{`{"not":` + cond("environment", "eq", "prod") + `}`, []string{"bare", "db-02", "lab-01", `odd%_\name`}},
		{cond("folder", "under", e.frankfurt), []string{"db-01", "db-02", "web-01"}},
		{cond("folder", "under", e.dc1), []string{"db-01", "db-02", "web-01"}},
		{`{"not":` + cond("folder", "under", e.frankfurt) + `}`, []string{"bare", "lab-01", "loose", `odd%_\name`}},
		{cond("endpoint", "has_kind", "ssh"), []string{"bare"}},
		{cond("driver", "eq", "ilo"), []string{"web-01"}},
		{`{"any":[` + cond("driver", "eq", "ilo") + `,` + cond("name", "eq", "bare") + `]}`, []string{"bare", "web-01"}},
		// What a person types: name, address, tag or folder, in any case.
		{cond("text", "contains", "WEB"), []string{"web-01"}},
		{cond("text", "contains", "10.0.0.9"), []string{"bare", "db-01", "db-02", "lab-01", "loose", "web-01"}},
		{cond("text", "contains", "10_0"), []string{}},
		{cond("text", "contains", "192.0.2.7"), []string{"loose"}},
		{cond("text", "contains", "switch.example"), []string{`odd%_\name`}},
		{cond("text", "contains", "role:"), []string{"db-01", "web-01"}},
		{cond("text", "contains", "site:fra"), []string{"db-01", "db-02", "web-01"}},
		{cond("text", "contains", "frankfurt / dc"), []string{"db-01", "db-02", "web-01"}},
		{cond("text", "contains", "%"), []string{`odd%_\name`}},
		{`{"all":[` + cond("text", "contains", "dc1") + `,` + cond("text", "contains", "db") + `]}`, []string{"db-01", "db-02"}},
		// Another workspace's folder matches nothing.
		{cond("folder", "under", e.otherFolder), []string{}},
	}
	for _, c := range cases {
		if got := e.match(t, e.a, c.filter); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.filter, got, c.want)
		}
	}
	// Injected values run as plain values and match nothing.
	for _, tmpl := range filterTemplates {
		for _, inj := range injections {
			raw := withValue(tmpl, inj)
			got := e.match(t, e.a, raw)
			if strings.HasPrefix(raw, `{"not"`) {
				if len(got) != 7 {
					t.Errorf("%s: got %q, want all 7 hosts", raw, got)
				}
			} else if len(got) != 0 {
				t.Errorf("%s: got %q", raw, got)
			}
		}
	}
	if got := e.match(t, e.a, cond("name", "eq", "db-01")); len(got) != 1 {
		t.Fatalf("hosts table damaged: %q", got)
	}
}

func TestFilterHostsWorkspaceScoped(t *testing.T) {
	t.Parallel()
	e := newFilterEnv(t)
	acceptance := `{"all":[` + cond("environment", "eq", "prod") + `,` + cond("driver", "eq", "idrac") + `]}`
	if got := e.match(t, e.b, acceptance); !slices.Equal(got, []string{"b-prod", "db-01"}) {
		t.Fatalf("B: %q", got)
	}
	// A's folder from B, and B-only tags from A, match nothing.
	if got := e.match(t, e.b, cond("text", "contains", "dc1")); len(got) != 0 {
		t.Fatalf("A's folder name from B: %q", got)
	}
	if got := e.match(t, e.b, cond("text", "contains", "10.0.0.9")); !slices.Equal(got, []string{"b-prod", "db-01"}) {
		t.Fatalf("an address in both, from B: %q", got)
	}
	if got := e.match(t, e.b, cond("folder", "under", e.frankfurt)); len(got) != 0 {
		t.Fatalf("A's folder from B: %q", got)
	}
	page, err := e.s.Hosts(t.Context(), e.all(t, e.b), HostQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.SetHostTags(t.Context(), "u", e.b, page.Hosts[0].ID, []string{"only:b"}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{cond("tag", "has", "only:b"), cond("tag", "has_key", "only")} {
		if got := e.match(t, e.a, f); len(got) != 0 {
			t.Errorf("%s from A: %q", f, got)
		}
		if got := e.match(t, e.b, f); len(got) != 1 {
			t.Errorf("%s from B: %q", f, got)
		}
	}
}

func TestFilterHostsPages(t *testing.T) {
	t.Parallel()
	e := newFilterEnv(t)
	f, err := ParseFilter([]byte(cond("tag", "has", "site:fra")))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	q := HostQuery{Limit: 2}
	for {
		page, err := e.s.FilterHosts(t.Context(), e.all(t, e.a), f, q)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range page.Hosts {
			names = append(names, h.Name)
		}
		if page.Next == "" {
			break
		}
		q.Cursor = page.Next
	}
	if !slices.Equal(names, []string{"db-01", "db-02", "web-01"}) {
		t.Fatalf("pages: %q", names)
	}
	if _, err := e.s.FilterHosts(t.Context(), e.all(t, e.a), f, HostQuery{Limit: MaxPage + 1}); !errors.Is(err, ErrInvalidPage) {
		t.Fatalf("limit: %v", err)
	}
	if _, err := e.s.FilterHosts(t.Context(), e.all(t, e.a), Filter{}, HostQuery{}); !errors.Is(err, ErrInvalidFilter) {
		t.Fatalf("zero filter: %v", err)
	}
}

func FuzzParseFilter(f *testing.F) {
	for _, s := range []string{
		cond("name", "contains", "db"), nest(5, cond("tag", "has_key", "role")),
		`{"all":[` + cond("environment", "eq", "prod") + `,` + cond("driver", "eq", "idrac") + `]}`,
		`{"any":[{"field":"environment","op":"in","value":["lab","prod"]},` + cond("endpoint", "has_kind", "ssh") + `]}`,
		`{"not":` + cond("folder", "under", "x' OR 1=1") + `}`, cond("name", "prefix", `%_\`), `{"all":[]}`, `null`,
	} {
		f.Add([]byte(s))
	}
	e := newEnv(f)
	ws, err := e.org.CreateWorkspace(f.Context(), "actor", "A", "")
	if err != nil {
		f.Fatal(err)
	}
	if _, err := e.s.CreateHost(f.Context(), "u", ws.ID, NewHost{Name: "db-01"}); err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		filter, err := ParseFilter(data)
		if err != nil {
			if !errors.Is(err, ErrInvalidFilter) {
				t.Fatalf("unexpected error: %v", err)
			}
			return
		}
		if _, err := e.s.FilterHosts(t.Context(), e.all(t, ws.ID), filter, HostQuery{}); err != nil {
			t.Fatalf("%s: %v", data, err)
		}
		// The stored, canonical form parses to itself.
		canon, err := filter.Canonical()
		if err != nil {
			t.Fatalf("%s: canonical: %v", data, err)
		}
		again, err := ParseFilter(canon)
		if err != nil {
			t.Fatalf("%s: canonical %s: %v", data, canon, err)
		}
		if twice, err := again.Canonical(); err != nil || string(twice) != string(canon) {
			t.Fatalf("%s: canonical %s, then %s %v", data, canon, twice, err)
		}
	})
}
