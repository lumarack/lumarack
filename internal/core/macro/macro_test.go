package macro

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

type env struct {
	s  *Service
	db *store.DB
}

func newEnv(t *testing.T) env {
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
	return env{s: New(db.DB, audit.New(db.DB)), db: db}
}

type event struct {
	user, workspace, target, action, result string
	details                                 map[string]any
	raw                                     string
}

func (e env) lastEvent(t *testing.T) event {
	t.Helper()
	var ev event
	var user, ws *string
	if err := e.db.QueryRowContext(t.Context(), `SELECT user_id, workspace_id, target, action, result, details
		FROM audit_events ORDER BY seq DESC LIMIT 1`).Scan(&user, &ws, &ev.target, &ev.action, &ev.result, &ev.raw); err != nil {
		t.Fatal(err)
	}
	if user != nil {
		ev.user = *user
	}
	if ws != nil {
		ev.workspace = *ws
	}
	if err := json.Unmarshal([]byte(ev.raw), &ev.details); err != nil {
		t.Fatal(err)
	}
	return ev
}

func (e env) wantEvent(t *testing.T, action, result string) event {
	t.Helper()
	ev := e.lastEvent(t)
	if ev.action != action || ev.result != result {
		t.Fatalf("event %s/%s %+v, want %s/%s", ev.action, ev.result, ev.details, action, result)
	}
	return ev
}

func ptr[T any](v T) *T { return &v }

func hash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func restart() Change {
	return Change{Name: ptr("Restart"), Body: ptr("systemctl restart {{service}}"),
		Params: &[]Param{{Name: "service", Default: "nginx", Choices: []string{"nginx", "sshd"}, Description: "The unit"}}}
}

func TestLifecycleAndAudit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()

	m, err := e.s.Create(ctx, "u-1", "ws-a", Shared, restart())
	if err != nil {
		t.Fatal(err)
	}
	if m.Scope() != Shared || m.Revision != 1 || m.UpdatedByName != "alice" || len(m.Params) != 1 || m.Params[0].Default != "nginx" {
		t.Fatalf("created %+v", m)
	}
	ev := e.wantEvent(t, ActionCreate, "success")
	if ev.user != "u-1" || ev.workspace != "ws-a" || ev.target != "macro:"+m.ID || ev.details["scope"] != "shared" ||
		ev.details["name"] != "Restart" || ev.details["revision"] != 1.0 || ev.details["new_sha256"] != hash(m.Body) {
		t.Fatalf("create event %+v", ev)
	}
	if strings.Contains(ev.raw, "systemctl") {
		t.Fatalf("the body reached the event: %s", ev.raw)
	}

	// A stale revision is refused and audited.
	if _, err := e.s.Update(ctx, "u-2", "ws-a", Shared, m.ID, 2, Change{Body: ptr("systemctl stop {{service}}")}); !errors.Is(err, ErrChanged) {
		t.Fatalf("stale revision: %v", err)
	}
	if ev := e.wantEvent(t, ActionUpdate, "failure"); ev.details["error"] != "changed" {
		t.Fatalf("stale event %+v", ev)
	}

	old := m.Body
	m2, err := e.s.Update(ctx, "u-2", "ws-a", Shared, m.ID, 1, Change{Body: ptr("systemctl stop {{service}}")})
	if err != nil {
		t.Fatal(err)
	}
	if m2.Revision != 2 || m2.UpdatedByName != "bob" || m2.Params[0].Name != "service" {
		t.Fatalf("updated %+v", m2)
	}
	ev = e.wantEvent(t, ActionUpdate, "success")
	if ev.details["old_sha256"] != hash(old) || ev.details["new_sha256"] != hash(m2.Body) || ev.details["revision"] != 2.0 {
		t.Fatalf("update event %+v", ev)
	}
	revs, err := e.s.Revisions(ctx, "ws-a", m.ID)
	if err != nil || len(revs) != 1 || revs[0].Revision != 1 || revs[0].Body != old || revs[0].UpdatedByName != "alice" {
		t.Fatalf("revisions %+v %v", revs, err)
	}

	if err := e.s.Check(ctx, "u-1", "ws-a", m.ID, 2); err != nil {
		t.Fatalf("check current: %v", err)
	}
	if err := e.s.Check(ctx, "u-1", "ws-a", m.ID, 1); !errors.Is(err, ErrChanged) {
		t.Fatalf("check old: %v", err)
	}

	if err := e.s.Delete(ctx, "u-1", "ws-a", Shared, m.ID); err != nil {
		t.Fatal(err)
	}
	ev = e.wantEvent(t, ActionDelete, "success")
	if ev.details["old_sha256"] != hash(m2.Body) || ev.details["name"] != "Restart" {
		t.Fatalf("delete event %+v", ev)
	}
	var n int
	if err := e.db.QueryRowContext(ctx, `SELECT count(*) FROM macro_revisions`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("revisions left: %d %v", n, err)
	}
	if err := e.s.Delete(ctx, "u-1", "ws-a", Shared, m.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete again: %v", err)
	}
	if ev := e.wantEvent(t, ActionDelete, "failure"); ev.details["error"] != "not_found" {
		t.Fatalf("delete failure %+v", ev)
	}
}

func TestKeepsTenRevisions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	m, err := e.s.Create(ctx, "u-1", "ws-a", Shared, Change{Name: ptr("n"), Body: ptr("echo 0")})
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 14; i++ {
		if m, err = e.s.Update(ctx, "u-1", "ws-a", Shared, m.ID, m.Revision, Change{Body: ptr(fmt.Sprintf("echo %d", i))}); err != nil {
			t.Fatal(err)
		}
	}
	revs, err := e.s.Revisions(ctx, "ws-a", m.ID)
	if err != nil || len(revs) != KeepRevisions || revs[0].Revision != 14 || revs[9].Revision != 5 || revs[0].Body != "echo 13" {
		t.Fatalf("revisions %d %+v %v", len(revs), revs, err)
	}
	// A personal macro keeps no history.
	p, err := e.s.Create(ctx, "u-1", "ws-a", Personal, Change{Name: ptr("p"), Body: ptr("echo a")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Update(ctx, "u-1", "ws-a", Personal, p.ID, 1, Change{Body: ptr("echo b")}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Revisions(ctx, "ws-a", p.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("personal revisions: %v", err)
	}
	// A shortcut alone makes no revision.
	q, err := e.s.Update(ctx, "u-1", "ws-a", Personal, p.ID, 2, Change{Shortcut: ptr("Ctrl+Alt+K")})
	if err != nil || q.Revision != 2 || q.Shortcut != "Ctrl+Alt+K" {
		t.Fatalf("shortcut %+v %v", q, err)
	}
}

// TestScoping: personal macros are invisible to others, every query is
// workspace-scoped (T12), and a personal route never reaches a shared
// macro or the other way round.
func TestScoping(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	mine, err := e.s.Create(ctx, "u-1", "ws-a", Personal, Change{Name: ptr("Mine"), Body: ptr("uptime")})
	if err != nil {
		t.Fatal(err)
	}
	shared, err := e.s.Create(ctx, "u-1", "ws-a", Shared, Change{Name: ptr("Shared"), Body: ptr("df -h")})
	if err != nil {
		t.Fatal(err)
	}
	// The same name in another scope or workspace is fine.
	if _, err := e.s.Create(ctx, "u-2", "ws-a", Personal, Change{Name: ptr("mine"), Body: ptr("w")}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Create(ctx, "u-1", "ws-b", Personal, Change{Name: ptr("Mine"), Body: ptr("w")}); err != nil {
		t.Fatal(err)
	}

	all, err := e.s.List(ctx, "u-2", "ws-a")
	if err != nil || len(all) != 2 || all[0].ID != shared.ID || all[1].Name != "mine" {
		t.Fatalf("bob's list %+v %v", all, err)
	}
	all, err = e.s.List(ctx, "u-1", "ws-b")
	if err != nil || len(all) != 1 || all[0].WorkspaceID != "ws-b" {
		t.Fatalf("alice in ws-b %+v %v", all, err)
	}

	for name, err := range map[string]error{
		"get other's":           func() error { _, err := e.s.Get(ctx, "u-2", "ws-a", mine.ID); return err }(),
		"check other's":         e.s.Check(ctx, "u-2", "ws-a", mine.ID, 1),
		"check other workspace": e.s.Check(ctx, "u-1", "ws-b", shared.ID, 1),
		"update other's": func() error {
			_, err := e.s.Update(ctx, "u-2", "ws-a", Personal, mine.ID, 1, Change{Body: ptr("id")})
			return err
		}(),
		"delete other's":         e.s.Delete(ctx, "u-2", "ws-a", Personal, mine.ID),
		"shared via personal":    e.s.Delete(ctx, "u-1", "ws-a", Personal, shared.ID),
		"personal via shared":    e.s.Delete(ctx, "u-1", "ws-a", Shared, mine.ID),
		"shared other workspace": e.s.Delete(ctx, "u-1", "ws-b", Shared, shared.ID),
		"revisions elsewhere":    func() error { _, err := e.s.Revisions(ctx, "ws-b", shared.ID); return err }(),
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got, err := e.s.Get(ctx, "u-1", "ws-a", mine.ID); err != nil || got.Body != "uptime" {
		t.Fatalf("own macro %+v %v", got, err)
	}
}

func TestValidation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	long := strings.Repeat("a", MaxBodyBytes+1)
	lines := strings.TrimSuffix(strings.Repeat("echo\n", MaxLines+1), "\n")
	nine := ""
	var nineParams []Param
	for i := range 9 {
		nine += fmt.Sprintf("{{p%d}} ", i)
		nineParams = append(nineParams, Param{Name: fmt.Sprintf("p%d", i)})
	}
	nine = strings.TrimSpace(nine)
	choices := make([]string, MaxChoices+1)
	for i := range choices {
		choices[i] = fmt.Sprint(i)
	}
	cases := map[string]Change{
		"no name":              {Name: ptr(""), Body: ptr("x")},
		"long name":            {Name: ptr(strings.Repeat("n", 65)), Body: ptr("x")},
		"name with control":    {Name: ptr("a\x1bb"), Body: ptr("x")},
		"empty body":           {Name: ptr("n"), Body: ptr("")},
		"blank body":           {Name: ptr("n"), Body: ptr("  \n ")},
		"long body":            {Name: ptr("n"), Body: ptr(long)},
		"21 lines":             {Name: ptr("n"), Body: ptr(lines)},
		"trailing LF":          {Name: ptr("n"), Body: ptr("ls\n")},
		"CR":                   {Name: ptr("n"), Body: ptr("ls\r\nid")},
		"TAB":                  {Name: ptr("n"), Body: ptr("ls\tid")},
		"ESC":                  {Name: ptr("n"), Body: ptr("ls\x1b[201~id")},
		"NUL":                  {Name: ptr("n"), Body: ptr("ls\x00")},
		"C1":                   {Name: ptr("n"), Body: ptr("ls\u009b")},
		"bidi override":        {Name: ptr("n"), Body: ptr("echo \u202esafe")},
		"zero width":           {Name: ptr("n"), Body: ptr("r\u200bm -rf /")},
		"line separator":       {Name: ptr("n"), Body: ptr("a\u2028b")},
		"invalid UTF-8":        {Name: ptr("n"), Body: ptr("a\xffb")},
		"unknown placeholder":  {Name: ptr("n"), Body: ptr("ping {{host}}")},
		"unused parameter":     {Name: ptr("n"), Body: ptr("ping"), Params: &[]Param{{Name: "host"}}},
		"long placeholder":     {Name: ptr("n"), Body: ptr("{{" + strings.Repeat("a", 33) + "}}")},
		"bad parameter name":   {Name: ptr("n"), Body: ptr("x"), Params: &[]Param{{Name: "Host"}}},
		"duplicate parameter":  {Name: ptr("n"), Body: ptr("{{a}}"), Params: &[]Param{{Name: "a"}, {Name: "a"}}},
		"nine parameters":      {Name: ptr("n"), Body: ptr(nine), Params: &nineParams},
		"default with LF":      {Name: ptr("n"), Body: ptr("{{a}}"), Params: &[]Param{{Name: "a", Default: "x\nreboot"}}},
		"default too long":     {Name: ptr("n"), Body: ptr("{{a}}"), Params: &[]Param{{Name: "a", Default: strings.Repeat("v", 257)}}},
		"choice with control":  {Name: ptr("n"), Body: ptr("{{a}}"), Params: &[]Param{{Name: "a", Choices: []string{"ok", "b\x03"}}}},
		"33 choices":           {Name: ptr("n"), Body: ptr("{{a}}"), Params: &[]Param{{Name: "a", Choices: choices}}},
		"duplicate choice":     {Name: ptr("n"), Body: ptr("{{a}}"), Params: &[]Param{{Name: "a", Choices: []string{"x", "x"}}}},
		"default not a choice": {Name: ptr("n"), Body: ptr("{{a}}"), Params: &[]Param{{Name: "a", Default: "z", Choices: []string{"x"}}}},
		"long description":     {Name: ptr("n"), Body: ptr("{{a}}"), Params: &[]Param{{Name: "a", Description: strings.Repeat("d", 129)}}},
		"shortcut shape":       {Name: ptr("n"), Body: ptr("x"), Shortcut: ptr("Ctrl+K")},
	}
	for name, c := range cases {
		if _, err := e.s.Create(ctx, "u-1", "ws-a", Personal, c); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if ev := e.wantEvent(t, ActionCreate, "failure"); ev.details["error"] != "invalid" {
		t.Fatalf("refusal event %+v", ev)
	}
	// A shared macro never carries a shortcut; each user keeps their own.
	if _, err := e.s.Create(ctx, "u-1", "ws-a", Shared, Change{Name: ptr("n"), Body: ptr("x"), Shortcut: ptr("Ctrl+Alt+K")}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("shared shortcut: %v", err)
	}

	ok := map[string]Change{
		"20 lines at 4 KiB":  {Name: ptr("max"), Body: ptr(strings.Repeat(strings.Repeat("a", 203)+"\n", 19) + strings.Repeat("b", MaxBodyBytes-19*204))},
		"templates are text": {Name: ptr("docker"), Body: ptr(`docker ps --format '{{.Names}} {{ json . }}'`)},
		"eight parameters":   {Name: ptr("eight"), Body: ptr(strings.Join(paramNames(8), " ")), Params: ptr(params(8))},
		"repeated use":       {Name: ptr("twice"), Body: ptr("echo {{a}} {{a}}"), Params: &[]Param{{Name: "a"}}},
		"unicode text":       {Name: ptr("Grüße"), Body: ptr("echo 'héllo wörld'")},
	}
	for name, c := range ok {
		if _, err := e.s.Create(ctx, "u-1", "ws-a", Personal, c); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func paramNames(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("{{p%d}}", i)
	}
	return out
}

func params(n int) []Param {
	out := make([]Param, n)
	for i := range out {
		out[i] = Param{Name: fmt.Sprintf("p%d", n-1-i)} // reordered to the body's order on save
	}
	return out
}

func TestParamsFollowBodyOrder(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	m, err := e.s.Create(t.Context(), "u-1", "ws-a", Personal, Change{Name: ptr("n"), Body: ptr("{{b}} {{a}}"),
		Params: &[]Param{{Name: "a"}, {Name: "b"}}})
	if err != nil || m.Params[0].Name != "b" || m.Params[1].Name != "a" {
		t.Fatalf("%+v %v", m.Params, err)
	}
}

func TestNamesAndShortcutsUnique(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	a, err := e.s.Create(ctx, "u-1", "ws-a", Personal, Change{Name: ptr("Uptime"), Body: ptr("uptime"), Shortcut: ptr("Ctrl+Alt+U")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Create(ctx, "u-1", "ws-a", Personal, Change{Name: ptr("UPTIME"), Body: ptr("w")}); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("name: %v", err)
	}
	if _, err := e.s.Create(ctx, "u-1", "ws-a", Personal, Change{Name: ptr("Who"), Body: ptr("w"), Shortcut: ptr("Ctrl+Alt+U")}); !errors.Is(err, ErrShortcutTaken) {
		t.Fatalf("shortcut: %v", err)
	}
	if ev := e.wantEvent(t, ActionCreate, "failure"); ev.details["error"] != "shortcut_taken" {
		t.Fatalf("event %+v", ev)
	}
	// Another user may use the same shortcut, and the owner may keep it.
	if _, err := e.s.Create(ctx, "u-2", "ws-a", Personal, Change{Name: ptr("Uptime"), Body: ptr("w"), Shortcut: ptr("Ctrl+Alt+U")}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Update(ctx, "u-1", "ws-a", Personal, a.ID, 1, Change{Name: ptr("uptime"), Shortcut: ptr("Ctrl+Alt+U")}); err != nil {
		t.Fatal(err)
	}
}

func TestLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	fill := func(owner any, n int) {
		t.Helper()
		for i := range n {
			if _, err := e.db.ExecContext(ctx, `INSERT INTO macros (id, workspace_id, owner_id, name, body, params, revision,
				updated_at) VALUES (?, 'ws-a', ?, ?, 'x', '[]', 1, '2026-01-01T00:00:00Z')`,
				fmt.Sprintf("00000000-0000-7000-8000-%012d", i+n*10), owner, fmt.Sprintf("m%d", i)); err != nil {
				t.Fatal(err)
			}
		}
	}
	fill("u-1", MaxPersonal)
	fill(nil, MaxShared)
	if _, err := e.s.Create(ctx, "u-1", "ws-a", Personal, Change{Name: ptr("one more"), Body: ptr("x")}); !errors.Is(err, ErrTooMany) {
		t.Fatalf("personal limit: %v", err)
	}
	if _, err := e.s.Create(ctx, "u-1", "ws-a", Shared, Change{Name: ptr("one more"), Body: ptr("x")}); !errors.Is(err, ErrTooMany) {
		t.Fatalf("shared limit: %v", err)
	}
	// Other users and workspaces have their own limits.
	if _, err := e.s.Create(ctx, "u-2", "ws-a", Personal, Change{Name: ptr("one more"), Body: ptr("x")}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Create(ctx, "u-1", "ws-b", Shared, Change{Name: ptr("one more"), Body: ptr("x")}); err != nil {
		t.Fatal(err)
	}
}

// TestCorruptRows: a stored row the service would refuse is never listed
// or checked, and can still be deleted through the audited method.
func TestCorruptRows(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	const id = "00000000-0000-7000-8000-000000000001"
	if _, err := e.db.ExecContext(ctx, `INSERT INTO macros (id, workspace_id, owner_id, name, body, params, revision,
		updated_at) VALUES (?, 'ws-a', NULL, 'bad', 'echo '||char(27)||'[2J', '[]', 1, '2026-01-01T00:00:00Z')`, id); err != nil {
		t.Fatal(err)
	}
	if all, err := e.s.List(ctx, "u-1", "ws-a"); err != nil || len(all) != 0 {
		t.Fatalf("list %+v %v", all, err)
	}
	if err := e.s.Check(ctx, "u-1", "ws-a", id, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("check: %v", err)
	}
	if err := e.s.Delete(ctx, "u-1", "ws-a", Shared, id); err != nil {
		t.Fatal(err)
	}
	e.wantEvent(t, ActionDelete, "success")
}

func TestDatabaseBackstops(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	if _, err := e.db.ExecContext(ctx, `INSERT INTO macros (id, workspace_id, name, body, params, revision, updated_at)
		VALUES ('x3', 'ws-a', 'n', 'b', '[]', 1, 't')`); err != nil {
		t.Fatal(err)
	}
	for name, q := range map[string]string{
		"shared shortcut": `INSERT INTO macros (id, workspace_id, name, body, params, shortcut, revision, updated_at)
			VALUES ('x1', 'ws-a', 'n1', 'b', '[]', 'Ctrl+Alt+K', 1, 't')`,
		"long body": `INSERT INTO macros (id, workspace_id, name, body, params, revision, updated_at)
			VALUES ('x2', 'ws-a', 'n2', printf('%.4097c', 'a'), '[]', 1, 't')`,
		"revision of another workspace": `INSERT INTO macro_revisions (macro_id, workspace_id, revision, name, body, params, updated_at)
			VALUES ('x3', 'ws-b', 1, 'n', 'b', '[]', 't')`,
	} {
		if _, err := e.db.ExecContext(ctx, q); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
