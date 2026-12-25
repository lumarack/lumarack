package recording

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/vault/vaulttest"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/id"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

type allowAll struct{}

func (allowAll) Authorize(context.Context, string, rbac.Permission, string) error { return nil }

// clock is a test clock that tests move by hand.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type env struct {
	db                   *store.DB
	s                    *Service
	vault                *vault.Service
	rbac                 *rbac.Service
	inv                  *inventory.Service
	clock                *clock
	dir                  string
	free                 uint64
	ws, admin, oper, oth string
	viewer               string
	prod, lab            string // host IDs
	mu                   sync.Mutex
}

func newEnv(t *testing.T, tune func(*Config)) *env {
	t.Helper()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	v := vault.New(db.DB)
	if err := v.Initialize(t.Context(), vault.InitOptions{Key: bytes.Repeat([]byte{7}, 32)}); err != nil {
		t.Fatal(err)
	}
	log := audit.New(db.DB)
	e := &env{db: db, vault: v, rbac: rbac.New(db.DB, log), inv: inventory.New(db.DB, log, allowAll{}),
		clock: &clock{t: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)}, dir: filepath.Join(t.TempDir(), "rec"),
		free: 100 << 30}
	o := org.New(db.DB, log, allowAll{})
	w, err := o.CreateWorkspace(t.Context(), "actor", "w1", "")
	if err != nil {
		t.Fatal(err)
	}
	e.ws = w.ID
	e.admin, e.oper, e.oth, e.viewer = e.member(t, rbac.RoleAdmin), e.member(t, rbac.RoleOperator),
		e.member(t, rbac.RoleOperator), e.member(t, rbac.RoleViewer)
	e.prod, e.lab = e.host(t, "db-01", "prod"), e.host(t, "lab-01", "lab")
	cfg := Config{DB: db.DB, Audit: log, Authz: e.rbac, Inventory: e.inv, Vault: v, Dir: e.dir, Now: e.clock.now,
		FreeSpace:     func(string) (uint64, error) { e.mu.Lock(); defer e.mu.Unlock(); return e.free, nil },
		FlushInterval: time.Hour}
	if tune != nil {
		tune(&cfg)
	}
	if e.s, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) member(t *testing.T, role rbac.Role) string {
	t.Helper()
	u := "u-" + id.New()
	if _, err := e.db.ExecContext(t.Context(), `INSERT INTO users (id, username) VALUES (?, ?)`, u, u); err != nil {
		t.Fatal(err)
	}
	if err := e.rbac.SetMembership(t.Context(), "actor", u, e.ws, role); err != nil {
		t.Fatal(err)
	}
	return u
}

func (e *env) host(t *testing.T, name, envName string) string {
	t.Helper()
	h, err := e.inv.CreateHost(t.Context(), "actor", e.ws, inventory.NewHost{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.inv.SetHostSettings(t.Context(), "actor", e.ws, h.ID, org.Settings{Environment: &envName}); err != nil {
		t.Fatal(err)
	}
	return h.ID
}

func (e *env) setMode(t *testing.T, m Mode) {
	t.Helper()
	if _, err := e.s.SetPolicy(t.Context(), e.admin, e.ws, Policy{Mode: m, RetentionDays: 30}); err != nil {
		t.Fatal(err)
	}
}

// record runs a whole recording by actor on host and returns its ID.
func (e *env) record(t *testing.T, actor, host string, out ...string) string {
	t.Helper()
	p, err := e.s.Plan(t.Context(), actor, "name-"+actor, e.ws, host)
	if err != nil || !p.Record() {
		t.Fatalf("Plan = %+v, %v", p, err)
	}
	r, err := e.s.Start(t.Context(), p, "ep-1", "conn-"+id.New(), Size{Cols: 80, Rows: 24})
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range out {
		e.clock.add(time.Second)
		if err := r.Output([]byte(o)); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Close("remote_exit"); err != nil {
		t.Fatal(err)
	}
	return r.ID()
}

type castEvent struct {
	at         float64
	kind, data string
}

// parseCast checks the header and returns the events.
func parseCast(t *testing.T, b []byte) (castHeader, []castEvent) {
	t.Helper()
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(nil, 1<<20)
	if !sc.Scan() {
		t.Fatal("empty cast")
	}
	var h castHeader
	if err := json.Unmarshal(sc.Bytes(), &h); err != nil || h.Version != 2 {
		t.Fatalf("header %q: %v", sc.Text(), err)
	}
	var out []castEvent
	for sc.Scan() {
		var raw []any
		if err := json.Unmarshal(sc.Bytes(), &raw); err != nil || len(raw) != 3 {
			t.Fatalf("event %q: %v", sc.Text(), err)
		}
		out = append(out, castEvent{raw[0].(float64), raw[1].(string), raw[2].(string)})
	}
	return h, out
}

type event struct {
	action, result string
	details        map[string]any
}

func (e *env) events(t *testing.T, action string) []event {
	t.Helper()
	rows, err := e.db.QueryContext(t.Context(), `SELECT result, details FROM audit_events WHERE action = ? ORDER BY seq`, action)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []event
	for rows.Next() {
		ev := event{action: action}
		var d string
		if err := rows.Scan(&ev.result, &d); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(d), &ev.details); err != nil {
			t.Fatal(err)
		}
		out = append(out, ev)
	}
	return out
}

func (e *env) last(t *testing.T, action string) event {
	t.Helper()
	evs := e.events(t, action)
	if len(evs) == 0 {
		t.Fatalf("no %s event", action)
	}
	return evs[len(evs)-1]
}

// TestPolicy: off by default; only manage_workspace sets it; changes are
// audited with old and new values; bad values are refused and audited.
func TestPolicy(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := t.Context()
	if p, err := e.s.Policy(ctx, e.ws); err != nil || p != (Policy{ModeOff, DefaultRetentionDays}) {
		t.Fatalf("default = %+v, %v", p, err)
	}
	if _, err := e.s.SetPolicy(ctx, e.oper, e.ws, Policy{ModeAll, 30}); !errors.Is(err, rbac.ErrForbidden) {
		t.Errorf("operator = %v, want ErrForbidden", err)
	}
	for _, p := range []Policy{{"some", 30}, {ModeAll, 0}, {ModeAll, MaxRetentionDays + 1}} {
		if _, err := e.s.SetPolicy(ctx, e.admin, e.ws, p); !errors.Is(err, ErrInvalidPolicy) {
			t.Errorf("%+v = %v, want ErrInvalidPolicy", p, err)
		}
	}
	if got := e.events(t, ActionPolicy); len(got) != 4 || got[0].result != "failure" || got[0].details["reason"] != "forbidden" {
		t.Errorf("refusals = %+v", got)
	}
	e.setMode(t, ModeProd)
	if _, err := e.s.SetPolicy(ctx, e.admin, e.ws, Policy{ModeAll, 7}); err != nil {
		t.Fatal(err)
	}
	if p, _ := e.s.Policy(ctx, e.ws); p != (Policy{ModeAll, 7}) {
		t.Errorf("policy = %+v", p)
	}
	ev := e.last(t, ActionPolicy)
	if ev.result != "success" || ev.details["mode"] != "all" || ev.details["old_mode"] != "prod" ||
		ev.details["retention_days"] != 7.0 || ev.details["old_retention_days"] != 30.0 {
		t.Errorf("event = %+v", ev)
	}
}

// TestPlan: off records nothing, prod records only prod hosts, all records
// every host; an unknown host is left to the terminal.
func TestPlan(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := t.Context()
	check := func(host string, want bool) {
		t.Helper()
		p, err := e.s.Plan(ctx, e.oper, "op", e.ws, host)
		if err != nil || p.Record() != want {
			t.Errorf("Plan(%s) = %v, %v, want %v", host, p.Record(), err, want)
		}
	}
	check(e.prod, false)
	e.setMode(t, ModeProd)
	check(e.prod, true)
	check(e.lab, false)
	check(id.New(), false)
	e.setMode(t, ModeAll)
	check(e.lab, true)
}

// TestRecordRoundTrip: a recording holds the output and resizes as a valid
// asciinema v2 file, encrypted on disk; its start and end events carry the
// connection, and the end event the file's SHA-256 (T66, T67).
func TestRecordRoundTrip(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *Config) { c.FlushInterval = 10 * time.Millisecond })
	e.setMode(t, ModeAll)
	ctx := t.Context()
	p, err := e.s.Plan(ctx, e.oper, "operator", e.ws, e.prod)
	if err != nil {
		t.Fatal(err)
	}
	r, err := e.s.Start(ctx, p, "ep-1", "conn-1", Size{Cols: 100, Rows: 30})
	if err != nil {
		t.Fatal(err)
	}
	vaulttest.Owns(t, e.db.DB, e.vault, StoredSecrets, 1)
	e.clock.add(1500 * time.Millisecond)
	euro := []byte("€") // split across two reads
	for _, b := range [][]byte{[]byte("MARKER-OUT price "), euro[:1], euro[1:], []byte("\x1b[31m<b>red</b>\r\n")} {
		if err := r.Output(b); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Resize(Size{Cols: 120, Rows: 40}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // the flush loop seals a chunk
	e.clock.add(time.Second)
	if err := r.Output([]byte("bye\xff")); err != nil {
		t.Fatal(err)
	}
	if err := r.Close("remote_exit"); err != nil {
		t.Fatal(err)
	}
	if err := r.Close("remote_exit"); err != nil {
		t.Errorf("second Close = %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(e.dir, r.ID()+fileSuffix))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("MARKER")) || bytes.Contains(raw, []byte("version")) {
		t.Error("the recording is readable on disk")
	}
	info, data, err := e.s.Read(ctx, e.oper, e.ws, r.ID(), UsePlay)
	if err != nil {
		t.Fatal(err)
	}
	if info.Status != "complete" || info.Connection != "conn-1" || info.HostName != "db-01" || info.Environment != "prod" ||
		info.Username != "operator" || info.EndReason != "remote_exit" || info.SizeBytes != int64(len(raw)) {
		t.Errorf("info = %+v", info)
	}
	h, evs := parseCast(t, data)
	if h.Width != 100 || h.Height != 30 || h.Env["TERM"] != castTerm || h.Timestamp != e.clock.t.Add(-2500*time.Millisecond).Unix() {
		t.Errorf("header = %+v", h)
	}
	var out strings.Builder
	var resized bool
	for _, ev := range evs {
		switch ev.kind {
		case "o":
			out.WriteString(ev.data)
		case "r":
			resized = ev.data == "120x40"
		default:
			t.Errorf("event kind %q", ev.kind)
		}
	}
	if want := "MARKER-OUT price €\x1b[31m<b>red</b>\r\nbye�"; out.String() != want || !resized {
		t.Errorf("output = %q, resized %v", out.String(), resized)
	}
	if evs[0].at != 1.5 {
		t.Errorf("first event at %v, want 1.5", evs[0].at)
	}
	start, end := e.events(t, ActionRecording)[0], e.last(t, ActionRecording)
	if start.details["phase"] != "start" || start.details["connection"] != "conn-1" || start.details["recording"] != r.ID() {
		t.Errorf("start = %+v", start)
	}
	if end.details["phase"] != "end" || end.details["status"] != "complete" || end.details["sha256"] != info.sha256 ||
		end.details["size_bytes"] != float64(len(raw)) || end.details["connection"] != "conn-1" {
		t.Errorf("end = %+v", end)
	}
	if read := e.last(t, ActionRead); read.result != "success" || read.details["mode"] != "play" {
		t.Errorf("read = %+v", read)
	}
	for _, ev := range e.events(t, ActionRecording) {
		if b, _ := json.Marshal(ev.details); bytes.Contains(b, []byte("MARKER")) {
			t.Error("an event holds terminal content")
		}
	}
}

// TestReadAccess: the recording's user and view_recordings read it; other
// members get not_found; every refusal is audited; lists are filtered.
func TestReadAccess(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.setMode(t, ModeAll)
	ctx := t.Context()
	mine := e.record(t, e.oper, e.lab, "hello")
	e.record(t, e.oth, e.lab, "other")
	if _, _, err := e.s.Read(ctx, e.admin, e.ws, mine, UseDownload); err != nil {
		t.Errorf("admin = %v", err)
	}
	if read := e.last(t, ActionRead); read.details["mode"] != "download" {
		t.Errorf("download read = %+v", read)
	}
	for name, c := range map[string]struct{ actor, id string }{
		"other operator": {e.oth, mine},
		"viewer":         {e.viewer, mine},
		"unknown":        {e.oper, id.New()},
		"bad id":         {e.oper, "../x"},
	} {
		if _, data, err := e.s.Read(ctx, c.actor, e.ws, c.id, UsePlay); !errors.Is(err, ErrNotFound) || data != nil {
			t.Errorf("%s = %v, want ErrNotFound", name, err)
		}
		if read := e.last(t, ActionRead); read.result != "failure" {
			t.Errorf("%s not audited: %+v", name, read)
		}
	}
	if _, _, err := e.s.Read(ctx, "stranger", e.ws, mine, UsePlay); !errors.Is(err, rbac.ErrNotMember) {
		t.Errorf("non-member = %v", err)
	}
	if l, err := e.s.List(ctx, e.oper, e.ws); err != nil || len(l) != 1 || l[0].ID != mine {
		t.Errorf("operator list = %+v, %v", l, err)
	}
	if l, err := e.s.List(ctx, e.admin, e.ws); err != nil || len(l) != 2 {
		t.Errorf("admin list = %d, %v", len(l), err)
	}
	if l, err := e.s.List(ctx, e.viewer, e.ws); err != nil || len(l) != 0 {
		t.Errorf("viewer list = %d, %v", len(l), err)
	}
	e.vault.Seal()
	if _, _, err := e.s.Read(ctx, e.oper, e.ws, mine, UsePlay); !errors.Is(err, vault.ErrSealed) {
		t.Errorf("sealed = %v", err)
	}
}

// TestTampering: a changed file, row hash, audit seq or missing file is
// refused and audited (T67).
func TestTampering(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.setMode(t, ModeAll)
	ctx := t.Context()
	read := func(recID string) error {
		_, _, err := e.s.Read(ctx, e.admin, e.ws, recID, UsePlay)
		return err
	}
	a := e.record(t, e.oper, e.lab, "aaaa")
	b := e.record(t, e.oper, e.lab, "bbbb")
	path := filepath.Join(e.dir, a+fileSuffix)
	orig, _ := os.ReadFile(path) // #nosec G304 -- the test's temp dir
	bad := append([]byte{}, orig...)
	bad[len(bad)-3] ^= 1
	if err := os.WriteFile(path, bad, 0o600); err != nil { // #nosec G703 -- the test's temp dir
		t.Fatal(err)
	}
	if err := read(a); !errors.Is(err, ErrTampered) {
		t.Errorf("edited file = %v, want ErrTampered", err)
	}
	if ev := e.last(t, ActionRead); ev.result != "failure" || ev.details["reason"] != "tampered" {
		t.Errorf("event = %+v", ev)
	}
	// Another recording's file, with the row's hash rewritten to match:
	// the audit event still holds the original hash.
	other, _ := os.ReadFile(filepath.Join(e.dir, b+fileSuffix)) // #nosec G304 -- the test's temp dir
	_ = os.WriteFile(path, other, 0o600)                        // #nosec G703 -- the test's temp dir
	if _, err := e.db.ExecContext(ctx, `UPDATE recordings SET sha256 = (SELECT sha256 FROM recordings WHERE id = ?) WHERE id = ?`, b, a); err != nil {
		t.Fatal(err)
	}
	if err := read(a); !errors.Is(err, ErrTampered) {
		t.Errorf("swapped file = %v, want ErrTampered", err)
	}
	// Pointing the row at b's end event as well does not help: it names b.
	if _, err := e.db.ExecContext(ctx, `UPDATE recordings SET audit_seq = (SELECT audit_seq FROM recordings WHERE id = ?) WHERE id = ?`, b, a); err != nil {
		t.Fatal(err)
	}
	if err := read(a); !errors.Is(err, ErrTampered) {
		t.Errorf("swapped file and seq = %v, want ErrTampered", err)
	}
	_ = os.Remove(filepath.Join(e.dir, b+fileSuffix))
	if err := read(b); !errors.Is(err, ErrMissing) {
		t.Errorf("missing file = %v, want ErrMissing", err)
	}
}

// TestFailClosed: the quota and free space refuse a recorded terminal
// before it connects; the size and duration limits and a full disk stop a
// running one, whose file still opens up to that point (T67).
func TestFailClosed(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *Config) { c.MaxBytes, c.MaxTotal, c.MinFree = 4<<10, 64<<10, 1<<20 })
	e.setMode(t, ModeAll)
	ctx := t.Context()

	e.free = 1 << 10
	if _, err := e.s.Plan(ctx, e.oper, "op", e.ws, e.lab); !errors.Is(err, ErrUnavailable) {
		t.Errorf("full disk = %v, want ErrUnavailable", err)
	}
	if ev := e.last(t, ActionRecording); ev.result != "failure" || ev.details["reason"] != "disk_space" {
		t.Errorf("event = %+v", ev)
	}
	e.free = 100 << 30

	p, _ := e.s.Plan(ctx, e.oper, "op", e.ws, e.lab)
	r, err := e.s.Start(ctx, p, "ep", "conn", Size{80, 24})
	if err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte("x"), 1000)
	var limit error
	for range 10 {
		if limit = r.Output(chunk); limit != nil {
			break
		}
	}
	if !errors.Is(limit, ErrLimit) {
		t.Fatalf("over the size = %v, want ErrLimit", limit)
	}
	if err := r.Output([]byte("more")); !errors.Is(err, ErrLimit) {
		t.Errorf("after the limit = %v", err)
	}
	if err := r.Close("recording_failed"); err != nil {
		t.Fatal(err)
	}
	info, data, err := e.s.Read(ctx, e.oper, e.ws, r.ID(), UsePlay)
	if err != nil || info.Status != "failed" || int64(len(data)) > 4<<10 {
		t.Fatalf("limited recording = %+v, %d bytes, %v", info, len(data), err)
	}
	if ev := e.last(t, ActionRecording); ev.details["failure"] != "limit" || ev.details["status"] != "failed" {
		t.Errorf("end = %+v", ev)
	}

	// Duration.
	r, _ = e.s.Start(ctx, p, "ep", "conn", Size{80, 24})
	e.clock.add(MaxDuration + time.Second)
	if err := r.Output([]byte("late")); !errors.Is(err, ErrLimit) {
		t.Errorf("over the duration = %v, want ErrLimit", err)
	}
	_ = r.Close("recording_failed")

	// The quota: 64 KiB in all with 4 KiB recordings.
	for {
		if _, err := e.s.Plan(ctx, e.oper, "op", e.ws, e.lab); err != nil {
			if !errors.Is(err, ErrUnavailable) {
				t.Fatal(err)
			}
			break
		}
		r, err := e.s.Start(ctx, p, "ep", "conn", Size{80, 24})
		if err != nil {
			t.Fatal(err)
		}
		fill(r, chunk)
		_ = r.Close("recording_failed")
	}
	if ev := e.last(t, ActionRecording); ev.details["reason"] != "quota" {
		t.Errorf("quota event = %+v", ev)
	}
}

// TestDiskRunsLow: a running recording stops when free space drops.
func TestDiskRunsLow(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *Config) { c.MinFree = 1 << 20 })
	e.setMode(t, ModeAll)
	p, _ := e.s.Plan(t.Context(), e.oper, "op", e.ws, e.lab)
	r, err := e.s.Start(t.Context(), p, "ep", "conn", Size{80, 24})
	if err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	e.free = 1 << 10
	e.mu.Unlock()
	var got error
	for range 200 {
		if got = r.Output(bytes.Repeat([]byte("y"), 4096)); got != nil {
			break
		}
	}
	if !errors.Is(got, ErrNoSpace) {
		t.Errorf("low disk = %v, want ErrNoSpace", got)
	}
	_ = r.Close("recording_failed")
}

// TestRecover: a recording left running becomes incomplete with an end
// event, and plays up to its last chunk.
func TestRecover(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *Config) { c.FlushInterval = 10 * time.Millisecond })
	e.setMode(t, ModeAll)
	ctx := t.Context()
	p, _ := e.s.Plan(ctx, e.oper, "op", e.ws, e.lab)
	r, err := e.s.Start(ctx, p, "ep", "conn", Size{80, 24})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Output([]byte("before the crash")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	// A crash: the process stops without Close.
	r.mu.Lock()
	close(r.stop)
	r.closed = true
	_ = r.file.Close()
	r.mu.Unlock()
	<-r.flushed

	if _, _, err := e.s.Read(ctx, e.oper, e.ws, r.ID(), UsePlay); !errors.Is(err, ErrInProgress) {
		t.Errorf("running = %v, want ErrInProgress", err)
	}
	if n, err := e.s.Recover(ctx); err != nil || n != 1 {
		t.Fatalf("Recover = %d, %v", n, err)
	}
	info, data, err := e.s.Read(ctx, e.oper, e.ws, r.ID(), UsePlay)
	if err != nil || info.Status != "incomplete" || !bytes.Contains(data, []byte("before the crash")) {
		t.Fatalf("recovered = %+v, %q, %v", info, data, err)
	}
	if ev := e.last(t, ActionRecording); ev.details["reason"] != "interrupted" || ev.details["status"] != "incomplete" {
		t.Errorf("end = %+v", ev)
	}
}

// TestPurge: retention deletes the file, row and key with one event per
// workspace; nothing is purged while sealed.
func TestPurge(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.setMode(t, ModeAll) // 30 days
	ctx := t.Context()
	old := e.record(t, e.oper, e.lab, "old")
	var key string
	_ = e.db.QueryRowContext(ctx, `SELECT key_secret FROM recordings WHERE id = ?`, old).Scan(&key)
	e.clock.add(20 * 24 * time.Hour)
	recent := e.record(t, e.oper, e.lab, "recent")
	e.clock.add(15 * 24 * time.Hour)

	e.vault.Seal()
	if n, err := e.s.Purge(ctx); err != nil || n != 0 {
		t.Errorf("sealed purge = %d, %v", n, err)
	}
	if err := e.vault.UnsealWithKey(ctx, bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	if n, err := e.s.Purge(ctx); err != nil || n != 1 {
		t.Fatalf("purge = %d, %v", n, err)
	}
	if _, err := os.Stat(filepath.Join(e.dir, old+fileSuffix)); !os.IsNotExist(err) {
		t.Errorf("file still there: %v", err)
	}
	var n int
	_ = e.db.QueryRowContext(ctx, `SELECT count(*) FROM secrets WHERE id = ?`, key).Scan(&n)
	if n != 0 {
		t.Error("key still there")
	}
	if l, _ := e.s.List(ctx, e.admin, e.ws); len(l) != 1 || l[0].ID != recent {
		t.Errorf("left = %+v", l)
	}
	if ev := e.last(t, ActionPurge); ev.details["count"] != 1.0 || ev.details["retention_days"] != 30.0 {
		t.Errorf("purge event = %+v", ev)
	}
}

// TestSplitUTF8 keeps incomplete sequences for the next output only.
func TestSplitUTF8(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ in, done, rest string }{
		{"abc", "abc", ""},
		{"a\xe2\x82", "a", "\xe2\x82"},
		{"a\xe2\x82\xac", "a\xe2\x82\xac", ""},
		{"a\xf0\x9f\x98", "a", "\xf0\x9f\x98"},
		{"a\xff", "a\xff", ""},
		{"\x82", "\x82", ""},
	} {
		d, r := splitUTF8([]byte(c.in))
		if string(d) != c.done || string(r) != c.rest {
			t.Errorf("splitUTF8(%q) = %q, %q", c.in, d, r)
		}
	}
}

// fill writes chunk until the recording refuses it.
func fill(r *Recorder, chunk []byte) {
	for r.Output(chunk) == nil {
		continue
	}
}

// TestLargeRecording: a recording with chunks above 64 KiB, of mixed
// control bytes, reads back whole (security review, T8.D3).
func TestLargeRecording(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.setMode(t, ModeAll)
	var want strings.Builder
	var outs []string
	for i := range 300 {
		o := strings.Repeat(string(rune('a'+i%26)), 900) + "\x1b[0m\"\\x07\r\n"
		outs = append(outs, o)
		want.WriteString(o)
	}
	recID := e.record(t, e.oper, e.lab, outs...)
	_, data, err := e.s.Read(t.Context(), e.oper, e.ws, recID, UsePlay)
	if err != nil {
		t.Fatal(err)
	}
	var got strings.Builder
	_, evs := parseCast(t, data)
	for _, ev := range evs {
		got.WriteString(ev.data)
	}
	if got.String() != want.String() {
		t.Fatalf("read back %d bytes, want %d", got.Len(), want.Len())
	}
}

// TestRecoverRefusesResetRow: a finished recording whose file is cut and
// whose row is set back to recording is not re-sealed by Recover, and
// reads as tampered (security review, T67).
func TestRecoverRefusesResetRow(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *Config) { c.FlushInterval = 10 * time.Millisecond })
	e.setMode(t, ModeAll)
	ctx := t.Context()
	recID := e.record(t, e.oper, e.lab, "keep", "the end")
	path := filepath.Join(e.dir, recID+fileSuffix)
	raw, _ := os.ReadFile(path)                                          // #nosec G304 -- the test's temp dir
	if err := os.WriteFile(path, raw[:len(raw)-10], 0o600); err != nil { // #nosec G703 -- the test's temp dir
		t.Fatal(err)
	}
	if _, err := e.db.ExecContext(ctx, `UPDATE recordings SET status = 'recording', audit_seq = NULL, ended_at = NULL WHERE id = ?`, recID); err != nil {
		t.Fatal(err)
	}
	if n, err := e.s.Recover(ctx); err != nil || n != 0 {
		t.Fatalf("Recover = %d, %v, want 0", n, err)
	}
	// Claiming incomplete with the cut file's hash and the original end
	// event still fails: that event says complete and holds the old hash.
	_, cut, _ := e.s.fileHash(recID)
	if _, err := e.db.ExecContext(ctx, `UPDATE recordings SET status = 'incomplete', sha256 = ?, audit_seq = (SELECT max(seq) FROM audit_events WHERE action = ?) WHERE id = ?`,
		cut, ActionRecording, recID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.s.Read(ctx, e.admin, e.ws, recID, UsePlay); !errors.Is(err, ErrTampered) {
		t.Errorf("read = %v, want ErrTampered", err)
	}
}

// TestFailedWriteReadable: a recording that ended on a write error has no
// final chunk, and still reads, because its end event says so.
func TestFailedWriteReadable(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.setMode(t, ModeAll)
	ctx := t.Context()
	p, _ := e.s.Plan(ctx, e.oper, "op", e.ws, e.lab)
	r, err := e.s.Start(ctx, p, "ep", "conn", Size{80, 24})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Output([]byte("before the error")); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	r.flush()
	r.err = ErrFailed // as a failed disk write leaves it
	r.mu.Unlock()
	if err := r.Close("recording_failed"); err != nil {
		t.Fatal(err)
	}
	info, data, err := e.s.Read(ctx, e.oper, e.ws, r.ID(), UsePlay)
	if err != nil || info.Status != "failed" || !bytes.Contains(data, []byte("before the error")) {
		t.Fatalf("read = %+v, %q, %v", info, data, err)
	}
	if ev := e.last(t, ActionRecording); ev.details["failure"] != "storage_error" {
		t.Errorf("end = %+v", ev)
	}
}

// TestReadSlots: a user holds at most two reads; a refusal is audited.
func TestReadSlots(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.setMode(t, ModeAll)
	recID := e.record(t, e.oper, e.lab, "x")
	for i := range 2 {
		if !e.s.takeRead(e.oper) {
			t.Fatalf("read %d refused", i+1)
		}
	}
	if _, _, err := e.s.Read(t.Context(), e.oper, e.ws, recID, UsePlay); !errors.Is(err, ErrBusy) {
		t.Errorf("third read = %v, want ErrBusy", err)
	}
	if ev := e.last(t, ActionRead); ev.result != "failure" || ev.details["reason"] != "busy" {
		t.Errorf("event = %+v", ev)
	}
	if _, _, err := e.s.Read(t.Context(), e.admin, e.ws, recID, UsePlay); err != nil {
		t.Errorf("another user = %v", err)
	}
	e.s.releaseRead(e.oper)
	e.s.releaseRead(e.oper)
}

// TestQuotaReservesRunning: recordings started together count their bound
// against the quota before they write anything.
func TestQuotaReservesRunning(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *Config) { c.MaxBytes, c.MaxTotal = 4<<10, 10<<10 })
	e.setMode(t, ModeAll)
	ctx := t.Context()
	var open []*Recorder
	for {
		p, err := e.s.Plan(ctx, e.oper, "op", e.ws, e.lab)
		if err != nil {
			break
		}
		r, err := e.s.Start(ctx, p, "ep", "conn", Size{80, 24})
		if err != nil {
			t.Fatal(err)
		}
		open = append(open, r)
	}
	if len(open) != 2 {
		t.Errorf("%d recordings started under a 10 KiB quota of 4 KiB each, want 2", len(open))
	}
	for _, r := range open {
		_ = r.Close("client_closed")
	}
}

// TestPlanSerial: a port without a host records only under the policy all
// (it has no environment for prod); with a host it is Plan's decision.
func TestPlanSerial(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := t.Context()
	check := func(host string, want bool) {
		t.Helper()
		p, err := e.s.PlanSerial(ctx, e.oper, "op", e.ws, host, "usb-console")
		if err != nil || p.Record() != want {
			t.Errorf("PlanSerial(%q) = %v, %v, want %v", host, p.Record(), err, want)
		}
	}
	check("", false) // off
	e.setMode(t, ModeProd)
	check("", false)
	check(e.prod, true)
	check(e.lab, false)
	e.setMode(t, ModeAll)
	check("", true)
	check(e.lab, true)
	p, _ := e.s.PlanSerial(ctx, e.oper, "op", e.ws, "", "usb-console")
	if p.hostName != "serial: usb-console" || p.hostID != "" {
		t.Errorf("plan %+v", p)
	}
}
