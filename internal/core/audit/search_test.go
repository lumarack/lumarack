package audit

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/store"
)

func seedNames(t *testing.T, db *store.DB) {
	t.Helper()
	for _, q := range []string{
		`INSERT INTO users (id, username) VALUES ('u1', 'alice'), ('u2', 'bob')`,
		`INSERT INTO workspaces (id, name) VALUES ('w1', 'One'), ('w2', 'Two')`,
		`INSERT INTO hosts (id, workspace_id, name) VALUES ('h1', 'w1', 'web'), ('h2', 'w2', 'web'), ('h3', 'w1', 'db')`,
	} {
		if _, err := db.ExecContext(t.Context(), q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
}

func put(t *testing.T, l *Log, e Event) {
	t.Helper()
	if e.Result == "" {
		e.Result = "success"
	}
	if err := l.Append(t.Context(), e); err != nil {
		t.Fatal(err)
	}
}

func seqs(list []Found) string {
	var out []string
	for _, e := range list {
		out = append(out, fmt.Sprint(e.Seq))
	}
	return strings.Join(out, " ")
}

// Each view shows its own events, and the zero view none (T177).
func TestSearch(t *testing.T) {
	t.Parallel()
	l, db := newLog(t)
	seedNames(t, db)
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	l.now = func() time.Time { at = at.Add(time.Hour); return at }
	host := func(id string) map[string]any { return map[string]any{"host": id} }
	put(t, l, Event{UserID: "u1", Target: "instance", Action: "instance.session_policy"})
	put(t, l, Event{UserID: "u1", WorkspaceID: "w1", Target: "endpoint:e", Action: "ssh.connect", Details: host("h1")})
	put(t, l, Event{UserID: "u2", WorkspaceID: "w2", Target: "endpoint:f", Action: "ssh.connect", Details: host("h2")})
	put(t, l, Event{UserID: "u2", WorkspaceID: "w1", Target: "host:h1", Action: "host.update"})
	put(t, l, Event{UserID: "u1", WorkspaceID: "w1", Target: "endpoint:e", Action: "sftp.download", Result: "failure", Details: host("gone")})
	// An event that names a host of another workspace shows no name.
	put(t, l, Event{WorkspaceID: "w1", Target: "endpoint:e", Action: "sshx.odd", Details: host("h2")})

	hour := func(n int) time.Time { return time.Date(2026, 12, 1, n, 0, 0, 0, time.UTC) }
	for _, tc := range []struct {
		name   string
		v      View
		f      Filter
		before int64
		limit  int
		want   string
	}{
		{"zero view", View{}, Filter{}, 0, 0, ""},
		{"empty workspace", WorkspaceView(""), Filter{}, 0, 0, ""},
		{"instance", InstanceView(), Filter{}, 0, 0, "6 5 4 3 2 1"},
		{"instance, one workspace", InstanceView(), Filter{Workspace: "w2"}, 0, 0, "3"},
		{"workspace", WorkspaceView("w1"), Filter{}, 0, 0, "6 5 4 2"},
		{"page", WorkspaceView("w1"), Filter{}, 0, 2, "6 5"},
		{"next page", WorkspaceView("w1"), Filter{}, 5, 2, "4 2"},
		{"user by name", InstanceView(), Filter{User: "alice"}, 0, 0, "5 2 1"},
		{"user by ID", InstanceView(), Filter{User: "u2"}, 0, 0, "4 3"},
		{"unknown user", InstanceView(), Filter{User: "x' OR 1=1 --"}, 0, 0, ""},
		{"host by name, everywhere", InstanceView(), Filter{Host: "WEB"}, 0, 0, "6 4 3 2"},
		{"host by name, own workspace only", WorkspaceView("w1"), Filter{Host: "web"}, 0, 0, "4 2"},
		{"deleted host by ID", WorkspaceView("w1"), Filter{Host: "gone"}, 0, 0, "5"},
		{"action", InstanceView(), Filter{Action: "ssh.connect"}, 0, 0, "3 2"},
		{"action prefix", InstanceView(), Filter{Action: "ssh."}, 0, 0, "3 2"},
		{"result", InstanceView(), Filter{Result: "failure"}, 0, 0, "5"},
		{"time", InstanceView(), Filter{From: hour(2), To: hour(4)}, 0, 0, "3 2"},
	} {
		got, err := l.Search(t.Context(), tc.v, tc.f, tc.before, tc.limit)
		if err != nil || seqs(got) != tc.want {
			t.Errorf("%s: %q, %v; want %q", tc.name, seqs(got), err, tc.want)
		}
		if tc.before == 0 && tc.limit == 0 {
			if n, err := l.CountUpTo(t.Context(), tc.v, tc.f, 100); err != nil || n != len(got) {
				t.Errorf("%s: count %d, %v", tc.name, n, err)
			}
		}
	}

	all, err := l.Search(t.Context(), InstanceView(), Filter{}, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if e := all[4]; e.Username != "alice" || e.Workspace != "One" || e.Host != "web" || e.HostID != "h1" || !e.Intact {
		t.Errorf("names: %+v", e)
	}
	if e := all[2]; e.HostID != "h1" || e.Host != "web" {
		t.Errorf("host from the target: %+v", e)
	}
	if e := all[0]; e.HostID != "h2" || e.Host != "" {
		t.Errorf("a host of another workspace is named: %+v", e)
	}

	for _, f := range []Filter{{Action: "SSH"}, {Action: "ssh%"}, {Result: "a b"}, {User: strings.Repeat("a", 200)},
		{Host: "a\x00"}, {From: hour(3), To: hour(3)}} {
		if _, err := l.Search(t.Context(), InstanceView(), f, 0, 0); !errors.Is(err, ErrInvalidFilter) {
			t.Errorf("%+v: %v", f, err)
		}
	}
	if _, err := l.Search(t.Context(), WorkspaceView("w1"), Filter{Workspace: "w2"}, 0, 0); !errors.Is(err, ErrInvalidFilter) {
		t.Errorf("another workspace in a workspace view: %v", err)
	}
}

// Each reads across pages, oldest first, and holds nothing newer than last.
func TestEach(t *testing.T) {
	t.Parallel()
	l, _ := newLog(t)
	appendN(t, l, MaxRecords+5)
	n, prev := 0, int64(0)
	err := l.Each(t.Context(), InstanceView(), Filter{}, int64(MaxRecords+3), func(e Found) error {
		if n++; e.Seq != prev+1 {
			return fmt.Errorf("seq %d after %d", e.Seq, prev)
		}
		prev = e.Seq
		return nil
	})
	if err != nil || n != MaxRecords+3 {
		t.Fatalf("%d events, %v", n, err)
	}
}

func TestConnectionsAndQuietHosts(t *testing.T) {
	t.Parallel()
	l, db := newLog(t)
	seedNames(t, db)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	l.now = func() time.Time { return at }
	put(t, l, Event{UserID: "u1", WorkspaceID: "w1", Target: "endpoint:e", Action: "ssh.connect", Details: map[string]any{"host": "h1", "address": "192.0.2.1"}})
	put(t, l, Event{UserID: "u1", WorkspaceID: "w1", Target: "endpoint:e", Action: "ssh.connect", Result: "failure", Details: map[string]any{"host": "h3"}})
	put(t, l, Event{UserID: "u1", WorkspaceID: "w2", Target: "endpoint:e", Action: "ssh.connect", Details: map[string]any{"host": "h2"}})
	at = at.AddDate(0, 6, 0)
	put(t, l, Event{UserID: "u2", WorkspaceID: "w1", Target: "endpoint:e", Action: "vnc.session", Details: map[string]any{"host": "h1", "phase": "start"}})
	put(t, l, Event{UserID: "u2", WorkspaceID: "w1", Target: "endpoint:e", Action: "vnc.session", Details: map[string]any{"host": "h1", "phase": "end"}})

	list, err := l.Connections(t.Context(), "w1", at.AddDate(-1, 0, 0), at.Add(time.Hour), 10)
	if err != nil || len(list) != 2 || list[0].Username != "bob" || list[0].Action != "vnc.session" ||
		list[1].Host != "web" || list[1].Address != "192.0.2.1" {
		t.Fatalf("connections %+v, %v", list, err)
	}
	for _, tc := range []struct {
		since time.Time
		want  string
	}{{at.AddDate(0, -1, 0), "db"}, {at.Add(time.Hour), "db web"}} {
		hosts, err := l.QuietHosts(t.Context(), "w1", tc.since, 10)
		var names []string
		for _, h := range hosts {
			names = append(names, h.Name)
		}
		if err != nil || strings.Join(names, " ") != tc.want {
			t.Errorf("quiet since %s: %v, %v", tc.since, names, err)
		}
	}
}

// A partial export names what it leaves out, and still shows an edited, a
// moved or a relinked event (T17).
func TestVerifyPartialExport(t *testing.T) {
	t.Parallel()
	l, _ := newLog(t)
	appendN(t, l, 6)
	var lines []string
	if err := l.Each(t.Context(), InstanceView(), Filter{}, 6, func(e Found) error {
		b, err := e.JSONLine()
		lines = append(lines, string(b))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	check := func(l ...string) Report {
		t.Helper()
		rep, err := VerifyPartialExport(strings.NewReader(strings.Join(l, "")))
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}
	if rep := check(lines[1], lines[2], lines[5]); !rep.OK() || rep.Events != 3 || rep.Missing != 2 {
		t.Errorf("filtered: %+v", rep)
	}
	if rep, err := VerifyPartialExport(strings.NewReader(lines[1]), Head{Seq: 3, Hash: "x"}); err != nil || !rep.OK() || len(rep.Unseen) != 1 {
		t.Errorf("an anchor of an event left out: %+v %v", rep, err)
	}
	if rep, err := VerifyPartialExport(strings.NewReader(lines[1]), Head{Seq: 2, Hash: "x"}); err != nil || rep.OK() {
		t.Errorf("a wrong anchor passes: %+v %v", rep, err)
	}
	if rep := check(lines[2], lines[1]); rep.OK() {
		t.Error("reordered events pass")
	}
	if rep := check(lines[1], strings.Replace(lines[3], `"seq":4`, `"seq":5`, 1)); rep.OK() {
		t.Error("an edited event passes")
	}
	if rep, err := VerifyExport(strings.NewReader(lines[0] + lines[2])); err != nil || rep.OK() {
		t.Errorf("a gap passes the full check: %+v %v", rep, err)
	}
}

// Quiet hosts are looked up by host, not by reading the workspace each time.
func TestQuietHostsPlan(t *testing.T) {
	t.Parallel()
	_, db := newLog(t)
	rows, err := db.QueryContext(t.Context(), `EXPLAIN QUERY PLAN SELECT ts FROM audit_events
		WHERE json_extract(details, '$.host') = 'h' AND +workspace_id = 'w' AND `+connected+` ORDER BY seq DESC LIMIT 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var plan string
	for rows.Next() {
		var a, b, c int
		var d string
		if err := rows.Scan(&a, &b, &c, &d); err != nil {
			t.Fatal(err)
		}
		plan += d + "\n"
	}
	if err := rows.Err(); err != nil || !strings.Contains(plan, "audit_events_host_seq") {
		t.Fatalf("%v %s", err, plan)
	}
}
