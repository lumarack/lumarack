package main

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
)

func auditDataDir(t *testing.T, events int) (string, *audit.Log, func(string)) {
	t.Helper()
	dir := t.TempDir()
	db, err := openStore(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	l := audit.New(db.DB)
	for i := 0; i < events; i++ {
		if err := l.Append(t.Context(), audit.Event{Target: "instance", Action: "test.event", Result: "success"}); err != nil {
			t.Fatal(err)
		}
	}
	exec := func(q string) {
		t.Helper()
		if _, err := db.ExecContext(t.Context(), q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	return dir, l, exec
}

func runAudit(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := auditCommand(t.Context(), args, &out, &errOut)
	return code, out.String() + errOut.String()
}

func TestAuditVerifyCommand(t *testing.T) {
	t.Parallel()
	dir, l, exec := auditDataDir(t, 4)
	head, err := l.Head(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	code, out := runAudit(t, "verify", "--data-dir", dir, "--anchor", head.String())
	if code != exitOK || !strings.Contains(out, "ok: 4 events, head "+head.String()) {
		t.Fatalf("intact: %d %q", code, out)
	}

	for _, tr := range []string{"audit_events_no_update", "audit_events_no_delete"} {
		exec(`DROP TRIGGER ` + tr)
	}
	exec(`DELETE FROM audit_events WHERE seq = 4`)
	if code, out := runAudit(t, "verify", "--data-dir", dir); code != exitOK {
		t.Fatalf("truncated without anchor: %d %q", code, out)
	}
	code, out = runAudit(t, "verify", "--data-dir", dir, "--anchor", head.String())
	if code != exitBroken || !strings.Contains(out, "BROKEN at seq 4") {
		t.Fatalf("truncated with anchor: %d %q", code, out)
	}

	exec(`UPDATE audit_events SET target = 'x' WHERE seq = 2`)
	code, out = runAudit(t, "verify", "--data-dir", dir)
	if code != exitBroken || !strings.Contains(out, "BROKEN at seq 2") || !strings.Contains(out, "last intact event: 1:") {
		t.Fatalf("edited: %d %q", code, out)
	}
}

func TestAuditCommandUsage(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "none")
	for _, args := range [][]string{
		nil,
		{"rewrite"},
		{"verify", "extra"},
		{"verify", "--anchor", "1"},
		{"verify", "--anchor", "0:" + strings.Repeat("a", 64)},
		{"verify", "--anchor", "1:" + strings.Repeat("A", 64)},
		{"verify", "--anchor", "1:" + strings.Repeat("a", 64), "--anchor", "1:" + strings.Repeat("b", 64)},
		{"verify", "--data-dir", missing},
	} {
		if code, out := runAudit(t, args...); code != exitUsage {
			t.Errorf("%q: exit %d, want %d: %s", args, code, exitUsage, out)
		}
	}
	if _, err := os.Stat(missing); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("verify created the data directory or database: %v", err)
	}
}

func TestHeadPublisherLogsOnChange(t *testing.T) {
	t.Parallel()
	_, l, _ := auditDataDir(t, 0)
	var buf bytes.Buffer
	p := &headPublisher{log: l, logger: slog.New(slog.NewTextHandler(&buf, nil))}
	ctx := context.Background()
	count := func() int { return strings.Count(buf.String(), "audit chain head") }

	p.publish(ctx)
	if count() != 1 || !strings.Contains(buf.String(), "seq=0") {
		t.Fatalf("first publish of an empty log: %q", buf.String())
	}
	p.publish(ctx)
	if count() != 1 {
		t.Fatal("unchanged head logged again")
	}
	if err := l.Append(ctx, audit.Event{Target: "instance", Action: "test.event", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	p.publish(ctx)
	head, _ := l.Head(ctx)
	if count() != 2 || !strings.Contains(buf.String(), "anchor="+head.String()) {
		t.Fatalf("changed head: %q", buf.String())
	}
}
