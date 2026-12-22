package runbook

import (
	"bytes"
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

func (e env) events(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_events WHERE action LIKE 'runbook.%'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// body is a small valid runbook of that name and with that many steps.
func body(name string, steps int) string {
	var b strings.Builder
	b.WriteString("name: " + name + "\nsteps:\n")
	for i := 0; i < steps; i++ {
		fmt.Fprintf(&b, "  - name: s%d\n    run: echo step-%d\n", i, i)
	}
	return b.String()
}

const withCopy = `name: pushy
steps:
  - name: push
    copy: { file: app.conf, dest: /etc/app.conf, mode: "0644" }
`

func (e env) mk(t *testing.T, ws, name string) Runbook {
	t.Helper()
	rb, err := e.s.Create(t.Context(), "u-1", ws, body(name, 2))
	if err != nil {
		t.Fatal(err)
	}
	return rb
}

func TestCreateGetList(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rb, err := e.s.Create(t.Context(), "u-1", "ws-a", withCopy)
	if err != nil {
		t.Fatal(err)
	}
	if rb.Revision != 1 || rb.Name != "pushy" || rb.UpdatedByName != "alice" || rb.WorkspaceID != "ws-a" ||
		len(rb.Missing) != 1 || rb.Missing[0] != "app.conf" || rb.BodySHA256 != sum(withCopy) {
		t.Fatalf("created %+v", rb)
	}
	ev := e.wantEvent(t, ActionCreate, "success")
	if ev.target != "runbook:"+rb.ID || ev.user != "u-1" || ev.workspace != "ws-a" ||
		ev.details["new_sha256"] != rb.BodySHA256 || ev.details["name"] != "pushy" || ev.details["revision"] != float64(1) {
		t.Errorf("event %+v", ev)
	}
	if strings.Contains(ev.raw, "app.conf") {
		t.Errorf("event holds body text: %s", ev.raw)
	}
	got, err := e.s.Get(t.Context(), "ws-a", rb.ID)
	if err != nil || got.Body != withCopy || got.Spec.Steps[0].Copy.File != "app.conf" {
		t.Fatalf("get %+v %v", got, err)
	}
	// Another workspace sees nothing (T12).
	if _, err := e.s.Get(t.Context(), "ws-b", rb.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("ws-b get: %v", err)
	}
	if l, err := e.s.List(t.Context(), "ws-b"); err != nil || len(l) != 0 {
		t.Errorf("ws-b list: %v %v", l, err)
	}
	// The same name is free in another workspace, taken in this one ignoring case.
	if _, err := e.s.Create(t.Context(), "u-1", "ws-b", withCopy); err != nil {
		t.Errorf("same name in ws-b: %v", err)
	}
	if _, err := e.s.Create(t.Context(), "u-1", "ws-a", strings.Replace(withCopy, "pushy", "PUSHY", 1)); !errors.Is(err, ErrNameTaken) {
		t.Errorf("duplicate name: %v", err)
	}
	e.wantEvent(t, ActionCreate, "failure")
	l, err := e.s.List(t.Context(), "ws-a")
	if err != nil || len(l) != 1 || l[0].Name != "pushy" || l[0].Steps != 1 || l[0].Missing != 1 {
		t.Errorf("list %+v %v", l, err)
	}
}

func TestCreateRefusals(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	cases := []struct {
		label, body, code string
	}{
		{"not yaml", "name: [", "invalid"},
		{"alias", "name: &a x\ndescription: *a\n" + body("x", 1)[len("name: x\n"):], "invalid"},
		{"private key", "name: k\nsteps:\n  - name: a\n    run: |\n      echo '-----BEGIN OPENSSH PRIVATE KEY-----'\n", "secret"},
		{"password", "name: k\nsteps:\n  - name: a\n    run: mysql --password=hunter2 -e x\n", "secret"},
		{"passwd colon", "name: k\nsteps:\n  - name: a\n    run: 'echo passwd: hunter2'\n", "secret"},
		{"token", "name: k\nsteps:\n  - name: a\n    run: curl -d token=abcdef http://x\n", "secret"},
		{"aws key", "name: k\nsteps:\n  - name: a\n    run: echo AKIAIOSFODNN7EXAMPLE\n", "secret"},
		{"escaped password", "name: k\nsteps:\n  - name: a\n    run: \"echo pass\\x77ord=hunter2\"\n", "secret"},
		{"password flag", "name: k\nsteps:\n  - name: a\n    run: mysql --password hunter2\n", "secret"},
		{"auth header", "name: k\nsteps:\n  - name: a\n    run: \"curl -H 'Authorization: Bearer abc' http://x\"\n", "secret"},
	}
	for _, tc := range cases {
		_, err := e.s.Create(t.Context(), "u-1", "ws-a", tc.body)
		if err == nil {
			t.Errorf("%s: accepted", tc.label)
			continue
		}
		if tc.code == "secret" && !errors.Is(err, ErrSecret) {
			t.Errorf("%s: %v", tc.label, err)
		}
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v is not ErrInvalid", tc.label, err)
		}
		ev := e.wantEvent(t, ActionCreate, "failure")
		if ev.details["error"] != tc.code {
			t.Errorf("%s: event %+v", tc.label, ev.details)
		}
		for _, leak := range []string{"hunter2", "OPENSSH", "AKIA", "abcdef", "Bearer"} {
			if strings.Contains(ev.raw, leak) || strings.Contains(err.Error(), leak) {
				t.Errorf("%s: event or error holds %q: %s / %v", tc.label, leak, ev.raw, err)
			}
		}
	}
	// A variable is not a secret.
	ok := "name: ok\nsteps:\n  - name: a\n    run: mysql --password=$DBPASS -e x\n"
	if _, err := e.s.Create(t.Context(), "u-1", "ws-a", ok); err != nil {
		t.Errorf("variable refused: %v", err)
	}
	if l, _ := e.s.List(t.Context(), "ws-a"); len(l) != 1 {
		t.Errorf("%d runbooks after refusals", len(l))
	}
}

func TestLimitPerWorkspace(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for i := 0; i < MaxPerWorkspace; i++ {
		if _, err := e.s.Create(t.Context(), "u-1", "ws-a", body(fmt.Sprintf("rb-%03d", i), 1)); err != nil {
			t.Fatalf("create %d: %v", i, err)
		}
	}
	if _, err := e.s.Create(t.Context(), "u-1", "ws-a", body("one-more", 1)); !errors.Is(err, ErrTooMany) {
		t.Errorf("201st: %v", err)
	}
	if _, err := e.s.Create(t.Context(), "u-1", "ws-b", body("one-more", 1)); err != nil {
		t.Errorf("other workspace: %v", err)
	}
}

func TestUpdateRevisions(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rb := e.mk(t, "ws-a", "deploy")
	other := e.mk(t, "ws-a", "other")

	up, err := e.s.Update(t.Context(), "u-2", "ws-a", rb.ID, 1, body("deploy", 3))
	if err != nil {
		t.Fatal(err)
	}
	if up.Revision != 2 || len(up.Spec.Steps) != 3 || up.UpdatedByName != "bob" {
		t.Fatalf("updated %+v", up)
	}
	ev := e.wantEvent(t, ActionUpdate, "success")
	if ev.details["old_sha256"] != rb.BodySHA256 || ev.details["new_sha256"] != up.BodySHA256 || ev.details["revision"] != float64(2) {
		t.Errorf("event %+v", ev.details)
	}
	// A stale revision is refused and audited.
	if _, err := e.s.Update(t.Context(), "u-1", "ws-a", rb.ID, 1, body("deploy", 4)); !errors.Is(err, ErrChanged) {
		t.Errorf("stale update: %v", err)
	}
	if ev := e.wantEvent(t, ActionUpdate, "failure"); ev.details["error"] != "changed" {
		t.Errorf("event %+v", ev.details)
	}
	// The same text again makes no revision and no event.
	n := e.events(t)
	same, err := e.s.Update(t.Context(), "u-1", "ws-a", rb.ID, 2, body("deploy", 3))
	if err != nil || same.Revision != 2 || e.events(t) != n {
		t.Errorf("no-op update: %+v %v, %d events", same, err, e.events(t)-n)
	}
	// A rename to a taken name, in another workspace, with a bad body.
	if _, err := e.s.Update(t.Context(), "u-1", "ws-a", rb.ID, 2, body("OTHER", 1)); !errors.Is(err, ErrNameTaken) {
		t.Errorf("rename to taken: %v", err)
	}
	if _, err := e.s.Update(t.Context(), "u-1", "ws-b", rb.ID, 2, body("deploy", 1)); !errors.Is(err, ErrNotFound) {
		t.Errorf("update from ws-b: %v", err)
	}
	if _, err := e.s.Update(t.Context(), "u-1", "ws-a", rb.ID, 2, "name: ["); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad body: %v", err)
	}
	renamed, err := e.s.Update(t.Context(), "u-1", "ws-a", rb.ID, 2, body("deploy-2", 1))
	if err != nil || renamed.Name != "deploy-2" || renamed.Revision != 3 {
		t.Fatalf("rename: %+v %v", renamed, err)
	}
	if ev := e.wantEvent(t, ActionUpdate, "success"); ev.details["old_name"] != "deploy" {
		t.Errorf("rename event %+v", ev.details)
	}
	revs, err := e.s.Revisions(t.Context(), "ws-a", rb.ID)
	if err != nil || len(revs) != 2 || revs[0].Revision != 2 || revs[1].Revision != 1 || revs[1].Body != body("deploy", 2) ||
		revs[0].UpdatedByName != "bob" {
		t.Errorf("revisions %+v %v", revs, err)
	}
	if _, err := e.s.Revisions(t.Context(), "ws-b", rb.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("ws-b revisions: %v", err)
	}
	if o, _ := e.s.Get(t.Context(), "ws-a", other.ID); o.Revision != 1 {
		t.Errorf("another runbook touched: %+v", o)
	}
}

func TestRevisionsKeepTwenty(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rb := e.mk(t, "ws-a", "busy")
	for i := 1; i <= KeepRevisions+5; i++ {
		var err error
		if rb, err = e.s.Update(t.Context(), "u-1", "ws-a", rb.ID, i, body("busy", 1+i%3)+fmt.Sprintf("# %d\n", i)); err != nil {
			t.Fatal(err)
		}
	}
	revs, err := e.s.Revisions(t.Context(), "ws-a", rb.ID)
	if err != nil || len(revs) != KeepRevisions || revs[0].Revision != rb.Revision-1 {
		t.Fatalf("%d revisions (%v), newest %d", len(revs), err, revs[0].Revision)
	}
	var n int
	if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM runbook_revisions`).Scan(&n); err != nil || n != KeepRevisions {
		t.Errorf("%d stored revisions", n)
	}
}

func TestDelete(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rb, _ := e.s.Create(t.Context(), "u-1", "ws-a", withCopy)
	if _, err := e.s.PutFile(t.Context(), "u-1", "ws-a", rb.ID, 1, "app.conf", []byte("x=1\n")); err != nil {
		t.Fatal(err)
	}
	if err := e.s.Delete(t.Context(), "u-1", "ws-b", rb.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete from ws-b: %v", err)
	}
	e.wantEvent(t, ActionDelete, "failure")
	if err := e.s.Delete(t.Context(), "u-2", "ws-a", rb.ID); err != nil {
		t.Fatal(err)
	}
	ev := e.wantEvent(t, ActionDelete, "success")
	if ev.details["name"] != "pushy" || ev.details["revision"] != float64(2) {
		t.Errorf("event %+v", ev.details)
	}
	for _, table := range []string{"runbooks", "runbook_revisions", "runbook_files"} {
		var n int
		if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM `+table).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s: %d rows left (%v)", table, n, err)
		}
	}
	if err := e.s.Delete(t.Context(), "u-2", "ws-a", rb.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
}

func TestFiles(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rb, _ := e.s.Create(t.Context(), "u-1", "ws-a", withCopy)
	content := []byte("listen 80;\n")
	up, err := e.s.PutFile(t.Context(), "u-1", "ws-a", rb.ID, 1, "app.conf", content)
	if err != nil {
		t.Fatal(err)
	}
	if up.Revision != 2 || len(up.Files) != 1 || up.Files[0].SHA256 != sumBytes(content) || up.Files[0].Size != len(content) ||
		len(up.Missing) != 0 || up.ManifestSHA256 == rb.ManifestSHA256 || up.BodySHA256 != rb.BodySHA256 {
		t.Fatalf("after put %+v", up)
	}
	ev := e.wantEvent(t, ActionUpdate, "success")
	if ev.details["file"] != "app.conf" || ev.details["file_sha256"] != sumBytes(content) ||
		ev.details["manifest_sha256"] != up.ManifestSHA256 || strings.Contains(ev.raw, "listen") {
		t.Errorf("event %+v", ev.details)
	}
	got, err := e.s.FileContent(t.Context(), "ws-a", rb.ID, 2, "app.conf")
	if err != nil || !bytes.Equal(got, content) {
		t.Errorf("content %q %v", got, err)
	}
	if _, err := e.s.FileContent(t.Context(), "ws-b", rb.ID, 2, "app.conf"); !errors.Is(err, ErrNotFound) {
		t.Errorf("ws-b content: %v", err)
	}
	if _, err := e.s.FileContent(t.Context(), "ws-a", rb.ID, 1, "app.conf"); !errors.Is(err, ErrChanged) {
		t.Errorf("old revision content: %v", err)
	}
	// The same file again: no new revision. A stale revision is refused.
	n := e.events(t)
	if same, err := e.s.PutFile(t.Context(), "u-1", "ws-a", rb.ID, 2, "app.conf", content); err != nil || same.Revision != 2 || e.events(t) != n {
		t.Errorf("same file: %+v %v", same, err)
	}
	if _, err := e.s.PutFile(t.Context(), "u-1", "ws-a", rb.ID, 1, "app.conf", []byte("new")); !errors.Is(err, ErrChanged) {
		t.Errorf("stale put: %v", err)
	}
	// A new text revision carries the file, and the superseded revision keeps
	// its hash but not its bytes.
	up3, err := e.s.Update(t.Context(), "u-1", "ws-a", rb.ID, 2, withCopy+"# more\n")
	if err != nil || len(up3.Files) != 1 || up3.Files[0].SHA256 != sumBytes(content) {
		t.Fatalf("update with files: %+v %v", up3, err)
	}
	if got, err := e.s.FileContent(t.Context(), "ws-a", rb.ID, 3, "app.conf"); err != nil || !bytes.Equal(got, content) {
		t.Errorf("carried content %q %v", got, err)
	}
	var kept int
	if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM runbook_files WHERE revision < 3 AND content IS NOT NULL`).Scan(&kept); err != nil || kept != 0 {
		t.Errorf("%d superseded files keep content (%v)", kept, err)
	}
	revs, _ := e.s.Revisions(t.Context(), "ws-a", rb.ID)
	if len(revs) != 2 || len(revs[0].Files) != 1 || revs[0].Files[0].SHA256 != sumBytes(content) || len(revs[1].Files) != 0 {
		t.Errorf("revisions %+v", revs)
	}
	// Replace, then delete.
	up4, err := e.s.PutFile(t.Context(), "u-1", "ws-a", rb.ID, 3, "app.conf", []byte("listen 81;\n"))
	if err != nil || up4.Files[0].Size != 11 || len(up4.Files) != 1 {
		t.Fatalf("replace %+v %v", up4, err)
	}
	if ev := e.wantEvent(t, ActionUpdate, "success"); ev.details["old_file_sha256"] != sumBytes(content) {
		t.Errorf("replace event %+v", ev.details)
	}
	if _, err := e.s.DeleteFile(t.Context(), "u-1", "ws-a", rb.ID, 4, "nope.conf"); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete missing: %v", err)
	}
	up5, err := e.s.DeleteFile(t.Context(), "u-1", "ws-a", rb.ID, 4, "app.conf")
	if err != nil || len(up5.Files) != 0 || len(up5.Missing) != 1 || up5.ManifestSHA256 != manifest(up5.BodySHA256, nil) {
		t.Fatalf("delete file %+v %v", up5, err)
	}
	if ev := e.wantEvent(t, ActionUpdate, "success"); ev.details["file_deleted"] != true {
		t.Errorf("delete event %+v", ev.details)
	}
	if _, err := e.s.DeleteFile(t.Context(), "u-1", "ws-b", rb.ID, 5, "app.conf"); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete from ws-b: %v", err)
	}
}

func TestFileLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rb, _ := e.s.Create(t.Context(), "u-1", "ws-a", withCopy)
	put := func(name string, content []byte) error {
		next, err := e.s.PutFile(t.Context(), "u-1", "ws-a", rb.ID, rb.Revision, name, content)
		if err == nil {
			rb = next
		}
		return err
	}
	for _, name := range []string{"", ".", "..", "...", "a/b", "../x", "a b", "é", strings.Repeat("a", 65), "a\x00b"} {
		if err := put(name, []byte("x")); !errors.Is(err, ErrFileInvalid) {
			t.Errorf("name %q: %v", name, err)
		}
	}
	if err := put("big", make([]byte, MaxFileBytes+1)); !errors.Is(err, ErrFileInvalid) {
		t.Errorf("2 MiB file: %v", err)
	}
	if err := put("ok", make([]byte, MaxFileBytes)); err != nil {
		t.Errorf("1 MiB file: %v", err)
	}
	if err := put("empty", nil); err != nil {
		t.Errorf("empty file: %v", err)
	}
	// 4 MiB in all: three more of 1 MiB fit, a fourth does not.
	for i := 0; i < 3; i++ {
		if err := put(fmt.Sprintf("f%d", i), bytes.Repeat([]byte{byte(i)}, MaxFileBytes)); err != nil {
			t.Fatalf("file %d: %v", i, err)
		}
	}
	if err := put("one-more", []byte("x")); !errors.Is(err, ErrFileLimit) {
		t.Errorf("past 4 MiB: %v", err)
	}
	if ev := e.lastEvent(t); ev.details["error"] != "file_limit" || ev.result != "failure" {
		t.Errorf("event %+v", ev)
	}
	// Replacing a file keeps the total honest.
	if err := put("ok", []byte("small")); err != nil {
		t.Errorf("shrink: %v", err)
	}
	// Sixteen files at most.
	e2 := newEnv(t)
	rb, _ = e2.s.Create(t.Context(), "u-1", "ws-a", withCopy)
	e = e2
	for i := 0; i < MaxFiles; i++ {
		if err := put(fmt.Sprintf("n%02d", i), []byte("x")); err != nil {
			t.Fatalf("file %d: %v", i, err)
		}
	}
	if err := put("n99", []byte("x")); !errors.Is(err, ErrFileLimit) {
		t.Errorf("17th file: %v", err)
	}
	if err := put("n00", []byte("y")); err != nil {
		t.Errorf("replacing the 16th: %v", err)
	}
}

func TestFileSecrets(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	rb, _ := e.s.Create(t.Context(), "u-1", "ws-a", withCopy)
	_, err := e.s.PutFile(t.Context(), "u-1", "ws-a", rb.ID, 1, "key.pem", []byte("-----BEGIN RSA PRIVATE KEY-----\nMIIE\n"))
	if !errors.Is(err, ErrSecret) {
		t.Fatalf("private key file: %v", err)
	}
	if ev := e.lastEvent(t); ev.details["error"] != "secret" || strings.Contains(ev.raw, "MIIE") {
		t.Errorf("event %+v", ev)
	}
	// Binary content is not searched, but a PEM key in it is found.
	if _, err := e.s.PutFile(t.Context(), "u-1", "ws-a", rb.ID, 1, "blob", []byte("\x00password=x\xff")); err != nil {
		t.Errorf("binary file: %v", err)
	}
	if _, err := e.s.PutFile(t.Context(), "u-1", "ws-a", rb.ID, 2, "bad.pem", []byte("\x00-----BEGIN PRIVATE KEY-----\xff")); !errors.Is(err, ErrSecret) {
		t.Errorf("binary PEM: %v", err)
	}
}

func TestCorruptRowsAreNeverHandedOut(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	good := e.mk(t, "ws-a", "good")
	bad := e.mk(t, "ws-a", "bad")
	// A body edited behind the service's back no longer matches its hash.
	if _, err := e.db.ExecContext(t.Context(), `UPDATE runbooks SET body = ? WHERE id = ?`, body("bad", 5), bad.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Get(t.Context(), "ws-a", bad.ID); !errors.Is(err, ErrCorrupt) {
		t.Errorf("get corrupt: %v", err)
	}
	if l, err := e.s.List(t.Context(), "ws-a"); err != nil || len(l) != 1 || l[0].ID != good.ID {
		t.Errorf("list %+v %v", l, err)
	}
	// A file changed behind its hash is refused.
	rb, _ := e.s.Create(t.Context(), "u-1", "ws-a", withCopy)
	if _, err := e.s.PutFile(t.Context(), "u-1", "ws-a", rb.ID, 1, "app.conf", []byte("a")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.ExecContext(t.Context(), `UPDATE runbook_files SET content = x'62', sha256 = sha256 WHERE runbook_id = ?`, rb.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.FileContent(t.Context(), "ws-a", rb.ID, 2, "app.conf"); !errors.Is(err, ErrCorrupt) {
		t.Errorf("tampered file: %v", err)
	}
	// A corrupt runbook is repaired by replacing it, or by deleting it.
	if _, err := e.s.Update(t.Context(), "u-1", "ws-a", bad.ID, 1, body("bad", 1)); err != nil {
		t.Errorf("replace corrupt: %v", err)
	}
	if err := e.s.Delete(t.Context(), "u-1", "ws-a", bad.ID); err != nil {
		t.Errorf("delete: %v", err)
	}
}

// TestEventsFitTheAuditLimit: the largest events stay under the audit log's
// 4 KiB bound (a refused event would hide the change).
func TestEventsFitTheAuditLimit(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	long := strings.Repeat("é", MaxNameRunes)
	rb, err := e.s.Create(t.Context(), "u-1", "ws-a", "name: "+long+"\nsteps:\n  - name: a\n    run: id\n")
	if err != nil {
		t.Fatal(err)
	}
	if ev := e.lastEvent(t); len(ev.raw) > 4096 || ev.result != "success" {
		t.Errorf("create event %d bytes", len(ev.raw))
	}
	if _, err := e.s.PutFile(t.Context(), "u-1", "ws-a", rb.ID, 1, strings.Repeat("f", 64), []byte("x")); err != nil {
		t.Fatal(err)
	}
	if ev := e.lastEvent(t); len(ev.raw) > 4096 || ev.result != "success" {
		t.Errorf("file event %d bytes", len(ev.raw))
	}
	// A hostile ID in the path is recorded as "invalid", not refused.
	if err := e.s.Delete(t.Context(), "u-1", "ws-a", "a\u202eb\x00"); !errors.Is(err, ErrNotFound) {
		t.Errorf("hostile id: %v", err)
	}
	if ev := e.wantEvent(t, ActionDelete, "failure"); ev.target != "runbook:invalid" {
		t.Errorf("target %q", ev.target)
	}
}
