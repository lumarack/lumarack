package fleet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

// fakeSSH answers HostKeyPinned; the engine's tests replace connecting and
// running with env.exec.
type fakeSSH struct {
	mu       sync.Mutex
	unpinned map[string]bool
	ways     map[string]string
}

func (f *fakeSSH) Connect(context.Context, string, string, string, string) (*sshx.Client, error) {
	return nil, errors.New("not used")
}

func (f *fakeSSH) RunCommand(context.Context, string, string, *sshx.Client, string, time.Duration, io.Writer) (sshx.RunResult, error) {
	return sshx.RunResult{}, errors.New("not used")
}

func (f *fakeSSH) CopyFile(context.Context, string, string, *sshx.Client, string, string, bool, int64, io.Reader, time.Duration) error {
	return errors.New("not used")
}

func (f *fakeSSH) HostKeyPinned(_ context.Context, _, endpointID string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return !f.unpinned[endpointID], nil
}

func (f *fakeSSH) Way(_ context.Context, _, hostID, _ string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return "way " + f.ways[hostID], nil
}

func (f *fakeSSH) unpin(endpointID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unpinned[endpointID] = true
}

type execFn func(ctx context.Context, hostID string, out io.Writer, connected func(string)) (int, error)

type env struct {
	db                    *store.DB
	log                   *audit.Log
	authz                 *rbac.Service
	inv                   *inventory.Service
	vlt                   *vault.Service
	svc                   *Service
	ssh                   *fakeSSH
	ws, ws2, profile, dir string
	dbPath                string
	logs                  *bytes.Buffer
	offset                atomic.Int64 // added to the clock
	mu                    sync.Mutex
	exec                  execFn
	deadSessions          sync.Map
	execs                 atomic.Int64
}

func newEnv(t *testing.T, tune ...func(*Config)) *env {
	t.Helper()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "test.db")
	db, err := store.Open(ctx, storetest.Seeded(t, dbPath))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	e := &env{db: db, dbPath: dbPath, log: audit.New(db.DB), ssh: &fakeSSH{unpinned: map[string]bool{}},
		logs: &bytes.Buffer{}}
	e.authz = rbac.New(db.DB, e.log)
	for _, u := range []struct {
		id    string
		admin int
	}{{"u-root", 1}, {"u-admin", 0}, {"u-ops", 0}, {"u-ops2", 0}, {"u-viewer", 0}, {"u-other", 0}} {
		if _, err := db.ExecContext(ctx, `INSERT INTO users (id, username, instance_admin) VALUES (?, ?, ?)`,
			u.id, u.id, u.admin); err != nil {
			t.Fatal(err)
		}
	}
	o := org.New(db.DB, e.log, e.authz)
	a, err := o.CreateWorkspace(ctx, "u-root", "A", "")
	if err != nil {
		t.Fatal(err)
	}
	b, err := o.CreateWorkspace(ctx, "u-root", "B", "")
	if err != nil {
		t.Fatal(err)
	}
	e.ws, e.ws2 = a.ID, b.ID
	yes := true
	for _, m := range []struct {
		user, ws string
		role     rbac.Role
		fleet    *bool
	}{{"u-admin", a.ID, rbac.RoleAdmin, nil}, {"u-ops", a.ID, rbac.RoleOperator, &yes},
		{"u-ops2", a.ID, rbac.RoleOperator, nil}, {"u-viewer", a.ID, rbac.RoleViewer, nil},
		{"u-other", b.ID, rbac.RoleAdmin, nil}} {
		if err := e.authz.SetMembershipFleet(ctx, "u-root", m.user, m.ws, m.role, m.fleet); err != nil {
			t.Fatal(err)
		}
	}
	e.vlt = vault.New(db.DB)
	if err := e.vlt.Initialize(ctx, vault.InitOptions{Key: bytes.Repeat([]byte{7}, 32)}); err != nil {
		t.Fatal(err)
	}
	e.inv = inventory.New(db.DB, e.log, e.authz)
	creds := credential.NewForTests(db.DB, e.log, e.vlt, e.authz)
	p, err := creds.CreateProfile(ctx, "u-root", a.ID, credential.NewProfile{Name: "root", Kind: credential.KindSSH,
		SecretType: credential.SecretPassword, Username: "root", Secret: []byte("pw")})
	if err != nil {
		t.Fatal(err)
	}
	e.profile = p.ID
	e.exec = func(_ context.Context, hostID string, out io.Writer, connected func(string)) (int, error) {
		connected("conn-" + hostID)
		_, _ = io.WriteString(out, "hello from "+hostID+"\n")
		return 0, nil
	}
	e.dir = filepath.Join(t.TempDir(), "runs")
	cfg := Config{DB: db.DB, Audit: e.log, Authz: e.authz, Inventory: e.inv, Vault: e.vlt, SSH: e.ssh, Dir: e.dir,
		Logger:     slog.New(slog.NewTextHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Now:        func() time.Time { return time.Now().Add(time.Duration(e.offset.Load())) },
		MinTimeout: time.Millisecond, RecheckInterval: time.Hour}
	cfg.execute = func(ctx context.Context, _, _, hostID, _, _ string, _ time.Duration, out io.Writer,
		connected func(string)) (int, error) {
		e.execs.Add(1)
		e.mu.Lock()
		fn := e.exec
		e.mu.Unlock()
		return fn(ctx, hostID, out, connected)
	}
	for _, f := range tune {
		f(&cfg)
	}
	if e.svc, err = New(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = e.svc.Close(ctx)
	})
	return e
}

func (e *env) setExec(fn execFn) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.exec = fn
}

// mkHost creates a host with one SSH endpoint and the root profile in
// env's workspace A, in environment envName ("" for none).
func (e *env) mkHost(t *testing.T, name, envName string) (string, string) {
	t.Helper()
	ctx := t.Context()
	h, err := e.inv.CreateHost(ctx, "u-admin", e.ws, inventory.NewHost{Name: name})
	if err != nil {
		t.Fatal(err)
	}
	ep, err := e.inv.CreateEndpoint(ctx, "u-admin", e.ws, h.ID, inventory.NewEndpoint{Kind: "ssh", Address: "198.51.100.10"})
	if err != nil {
		t.Fatal(err)
	}
	st := org.Settings{SSHCredentialProfile: &e.profile}
	if envName != "" {
		st.Environment = &envName
	}
	if err := e.inv.SetHostSettings(ctx, "u-admin", e.ws, h.ID, st); err != nil {
		t.Fatal(err)
	}
	return h.ID, ep.ID
}

func (e *env) caller(user string) Caller {
	return Caller{UserID: user, Username: user, SessionKey: "session-" + user, Session: func(context.Context) error {
		if _, dead := e.deadSessions.Load(user); dead {
			return errors.New("expired")
		}
		return nil
	}}
}

// preview previews command on hosts as user, failing the test on error.
func (e *env) preview(t *testing.T, user, command string, hosts ...string) PreviewResult {
	t.Helper()
	p, err := e.svc.Preview(t.Context(), e.caller(user), e.ws, command, Targets{HostIDs: hosts}, Options{})
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	return p
}

// run previews and starts command on hosts as user and waits for its end.
func (e *env) run(t *testing.T, user, command string, cf Confirm, hosts ...string) string {
	t.Helper()
	p := e.preview(t, user, command, hosts...)
	id, err := e.svc.Start(t.Context(), e.caller(user), e.ws, p.ID, cf)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	e.wait(t, id)
	return id
}

// wait waits until the run is no longer running.
func (e *env) wait(t *testing.T, runID string) string {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second) // CI runners are slower
	for {
		var status string
		if err := e.db.QueryRowContext(t.Context(), `SELECT status FROM fleet_runs WHERE id = ?`, runID).Scan(&status); err != nil {
			t.Fatal(err)
		}
		e.svc.mu.Lock()
		_, live := e.svc.running[runID]
		e.svc.mu.Unlock()
		if status != StatusRunning && !live {
			return status
		}
		if time.Now().After(deadline) {
			t.Fatalf("run %s still %s", runID, status)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

type event struct {
	result  string
	details map[string]any
	raw     string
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
		var ev event
		if err := rows.Scan(&ev.result, &ev.raw); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal([]byte(ev.raw), &ev.details); err != nil {
			t.Fatal(err)
		}
		out = append(out, ev)
	}
	return out
}

func (e *env) refusals(t *testing.T, reason string) int {
	t.Helper()
	n := 0
	for _, ev := range e.events(t, ActionRun) {
		if ev.result == "failure" && ev.details["reason"] == reason {
			n++
		}
	}
	return n
}

// TestRunAcceptance: an operator with the grant previews, runs and reads
// back each host's result; the events carry hashes, never output.
func TestRunAcceptance(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h1, _ := e.mkHost(t, "web-01", "staging")
	h2, _ := e.mkHost(t, "web-02", "")
	e.setExec(func(_ context.Context, hostID string, out io.Writer, connected func(string)) (int, error) {
		connected("conn-" + hostID)
		_, _ = io.WriteString(out, "OUTPUT-MARKER "+hostID)
		if hostID == h2 {
			return 3, nil
		}
		return 0, nil
	})
	const command = "uptime # COMMAND-MARKER"
	id := e.run(t, "u-ops", command, Confirm{}, h1, h2)
	if s := e.wait(t, id); s != StatusComplete {
		t.Fatalf("status %s", s)
	}
	run, err := e.svc.Get(t.Context(), "u-ops", e.ws, id)
	if err != nil {
		t.Fatal(err)
	}
	if run.Command != command || len(run.Hosts) != 2 || run.Status != StatusComplete || run.UserID != "u-ops" {
		t.Fatalf("run %+v", run)
	}
	for i, want := range []int{0, 3} {
		h := run.Hosts[i]
		if h.Status != HostDone || h.ExitCode == nil || *h.ExitCode != want || h.ConnectionID != "conn-"+h.HostID ||
			string(h.Head) != "OUTPUT-MARKER "+h.HostID || h.OutputTruncated {
			t.Fatalf("host %d: %+v", i, h)
		}
	}
	_, data, err := e.svc.Output(t.Context(), "u-ops", e.ws, id, h2)
	if err != nil || string(data) != "OUTPUT-MARKER "+h2 {
		t.Fatalf("output %q, %v", data, err)
	}

	starts := e.events(t, ActionRun)
	if len(starts) != 2 || starts[0].details["phase"] != "start" || starts[1].details["phase"] != "end" {
		t.Fatalf("run events %+v", starts)
	}
	st := starts[0].details
	if st["command_head"] != command || st["text_truncated"] != false || len(st["command_sha256"].(string)) != 64 ||
		st["target_count"] != float64(2) || len(st["targets_sha256"].(string)) != 64 || st["run"] != id {
		t.Fatalf("start event %+v", st)
	}
	if end := starts[1].details; end["status"] != StatusComplete || end["counts"].(map[string]any)[HostDone] != float64(2) {
		t.Fatalf("end event %+v", end)
	}
	hostEvents := e.events(t, ActionRunHost)
	slices.SortFunc(hostEvents, func(a, b event) int { return int(a.details["seq"].(float64) - b.details["seq"].(float64)) })
	if len(hostEvents) != 2 || hostEvents[0].details["exit_code"] != float64(0) ||
		hostEvents[1].details["exit_code"] != float64(3) || hostEvents[0].details["connection"] != "conn-"+h1 ||
		len(hostEvents[0].details["output_sha256"].(string)) != 64 {
		t.Fatalf("host events %+v", hostEvents)
	}
	if reads := e.events(t, ActionOutput); len(reads) != 1 || reads[0].result != "success" {
		t.Fatalf("output read events %+v", reads)
	}
	// Output never reaches an event or the log; the command reaches only
	// the start event's head.
	all, err := e.db.QueryContext(t.Context(), `SELECT details FROM audit_events`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = all.Close() }()
	for all.Next() {
		var d string
		_ = all.Scan(&d)
		if strings.Contains(d, "OUTPUT-MARKER") {
			t.Fatalf("output in an event: %s", d)
		}
	}
	if strings.Contains(e.logs.String(), "OUTPUT-MARKER") || strings.Contains(e.logs.String(), "COMMAND-MARKER") {
		t.Fatalf("output or command in the log: %s", e.logs.String())
	}
}

// TestOutputEncrypted: neither the output nor the command is stored in the
// clear, on disk or in the database (T9.3 Decision 6).
func TestOutputEncrypted(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h, _ := e.mkHost(t, "db-01", "")
	e.setExec(func(_ context.Context, _ string, out io.Writer, connected func(string)) (int, error) {
		connected("c")
		_, _ = io.WriteString(out, strings.Repeat("OUTPUT-SECRET ", 10000))
		return 0, nil
	})
	// The audit log keeps the command's first 1 KiB (T9.3 Decision 7); the
	// rest is only in the sealed run record.
	id := e.run(t, "u-ops", "echo "+strings.Repeat("x", 1100)+" COMMAND-SECRET", Confirm{}, h)
	if err := e.db.Close(); err != nil {
		t.Fatal(err)
	}
	var files []string
	_ = filepath.WalkDir(filepath.Dir(e.dir), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, p)
		}
		return nil
	})
	dbDir := filepath.Dir(e.dbPath)
	_ = filepath.WalkDir(dbDir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, p)
		}
		return nil
	})
	found := false
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- the test's own temporary files
		if os.IsNotExist(err) {
			continue // a -wal or -shm file the close removed
		}
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(f, id) {
			found = true
		}
		if bytes.Contains(b, []byte("OUTPUT-SECRET")) || bytes.Contains(b, []byte("COMMAND-SECRET")) {
			t.Fatalf("%s holds plaintext", f)
		}
	}
	if !found {
		t.Fatalf("no output file in %v", files)
	}
}

// TestPreviewSingleUse: a preview runs once, for its own user, session and
// workspace, within its lifetime; every other attempt is refused and uses
// it up (T9.3 Decision 2).
func TestPreviewSingleUse(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h, _ := e.mkHost(t, "db-01", "")
	start := func(c Caller, ws, id string) error {
		_, err := e.svc.Start(t.Context(), c, ws, id, Confirm{})
		return err
	}
	// Reused: the first run uses it up.
	p := e.preview(t, "u-ops", "true", h)
	id, err := e.svc.Start(t.Context(), e.caller("u-ops"), e.ws, p.ID, Confirm{})
	if err != nil {
		t.Fatal(err)
	}
	e.wait(t, id)
	if err := start(e.caller("u-ops"), e.ws, p.ID); !errors.Is(err, ErrPreviewNotFound) {
		t.Fatalf("reused: %v", err)
	}
	other := e.caller("u-ops")
	other.SessionKey = "another-session"
	for name, c := range map[string]struct {
		c  Caller
		ws string
	}{"other user": {e.caller("u-admin"), e.ws}, "other session": {other, e.ws}, "other workspace": {e.caller("u-ops"), e.ws2}} {
		p := e.preview(t, "u-ops", "true", h)
		if err := start(c.c, c.ws, p.ID); !errors.Is(err, ErrPreviewNotFound) {
			t.Fatalf("%s: %v", name, err)
		}
		// The refused attempt used it up.
		if err := start(e.caller("u-ops"), e.ws, p.ID); !errors.Is(err, ErrPreviewNotFound) {
			t.Fatalf("%s, then its owner: %v", name, err)
		}
	}
	// Expired.
	p = e.preview(t, "u-ops", "true", h)
	e.offset.Add(int64(PreviewTTL + time.Second))
	if err := start(e.caller("u-ops"), e.ws, p.ID); !errors.Is(err, ErrPreviewNotFound) {
		t.Fatalf("expired: %v", err)
	}
	e.offset.Store(0)
	// Unknown.
	if err := start(e.caller("u-ops"), e.ws, "nope"); !errors.Is(err, ErrPreviewNotFound) {
		t.Fatalf("unknown: %v", err)
	}
	if e.refusals(t, "preview_expired") != 1 || e.refusals(t, "preview_not_yours") != 3 {
		t.Fatal("refusals not audited")
	}
	// At most MaxPreviewsPerUser are kept: the oldest goes.
	var ids []string
	for range MaxPreviewsPerUser + 1 {
		ids = append(ids, e.preview(t, "u-ops", "true", h).ID)
	}
	if err := start(e.caller("u-ops"), e.ws, ids[0]); !errors.Is(err, ErrPreviewNotFound) {
		t.Fatalf("oldest preview kept: %v", err)
	}
	if e.execs.Load() != 1 {
		t.Fatalf("%d hosts ran", e.execs.Load())
	}
}

// TestTargetsChanged: the run is refused with ErrTargetsChanged when the
// targets resolve differently than at the preview, and nothing connects.
func TestTargetsChanged(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h1, ep1 := e.mkHost(t, "db-01", "")
	h2, _ := e.mkHost(t, "db-02", "")
	ctx := t.Context()
	// A host key reset: that host can no longer run.
	p := e.preview(t, "u-ops", "true", h1, h2)
	e.ssh.unpin(ep1)
	if _, err := e.svc.Start(ctx, e.caller("u-ops"), e.ws, p.ID, Confirm{}); !errors.Is(err, ErrTargetsChanged) {
		t.Fatalf("unpinned: %v", err)
	}
	// A filter that matches one more host now.
	f, err := inventory.ParseFilter([]byte(`{"field":"name","op":"prefix","value":"web-"}`))
	if err != nil {
		t.Fatal(err)
	}
	e.mkHost(t, "web-01", "")
	pr, err := e.svc.Preview(ctx, e.caller("u-ops"), e.ws, "true", Targets{Filter: &f}, Options{})
	if err != nil || len(pr.Hosts) != 1 {
		t.Fatalf("preview %+v, %v", pr, err)
	}
	e.mkHost(t, "web-02", "")
	if _, err := e.svc.Start(ctx, e.caller("u-ops"), e.ws, pr.ID, Confirm{}); !errors.Is(err, ErrTargetsChanged) {
		t.Fatalf("filter: %v", err)
	}
	// Unconfirmed keys are listed with their reason and never run.
	pr = e.preview(t, "u-ops", "true", h1, h2)
	if len(pr.Hosts) != 1 || len(pr.Skipped) != 1 || pr.Skipped[0].Reason != ReasonKeyUnconfirmed {
		t.Fatalf("preview %+v", pr)
	}
	if e.execs.Load() != 0 || e.refusals(t, "targets_changed") != 1 {
		t.Fatalf("execs %d", e.execs.Load())
	}
}

// TestConfirmations: a prod target needs the typed "prod", a destructive
// command its confirmation, both checked by the server.
func TestConfirmations(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	prod, _ := e.mkHost(t, "db-01", "prod")
	lab, _ := e.mkHost(t, "db-02", "lab")
	ctx := t.Context()
	for _, c := range []struct {
		host, command string
		cf            Confirm
		want          error
	}{
		{prod, "true", Confirm{}, ErrConfirmProd},
		{prod, "true", Confirm{Environment: "PROD"}, ErrConfirmProd},
		{prod, "true", Confirm{Environment: "yes"}, ErrConfirmProd},
		{lab, "sudo reboot", Confirm{}, ErrConfirmDestruct},
		{lab, "rm -rf /tmp/x", Confirm{Environment: "prod"}, ErrConfirmDestruct},
		{prod, "rm -rf /tmp/x", Confirm{Destructive: true}, ErrConfirmProd},
		{prod, "rm -rf /tmp/x", Confirm{Environment: "prod", Destructive: true}, nil},
	} {
		p := e.preview(t, "u-ops", c.command, c.host)
		id, err := e.svc.Start(ctx, e.caller("u-ops"), e.ws, p.ID, c.cf)
		if !errors.Is(err, c.want) {
			t.Fatalf("%s on %s with %+v: %v", c.command, c.host, c.cf, err)
		}
		if err == nil {
			e.wait(t, id)
		}
	}
	if e.execs.Load() != 1 {
		t.Fatalf("%d hosts ran", e.execs.Load())
	}
	for _, cmd := range []string{"rm -rf /", "rm -fr x", "mkfs.ext4 /dev/sdb", "dd if=/dev/zero of=x", "shutdown -h now",
		"halt", "poweroff", "DROP TABLE users;", "truncate table x;", ":(){ :|:& };:", "echo > /dev/sda"} {
		if !Destructive(cmd) {
			t.Errorf("%q not destructive", cmd)
		}
	}
	for _, cmd := range []string{"uptime", "git add .", "ls -la", "systemctl status sshd"} {
		if Destructive(cmd) {
			t.Errorf("%q destructive", cmd)
		}
	}
}

// TestRunPermission: only run_fleet holders preview and run; refusals are
// audited at most once a minute per reason, with the count held back.
func TestRunPermission(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h, _ := e.mkHost(t, "db-01", "")
	ctx := t.Context()
	for _, u := range []string{"u-ops2", "u-viewer", "u-other"} {
		_, err := e.svc.Preview(ctx, e.caller(u), e.ws, "true", Targets{HostIDs: []string{h}}, Options{})
		if !errors.Is(err, rbac.ErrForbidden) && !errors.Is(err, rbac.ErrNotMember) {
			t.Fatalf("%s: %v", u, err)
		}
	}
	for range 3 {
		_, _ = e.svc.Preview(ctx, e.caller("u-ops2"), e.ws, "true", Targets{HostIDs: []string{h}}, Options{})
	}
	evs := 0
	for _, ev := range e.events(t, ActionRun) {
		if ev.details["reason"] == "forbidden" && ev.details["phase"] == "preview" {
			evs++
		}
	}
	if evs != 3 { // one per user
		t.Fatalf("%d forbidden events", evs)
	}
	e.offset.Add(int64(2 * time.Minute))
	_, _ = e.svc.Preview(ctx, e.caller("u-ops2"), e.ws, "true", Targets{HostIDs: []string{h}}, Options{})
	last := e.events(t, ActionRun)
	if d := last[len(last)-1].details; d["suppressed"] != float64(3) {
		t.Fatalf("suppressed %+v", d)
	}
	// The admin holds it by role.
	e.offset.Store(0)
	e.run(t, "u-admin", "true", Confirm{}, h)
	// A grant lost after the preview refuses the run.
	p := e.preview(t, "u-ops", "true", h)
	no := false
	if err := e.authz.SetMembershipFleet(ctx, "u-root", "u-ops", e.ws, rbac.RoleOperator, &no); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Start(ctx, e.caller("u-ops"), e.ws, p.ID, Confirm{}); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("lost grant: %v", err)
	}
}

// TestBounds: the command, targets and options are bounded.
func TestBounds(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h, _ := e.mkHost(t, "db-01", "")
	ctx := t.Context()
	many := make([]string, MaxHosts+1)
	for i := range many {
		many[i] = fmt.Sprintf("h-%d", i)
	}
	f, _ := inventory.ParseFilter([]byte(`{"field":"name","op":"prefix","value":"db"}`))
	for _, c := range []struct {
		command string
		t       Targets
		o       Options
		want    error
	}{
		{"", Targets{HostIDs: []string{h}}, Options{}, ErrInvalidCommand},
		{strings.Repeat("a", 8193), Targets{HostIDs: []string{h}}, Options{}, ErrInvalidCommand},
		{"a\x00b", Targets{HostIDs: []string{h}}, Options{}, ErrInvalidCommand},
		{"a\xffb", Targets{HostIDs: []string{h}}, Options{}, ErrInvalidCommand},
		{"true", Targets{}, Options{}, ErrInvalidTargets},
		{"true", Targets{HostIDs: []string{h}, Filter: &f}, Options{}, ErrInvalidTargets},
		{"true", Targets{HostIDs: many}, Options{}, ErrTooManyTargets},
		{"true", Targets{HostIDs: []string{"../x"}}, Options{}, ErrInvalidTargets},
		{"true", Targets{HostIDs: []string{h}}, Options{Concurrency: 33}, ErrInvalidOptions},
		{"true", Targets{HostIDs: []string{h}}, Options{Concurrency: -1}, ErrInvalidOptions},
		{"true", Targets{HostIDs: []string{h}}, Options{Timeout: 31 * time.Minute}, ErrInvalidOptions},
		{"true", Targets{HostIDs: []string{h}}, Options{RerunOf: "nope"}, ErrInvalidRerunOf},
		{"true", Targets{HostIDs: []string{"missing"}}, Options{}, ErrNoRunnableHosts},
		{strings.Repeat("a", 8192), Targets{HostIDs: []string{h, h}}, Options{Concurrency: 32, Timeout: 30 * time.Minute}, nil},
	} {
		p, err := e.svc.Preview(ctx, e.caller("u-ops"), e.ws, c.command, c.t, c.o)
		if !errors.Is(err, c.want) {
			t.Fatalf("%.20q %+v %+v: %v", c.command, c.t, c.o, err)
		}
		if err == nil && len(p.Hosts) != 1 {
			t.Fatalf("duplicate host IDs resolved to %d hosts", len(p.Hosts))
		}
	}
}

// TestLimits: one running run per user, three per workspace, six on the
// server and twenty a user an hour.
func TestLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	now := time.Now()
	mk := func(user, ws string) *run {
		return &run{id: user + ws + fmt.Sprint(now.UnixNano()), caller: Caller{UserID: user}, workspaceID: ws}
	}
	r1 := mk("a", "w1")
	if err := e.svc.admit(r1, now); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.admit(mk("a", "w2"), now); !errors.Is(err, ErrRunning) {
		t.Fatalf("second for the user: %v", err)
	}
	for _, u := range []string{"b", "c"} {
		if err := e.svc.admit(mk(u, "w1"), now); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.svc.admit(mk("d", "w1"), now); !errors.Is(err, ErrRunning) {
		t.Fatalf("fourth in the workspace: %v", err)
	}
	for _, u := range []string{"d", "e", "f"} {
		if err := e.svc.admit(mk(u, "w2"), now); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.svc.admit(mk("g", "w3"), now); !errors.Is(err, ErrRunning) {
		t.Fatalf("seventh on the server: %v", err)
	}
	e.svc.mu.Lock()
	for k := range e.svc.running {
		delete(e.svc.running, k)
		e.svc.wg.Done()
	}
	e.svc.started = map[string][]time.Time{}
	e.svc.mu.Unlock()
	for i := range MaxRunsPerHour {
		r := mk("h", "w1")
		r.id = fmt.Sprint(i)
		if err := e.svc.admit(r, now); err != nil {
			t.Fatal(err)
		}
		e.svc.release(r)
		e.svc.wg.Done()
	}
	if err := e.svc.admit(mk("h", "w1"), now); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("21st in the hour: %v", err)
	}
	r := mk("h", "w1")
	if err := e.svc.admit(r, now.Add(time.Hour)); err != nil {
		t.Fatalf("an hour later: %v", err)
	}
	e.svc.release(r)
	e.svc.wg.Done()

	// Through Start: a second run of the same user waits.
	h, _ := e.mkHost(t, "db-01", "")
	block := make(chan struct{})
	e.setExec(func(ctx context.Context, _ string, _ io.Writer, connected func(string)) (int, error) {
		connected("c")
		select {
		case <-block:
		case <-ctx.Done():
		}
		return 0, nil
	})
	p1, p2 := e.preview(t, "u-ops", "true", h), e.preview(t, "u-ops", "true", h)
	id, err := e.svc.Start(t.Context(), e.caller("u-ops"), e.ws, p1.ID, Confirm{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Start(t.Context(), e.caller("u-ops"), e.ws, p2.ID, Confirm{}); !errors.Is(err, ErrRunning) {
		t.Fatalf("second run: %v", err)
	}
	close(block)
	e.wait(t, id)
}

// TestCancel: cancel closes running hosts and skips the rest as cancelled;
// only the run's user and admins may cancel it.
func TestCancel(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h1, _ := e.mkHost(t, "db-01", "")
	h2, _ := e.mkHost(t, "db-02", "")
	running := make(chan struct{}, 2)
	e.setExec(func(ctx context.Context, _ string, _ io.Writer, connected func(string)) (int, error) {
		connected("c")
		running <- struct{}{}
		<-ctx.Done()
		return 0, sshx.ErrExecTimeout
	})
	p, err := e.svc.Preview(t.Context(), e.caller("u-ops"), e.ws, "sleep 100", Targets{HostIDs: []string{h1, h2}},
		Options{Concurrency: 1})
	if err != nil {
		t.Fatal(err)
	}
	id, err := e.svc.Start(t.Context(), e.caller("u-ops"), e.ws, p.ID, Confirm{})
	if err != nil {
		t.Fatal(err)
	}
	<-running
	for _, u := range []string{"u-ops2", "u-other"} {
		if err := e.svc.Cancel(t.Context(), u, e.ws, id); !errors.Is(err, ErrNotFound) && !errors.Is(err, rbac.ErrNotMember) {
			t.Fatalf("%s cancelled: %v", u, err)
		}
	}
	if err := e.svc.Cancel(t.Context(), "u-other", e.ws2, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other workspace: %v", err)
	}
	if err := e.svc.Cancel(t.Context(), "u-ops", e.ws, id); err != nil {
		t.Fatal(err)
	}
	if s := e.wait(t, id); s != StatusCancelled {
		t.Fatalf("status %s", s)
	}
	run, err := e.svc.Get(t.Context(), "u-ops", e.ws, id)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range run.Hosts {
		if h.Status != StatusCancelled {
			t.Fatalf("host %+v", h)
		}
	}
	if err := e.svc.Cancel(t.Context(), "u-ops", e.ws, id); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("cancel twice: %v", err)
	}
	if e.execs.Load() != 1 || len(e.events(t, ActionCancel)) != 5 {
		t.Fatalf("execs %d, cancel events %d", e.execs.Load(), len(e.events(t, ActionCancel)))
	}
}

// TestRevoked: a lost grant, an ended session or a sealed vault stops the
// run before the next host starts.
func TestRevoked(t *testing.T) {
	t.Parallel()
	for _, c := range []string{"grant", "session", "sealed"} {
		t.Run(c, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			h1, _ := e.mkHost(t, "db-01", "")
			h2, _ := e.mkHost(t, "db-02", "")
			e.setExec(func(ctx context.Context, _ string, _ io.Writer, connected func(string)) (int, error) {
				connected("c")
				switch c {
				case "grant":
					no := false
					if err := e.authz.SetMembershipFleet(ctx, "u-root", "u-ops", e.ws, rbac.RoleOperator, &no); err != nil {
						t.Error(err)
					}
				case "session":
					e.deadSessions.Store("u-ops", true)
				case "sealed":
					e.vlt.Seal()
				}
				return 0, nil
			})
			p, err := e.svc.Preview(t.Context(), e.caller("u-ops"), e.ws, "true", Targets{HostIDs: []string{h1, h2}},
				Options{Concurrency: 1})
			if err != nil {
				t.Fatal(err)
			}
			id, err := e.svc.Start(t.Context(), e.caller("u-ops"), e.ws, p.ID, Confirm{})
			if err != nil {
				t.Fatal(err)
			}
			if s := e.wait(t, id); s != StatusRevoked {
				t.Fatalf("status %s", s)
			}
			var statuses []string
			rows, _ := e.db.QueryContext(t.Context(), `SELECT status FROM fleet_run_hosts WHERE run_id = ? ORDER BY seq`, id)
			for rows.Next() {
				var s string
				_ = rows.Scan(&s)
				statuses = append(statuses, s)
			}
			_ = rows.Close()
			if strings.Join(statuses, ",") != HostDone+","+StatusRevoked || e.execs.Load() != 1 {
				t.Fatalf("hosts %v, execs %d", statuses, e.execs.Load())
			}
		})
	}
}

// TestShutdownAndRecovery: Close ends running runs as interrupted, and
// Recover closes a run a crashed process left running.
func TestShutdownAndRecovery(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h1, _ := e.mkHost(t, "db-01", "")
	h2, _ := e.mkHost(t, "db-02", "")
	started := make(chan struct{}, 1)
	e.setExec(func(ctx context.Context, _ string, _ io.Writer, connected func(string)) (int, error) {
		connected("c")
		started <- struct{}{}
		<-ctx.Done()
		return 0, sshx.ErrExecTimeout
	})
	p, err := e.svc.Preview(t.Context(), e.caller("u-ops"), e.ws, "sleep 100", Targets{HostIDs: []string{h1, h2}},
		Options{Concurrency: 1})
	if err != nil {
		t.Fatal(err)
	}
	id, err := e.svc.Start(t.Context(), e.caller("u-ops"), e.ws, p.ID, Confirm{})
	if err != nil {
		t.Fatal(err)
	}
	<-started
	if err := e.svc.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if s := e.wait(t, id); s != StatusInterrupted {
		t.Fatalf("status %s", s)
	}
	var n int
	_ = e.db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM fleet_run_hosts WHERE run_id = ? AND status = 'interrupted'`, id).Scan(&n)
	if n != 2 {
		t.Fatalf("%d hosts interrupted", n)
	}
	if _, err := e.svc.Start(t.Context(), e.caller("u-ops"), e.ws, e.preview(t, "u-ops", "true", h1).ID, Confirm{}); !errors.Is(err, ErrClosing) {
		t.Fatalf("start after close: %v", err)
	}

	// A crash: the row says running.
	if _, err := e.db.ExecContext(t.Context(), `UPDATE fleet_runs SET status = 'running', ended_at = NULL WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.ExecContext(t.Context(), `UPDATE fleet_run_hosts SET status = 'running' WHERE run_id = ?`, id); err != nil {
		t.Fatal(err)
	}
	e2, err := New(e.svc.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := e2.Recover(t.Context()); err != nil || n != 1 {
		t.Fatalf("recover %d, %v", n, err)
	}
	var status string
	_ = e.db.QueryRowContext(t.Context(), `SELECT status FROM fleet_runs WHERE id = ?`, id).Scan(&status)
	_ = e.db.QueryRowContext(t.Context(), `SELECT COUNT(*) FROM fleet_run_hosts WHERE run_id = ? AND status = 'interrupted'`, id).Scan(&n)
	ends := e.events(t, ActionRun)
	if status != StatusInterrupted || n != 2 || ends[len(ends)-1].details["recovered"] != true {
		t.Fatalf("status %s, %d hosts, %+v", status, n, ends[len(ends)-1])
	}
}

// TestReaders: only the run's own user and view_recordings holders read a
// run or its output; tampered output is refused.
func TestReaders(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h, _ := e.mkHost(t, "db-01", "")
	id := e.run(t, "u-ops", "true", Confirm{}, h)
	ctx := t.Context()
	for _, u := range []string{"u-ops", "u-admin"} {
		if _, err := e.svc.Get(ctx, u, e.ws, id); err != nil {
			t.Fatalf("%s: %v", u, err)
		}
		if _, _, err := e.svc.Output(ctx, u, e.ws, id, h); err != nil {
			t.Fatalf("%s: %v", u, err)
		}
		if l, err := e.svc.List(ctx, u, e.ws); err != nil || len(l) != 1 {
			t.Fatalf("%s list %d, %v", u, len(l), err)
		}
	}
	for _, u := range []string{"u-ops2", "u-viewer"} {
		if _, err := e.svc.Get(ctx, u, e.ws, id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: %v", u, err)
		}
		if _, _, err := e.svc.Output(ctx, u, e.ws, id, h); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: %v", u, err)
		}
		if l, err := e.svc.List(ctx, u, e.ws); err != nil || len(l) != 0 {
			t.Fatalf("%s list %d, %v", u, len(l), err)
		}
	}
	// Another workspace's admin, through their own workspace.
	if _, err := e.svc.Get(ctx, "u-other", e.ws2, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("other workspace: %v", err)
	}
	if _, err := e.svc.Get(ctx, "u-other", e.ws, id); !errors.Is(err, rbac.ErrNotMember) {
		t.Fatalf("other member: %v", err)
	}
	// Sealed: nothing is readable.
	e.vlt.Seal()
	if _, _, err := e.svc.Output(ctx, "u-ops", e.ws, id, h); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("sealed: %v", err)
	}
	if err := e.vlt.UnsealWithKey(ctx, bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	path := e.svc.outputPath(id, 0)
	b, err := os.ReadFile(path) // #nosec G304 -- the test's own temporary file
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)-1] ^= 1
	if err := os.WriteFile(path, b, 0o600); err != nil { // #nosec G703 -- the test's own temporary file
		t.Fatal(err)
	}
	if _, _, err := e.svc.Output(ctx, "u-ops", e.ws, id, h); !errors.Is(err, ErrTampered) {
		t.Fatalf("tampered: %v", err)
	}
	failures := 0
	for _, ev := range e.events(t, ActionOutput) {
		if ev.result == "failure" {
			failures++
		}
	}
	if failures != 4 {
		t.Fatalf("%d refused reads audited", failures)
	}
}

// TestOutputBounds: output past the host bound is cut with a marker, and
// the run bound caps the hosts together.
func TestOutputBounds(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *Config) { c.MaxHostOutput, c.MaxRunOutput = 1000, 1500 })
	h1, _ := e.mkHost(t, "db-01", "")
	h2, _ := e.mkHost(t, "db-02", "")
	e.setExec(func(_ context.Context, _ string, out io.Writer, connected func(string)) (int, error) {
		connected("c")
		for range 30 {
			if n, err := out.Write(bytes.Repeat([]byte("x"), 100)); n != 100 || err != nil {
				return 0, errors.New("short write")
			}
		}
		return 0, nil
	})
	p, err := e.svc.Preview(t.Context(), e.caller("u-ops"), e.ws, "yes", Targets{HostIDs: []string{h1, h2}}, Options{Concurrency: 1})
	if err != nil {
		t.Fatal(err)
	}
	id, err := e.svc.Start(t.Context(), e.caller("u-ops"), e.ws, p.ID, Confirm{})
	if err != nil {
		t.Fatal(err)
	}
	e.wait(t, id)
	_, d1, err := e.svc.Output(t.Context(), "u-ops", e.ws, id, h1)
	if err != nil {
		t.Fatal(err)
	}
	_, d2, err := e.svc.Output(t.Context(), "u-ops", e.ws, id, h2)
	if err != nil {
		t.Fatal(err)
	}
	if string(d1) != strings.Repeat("x", 1000)+cutMarker || string(d2) != strings.Repeat("x", 500)+cutMarker {
		t.Fatalf("outputs %d, %d bytes", len(d1), len(d2))
	}
	run, _ := e.svc.Get(t.Context(), "u-ops", e.ws, id)
	if !run.Hosts[0].OutputTruncated || len(run.Hosts[0].Head) != 1000+len(cutMarker) {
		t.Fatalf("host %+v", run.Hosts[0])
	}
}

// TestEventSizes builds the largest event of each kind and checks that
// every one is written under the audit log's 4 KiB limit (T9.3 Decision
// 7): an 8 KiB command of the characters JSON escapes longest, 500 hosts,
// the longest reasons, and a refusal with a held-back count.
func TestEventSizes(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	hosts := make([]string, MaxHosts)
	for i := range hosts {
		hosts[i], _ = e.mkHost(t, fmt.Sprintf("host-%03d", i), "prod")
	}
	e.setExec(func(_ context.Context, _ string, _ io.Writer, connected func(string)) (int, error) {
		connected(strings.Repeat("c", 64))
		return 0, sshx.ErrHostKeyUnconfirmed
	})
	command := strings.Repeat("<\x01\" ", 8192/7) + "<"
	if len(command) > 8192 {
		command = command[:8192]
	}
	// The largest host event: the longest reason with a connection, from
	// a run of one host.
	prev := e.preview(t, "u-ops", "rm -rf "+command[:6996], hosts[MaxHosts-1])
	rerunOf := ""
	{
		id, err := e.svc.Start(ctx, e.caller("u-ops"), e.ws, prev.ID, Confirm{Environment: "prod", Destructive: true})
		if err != nil {
			t.Fatal(err)
		}
		e.wait(t, id)
		rerunOf = id
	}
	p, err := e.svc.Preview(ctx, e.caller("u-ops"), e.ws, command, Targets{HostIDs: hosts},
		Options{Concurrency: 32, Timeout: 30 * time.Minute, RerunOf: rerunOf})
	if err != nil {
		t.Fatal(err)
	}
	// The largest start event: 500 targets. The run is cancelled at once,
	// so its hosts end together.
	e.setExec(func(ctx context.Context, _ string, _ io.Writer, connected func(string)) (int, error) {
		connected("c")
		<-ctx.Done()
		return 0, sshx.ErrExecTimeout
	})
	id, err := e.svc.Start(ctx, e.caller("u-ops"), e.ws, p.ID, Confirm{Environment: "prod", Destructive: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Cancel(ctx, "u-ops", e.ws, id); err != nil {
		t.Fatal(err)
	}
	e.wait(t, id)
	_, _, _ = e.svc.Output(ctx, "u-ops", e.ws, id, strings.Repeat("h", 64))
	for range 3 {
		_, _ = e.svc.Preview(ctx, e.caller("u-ops2"), e.ws, command, Targets{HostIDs: hosts}, Options{})
	}
	e.offset.Add(int64(2 * time.Minute))
	_, _ = e.svc.Preview(ctx, e.caller("u-ops2"), e.ws, command, Targets{HostIDs: hosts}, Options{})
	if _, err := e.svc.SetPolicy(ctx, "u-admin", e.ws, Policy{RetentionDays: 365}); err != nil {
		t.Fatal(err)
	}
	e.offset.Add(int64(400 * 24 * time.Hour))
	if n, err := e.svc.Purge(ctx); err != nil || n != 2 {
		t.Fatalf("purge %d, %v", n, err)
	}
	largest := map[string]int{}
	for _, a := range []string{ActionRun, ActionRunHost, ActionCancel, ActionOutput, ActionPolicy, ActionPurge} {
		for _, ev := range e.events(t, a) {
			largest[a] = max(largest[a], len(ev.raw))
		}
		if largest[a] == 0 || largest[a] > 4096 {
			t.Errorf("%s: largest event %d bytes", a, largest[a])
		}
	}
	start := e.events(t, ActionRun)[2].details
	if start["phase"] != "start" || start["text_truncated"] != true || start["target_count"] != float64(MaxHosts) {
		t.Fatalf("start %+v", start)
	}
	t.Logf("largest events: %v", largest)
}

// TestPurge: runs older than the workspace's retention go with their keys
// and files, in one fleet.run.purge event; the policy is audited.
func TestPurge(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h, _ := e.mkHost(t, "db-01", "")
	ctx := t.Context()
	id := e.run(t, "u-ops", "true", Confirm{}, h)
	if _, err := e.svc.SetPolicy(ctx, "u-ops", e.ws, Policy{RetentionDays: 1}); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("operator set the policy: %v", err)
	}
	if _, err := e.svc.SetPolicy(ctx, "u-admin", e.ws, Policy{RetentionDays: 366}); !errors.Is(err, ErrInvalidPolicy) {
		t.Fatalf("366 days: %v", err)
	}
	if _, err := e.svc.SetPolicy(ctx, "u-admin", e.ws, Policy{RetentionDays: 2}); err != nil {
		t.Fatal(err)
	}
	if n, err := e.svc.Purge(ctx); err != nil || n != 0 {
		t.Fatalf("early purge %d, %v", n, err)
	}
	e.offset.Add(int64(3 * 24 * time.Hour))
	if n, err := e.svc.Purge(ctx); err != nil || n != 1 {
		t.Fatalf("purge %d, %v", n, err)
	}
	if _, err := os.Stat(e.svc.runDir(id)); !os.IsNotExist(err) {
		t.Fatalf("run directory left: %v", err)
	}
	var keys int
	_ = e.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM fleet_runs`).Scan(&keys)
	purges := e.events(t, ActionPurge)
	pols := e.events(t, ActionPolicy)
	if keys != 0 || len(purges) != 1 || purges[0].details["count"] != float64(1) || len(pols) != 3 ||
		pols[2].details["retention_days"] != float64(2) || pols[2].details["old_retention_days"] != float64(DefaultRetentionDays) {
		t.Fatalf("runs %d, purges %+v, policies %+v", keys, purges, pols)
	}
}

// TestStreamKeys: no two streams share a key (GCM nonces start at zero in
// every stream): each host's output has its own key, and the command and
// heads are vault secrets of their own. The same output on two hosts is
// stored as different bytes.
func TestStreamKeys(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h1, _ := e.mkHost(t, "db-01", "")
	h2, _ := e.mkHost(t, "db-02", "")
	e.setExec(func(_ context.Context, _ string, out io.Writer, connected func(string)) (int, error) {
		connected("c")
		_, _ = io.WriteString(out, "same output")
		return 0, nil
	})
	id := e.run(t, "u-ops", "same output", Confirm{}, h1, h2)
	var command string
	if err := e.db.QueryRowContext(t.Context(), `SELECT command_secret FROM fleet_runs WHERE id = ?`, id).Scan(&command); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{command: true}
	rows, err := e.db.QueryContext(t.Context(), `SELECT key_secret, head_secret FROM fleet_run_hosts WHERE run_id = ?`, id)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var k, h string
		if err := rows.Scan(&k, &h); err != nil {
			t.Fatal(err)
		}
		for _, v := range []string{k, h} {
			if v == "" || seen[v] {
				t.Fatalf("secret %q missing or shared", v)
			}
			seen[v] = true
		}
	}
	_ = rows.Close()
	a, err := os.ReadFile(e.svc.outputPath(id, 0)) // #nosec G304 -- the test's own temporary file
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(e.svc.outputPath(id, 1)) // #nosec G304 -- the test's own temporary file
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != len(b) || bytes.Equal(a[16:], b[16:]) {
		t.Fatal("two hosts' identical output encrypted to the same bytes")
	}
	run, err := e.svc.Get(t.Context(), "u-ops", e.ws, id)
	if err != nil || string(run.Hosts[0].Head) != "same output" || string(run.Hosts[1].Head) != "same output" {
		t.Fatalf("run %+v, %v", run, err)
	}
}

// TestRevokedMidCommand: the rights are checked again while a command
// runs, so a lost grant closes commands in flight (T14, G9).
func TestRevokedMidCommand(t *testing.T) {
	t.Parallel()
	e := newEnv(t, func(c *Config) { c.RecheckInterval = 20 * time.Millisecond })
	h, _ := e.mkHost(t, "db-01", "")
	running := make(chan struct{}, 1)
	e.setExec(func(ctx context.Context, _ string, _ io.Writer, connected func(string)) (int, error) {
		connected("c")
		running <- struct{}{}
		<-ctx.Done()
		return 0, sshx.ErrExecTimeout
	})
	p := e.preview(t, "u-ops", "sleep 1000", h)
	id, err := e.svc.Start(t.Context(), e.caller("u-ops"), e.ws, p.ID, Confirm{})
	if err != nil {
		t.Fatal(err)
	}
	<-running
	no := false
	if err := e.authz.SetMembershipFleet(t.Context(), "u-root", "u-ops", e.ws, rbac.RoleOperator, &no); err != nil {
		t.Fatal(err)
	}
	if s := e.wait(t, id); s != StatusRevoked {
		t.Fatalf("status %s", s)
	}
}

// TestBecameProd: a host moved to prod after a run that was not confirmed
// for prod started is skipped.
func TestBecameProd(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	h1, _ := e.mkHost(t, "db-01", "")
	h2, _ := e.mkHost(t, "db-02", "")
	e.setExec(func(ctx context.Context, hostID string, _ io.Writer, connected func(string)) (int, error) {
		connected("c")
		if hostID == h1 {
			prod := "prod"
			if err := e.inv.SetHostSettings(ctx, "u-admin", e.ws, h2, org.Settings{Environment: &prod,
				SSHCredentialProfile: &e.profile}); err != nil {
				t.Error(err)
			}
		}
		return 0, nil
	})
	p, err := e.svc.Preview(t.Context(), e.caller("u-ops"), e.ws, "true", Targets{HostIDs: []string{h1, h2}}, Options{Concurrency: 1})
	if err != nil {
		t.Fatal(err)
	}
	id, err := e.svc.Start(t.Context(), e.caller("u-ops"), e.ws, p.ID, Confirm{})
	if err != nil {
		t.Fatal(err)
	}
	e.wait(t, id)
	run, _ := e.svc.Get(t.Context(), "u-ops", e.ws, id)
	if run.Hosts[1].Status != HostFailed || run.Hosts[1].Reason != "environment_changed" || e.execs.Load() != 1 {
		t.Fatalf("hosts %+v", run.Hosts)
	}
}

// TestSpace: runs are refused past the output quota or below the free
// disk space; a host starting on a nearly full disk keeps only the marker.
func TestSpace(t *testing.T) {
	t.Parallel()
	var free atomic.Uint64
	free.Store(10 << 30)
	e := newEnv(t, func(c *Config) {
		c.FreeSpace = func(string) (uint64, error) { return free.Load(), nil }
		c.MaxRunOutput, c.MaxTotal = 1000, 2500
	})
	h, _ := e.mkHost(t, "db-01", "")
	e.setExec(func(_ context.Context, _ string, out io.Writer, connected func(string)) (int, error) {
		connected("c")
		_, _ = out.Write(bytes.Repeat([]byte("x"), 900))
		return 0, nil
	})
	start := func() error {
		_, err := e.svc.Start(t.Context(), e.caller("u-ops"), e.ws, e.preview(t, "u-ops", "true", h).ID, Confirm{})
		return err
	}
	id := e.run(t, "u-ops", "true", Confirm{}, h)
	e.run(t, "u-ops", "true", Confirm{}, h)
	if err := start(); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("over the quota: %v", err)
	}
	e.offset.Add(int64(2 * time.Minute)) // past the refusal gate
	if n, err := e.svc.Purge(t.Context()); err != nil || n != 0 {
		t.Fatalf("purge %d, %v", n, err)
	}
	if _, err := e.db.ExecContext(t.Context(), `UPDATE fleet_runs SET output_bytes = 0`); err != nil {
		t.Fatal(err)
	}
	free.Store(MinFree - 1)
	if err := start(); !errors.Is(err, ErrNoSpace) {
		t.Fatalf("disk full: %v", err)
	}
	if e.refusals(t, "quota") != 1 || e.refusals(t, "disk_space") != 1 {
		t.Fatal("space refusals not audited")
	}
	// Enough to start, too little to keep output.
	free.Store(MinFree)
	e.setExec(func(_ context.Context, _ string, out io.Writer, connected func(string)) (int, error) {
		connected("c")
		free.Store(MinFree/2 - 1)
		_, _ = out.Write([]byte("lost"))
		return 0, nil
	})
	_ = id
	h2, _ := e.mkHost(t, "db-02", "")
	p, err := e.svc.Preview(t.Context(), e.caller("u-ops"), e.ws, "true", Targets{HostIDs: []string{h, h2}}, Options{Concurrency: 1})
	if err != nil {
		t.Fatal(err)
	}
	rid, err := e.svc.Start(t.Context(), e.caller("u-ops"), e.ws, p.ID, Confirm{})
	if err != nil {
		t.Fatal(err)
	}
	e.wait(t, rid)
	_, data, err := e.svc.Output(t.Context(), "u-ops", e.ws, rid, h2)
	if err != nil || string(data) != cutMarker {
		t.Fatalf("output %q, %v", data, err)
	}
}

// A cancelled run of more hosts than one batch ends every host exactly once:
// one closed row and one fleet.run.host event per seq, and an intact chain.
func TestCancelBatchesEndEveryHostOnce(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	const n = 3*hostBatch + 7
	hosts := make([]string, n)
	for i := range hosts {
		hosts[i], _ = e.mkHost(t, fmt.Sprintf("host-%03d", i), "lab")
	}
	e.setExec(func(ctx context.Context, _ string, _ io.Writer, connected func(string)) (int, error) {
		connected("c")
		<-ctx.Done()
		return 0, sshx.ErrExecTimeout
	})
	p, err := e.svc.Preview(ctx, e.caller("u-ops"), e.ws, "uptime", Targets{HostIDs: hosts}, Options{Concurrency: 4})
	if err != nil {
		t.Fatal(err)
	}
	id, err := e.svc.Start(ctx, e.caller("u-ops"), e.ws, p.ID, Confirm{Environment: "lab"})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Cancel(ctx, "u-ops", e.ws, id); err != nil {
		t.Fatal(err)
	}
	e.wait(t, id)
	var open, rows int
	if err := e.db.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(ended_at IS NULL OR ended_at = ''), 0)
		FROM fleet_run_hosts WHERE run_id = ?`, id).Scan(&rows, &open); err != nil {
		t.Fatal(err)
	}
	if rows != n || open != 0 {
		t.Fatalf("%d host rows, %d not ended; want %d, 0", rows, open, n)
	}
	var events, distinct int
	if err := e.db.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(DISTINCT json_extract(details, '$.seq'))
		FROM audit_events WHERE action = ? AND target = ?`, ActionRunHost, "run:"+id).Scan(&events, &distinct); err != nil {
		t.Fatal(err)
	}
	if events != n || distinct != n {
		t.Fatalf("%d host events, %d distinct seqs; want %d", events, distinct, n)
	}
	if rep, err := e.log.Verify(ctx); err != nil || !rep.OK() {
		t.Fatalf("chain: %+v, %v", rep, err)
	}
}
