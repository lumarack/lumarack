package update

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

type recAudit struct {
	mu     sync.Mutex
	events []audit.Event
	err    error
}

func (a *recAudit) AppendTx(_ context.Context, _ *sql.Tx, e audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.err != nil {
		return a.err
	}
	a.events = append(a.events, e)
	return nil
}

// counted serves releases and counts requests; fail answers 500.
type counted struct {
	n    atomic.Int32
	fail atomic.Bool
	body atomic.Value // string
}

func (c *counted) handler(w http.ResponseWriter, r *http.Request) {
	c.n.Add(1)
	if c.fail.Load() {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	serveJSON(c.body.Load().(string))(w, r)
}

func newTestService(t *testing.T, current, body string) (*Service, *counted, *recAudit) {
	t.Helper()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	c := &counted{}
	c.body.Store(body)
	srv := fakeGitHub(t, c.handler)
	a := &recAudit{}
	s := New(Config{DB: db.DB, Audit: a, Current: current, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	s.check = testChecker(srv, 5*time.Second)
	return s, c, a
}

// run starts s.Run until the test ends.
func run(t *testing.T, s *Service) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	// A bound for a failure, not a pace: a loaded machine is slow, not wrong.
	deadline := time.Now().Add(time.Minute)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

const twoReleases = `[{"tag_name":"v1.3.0-rc.1","prerelease":true},{"tag_name":"v1.2.0"},{"tag_name":"v1.1.0"}]`

func TestNoRequestUntilAskedAndEnabled(t *testing.T) {
	t.Parallel()
	s, c, _ := newTestService(t, "1.1.0", twoReleases)
	run(t, s)
	st, err := s.Status(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !st.Supported || st.Asked || st.Enabled || st.Current != "1.1.0" {
		t.Fatalf("status %+v", st)
	}
	if err := s.Set(t.Context(), "u1", Settings{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if n := c.n.Load(); n != 0 {
		t.Fatalf("%d requests while off", n)
	}
	if st, _ := s.Status(t.Context()); !st.Asked || st.Enabled {
		t.Fatalf("status after Not now %+v", st)
	}
}

func TestSourceBuildNeverChecks(t *testing.T) {
	t.Parallel()
	for _, v := range []string{"(devel)", "dev", "", "v1.1.0", "1.1.0+dirty"} {
		s, c, _ := newTestService(t, v, twoReleases)
		if err := s.Set(t.Context(), "u1", Settings{Enabled: true, Prereleases: true}); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			s.Run(t.Context())
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("%q: Run kept running", v)
		}
		st, _ := s.Status(t.Context())
		if c.n.Load() != 0 || st.Supported || st.Current != "" || st.Latest != nil {
			t.Fatalf("%q: %d requests, status %+v", v, c.n.Load(), st)
		}
	}
}

func TestEnableChecksAndShows(t *testing.T) {
	t.Parallel()
	s, c, a := newTestService(t, "1.1.0", twoReleases)
	var opened []string
	s.open = func(u string) error {
		opened = append(opened, u)
		return nil
	}
	if err := s.OpenRelease(t.Context()); !errors.Is(err, ErrNoUpdate) {
		t.Fatalf("open before a check: %v", err)
	}
	s.minGap = 0
	run(t, s)
	if err := s.Set(t.Context(), "u1", Settings{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a check", func() bool { st, _ := s.Status(t.Context()); return st.Latest != nil })
	st, _ := s.Status(t.Context())
	if st.Latest.String() != "1.2.0" || st.CheckedAt.IsZero() || c.n.Load() < 1 {
		t.Fatalf("status %+v after %d requests", st, c.n.Load())
	}
	if err := s.OpenRelease(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(opened) != 1 || opened[0] != "https://github.com/lumarack/lumarack/releases/tag/v1.2.0" {
		t.Fatalf("opened %v", opened)
	}
	if len(a.events) != 1 || a.events[0].Action != ActionSettings || a.events[0].UserID != "u1" ||
		a.events[0].Details["enabled"] != true || a.events[0].Details["prereleases"] != false {
		t.Fatalf("events %+v", a.events)
	}

	// Prereleases: on shows the rc after the next check; off hides it at once.
	if err := s.Set(t.Context(), "u1", Settings{Enabled: true, Prereleases: true}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a prerelease", func() bool {
		st, _ := s.Status(t.Context())
		return st.Latest != nil && st.Latest.String() == "1.3.0-rc.1"
	})
	if err := s.Set(t.Context(), "u1", Settings{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.Status(t.Context()); st.Latest != nil && st.Latest.Prerelease() {
		t.Fatalf("prerelease shown with prereleases off: %v", st.Latest)
	}
	// Off hides the result and opens nothing.
	if err := s.Set(t.Context(), "u1", Settings{}); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.Status(t.Context()); st.Latest != nil || !st.CheckedAt.IsZero() {
		t.Fatalf("result shown while off: %+v", st)
	}
	if err := s.OpenRelease(t.Context()); !errors.Is(err, ErrNoUpdate) {
		t.Fatalf("open while off: %v", err)
	}
}

func TestUpToDateAndNoOpener(t *testing.T) {
	t.Parallel()
	s, _, _ := newTestService(t, "1.2.0", twoReleases)
	if err := s.Set(t.Context(), "u1", Settings{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.checkOnce(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.Status(t.Context()); st.Latest != nil || st.CheckedAt.IsZero() {
		t.Fatalf("status %+v", st)
	}
	// A prerelease build sees its release as newer.
	s2, _, _ := newTestService(t, "1.2.0-rc.2", twoReleases)
	if err := s2.Set(t.Context(), "u1", Settings{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := s2.checkOnce(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if err := s2.OpenRelease(t.Context()); !errors.Is(err, ErrNoOpener) {
		t.Fatalf("open without an opener: %v", err)
	}
	if st, _ := s2.Status(t.Context()); st.Latest == nil || st.Latest.String() != "1.2.0" {
		t.Fatalf("status %+v", st)
	}
}

func TestSetIsAtomicWithItsEvent(t *testing.T) {
	t.Parallel()
	s, _, a := newTestService(t, "1.1.0", twoReleases)
	a.err = errors.New("audit down")
	if err := s.Set(t.Context(), "u1", Settings{Enabled: true}); err == nil {
		t.Fatal("Set succeeded without its event")
	}
	if st, _ := s.Status(t.Context()); st.Asked {
		t.Fatal("the setting was stored without its event")
	}
}

func TestUnreadableSettingIsOff(t *testing.T) {
	t.Parallel()
	s, c, _ := newTestService(t, "1.1.0", twoReleases)
	if _, err := s.db.ExecContext(t.Context(), `INSERT INTO instance_settings (key, value) VALUES (?, ?)`,
		settingKey, `"yes"`); err != nil {
		t.Fatal(err)
	}
	run(t, s)
	time.Sleep(100 * time.Millisecond)
	st, _ := s.Status(t.Context())
	if !st.Asked || st.Enabled || c.n.Load() != 0 {
		t.Fatalf("status %+v, %d requests", st, c.n.Load())
	}
}

func TestScheduleAndBackoff(t *testing.T) {
	t.Parallel()
	s, c, _ := newTestService(t, "1.1.0", twoReleases)
	s.interval, s.retryMin, s.minGap = time.Second, 40*time.Millisecond, 0
	c.fail.Store(true)
	if err := s.Set(t.Context(), "u1", Settings{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	run(t, s)
	// Failures retry after 40, 80, 160 ms: four attempts within half a second.
	waitFor(t, "retries", func() bool { return c.n.Load() >= 4 })
	c.fail.Store(false)
	var checkedAt time.Time
	waitFor(t, "a success", func() bool {
		st, _ := s.Status(t.Context())
		checkedAt = st.CheckedAt
		return st.Latest != nil
	})
	n := c.n.Load()
	time.Sleep(150 * time.Millisecond)
	// The next check is due an interval after the success. A loaded machine
	// can stall this goroutine past that, and then a check is correct, so the
	// "no check yet" assertion holds only while we are still well inside it.
	now := time.Now()
	got := c.n.Load()
	if now.Sub(checkedAt) < s.interval/2 && got != n {
		t.Fatalf("checked again %d times within half the interval after a success", got-n)
	}
	waitFor(t, "the daily check", func() bool { return c.n.Load() > n })
}

func TestBackoff(t *testing.T) {
	t.Parallel()
	want := []time.Duration{time.Hour, 2 * time.Hour, 4 * time.Hour, 8 * time.Hour, 16 * time.Hour, 24 * time.Hour, 24 * time.Hour}
	for i, w := range want {
		if got := backoff(time.Hour, 24*time.Hour, i+1); got != w {
			t.Errorf("failure %d: %v, want %v", i+1, got, w)
		}
	}
	if got := backoff(time.Hour, 24*time.Hour, 1000); got != 24*time.Hour {
		t.Errorf("many failures: %v", got)
	}
}

func TestMinGapBetweenAttempts(t *testing.T) {
	t.Parallel()
	s, c, _ := newTestService(t, "1.1.0", twoReleases)
	s.minGap = time.Hour
	if err := s.Set(t.Context(), "u1", Settings{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	run(t, s)
	waitFor(t, "the first check", func() bool { return c.n.Load() == 1 })
	for range 5 {
		if err := s.Set(t.Context(), "u1", Settings{Enabled: true, Prereleases: true}); err != nil {
			t.Fatal(err)
		}
		if err := s.Set(t.Context(), "u1", Settings{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Set(t.Context(), "u1", Settings{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(150 * time.Millisecond)
	if n := c.n.Load(); n != 1 {
		t.Fatalf("toggling made %d requests", n)
	}
}

func TestSettingReadFailureRetries(t *testing.T) {
	t.Parallel()
	s, c, _ := newTestService(t, "1.1.0", twoReleases)
	s.retryMin = 20 * time.Millisecond
	if err := s.Set(t.Context(), "u1", Settings{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	<-s.kick // no wake-up: the first read must fail on its own
	if _, err := s.db.ExecContext(t.Context(), `ALTER TABLE instance_settings RENAME TO instance_settings_gone`); err != nil {
		t.Fatal(err)
	}
	run(t, s)
	time.Sleep(60 * time.Millisecond)
	if n := c.n.Load(); n != 0 {
		t.Fatalf("%d requests without a readable setting", n)
	}
	if _, err := s.db.ExecContext(t.Context(), `ALTER TABLE instance_settings_gone RENAME TO instance_settings`); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a check after the read recovered", func() bool { return c.n.Load() >= 1 })
}
