package audit

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

func newLog(t *testing.T) (*Log, *store.DB) {
	t.Helper()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return New(db.DB), db
}

func appendN(t *testing.T, l *Log, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := l.Append(t.Context(), Event{UserID: "u1", Target: "user:u1", Action: "auth.login", Result: "success",
			Details: map[string]any{"ip": "192.0.2.1", "i": i}}); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
}

func verifyOK(t *testing.T, l *Log, anchors ...Head) Report {
	t.Helper()
	rep, err := l.Verify(t.Context(), anchors...)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !rep.OK() {
		t.Fatalf("verify: broken at %d: %s", rep.BrokenAt, rep.Reason)
	}
	return rep
}

func TestAppendAndVerify(t *testing.T) {
	t.Parallel()
	l, db := newLog(t)
	rep := verifyOK(t, l)
	if rep.Events != 0 || rep.Head != (Head{}) {
		t.Fatalf("empty log: %+v", rep)
	}
	appendN(t, l, 5)
	rep = verifyOK(t, l)
	head, err := l.Head(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if rep.Events != 5 || rep.Head != head || head.Seq != 5 || len(head.Hash) != 64 {
		t.Fatalf("report %+v, head %+v", rep, head)
	}
	var prev string
	var user, ws any
	if err := db.QueryRowContext(t.Context(),
		`SELECT prev_hash, user_id, workspace_id FROM audit_events WHERE seq = 1`).Scan(&prev, &user, &ws); err != nil {
		t.Fatal(err)
	}
	if prev != "" || user != "u1" || ws != nil {
		t.Fatalf("genesis prev_hash %q, user %v, workspace %v", prev, user, ws)
	}
}

func TestConcurrentAppendsFormOneChain(t *testing.T) {
	t.Parallel()
	l, _ := newLog(t)
	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- l.Append(context.Background(), Event{Target: "instance", Action: "test.event", Result: "success"})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	if rep := verifyOK(t, l); rep.Events != 20 {
		t.Fatalf("events = %d, want 20", rep.Events)
	}
}

func TestTamperingIsDetected(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		sql    []string
		broken int64
		reason string
	}{
		{"edited field", []string{`UPDATE audit_events SET result = 'failure' WHERE seq = 3`}, 3, "edited"},
		{"edited details", []string{`UPDATE audit_events SET details = '{}' WHERE seq = 2`}, 2, "edited"},
		{"deleted middle row", []string{`DELETE FROM audit_events WHERE seq = 2`}, 2, "missing"},
		{"reordered seq", []string{
			`UPDATE audit_events SET seq = 100 WHERE seq = 2`,
			`UPDATE audit_events SET seq = 2 WHERE seq = 3`,
			`UPDATE audit_events SET seq = 3 WHERE seq = 100`,
		}, 2, "prev_hash"},
		{"forged prev_hash", []string{`UPDATE audit_events SET prev_hash = 'x' WHERE seq = 4`}, 4, "prev_hash"},
		{"wrong genesis", []string{`UPDATE audit_events SET prev_hash = 'x' WHERE seq = 1`}, 1, "prev_hash"},
		{"deleted genesis", []string{`DELETE FROM audit_events WHERE seq = 1`}, 1, "missing"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			l, db := newLog(t)
			appendN(t, l, 5)
			dropTriggers(t, db)
			for _, q := range tt.sql {
				if _, err := db.ExecContext(t.Context(), q); err != nil {
					t.Fatalf("%s: %v", q, err)
				}
			}
			rep, err := l.Verify(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if rep.OK() || rep.BrokenAt != tt.broken || !strings.Contains(rep.Reason, tt.reason) {
				t.Fatalf("report %+v, want broken at %d with %q", rep, tt.broken, tt.reason)
			}
		})
	}
}

func dropTriggers(t *testing.T, db *store.DB) {
	t.Helper()
	for _, tr := range []string{"audit_events_no_replace", "audit_events_no_update", "audit_events_no_delete"} {
		if _, err := db.ExecContext(t.Context(), `DROP TRIGGER `+tr); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTruncationNeedsAnAnchor(t *testing.T) {
	t.Parallel()
	l, db := newLog(t)
	appendN(t, l, 5)
	published, err := l.Head(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	verifyOK(t, l, published)

	dropTriggers(t, db)
	if _, err := db.ExecContext(t.Context(), `DELETE FROM audit_events WHERE seq >= 4`); err != nil {
		t.Fatal(err)
	}
	verifyOK(t, l) // T17: undetectable without an anchor
	rep, err := l.Verify(t.Context(), published)
	if err != nil {
		t.Fatal(err)
	}
	if rep.OK() || rep.BrokenAt != 5 || !strings.Contains(rep.Reason, "truncated") {
		t.Fatalf("report %+v", rep)
	}

	// A head that is still present but with a different hash: rewritten.
	rep, err = l.Verify(t.Context(), Head{Seq: 2, Hash: strings.Repeat("0", 64)})
	if err != nil {
		t.Fatal(err)
	}
	if rep.OK() || rep.BrokenAt != 2 || !strings.Contains(rep.Reason, "rewritten") {
		t.Fatalf("report %+v", rep)
	}
}

func TestTriggersBlockChanges(t *testing.T) {
	t.Parallel()
	l, db := newLog(t)
	appendN(t, l, 2)
	for _, q := range []string{
		`UPDATE audit_events SET result = 'x'`,
		`DELETE FROM audit_events`,
		`INSERT OR REPLACE INTO audit_events (id, seq, ts, target, action, result, prev_hash, hash)
		 SELECT id, 99, ts, target, action, result, 'p', 'h' FROM audit_events WHERE seq = 1`,
		`INSERT INTO audit_events (id, seq, ts, target, action, result, prev_hash, hash)
		 VALUES ('new', 2, 't', '', 'a', 'r', 'p2', 'h2')`,
	} {
		if _, err := db.ExecContext(t.Context(), q); err == nil {
			t.Errorf("%s: succeeded", q)
		}
	}
	verifyOK(t, l)
}

func TestAppendTxRollbackLeavesNoRow(t *testing.T) {
	t.Parallel()
	l, db := newLog(t)
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.AppendTx(t.Context(), tx, Event{Target: "instance", Action: "test.event", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	if h, _ := l.Head(t.Context()); h != (Head{}) {
		t.Fatalf("head after rollback = %+v", h)
	}
}

func TestEventBounds(t *testing.T) {
	t.Parallel()
	l, _ := newLog(t)
	ok := Event{Target: "instance", Action: "a.b_c", Result: "success"}
	long := strings.Repeat("a", 65)
	tests := []struct {
		name string
		edit func(*Event)
	}{
		{"empty action", func(e *Event) { e.Action = "" }},
		{"bad action", func(e *Event) { e.Action = "Auth Login" }},
		{"long action", func(e *Event) { e.Action = long }},
		{"empty result", func(e *Event) { e.Result = "" }},
		{"long result", func(e *Event) { e.Result = long[:33] }},
		{"long target", func(e *Event) { e.Target = strings.Repeat("t", 257) }},
		{"invalid utf-8 target", func(e *Event) { e.Target = "\xff" }},
		{"long user", func(e *Event) { e.UserID = long }},
		{"long workspace", func(e *Event) { e.WorkspaceID = long }},
		{"huge details", func(e *Event) { e.Details = map[string]any{"x": strings.Repeat("d", 4096)} }},
		{"unencodable details", func(e *Event) { e.Details = map[string]any{"x": func() {}} }},
	}
	for _, tt := range tests {
		e := ok
		tt.edit(&e)
		if err := l.Append(t.Context(), e); !errors.Is(err, ErrInvalidEvent) {
			t.Errorf("%s: err = %v, want ErrInvalidEvent", tt.name, err)
		}
	}
	if err := l.Append(t.Context(), ok); err != nil {
		t.Fatalf("valid event: %v", err)
	}
}

func TestUsernameKeyIsStable(t *testing.T) {
	t.Parallel()
	l, db := newLog(t)
	k1, err := l.UsernameKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	k2, err := New(db.DB).UsernameKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(k1) != 32 || !bytes.Equal(k1, k2) {
		t.Fatalf("keys differ or wrong size: %d bytes", len(k1))
	}
	if _, err := db.ExecContext(t.Context(),
		`UPDATE instance_settings SET value = '"zz"' WHERE key = ?`, usernameKeySetting); err != nil {
		t.Fatal(err)
	}
	if _, err := l.UsernameKey(t.Context()); err == nil {
		t.Fatal("malformed key accepted")
	}
}

func TestConflictingAnchorsAreRejected(t *testing.T) {
	t.Parallel()
	l, _ := newLog(t)
	appendN(t, l, 2)
	h, _ := l.Head(t.Context())
	if _, err := l.Verify(t.Context(), h, Head{Seq: h.Seq, Hash: strings.Repeat("0", 64)}); !errors.Is(err, ErrConflictingAnchors) {
		t.Fatalf("err = %v, want ErrConflictingAnchors", err)
	}
	verifyOK(t, l, h, h) // the same anchor twice is fine
}

// TestAppendTxSeqAndEventAt: AppendTxSeq returns the seq that EventAt
// reads back with its details (T8.D3).
func TestAppendTxSeqAndEventAt(t *testing.T) {
	t.Parallel()
	l, db := newLog(t)
	ctx := t.Context()
	if err := l.Append(ctx, Event{Target: "instance", Action: "test.first", Result: "success"}); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	seq, err := l.AppendTxSeq(ctx, tx, Event{UserID: "u", WorkspaceID: "w", Target: "recording:r", Action: "test.second",
		Result: "success", Details: map[string]any{"sha256": "abc"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if seq != 2 {
		t.Fatalf("seq = %d, want 2", seq)
	}
	e, err := l.EventAt(ctx, seq)
	if err != nil || e.Action != "test.second" || e.UserID != "u" || e.WorkspaceID != "w" || e.Details["sha256"] != "abc" {
		t.Errorf("EventAt = %+v, %v", e, err)
	}
	if e, err := l.EventAt(ctx, 1); err != nil || e.UserID != "" || e.Action != "test.first" {
		t.Errorf("EventAt(1) = %+v, %v", e, err)
	}
	if _, err := l.EventAt(ctx, 9); !errors.Is(err, ErrNoEvent) {
		t.Errorf("EventAt(9) = %v, want ErrNoEvent", err)
	}
	if ok, err := l.HasEvent(ctx, "test.second", map[string]string{"sha256": "abc"}); err != nil || !ok {
		t.Errorf("HasEvent = %v, %v", ok, err)
	}
	if ok, _ := l.HasEvent(ctx, "test.second", map[string]string{"sha256": "abd"}); ok {
		t.Error("HasEvent matched another value")
	}
	// An edited event fails its hash; editing its hash too breaks the link
	// from the next event.
	if _, err := db.ExecContext(ctx, `DROP TRIGGER audit_events_no_update`); err != nil {
		t.Skipf("no update trigger to drop: %v", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE audit_events SET details = '{"sha256":"zzz"}' WHERE seq = 2`); err != nil {
		t.Fatal(err)
	}
	if _, err := l.EventAt(ctx, 2); !errors.Is(err, ErrEventBroken) {
		t.Errorf("edited event = %v, want ErrEventBroken", err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE audit_events SET hash = 'x' WHERE seq = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := l.EventAt(ctx, 1); !errors.Is(err, ErrEventBroken) {
		t.Errorf("rehashed event = %v, want ErrEventBroken", err)
	}
}

// An Append queued behind a busy slot ends with its context and writes
// nothing; the slot is free again afterwards.
func TestAppendQueueEndsWithContext(t *testing.T) {
	t.Parallel()
	l, _ := newLog(t)
	l.slot <- struct{}{} // another Append holds the slot
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err := l.Append(ctx, Event{Target: "instance", Action: "test.event", Result: "success"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("queued append: %v", err)
	}
	<-l.slot
	appendN(t, l, 1)
	if rep := verifyOK(t, l); rep.Events != 1 {
		t.Fatalf("events = %d, want 1", rep.Events)
	}
}

// A caller's deadline that ends while the write lock is busy must not lose
// the event: once an Append holds the slot its transaction outlives ctx.
func TestAppendOutlivesCallerDeadline(t *testing.T) {
	t.Parallel()
	l, db := newLog(t)
	hold, err := db.BeginTx(t.Context(), nil) // takes the write lock
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- l.Append(ctx, Event{Target: "instance", Action: "test.event", Result: "success"})
	}()
	<-ctx.Done()                       // the caller's deadline has passed, Append still waits on the lock
	time.Sleep(100 * time.Millisecond) // let it be blocked well past the deadline
	if err := hold.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("append after the caller's deadline: %v", err)
	}
	if rep := verifyOK(t, l); rep.Events != 1 {
		t.Fatalf("events = %d, want 1", rep.Events)
	}
}

// A writer that holds the lock past the store's busy timeout (5 s) makes
// SQLite return SQLITE_BUSY; the event must still be written once the lock
// frees, not lost.
func TestAppendRetriesBusy(t *testing.T) {
	t.Parallel()
	l, db := newLog(t)
	hold, err := db.BeginTx(t.Context(), nil) // takes the write lock
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- l.Append(t.Context(), Event{Target: "instance", Action: "test.event", Result: "success"})
	}()
	select {
	case err := <-done:
		t.Fatalf("append finished while the lock was held: %v", err)
	case <-time.After(6 * time.Second): // past the 5 s busy timeout
	}
	if err := hold.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("append after the lock was freed: %v", err)
	}
	if rep := verifyOK(t, l); rep.Events != 1 {
		t.Fatalf("events = %d, want 1", rep.Events)
	}
}

// A lock held past the write bound ends Append with an error and no event,
// and frees the slot for the next one.
func TestAppendGivesUpAfterWriteBound(t *testing.T) {
	t.Parallel()
	l, db := newLog(t)
	l.wt = 200 * time.Millisecond
	hold, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := l.Append(t.Context(), Event{Target: "instance", Action: "test.event", Result: "success"}); err == nil {
		t.Fatal("append succeeded with the lock held past its bound")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("append took %v", d)
	}
	if len(l.slot) != 0 {
		t.Fatal("the slot was not released")
	}
	if err := hold.Rollback(); err != nil {
		t.Fatal(err)
	}
	appendN(t, l, 1)
	if rep := verifyOK(t, l); rep.Events != 1 {
		t.Fatalf("events = %d, want 1", rep.Events)
	}
}

// An Append queued behind a slow one outlives its own short deadline, up to
// the write bound, instead of losing its event.
func TestAppendQueuedPastDeadline(t *testing.T) {
	t.Parallel()
	l, _ := newLog(t)
	l.slot <- struct{}{}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- l.Append(ctx, Event{Target: "instance", Action: "test.event", Result: "success"}) }()
	<-ctx.Done()
	time.Sleep(100 * time.Millisecond)
	<-l.slot
	if err := <-done; err != nil {
		t.Fatalf("queued append: %v", err)
	}
}
