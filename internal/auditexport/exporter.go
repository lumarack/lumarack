// Package auditexport streams the audit log to outside receivers: JSON
// lines in a file or on stdout, and RFC 5424 syslog over TLS or UDP
// (T7.1c).
//
// The audit log stays the source of truth. Each sink pulls events from
// the database after a persisted cursor and stores the cursor only after
// a batch was written, so delivery is at least once and nothing in here
// ever blocks or drops an audit write (G4, T56).
package auditexport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
)

// Source is the audit log as the exporter reads it.
type Source interface {
	Records(ctx context.Context, after int64, limit int) ([]audit.Record, error)
	ExportCursor(ctx context.Context, key string) (int64, error)
	SetExportCursor(ctx context.Context, key string, seq int64) error
}

// Sink writes batches of events to one destination.
type Sink interface {
	// Kind is a fixed name: "file", "stdout" or "syslog". It is the only
	// metrics label the sink gives (T55).
	Kind() string
	// Destination names where events go (a path or an address); it keys
	// the cursor and is never a secret.
	Destination() string
	// Write delivers the batch, in order, or returns an error, in which
	// case the whole batch is retried.
	Write(ctx context.Context, recs []audit.Record) error
	// Close releases the sink's resources.
	Close() error
}

// CursorKey is the instance_settings key of a destination's cursor: a new
// destination starts from the first event.
func CursorKey(s Sink) string {
	sum := sha256.Sum256([]byte(s.Kind() + "\x00" + s.Destination()))
	return "audit_export_cursor." + s.Kind() + "." + hex.EncodeToString(sum[:8])
}

// Defaults of the export loop.
const (
	batchSize    = 500
	pollInterval = time.Second
	minBackoff   = time.Second
	maxBackoff   = time.Minute
	// FinalPassTimeout bounds the last pass at shutdown.
	FinalPassTimeout = 5 * time.Second
)

// Stats is one sink's state for the metrics listener.
type Stats struct {
	Kind        string
	Seq         int64
	Errors      uint64
	LastSuccess time.Time
}

type sinkState struct {
	sink   Sink
	key    string
	seq    atomic.Int64
	errors atomic.Uint64
	last   atomic.Int64 // unix nanoseconds of the last successful write
}

// Exporter runs one loop per sink.
type Exporter struct {
	src    Source
	sinks  []*sinkState
	logger *slog.Logger
	now    func() time.Time
	poll   time.Duration
	minBO  time.Duration
}

// New returns an exporter for the sinks. It does nothing until Run.
func New(src Source, logger *slog.Logger, sinks ...Sink) *Exporter {
	e := &Exporter{src: src, logger: logger, now: time.Now, poll: pollInterval, minBO: minBackoff}
	for _, s := range sinks {
		e.sinks = append(e.sinks, &sinkState{sink: s, key: CursorKey(s)})
	}
	return e
}

// Stats returns every sink's state.
func (e *Exporter) Stats() []Stats {
	out := make([]Stats, 0, len(e.sinks))
	for _, s := range e.sinks {
		st := Stats{Kind: s.sink.Kind(), Seq: s.seq.Load(), Errors: s.errors.Load()}
		if n := s.last.Load(); n != 0 {
			st.LastSuccess = time.Unix(0, n)
		}
		out = append(out, st)
	}
	return out
}

// Run exports until ctx is cancelled, then makes one last pass bounded by
// FinalPassTimeout, so the newest events (such as shutdown events) go out
// too, and closes the sinks.
func (e *Exporter) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, s := range e.sinks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e.loop(ctx, s) {
				e.finalPass(ctx, s)
			}
			if err := s.sink.Close(); err != nil {
				e.logger.Warn("closing audit export sink", "sink", s.sink.Kind(), "err", err)
			}
		}()
	}
	wg.Wait()
}

// finalPass exports what is left after ctx ended, bounded by
// FinalPassTimeout.
func (e *Exporter) finalPass(ctx context.Context, s *sinkState) {
	final, cancel := context.WithTimeout(context.WithoutCancel(ctx), FinalPassTimeout)
	defer cancel()
	for final.Err() == nil {
		n, err := e.pass(final, s)
		if err != nil || n < batchSize {
			return
		}
	}
}

// loop loads the cursor, then passes until ctx ends, waiting poll after a
// short batch and backing off after an error. It reports whether the
// cursor was loaded, without which no final pass may run.
func (e *Exporter) loop(ctx context.Context, s *sinkState) bool {
	backoff := e.minBO
	for {
		seq, err := e.src.ExportCursor(ctx, s.key)
		if err == nil {
			s.seq.Store(seq)
			break
		}
		e.logger.Warn("reading audit export cursor", "sink", s.sink.Kind(), "err", err)
		if !sleep(ctx, backoff) {
			return false
		}
		backoff = min(backoff*2, maxBackoff)
	}
	e.logger.Info("audit export on", "sink", s.sink.Kind(), "destination", s.sink.Destination(), "after_seq", s.seq.Load())
	backoff = e.minBO
	for ctx.Err() == nil {
		n, err := e.pass(ctx, s)
		if err != nil {
			if ctx.Err() != nil {
				return true
			}
			s.errors.Add(1)
			e.logger.Warn("audit export failed; retrying", "sink", s.sink.Kind(), "after_seq", s.seq.Load(),
				"retry_in", backoff.String(), "err", err)
			if !sleep(ctx, backoff) {
				return true
			}
			backoff = min(backoff*2, maxBackoff)
			continue
		}
		backoff = e.minBO
		if n < batchSize && !sleep(ctx, e.poll) {
			return true
		}
	}
	return true
}

// pass exports one batch after the cursor and returns its size.
func (e *Exporter) pass(ctx context.Context, s *sinkState) (int, error) {
	recs, err := e.src.Records(ctx, s.seq.Load(), batchSize)
	if err != nil || len(recs) == 0 {
		return 0, err
	}
	if err := s.sink.Write(ctx, recs); err != nil {
		return 0, err
	}
	last := recs[len(recs)-1].Seq
	s.seq.Store(last)
	s.last.Store(e.now().UnixNano())
	// The batch is out; a failed store only means it may be sent again
	// after a restart (at least once).
	// It is stored even when ctx just ended, so a stop right after a write
	// does not resend the batch.
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), FinalPassTimeout)
	defer cancel()
	if err := e.src.SetExportCursor(sctx, s.key, last); err != nil {
		e.logger.Warn("storing audit export cursor", "sink", s.sink.Kind(), "seq", last, "err", err)
	}
	return len(recs), nil
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
