package discovery

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// Gate is waited on before every connection attempt or datagram.
type Gate interface {
	Wait(ctx context.Context) error
}

// Prober probes one address (T5.3 Decision 1). It is implemented in
// internal/bmc/discovery, which owns the network code (AGENTS.md rule 1).
// It calls gate.Wait before each dial and datagram, sends only the fixed
// probes, and returns when ctx ends with every connection it opened
// closed. An error means nothing usable was seen.
type Prober interface {
	Probe(ctx context.Context, addr netip.Addr, gate Gate) (Evidence, error)
}

// Limits bound one scan (T5.3 Decision 3). Zero fields take the defaults.
type Limits struct {
	// Workers is the number of addresses probed at once (32).
	Workers int
	// PerSecond is the scan's own rate of connection attempts (100).
	PerSecond int
	// PerAddress bounds one address's probes (20 s), PerScan the whole
	// scan (10 min).
	PerAddress, PerScan time.Duration
}

func (l Limits) withDefaults() Limits {
	// Larger values are clamped to Decision 3's ceilings.
	if l.Workers <= 0 || l.Workers > 32 {
		l.Workers = 32
	}
	if l.PerSecond <= 0 || l.PerSecond > 100 {
		l.PerSecond = 100
	}
	if l.PerAddress <= 0 {
		l.PerAddress = 20 * time.Second
	}
	if l.PerScan <= 0 {
		l.PerScan = 10 * time.Minute
	}
	return l
}

// Scan statuses.
const (
	StatusDone      = "done"
	StatusCancelled = "cancelled"
	StatusTimedOut  = "timed_out"
)

// Progress is a scan's state so far.
type Progress struct {
	Total, Scanned, Found int
}

// Result is a finished scan: its status and the rows of the addresses
// that answered, sorted by address. A cancelled or timed-out scan keeps
// the rows it had.
type Result struct {
	Status string
	Progress
	Rows []Row
}

var errScanTimeout = errors.New("scan timed out")

// Scan probes the plan's addresses with lim's bounds. Every connection
// attempt waits on the scan's own rate and then on each of shared (the
// instance-wide rate). progress, if set, is called from Scan's goroutine
// after each address. Scan returns once every probe has returned, so no
// probe outlives it; cancelling ctx stops new probes at once.
func Scan(ctx context.Context, pl Plan, pr Prober, lim Limits, shared []Gate, progress func(Progress)) Result {
	lim = lim.withDefaults()
	sctx, cancel := context.WithTimeoutCause(ctx, lim.PerScan, errScanTimeout)
	defer cancel()
	gate := gates(append([]Gate{NewBucket(lim.PerSecond, nil, nil)}, shared...))

	addrs := make(chan netip.Addr)
	type found struct {
		row Row
		ok  bool
	}
	out := make(chan found)
	var wg sync.WaitGroup
	for range lim.Workers {
		wg.Go(func() {
			for a := range addrs {
				actx, acancel := context.WithTimeout(sctx, lim.PerAddress)
				ev, err := pr.Probe(actx, a, gate)
				acancel()
				if sctx.Err() != nil {
					continue // cut short: not scanned
				}
				var f found
				if err == nil {
					f.row, f.ok = Fingerprint(a, ev)
				}
				out <- f
			}
		})
	}
	go func() {
		defer close(addrs)
		for a := range pl.Addrs() {
			select {
			case addrs <- a:
			case <-sctx.Done():
				return
			}
		}
	}()
	go func() {
		wg.Wait()
		close(out)
	}()

	res := Result{Progress: Progress{Total: pl.Total}}
	for f := range out {
		res.Scanned++
		if f.ok {
			res.Found++
			res.Rows = append(res.Rows, f.row)
		}
		if progress != nil {
			progress(res.Progress)
		}
	}
	slices.SortFunc(res.Rows, func(a, b Row) int {
		return netip.MustParseAddr(a.Address).Compare(netip.MustParseAddr(b.Address))
	})
	res.Status = StatusDone
	if sctx.Err() != nil && res.Scanned < res.Total {
		res.Status = StatusCancelled
		if errors.Is(context.Cause(sctx), errScanTimeout) {
			res.Status = StatusTimedOut
		}
	}
	return res
}

// gates waits on each gate in turn.
type gates []Gate

func (g gates) Wait(ctx context.Context) error {
	for _, x := range g {
		if err := x.Wait(ctx); err != nil {
			return err
		}
	}
	return nil
}

// Bucket spaces waiters 1/perSecond apart, with no burst. It is safe for
// concurrent use; one Bucket shared by every scan is the instance-wide
// rate.
type Bucket struct {
	mu    sync.Mutex
	every time.Duration
	next  time.Time
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

// NewBucket returns a bucket of perSecond attempts a second. now and
// sleep are for tests; nil means the real clock.
func NewBucket(perSecond int, now func() time.Time, sleep func(context.Context, time.Duration) error) *Bucket {
	if now == nil {
		now = time.Now
	}
	if sleep == nil {
		sleep = sleepCtx
	}
	return &Bucket{every: time.Second / time.Duration(max(perSecond, 1)), now: now, sleep: sleep}
}

// Wait reserves the next slot and sleeps until it, or until ctx ends.
func (b *Bucket) Wait(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.mu.Lock()
	now := b.now()
	if b.next.Before(now) {
		b.next = now
	}
	at := b.next
	b.next = at.Add(b.every)
	b.mu.Unlock()
	if d := at.Sub(now); d > 0 {
		return b.sleep(ctx, d)
	}
	return nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
