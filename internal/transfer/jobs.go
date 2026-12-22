package transfer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"time"
)

// Limits of the queue.
const (
	// runningPerOwner is how many jobs of one login run at once.
	runningPerOwner = 2
	// maxJobsPerOwner bounds one login's queue and history.
	maxJobsPerOwner = 50
	maxJobs         = 500
)

// States of a job.
const (
	StateQueued    = "queued"
	StateRunning   = "running"
	StateDone      = "done"
	StateFailed    = "failed"
	StateCancelled = "cancelled"
)

// ErrQueueFull is a login with too many unfinished jobs.
var ErrQueueFull = errors.New("too many transfers are waiting")

// Owner is who a job belongs to: one login in one workspace.
type Owner struct{ Session, User, Workspace string }

// Job is a job's state at one moment.
type Job struct {
	ID    string
	State string
	// Info is what the caller gave Add, unchanged.
	Info     any
	Progress Progress
	// Err is why the job ended early.
	Err     error
	Created time.Time
}

type job struct {
	owner  Owner
	view   Job
	req    Request
	ctx    context.Context
	cancel context.CancelFunc
}

func (j *job) finished() bool {
	return j.view.State == StateDone || j.view.State == StateFailed || j.view.State == StateCancelled
}

// Jobs queues and runs transfers.
type Jobs struct {
	mu     sync.Mutex
	list   []*job
	closed bool
	wg     sync.WaitGroup
	now    func() time.Time
}

// NewJobs returns an empty queue.
func NewJobs() *Jobs { return &Jobs{now: time.Now} }

// Add queues r for o. ctx carries the values the file systems need; the job
// does not end with it, only with Cancel, EndSession or Close.
func (q *Jobs) Add(ctx context.Context, o Owner, r Request, info any) (Job, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	mine, oldest := 0, -1
	for i, j := range q.list {
		if j.owner.Session != o.Session {
			continue
		}
		mine++
		if oldest < 0 && j.finished() {
			oldest = i
		}
	}
	if mine >= maxJobsPerOwner && oldest >= 0 {
		q.list = slices.Delete(q.list, oldest, oldest+1)
		mine--
	}
	if q.closed || mine >= maxJobsPerOwner || len(q.list) >= maxJobs {
		return Job{}, ErrQueueFull
	}
	var b [12]byte
	_, _ = rand.Read(b[:])
	j := &job{owner: o, req: r, view: Job{ID: hex.EncodeToString(b[:]), State: StateQueued, Info: info, Created: q.now()}}
	j.ctx, j.cancel = context.WithCancel(context.WithoutCancel(ctx))
	q.list = append(q.list, j)
	view := j.view
	q.startLocked(o.Session)
	return view, nil
}

// startLocked starts queued jobs of a session while it has room.
func (q *Jobs) startLocked(session string) {
	running := 0
	for _, j := range q.list {
		if j.owner.Session == session && j.view.State == StateRunning {
			running++
		}
	}
	for _, j := range q.list {
		if running >= runningPerOwner || q.closed {
			return
		}
		if j.owner.Session != session || j.view.State != StateQueued {
			continue
		}
		j.view.State = StateRunning
		running++
		q.wg.Add(1)
		go q.run(j)
	}
}

func (q *Jobs) run(j *job) {
	defer q.wg.Done()
	p, err := Run(j.ctx, j.req, func(p Progress) {
		q.mu.Lock()
		j.view.Progress = p
		q.mu.Unlock()
	})
	q.mu.Lock()
	defer q.mu.Unlock()
	j.view.Progress = p
	switch {
	case j.ctx.Err() != nil:
		j.view.State = StateCancelled
	case err != nil || p.Failed > 0:
		j.view.State, j.view.Err = StateFailed, err
	default:
		j.view.State = StateDone
	}
	j.cancel()
	j.req = Request{} // the file systems are not held for the history
	q.startLocked(j.owner.Session)
}

// List returns o's jobs, oldest first.
func (q *Jobs) List(o Owner) []Job {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := []Job{}
	for _, j := range q.list {
		if j.owner == o {
			out = append(out, j.view)
		}
	}
	return out
}

// Cancel ends o's job id. It reports whether there is one.
func (q *Jobs) Cancel(o Owner, id string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, j := range q.list {
		if j.owner != o || j.view.ID != id {
			continue
		}
		j.cancel()
		if j.view.State == StateQueued {
			j.view.State, j.req = StateCancelled, Request{}
		}
		return true
	}
	return false
}

// Clear forgets o's finished jobs.
func (q *Jobs) Clear(o Owner) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.list = slices.DeleteFunc(q.list, func(j *job) bool { return j.owner == o && j.finished() })
}

// EndSession cancels and forgets the session's jobs: logout or lock.
func (q *Jobs) EndSession(session string) {
	q.end(func(o Owner) bool { return o.Session == session })
}

func (q *Jobs) end(match func(Owner) bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.list = slices.DeleteFunc(q.list, func(j *job) bool {
		if !match(j.owner) {
			return false
		}
		j.cancel()
		return true
	})
}

// EndAll cancels and forgets every job.
func (q *Jobs) EndAll() { q.end(func(Owner) bool { return true }) }

// Close ends every job, refuses new ones and waits until ctx for the
// running ones.
func (q *Jobs) Close(ctx context.Context) {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	q.EndAll()
	done := make(chan struct{})
	go func() {
		q.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}
