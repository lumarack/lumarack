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
	// runningPerUser is how many jobs of one user run at once.
	runningPerUser = 2
	// maxJobsPerUser bounds one user's queue and history.
	maxJobsPerUser = 50
	maxJobs        = 500
	// historyLife is how long a finished job is kept.
	historyLife = time.Hour
	// endWait is how long ending a login waits for its jobs to clean up.
	endWait = 5 * time.Second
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
	finishedAt time.Time
	// done is closed when a started job's goroutine ended.
	done   chan struct{}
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
	ended  func(Job)
}

// NewJobs returns an empty queue. ended, if not nil, is told of every job
// that ran, for the log; it must not call back into the queue.
func NewJobs(ended func(Job)) *Jobs { return &Jobs{now: time.Now, ended: ended} }

// Add queues r for o. ctx carries the values the file systems need; the job
// does not end with it, only with Cancel, EndSession or Close.
func (q *Jobs) Add(ctx context.Context, o Owner, r Request, info any) (Job, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	old := q.now().Add(-historyLife)
	q.list = slices.DeleteFunc(q.list, func(j *job) bool { return j.finished() && j.finishedAt.Before(old) })
	// A full queue makes room by forgetting the oldest finished job: the
	// user's own first, then anyone's.
	evict := func(match func(*job) bool) {
		if i := slices.IndexFunc(q.list, func(j *job) bool { return j.finished() && match(j) }); i >= 0 {
			q.list = slices.Delete(q.list, i, i+1)
		}
	}
	mine := func() (n int) {
		for _, j := range q.list {
			if j.owner.User == o.User {
				n++
			}
		}
		return n
	}
	if mine() >= maxJobsPerUser {
		evict(func(j *job) bool { return j.owner.User == o.User })
	}
	if len(q.list) >= maxJobs {
		evict(func(*job) bool { return true })
	}
	if q.closed || mine() >= maxJobsPerUser || len(q.list) >= maxJobs {
		return Job{}, ErrQueueFull
	}
	var b [12]byte
	_, _ = rand.Read(b[:])
	j := &job{owner: o, req: r, view: Job{ID: hex.EncodeToString(b[:]), State: StateQueued, Info: info, Created: q.now()}}
	j.ctx, j.cancel = context.WithCancel(context.WithoutCancel(ctx))
	q.list = append(q.list, j)
	view := j.view
	q.startLocked(o.User)
	return view, nil
}

// startLocked starts queued jobs of a user while there is room.
func (q *Jobs) startLocked(user string) {
	running := 0
	for _, j := range q.list {
		if j.owner.User == user && j.view.State == StateRunning {
			running++
		}
	}
	for _, j := range q.list {
		if running >= runningPerUser || q.closed {
			return
		}
		if j.owner.User != user || j.view.State != StateQueued {
			continue
		}
		j.view.State, j.done = StateRunning, make(chan struct{})
		running++
		q.wg.Add(1)
		go q.run(j)
	}
}

func (q *Jobs) run(j *job) {
	defer q.wg.Done()
	defer close(j.done)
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
	j.finishedAt = q.now()
	j.req = Request{} // the file systems are not held for the history
	if q.ended != nil {
		q.ended(j.view)
	}
	q.startLocked(j.owner.User)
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
			j.view.State, j.req, j.finishedAt = StateCancelled, Request{}, q.now()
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

// EndSession cancels and forgets the session's jobs: logout or lock. wait
// returns once they removed their partial files, or after a few seconds; call
// it before closing what those are in.
func (q *Jobs) EndSession(session string) (wait func()) {
	return q.end(func(o Owner) bool { return o.Session == session })
}

func (q *Jobs) end(match func(Owner) bool) (wait func()) {
	q.mu.Lock()
	var running []chan struct{}
	var users []string
	q.list = slices.DeleteFunc(q.list, func(j *job) bool {
		if !match(j.owner) {
			return false
		}
		j.cancel()
		if j.view.State == StateRunning {
			running = append(running, j.done)
		}
		users = append(users, j.owner.User)
		return true
	})
	for _, u := range users {
		q.startLocked(u)
	}
	q.mu.Unlock()
	return func() {
		late := time.After(endWait)
		for _, done := range running {
			select {
			case <-done:
			case <-late:
				return
			}
		}
	}
}

// EndAll cancels and forgets every job.
func (q *Jobs) EndAll() (wait func()) { return q.end(func(Owner) bool { return true }) }

// Close ends every job, refuses new ones and waits until ctx for the
// running ones.
func (q *Jobs) Close(ctx context.Context) {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	q.EndAll()()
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
