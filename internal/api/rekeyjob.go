package api

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"runtime/debug"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/vaultkeys"
)

// Making a new data key can take longer than a request may (R0.18, T212): it
// goes on beside the request, and its answer, which holds the new recovery key,
// waits for the session that asked. It is given out once, and forgotten after a
// while or when the desktop locks.
const (
	rekeyWait = 10 * time.Second // how long one request waits for it
	rekeyKeep = 10 * time.Minute // how long an answer that nobody fetched is kept
)

type rekeyJobs struct {
	mu  sync.Mutex
	job *rekeyJob
	// wait replaces rekeyWait in tests.
	wait time.Duration
}

type rekeyJob struct {
	session string
	done    chan struct{}
	answer  heldAnswer
	expire  *time.Timer
}

// heldAnswer is a response kept in memory. Nothing formats or logs it.
type heldAnswer struct {
	header http.Header
	status int
	body   bytes.Buffer
	// keep: it holds a recovery key that exists nowhere else.
	keep bool
}

func (a *heldAnswer) Header() http.Header { return a.header }

func (a *heldAnswer) WriteHeader(status int) {
	if a.status == 0 {
		a.status = status
	}
}

func (a *heldAnswer) Write(p []byte) (int, error) {
	a.WriteHeader(http.StatusOK)
	return a.body.Write(p)
}

// drop forgets an answer that waits. What is still being made goes on, and
// nobody gets its answer.
func (j *rekeyJobs) drop() {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.job != nil {
		j.forget(j.job)
	}
}

// forget clears job's answer once it is there; j.mu is held.
func (j *rekeyJobs) forget(job *rekeyJob) {
	job.session = ""
	select {
	case <-job.done:
		clear(job.answer.body.Bytes())
		if job.expire != nil {
			job.expire.Stop()
		}
		if j.job == job {
			j.job = nil
		}
	default:
	}
}

// dropSession forgets the answer that waits for a session which has ended.
func (j *rekeyJobs) dropSession(session string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.job != nil && session != "" && j.job.session == session {
		j.forget(j.job)
	}
}

// start runs do beside the request, unless one is under way or a recovery key of
// the last one still waits. Any other answer nobody fetched gives way.
func (j *rekeyJobs) start(session string, do func(http.ResponseWriter)) *rekeyJob {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.job != nil {
		select {
		case <-j.job.done:
			if j.job.answer.keep {
				return nil
			}
			j.forget(j.job)
		default:
			return nil
		}
	}
	job := &rekeyJob{session: session, done: make(chan struct{}), answer: heldAnswer{header: http.Header{}}}
	j.job = job
	go func() {
		defer func() {
			j.mu.Lock()
			defer j.mu.Unlock()
			close(job.done)
			if job.session == "" { // dropped meanwhile
				j.forget(job)
				return
			}
			job.expire = time.AfterFunc(rekeyKeep, func() {
				j.mu.Lock()
				defer j.mu.Unlock()
				j.forget(job)
			})
		}()
		do(&job.answer)
	}()
	return job
}

// give waits a little for job and answers what became of it, once, or 202
// while it is under way.
func (j *rekeyJobs) give(ctx context.Context, w http.ResponseWriter, job *rekeyJob, session string) {
	wait := j.wait
	if wait == 0 {
		wait = rekeyWait
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-job.done:
	case <-ctx.Done():
		return // the answer waits for the next request
	case <-t.C:
		writeJSON(w, http.StatusAccepted, map[string]bool{"running": true})
		return
	}
	if ctx.Err() != nil {
		return // nobody would read it
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if job.session != session || session == "" || j.job != job {
		writeRekeyGone(w)
		return
	}
	for k, v := range job.answer.header {
		w.Header()[k] = v
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(max(job.answer.status, http.StatusOK))
	_, _ = w.Write(job.answer.body.Bytes())
	j.forget(job)
}

func writeRekeyGone(w http.ResponseWriter) {
	writeErrorCode(w, http.StatusNotFound, "no_result", "There is no answer to fetch here.")
}

func (h *vaultHandlers) startRekey(w http.ResponseWriter, r *http.Request) {
	live, _ := liveFrom(r.Context())
	// The body is read first: it is gone once this request ends.
	var body rekeyBody
	if !decodeJSON(w, r, &body) {
		return
	}
	// Whoever closes the page does not cut it short.
	bg := r.WithContext(context.WithoutCancel(r.Context()))
	job := h.rekeys.start(live.key, func(w http.ResponseWriter) {
		defer h.recoverRekey(bg, w)
		h.rekey(w, bg, body)
	})
	if job == nil {
		writeErrorCode(w, http.StatusConflict, "rekey_running", "A new data key is being made, or its answer was not fetched yet. Try again in 10 minutes.")
		return
	}
	h.rekeys.give(r.Context(), w, job, live.key)
}

// recoverRekey does what net/http does for a request that panics: one bad
// answer, not the end of the server. What went wrong may name a secret, so only
// its kind and place are kept.
func (h *vaultHandlers) recoverRekey(r *http.Request, w http.ResponseWriter) {
	p := recover()
	if p == nil {
		return
	}
	h.logger.Error("making a new data key", "panic", fmt.Sprintf("%T", p), "stack", string(debug.Stack()))
	sess, _ := sessionFrom(r.Context())
	_ = h.record(r.Context(), unsealAttempt{userID: sess.User.ID, ip: clientIP(r), action: vaultkeys.ActionRekey}, ResultFailure, 0)
	if a, ok := w.(*heldAnswer); ok {
		*a = heldAnswer{header: http.Header{}}
	}
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}

// recoveryShown is the page saying that it shows the new recovery key: an answer
// that was sent may still have reached nobody. The number is the data key's, so
// that a late word says nothing about a newer one.
func (h *vaultHandlers) recoveryShown(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Number int `json:"number"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if h.keys == nil {
		h.internalError(w, "recording that the recovery key was shown", errors.New("no vault key service configured"))
		return
	}
	if err := h.keys.RecoveryKeyShown(r.Context(), body.Number); err != nil {
		h.internalError(w, "recording that the recovery key was shown", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// rekeyResult answers the session that asked for a new data key how it went.
func (h *vaultHandlers) rekeyResult(w http.ResponseWriter, r *http.Request) {
	live, _ := liveFrom(r.Context())
	h.rekeys.mu.Lock()
	job := h.rekeys.job
	mine := job != nil && live.key != "" && job.session == live.key
	h.rekeys.mu.Unlock()
	if !mine {
		writeRekeyGone(w)
		return
	}
	h.rekeys.give(r.Context(), w, job, live.key)
}
