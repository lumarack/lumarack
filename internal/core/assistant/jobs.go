package assistant

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Bounds on requests (T153).
const (
	requestTimeout = 3 * time.Minute
	keepFinished   = 10 * time.Minute
	maxRunning     = 4
	maxHeld        = 100
	maxPerHour     = 30
)

// The states of a request.
const (
	StateRunning   = "running"
	StateDone      = "done"
	StateFailed    = "failed"
	StateCancelled = "cancelled"
)

// Job is one request as its owner sees it. Text grows while it runs; it is
// the model's, and untrusted.
type Job struct {
	ID        string `json:"id"`
	State     string `json:"state"`
	Text      string `json:"text"`
	Error     string `json:"error,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

// Session is the login session a request belongs to.
type Session struct {
	Ref string
	// Valid says whether it still is: not expired, its user not disabled.
	Valid func(context.Context) bool
}

type job struct {
	Job
	userID, workspaceID string
	// provider is the ID of the one that was asked.
	provider string
	// session is the session that asked; its end stops the request.
	session  Session
	text     strings.Builder
	finished time.Time
	cancel   context.CancelFunc
}

// jobs holds the requests in memory: questions and answers are never stored.
type jobs struct {
	mu   sync.Mutex
	byID map[string]*job
	// sent are the times of each user's requests in the last hour, and day
	// those of each provider in the last day. A restart forgets them.
	sent map[string][]time.Time
	day  map[string][]time.Time
	// generation counts configuration changes.
	generation int
	// refused is when a user's refusal was last recorded.
	refused map[string]time.Time
}

// admit applies the limits and adds j.
func (js *jobs) admit(now time.Time, daily, generation int, j *job) error {
	js.mu.Lock()
	defer js.mu.Unlock()
	if generation != js.generation {
		return ErrChanged
	}
	running := 0
	for id, o := range js.byID {
		switch {
		case o.State == StateRunning:
			if o.userID == j.userID {
				return ErrBusy
			}
			running++
		case now.Sub(o.finished) > keepFinished:
			delete(js.byID, id)
		}
	}
	if running >= maxRunning || len(js.byID) >= maxHeld {
		return ErrBusy
	}
	if js.sent == nil {
		js.sent, js.day = map[string][]time.Time{}, map[string][]time.Time{}
	}
	recent := func(ts []time.Time, within time.Duration) []time.Time {
		i := 0
		for i < len(ts) && now.Sub(ts[i]) >= within {
			i++
		}
		return ts[i:]
	}
	day := recent(js.day[j.provider], 24*time.Hour)
	mine := recent(js.sent[j.userID], time.Hour)
	if len(mine) >= maxPerHour || len(day) >= daily {
		return ErrLimit
	}
	js.sent[j.userID] = append(mine, now)
	js.day[j.provider] = append(day, now)
	js.byID[j.ID] = j
	return nil
}

// get returns the caller's job, or nil. The caller holds js.mu.
func (js *jobs) get(userID, workspaceID, id string) *job {
	j := js.byID[id]
	if j == nil || subtle.ConstantTimeCompare([]byte(j.userID), []byte(userID)) != 1 || j.workspaceID != workspaceID {
		return nil
	}
	return j
}

// changed stops the requests to a provider that was changed or removed, and
// refuses those that were being started meanwhile.
func (js *jobs) changed(provider string) {
	js.mu.Lock()
	defer js.mu.Unlock()
	js.generation++
	for _, j := range js.byID {
		if j.provider == provider {
			js.stop(j)
		}
	}
}

// stop cancels a running request. The caller holds js.mu.
func (js *jobs) stop(j *job) {
	if j.State == StateRunning {
		j.State, j.finished = StateCancelled, time.Now()
		j.cancel()
	}
}

// EndSession stops and forgets the requests of a session that ended: logout
// and Lock (T150).
func (s *Service) EndSession(ref string) {
	s.jobs.mu.Lock()
	defer s.jobs.mu.Unlock()
	for id, j := range s.jobs.byID {
		if j.session.Ref == ref {
			s.jobs.stop(j)
			delete(s.jobs.byID, id)
		}
	}
}

// unsealed refuses while the vault is sealed, with a key or without one.
func (s *Service) unsealed(ctx context.Context) error {
	st, err := s.Vault.Status(ctx)
	if err != nil {
		return fmt.Errorf("reading the vault's state: %w", err)
	}
	if st.State != vault.StateUnsealed {
		return vault.ErrSealed
	}
	return nil
}

// refusal records a request refused for rights or limits, once a minute for
// each user and reason.
func (s *Service) refusal(ctx context.Context, userID, workspaceID string, err error) error {
	reason := ""
	switch {
	case errors.Is(err, ErrNotFound):
		reason = "not permitted"
	case errors.Is(err, ErrLimit):
		reason = "limit"
	default:
		return err
	}
	now := s.now()
	s.jobs.mu.Lock()
	k := userID + "\x00" + reason
	recent := now.Sub(s.jobs.refused[k]) < time.Minute
	if s.jobs.refused == nil || len(s.jobs.refused) > 1000 {
		s.jobs.refused = map[string]time.Time{}
	}
	if !recent {
		s.jobs.refused[k] = now
	}
	s.jobs.mu.Unlock()
	if recent {
		return err
	}
	if aerr := s.Audit.Append(ctx, audit.Event{UserID: userID, WorkspaceID: workspaceID, Target: "assistant",
		Action: ActionRequest, Result: "denied", Details: map[string]any{"reason": reason}}); aerr != nil {
		return errors.Join(err, fmt.Errorf("recording the refusal: %w", aerr))
	}
	return err
}

// Start sends what Preview showed, named by its hash, and returns at once.
// The answer is read with Job. session is the caller's.
func (s *Service) Start(ctx context.Context, userID, workspaceID string, session Session, in Input, hash string) (Job, error) {
	s.jobs.mu.Lock()
	generation := s.jobs.generation
	s.jobs.mu.Unlock()
	cfg, err := s.chosen(ctx, in.ProviderID)
	if err != nil {
		return Job{}, err
	}
	if err := s.unsealed(ctx); err != nil {
		return Job{}, err
	}
	p, err := s.build(ctx, cfg, userID, workspaceID, in)
	if err != nil {
		return Job{}, s.refusal(ctx, userID, workspaceID, err)
	}
	if subtle.ConstantTimeCompare([]byte(p.Hash), []byte(hash)) != 1 {
		return Job{}, ErrChanged
	}
	var key []byte
	if cfg.secretID != "" {
		if key, err = s.Vault.BoundSecret(ctx, s.DB, cfg.secretID, keyBinding(cfg.Provider, cfg.BaseURL)); err != nil {
			return Job{}, fmt.Errorf("reading the provider key: %w", err)
		}
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return Job{}, fmt.Errorf("naming the request: %w", err)
	}
	// The request outlives the call that started it, within its own limit.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
	j := &job{Job: Job{ID: hex.EncodeToString(id), State: StateRunning}, userID: userID, workspaceID: workspaceID,
		provider: cfg.ID, session: session, cancel: cancel}
	fail := func(err error) (Job, error) {
		cancel()
		clear(key)
		return Job{}, err
	}
	if err := s.jobs.admit(s.now(), cfg.DailyLimit, generation, j); err != nil {
		return fail(s.refusal(ctx, userID, workspaceID, err))
	}
	// Recorded before anything leaves: who, which provider and which hosts,
	// never the text (T149).
	if err := s.Audit.Append(ctx, audit.Event{UserID: userID, WorkspaceID: workspaceID, Target: "assistant:" + j.ID,
		Action: ActionRequest, Result: "success", Details: map[string]any{"kind": in.Kind, "provider": cfg.Provider, "name": cfg.Name,
			"address": cfg.BaseURL, "model": cfg.Model, "hosts": p.hosts, "bytes": len(p.Message),
			"redacted": p.Redacted}}); err != nil {
		s.jobs.mu.Lock()
		delete(s.jobs.byID, j.ID)
		s.jobs.mu.Unlock()
		return fail(fmt.Errorf("recording the request: %w", err))
	}
	view := j.Job
	go s.run(rctx, j, cfg, p, key)
	return view, nil
}

func (s *Service) run(ctx context.Context, j *job, cfg Config, p Preview, key []byte) {
	defer j.cancel()
	defer clear(key)
	done := make(chan struct{})
	defer close(done)
	go s.watch(ctx, j, done)
	truncated, err := s.ask(ctx, cfg, p, key, func(text string) error {
		s.jobs.mu.Lock()
		defer s.jobs.mu.Unlock()
		if j.text.Len()+len(text) > maxAnswerBytes {
			return errTooLong
		}
		j.text.WriteString(text)
		return nil
	})
	s.record(context.WithoutCancel(ctx), j, s.finish(ctx, j, truncated, err))
}

// watch stops a running request when the vault seals, its session ends or its
// owner loses the right to connect, none of which the request would notice
// itself.
func (s *Service) watch(ctx context.Context, j *job, done <-chan struct{}) {
	t := time.NewTicker(s.recheck)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
		}
		if s.unsealed(ctx) != nil || !j.session.Valid(ctx) || s.Authz.AuthorizeSomeHost(ctx, j.userID, rbac.PermConnect, j.workspaceID) != nil {
			s.jobs.mu.Lock()
			s.jobs.stop(j)
			s.jobs.mu.Unlock()
			return
		}
	}
}

// record writes how a request ended, never its text.
func (s *Service) record(ctx context.Context, j *job, state string) {
	result := "success"
	if state != StateDone {
		result = "failure"
	}
	if err := s.Audit.Append(ctx, audit.Event{UserID: j.userID, WorkspaceID: j.workspaceID, Target: "assistant:" + j.ID,
		Action: ActionAnswer, Result: result, Details: map[string]any{"state": state}}); err != nil {
		slog.ErrorContext(ctx, "recording an assistant answer", "error", err)
	}
}

func (s *Service) finish(ctx context.Context, j *job, truncated bool, err error) string {
	s.jobs.mu.Lock()
	defer s.jobs.mu.Unlock()
	j.finished = s.now()
	switch {
	case j.State != StateRunning:
		// Cancelled.
	case err == nil:
		j.State, j.Truncated = StateDone, truncated
	default:
		j.State = StateFailed
		var f failure
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			j.Error = "The provider did not finish in time."
		case errors.Is(ctx.Err(), context.Canceled):
			j.State = StateCancelled
		case errors.As(err, &f):
			j.Error = f.Error()
		default:
			j.Error = "The request failed."
		}
		if errors.Is(err, errRefused) {
			j.text.Reset() // a declined answer is not shown in part
		}
	}
	return j.State
}

// Job returns the caller's request.
func (s *Service) Job(userID, workspaceID, id string) (Job, error) {
	s.jobs.mu.Lock()
	defer s.jobs.mu.Unlock()
	j := s.jobs.get(userID, workspaceID, id)
	if j == nil {
		return Job{}, ErrNotFound
	}
	view := j.Job
	view.Text = j.text.String()
	return view, nil
}

// Cancel stops the caller's request.
func (s *Service) Cancel(userID, workspaceID, id string) error {
	s.jobs.mu.Lock()
	defer s.jobs.mu.Unlock()
	j := s.jobs.get(userID, workspaceID, id)
	if j == nil {
		return ErrNotFound
	}
	if j.State == StateRunning {
		j.State, j.finished = StateCancelled, s.now()
		j.cancel()
	}
	return nil
}
