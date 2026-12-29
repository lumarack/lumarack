package alerts

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/notify"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/redfish"
	"github.com/lumarack/lumarack/internal/core/servertools"
	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/id"
)

func jitter(maximum time.Duration) time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maximum)))
	if err != nil {
		return maximum / 2
	}
	return time.Duration(n.Int64())
}

// Start checks hosts until Close.
func (s *Service) Start(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return
	}
	s.started = true
	s.base, s.stop = context.WithCancel(context.WithoutCancel(ctx))
	base := s.base
	s.wg.Go(func() {
		t := time.NewTicker(tickEvery)
		defer t.Stop()
		for {
			s.Tick(base)
			select {
			case <-base.Done():
				return
			case <-t.C:
			}
		}
	})
}

// Close ends the checks under way and waits for them.
func (s *Service) Close() {
	s.mu.Lock()
	stop := s.stop
	s.started = true
	s.mu.Unlock()
	if stop != nil {
		stop()
	}
	s.wg.Wait()
}

// Tick looks for due hosts in every workspace and begins their checks.
func (s *Service) Tick(ctx context.Context) {
	if s.cfg.Ready != nil && !s.cfg.Ready(ctx) {
		return // a gap in the rounds, which the next one tells
	}
	rows, err := s.cfg.DB.QueryContext(ctx, `SELECT workspace_id FROM alert_settings WHERE enabled = 1 ORDER BY workspace_id`)
	if err != nil {
		if ctx.Err() == nil {
			s.cfg.Logger.Error("reading the alerts", "err", err)
		}
		return
	}
	var spaces []string
	for rows.Next() {
		var ws string
		if rows.Scan(&ws) == nil {
			spaces = append(spaces, ws)
		}
	}
	_ = rows.Close()
	var all [][]job
	for _, ws := range spaces {
		if ctx.Err() != nil {
			return
		}
		list, err := s.round(ctx, ws)
		if err != nil && ctx.Err() == nil {
			s.cfg.Logger.Error("checking hosts", "workspace", ws, "err", err)
		}
		all = append(all, list)
	}
	over := time.NewTimer(tickFor)
	defer over.Stop()
	// One host of each workspace in turn, so that a large one keeps no small
	// one waiting; what does not fit comes first at the next tick.
	for i, more := 0, true; more; i++ {
		more = false
		for _, list := range all {
			if i >= len(list) {
				continue
			}
			more = true
			select {
			case s.slots <- struct{}{}:
			case <-over.C:
				return
			case <-ctx.Done():
				return
			}
			s.begin(ctx, list[i])
		}
	}
}

// job is one check to make.
type job struct {
	ws string
	st Settings
	h  host
	hw map[string][]redfish.Row
}

// begin checks a host in the slot its caller took.
func (s *Service) begin(ctx context.Context, j job) {
	s.mu.Lock()
	taken := s.busy[j.h.id]
	s.busy[j.h.id] = true
	s.mu.Unlock()
	if taken {
		<-s.slots
		return
	}
	s.wg.Go(func() {
		defer func() {
			s.mu.Lock()
			delete(s.busy, j.h.id)
			s.mu.Unlock()
			<-s.slots
		}()
		cctx, cancel := context.WithTimeout(ctx, checkFor)
		defer cancel()
		err := s.check(cctx, j.ws, j.st, j.h, j.hw)
		if err == nil || ctx.Err() != nil {
			return
		}
		s.cfg.Logger.Error("checking a host", "host", j.h.id, "err", err)
		// What could not be recorded must not be tried again at every tick.
		s.later(ctx, j.h.id, Interval)
	})
}

func (s *Service) later(ctx context.Context, hostID string, d time.Duration) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	if _, err := s.cfg.DB.ExecContext(ctx, `UPDATE alert_hosts SET next_at = ? WHERE host_id = ?`, s.cfg.Now().Add(d).UTC().Format(timeFormat), hostID); err != nil {
		s.cfg.Logger.Error("putting a check off", "host", hostID, "err", err)
	}
}

// may asks whether the checks of a workspace may run now, and why not.
func (s *Service) may(ctx context.Context, ws string, st Settings) (string, error) {
	v, err := s.cfg.Vault.Status(ctx)
	if err != nil {
		return "", fmt.Errorf("reading vault status: %w", err)
	}
	if v.State != vault.StateUnsealed {
		return PausedSealed, nil
	}
	return s.ownerLost(ctx, ws, st.OwnerID)
}

// ownerLost is PausedOwner once the admin the checks run for is no workspace
// admin any more or not active (T202).
func (s *Service) ownerLost(ctx context.Context, ws, owner string) (string, error) {
	err := s.mayManage(ctx, owner, ws)
	if errors.Is(err, rbac.ErrForbidden) || errors.Is(err, rbac.ErrNotMember) {
		return PausedOwner, nil
	}
	if err != nil {
		return "", fmt.Errorf("checking the admin: %w", err)
	}
	if s.cfg.Users != nil {
		err := s.cfg.Users.Unattended(ctx, owner)
		if errors.Is(err, auth.ErrInactive) {
			return PausedOwner, nil
		}
		if err != nil {
			return "", fmt.Errorf("reading the admin's account: %w", err)
		}
	}
	return "", nil
}

// round looks after one workspace and lists the checks that are due.
func (s *Service) round(ctx context.Context, ws string) ([]job, error) {
	st, err := settings(ctx, s.cfg.DB, ws)
	if err != nil {
		return nil, err
	}
	now := s.cfg.Now()
	why, err := s.may(ctx, ws, st)
	if err != nil {
		return nil, err
	}
	if why != "" {
		s.unsteady(ws)
		return nil, s.pause(ctx, ws, st, why, now)
	}
	if st.PausedReason != "" || !st.LastRound.IsZero() && now.Sub(st.LastRound) > longGap {
		s.unsteady(ws)
		if err := s.resume(ctx, ws, st, now); err != nil {
			return nil, err
		}
	}
	if now.Sub(st.LastRound) >= time.Minute {
		if _, err := s.cfg.DB.ExecContext(ctx, `UPDATE alert_settings SET last_round_at = ? WHERE workspace_id = ?`, s.now(), ws); err != nil {
			return nil, fmt.Errorf("recording a round: %w", err)
		}
	}
	if err := s.summary(ctx, ws, now); err != nil {
		return nil, err
	}
	return s.dueHosts(ctx, ws, st, now)
}

func (s *Service) unsteady(ws string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.steady, ws)
	delete(s.behind, ws)
}

// keepsUp tells once when hosts wait so long for their check that every answer
// is old before the next one comes (T206).
func (s *Service) keepsUp(ctx context.Context, ws string, st Settings, now time.Time, due []host, next map[string]time.Time) error {
	s.mu.Lock()
	since, known := s.steady[ws]
	if !known {
		since = now
		s.steady[ws] = now
	}
	waiting := 0
	for _, h := range due {
		from := next[h.id]
		if from.Before(since) {
			from = since
		}
		if now.Sub(from) > longGap {
			waiting++
		}
	}
	was := s.behind[ws]
	s.behind[ws] = waiting > 0
	s.mu.Unlock()
	if waiting == 0 || was {
		return nil
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		ev := event(ActionBehind, "", ws, "workspace:"+ws)
		ev.Result, ev.Details["hosts"] = "failure", waiting
		if err := s.cfg.Audit.AppendTx(ctx, tx, ev); err != nil {
			return err
		}
		return s.cfg.Outbox.EnqueueTx(ctx, tx, ws, notify.Item{Event: notify.EventPaused, At: now,
			What: "The checks cannot keep up: " + strconv.Itoa(waiting) + " hosts have waited more than 15 minutes for theirs"}, "", s.quiet(st, now))
	})
}

// pause records once that nothing is checked any more. Losing the admin is told
// at once; a sealed vault holds the channels' addresses too, so that is told
// when it is over, and on the page before.
func (s *Service) pause(ctx context.Context, ws string, st Settings, why string, now time.Time) error {
	if st.PausedReason == why {
		return nil
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE alert_settings SET paused_reason = ?, paused_since = ? WHERE workspace_id = ?`, why, s.now(), ws); err != nil {
			return fmt.Errorf("pausing the checks: %w", err)
		}
		ev := event(ActionPause, "", ws, "workspace:"+ws)
		ev.Details["reason"], ev.Details["owner"] = why, st.OwnerID
		if err := s.cfg.Audit.AppendTx(ctx, tx, ev); err != nil {
			return err
		}
		if why != PausedOwner {
			return nil
		}
		return s.cfg.Outbox.EnqueueTx(ctx, tx, ws, notify.Item{Event: notify.EventPaused, At: now,
			What: "The checks are paused: the admin they ran for may not do that any more. Another workspace admin must take them over in Lumarack"}, "", time.Time{})
	})
}

func (s *Service) resume(ctx context.Context, ws string, st Settings, now time.Time) error {
	why, since := st.PausedReason, st.PausedSince
	if why == "" {
		why, since = PausedStopped, st.LastRound
	}
	reason := map[string]string{PausedSealed: "the vault was sealed", PausedOwner: "nobody was in charge of them", PausedStopped: "Lumarack was closed or locked"}[why]
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE alert_settings SET paused_reason = '', paused_since = NULL WHERE workspace_id = ?`, ws); err != nil {
			return fmt.Errorf("resuming the checks: %w", err)
		}
		ev := event(ActionResume, "", ws, "workspace:"+ws)
		ev.Details["reason"], ev.Details["since"] = why, since.UTC().Format(timeFormat)
		if err := s.cfg.Audit.AppendTx(ctx, tx, ev); err != nil {
			return err
		}
		if now.Sub(since) <= longGap {
			return nil
		}
		return s.cfg.Outbox.EnqueueTx(ctx, tx, ws, notify.Item{Event: notify.EventResumed, At: now,
			What: "The checks run again. Nothing was checked since " + since.UTC().Format("2006-01-02 15:04 UTC") + ", because " + reason}, "", s.quiet(st, now))
	})
}

// quiet is the end of the quiet hours when now is inside them, else zero.
func (s *Service) quiet(st Settings, now time.Time) time.Time {
	if st.QuietFrom < 0 {
		return time.Time{}
	}
	loc, err := time.LoadLocation(st.Zone)
	if err != nil {
		return time.Time{}
	}
	t := now.In(loc)
	minute := t.Hour()*60 + t.Minute()
	in := minute >= st.QuietFrom && minute < st.QuietTo
	if st.QuietFrom > st.QuietTo {
		in = minute >= st.QuietFrom || minute < st.QuietTo
	}
	if !in {
		return time.Time{}
	}
	end := time.Date(t.Year(), t.Month(), t.Day(), st.QuietTo/60, st.QuietTo%60, 0, 0, loc)
	if !end.After(t) {
		end = time.Date(t.Year(), t.Month(), t.Day()+1, st.QuietTo/60, st.QuietTo%60, 0, 0, loc)
	}
	return end
}

// summary writes one event a day with how much was checked, in place of an
// event for each login.
func (s *Service) summary(ctx context.Context, ws string, now time.Time) error {
	var last sql.NullString
	if err := s.cfg.DB.QueryRowContext(ctx, `SELECT summary_at FROM alert_settings WHERE workspace_id = ?`, ws).Scan(&last); err != nil {
		return fmt.Errorf("reading the summary's time: %w", err)
	}
	if at := when(last.String); !at.IsZero() && now.Sub(at) < 24*time.Hour {
		return nil
	}
	s.mu.Lock()
	c := s.counts[ws]
	delete(s.counts, ws)
	s.mu.Unlock()
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE alert_settings SET summary_at = ? WHERE workspace_id = ?`, s.now(), ws); err != nil {
			return fmt.Errorf("recording the summary: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM alert_problems WHERE workspace_id = ? AND ended_at < ?`, ws,
			now.Add(-keepProblems).UTC().Format(timeFormat)); err != nil {
			return fmt.Errorf("removing old problems: %w", err)
		}
		if c == nil {
			return nil
		}
		ev := event(ActionSummary, "", ws, "workspace:"+ws)
		ev.Details["checks"], ev.Details["not_checked"] = c.checks, c.failed
		return s.cfg.Audit.AppendTx(ctx, tx, ev)
	})
}

// dueHosts lists the checks that are due, the longest waiting first.
func (s *Service) dueHosts(ctx context.Context, ws string, st Settings, now time.Time) ([]job, error) {
	hosts, err := s.chosen(ctx, ws)
	if err != nil {
		return nil, err
	}
	hosts = hosts[:min(len(hosts), MaxHosts)]
	next := map[string]time.Time{}
	rows, err := s.cfg.DB.QueryContext(ctx, `SELECT host_id, next_at FROM alert_hosts WHERE workspace_id = ?`, ws)
	if err != nil {
		return nil, fmt.Errorf("reading the checks: %w", err)
	}
	for rows.Next() {
		var h, at string
		if err := rows.Scan(&h, &at); err != nil {
			_ = rows.Close()
			return nil, fmt.Errorf("reading the checks: %w", err)
		}
		next[h] = when(at)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return nil, fmt.Errorf("reading the checks: %w", err)
	}
	var fresh []host
	var due []host
	chosen := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		chosen[h.id] = true
		at, known := next[h.id]
		switch {
		case !known:
			fresh = append(fresh, h)
		case !at.After(now):
			due = append(due, h)
		}
	}
	if len(next)+len(fresh) != len(hosts) { // a host left its folder
		if err := s.forgetOthers(ctx, ws); err != nil {
			return nil, err
		}
	}
	if len(fresh) > 0 {
		// Spread over the interval, so that they never come all at once.
		if err := s.write(ctx, func(tx *sql.Tx) error {
			for i, h := range fresh {
				at := now
				if i >= maxAtOnce {
					at = now.Add(s.cfg.Jitter(Interval))
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO alert_hosts (host_id, workspace_id, next_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING`,
					h.id, ws, at.UTC().Format(timeFormat)); err != nil {
					return fmt.Errorf("adding a host: %w", err)
				}
			}
			return nil
		}); err != nil {
			return nil, err
		}
	}
	slices.SortStableFunc(due, func(a, b host) int { return next[a.id].Compare(next[b.id]) })
	if err := s.keepsUp(ctx, ws, st, now, due, next); err != nil {
		return nil, err
	}
	if len(due) == 0 {
		return nil, nil
	}
	hw := s.hardware(ctx, ws, st.OwnerID)
	out := make([]job, 0, len(due))
	for _, h := range due {
		out = append(out, job{ws, st, h, hw})
	}
	return out, nil
}

// Wait returns once no check is under way (tests).
func (s *Service) Wait() {
	for range cap(s.slots) {
		s.slots <- struct{}{}
	}
	for range cap(s.slots) {
		<-s.slots
	}
}

// State is what a check says about one alert.
type State string

// States. Unknown is never shown as well.
const (
	OK      State = "ok"
	Bad     State = "bad"
	Unknown State = "unknown"
)

// Finding is one alert's last answer.
type Finding struct {
	State State `json:"state"`
	// Detail is in words; for Unknown it says why.
	Detail string `json:"detail,omitempty"`
	// Row counts equal answers in a row, and Problem is the open problem's ID.
	Row     int    `json:"row"`
	Last    State  `json:"last,omitempty"` // of the last known answer
	Problem string `json:"problem,omitempty"`
}

type counters struct {
	Boot        string `json:"boot,omitempty"`
	Total, Idle int64
	// SlowTried is when the slow check last failed.
	SlowTried string `json:"slow_tried,omitempty"`
}

func (s *Service) endpoint(ctx context.Context, ws, hostID string) (string, inventory.HostView, error) {
	h, eps, err := s.cfg.Inventory.Host(ctx, ws, hostID)
	if errors.Is(err, inventory.ErrNotFound) {
		return "", h, ErrNotFound
	}
	if err != nil {
		return "", h, fmt.Errorf("reading host: %w", err)
	}
	for _, e := range eps {
		if e.Kind == "ssh" {
			return e.ID, h, nil
		}
	}
	return "", h, nil
}

// hardware reads the Redfish cache once for a round.
func (s *Service) hardware(ctx context.Context, ws, owner string) map[string][]redfish.Row {
	out := map[string][]redfish.Row{}
	if s.cfg.BMCs == nil {
		return out
	}
	vis, err := s.cfg.Authz.Visible(ctx, owner, ws)
	var rows []redfish.Row
	if err == nil {
		rows, err = s.cfg.BMCs.Statuses(ctx, ws, vis)
	}
	if err != nil {
		s.cfg.Logger.Error("reading the hardware states", "err", err)
	}
	for _, r := range rows {
		out[r.HostID] = append(out[r.HostID], r)
	}
	return out
}

func judgeHardware(rows []redfish.Row) (Finding, bool) {
	if len(rows) == 0 {
		return Finding{}, false
	}
	worst := Finding{State: OK}
	for _, r := range rows {
		switch {
		case r.CollectedAt.IsZero() || r.Stale || r.Health == "" || r.Health == "Unknown":
			if worst.State == OK {
				worst = Finding{State: Unknown, Detail: "the BMC gave no fresh state"}
			}
		case r.Health != "OK":
			worst = Finding{State: Bad, Detail: "the hardware reports " + strings.ToLower(r.Health)}
		}
	}
	return worst, true
}

type row struct {
	stopped string
	checked bool
	reason  string
	told    string
	slowAt  time.Time
	results map[Kind]Finding
	cpu     counters
}

func (s *Service) load(ctx context.Context, ws, hostID string) (row, error) {
	r := row{results: map[Kind]Finding{}}
	var checked, slow sql.NullString
	var results, cpu string
	err := s.cfg.DB.QueryRowContext(ctx, `SELECT stopped, checked_at, reason, told, slow_at, results, counters FROM alert_hosts WHERE host_id = ? AND workspace_id = ?`, hostID, ws).
		Scan(&r.stopped, &checked, &r.reason, &r.told, &slow, &results, &cpu)
	if errors.Is(err, sql.ErrNoRows) {
		return r, ErrNotFound
	}
	if err != nil {
		return r, fmt.Errorf("reading a check: %w", err)
	}
	r.checked, r.slowAt = checked.Valid, when(slow.String)
	if err := errors.Join(json.Unmarshal([]byte(results), &r.results), json.Unmarshal([]byte(cpu), &r.cpu)); err != nil {
		return r, fmt.Errorf("reading a check: %w", err)
	}
	return r, nil
}

// errLater: another host is trying the same login; this one waits its turn.
var errLater = errors.New("the login is being tried elsewhere")

// check looks at one host and records what it found.
func (s *Service) check(ctx context.Context, ws string, st Settings, h host, hw map[string][]redfish.Row) error {
	r, err := s.load(ctx, ws, h.id)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	ep, view, err := s.endpoint(ctx, ws, h.id)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	// The settings were read a while ago for the last hosts of a round.
	if why, err := s.may(ctx, ws, st); err != nil || why != "" {
		return err
	}
	found := map[Kind]Finding{}
	reason := ""
	if f, ok := judgeHardware(hw[h.id]); ok {
		found[Hardware] = f
	}
	slow := false
	if ep != "" {
		if reason, slow, err = s.look(ctx, ws, st, h.id, ep, &r, found); err != nil {
			if errors.Is(err, errLater) {
				s.later(ctx, h.id, tickEvery)
				return nil
			}
			return err
		}
	} else {
		// Its SSH address is gone: what was wrong there is no news any more.
		if err := s.onlyHardware(ctx, ws, h.id); err != nil {
			return err
		}
		if len(found) == 0 {
			reason = "nothing_to_check"
		}
	}
	if ctx.Err() != nil && s.base != nil && s.base.Err() != nil {
		return nil // shutting down says nothing about the host
	}
	env := ""
	if view.Environment.Value != nil {
		env = *view.Environment.Value
	}
	return s.record(context.WithoutCancel(ctx), ws, st, h, env, r, found, reason, slow)
}

// onlyHardware forgets what was found over SSH on a host that has none now.
func (s *Service) onlyHardware(ctx context.Context, ws, hostID string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE alert_problems SET ended_at = ?, end_reason = 'not_checked' WHERE workspace_id = ? AND host_id = ? AND kind <> ? AND ended_at IS NULL`,
			s.now(), ws, hostID, string(Hardware)); err != nil {
			return fmt.Errorf("ending problems: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE alert_hosts SET results = CASE WHEN json_extract(results, '$.hardware') IS NULL THEN '{}'
			ELSE json_object('hardware', json_extract(results, '$.hardware')) END WHERE workspace_id = ? AND host_id = ?`, ws, hostID); err != nil {
			return fmt.Errorf("ending problems: %w", err)
		}
		return nil
	})
}

// look logs in and reads. reason says why the host could not be checked, or
// "" when it was; a host that does not answer was.
func (s *Service) look(ctx context.Context, ws string, st Settings, hostID, ep string, r *row, found map[Kind]Finding) (reason string, slow bool, err error) {
	if s.cfg.OpenKeys {
		ctx = credential.WithAnyOpenKey(ctx)
	}
	p, err := s.cfg.SSH.PlanCheck(ctx, st.OwnerID, ws, hostID, ep)
	if err != nil {
		return whyNot(err), false, nil
	}
	sum := sha256.Sum256([]byte(p.Path))
	path := hex.EncodeToString(sum[:])
	if r.stopped == path {
		return "login_refused", false, nil
	}
	r.stopped = ""
	run := func(op sshx.CheckOp) (sshx.CheckResult, error) {
		res, err := s.cfg.SSH.RunCheck(ctx, p, op, func(ctx context.Context, name string) (func(bool, bool), error) { return s.take(ctx, ws, name) })
		if res.Refused >= 0 {
			r.stopped = path
			// Whatever becomes of the rest: a refusal that is forgotten is repeated.
			if _, serr := s.cfg.DB.ExecContext(context.WithoutCancel(ctx), `UPDATE alert_hosts SET stopped = ? WHERE host_id = ? AND workspace_id = ?`, path, hostID, ws); serr != nil {
				s.cfg.Logger.Error("recording a refused login", "err", serr)
			}
		}
		return res, err
	}
	res, err := run(sshx.CheckState)
	switch {
	case errors.Is(err, errLater):
		return "", false, err
	case errors.Is(err, errStopped):
		return "login_stopped", false, nil
	case errors.Is(err, sshx.ErrUnreachable) && res.Failed == len(p.Logins)-1:
		found[Reachable] = Finding{State: Bad, Detail: "the host does not answer"}
		return "", false, nil
	case errors.Is(err, sshx.ErrUnreachable):
		return "jump_unreachable", false, nil
	case err != nil:
		return whyNot(err), false, nil
	}
	found[Reachable] = Finding{State: OK}
	state, ok := servertools.ParseCheckState(string(res.Output))
	if !ok {
		return "not_understood", false, nil
	}
	judgeState(state, st.Rules, r, found)

	now := s.cfg.Now()
	every := slowEvery
	for k := range slowKinds {
		if r.results[k].Problem != "" {
			every = slowAgain // whoever solved it should not wait half a day for the word
		}
	}
	if now.Sub(r.slowAt) < every && !unsettled(r.results) {
		return "", false, nil
	}
	if now.Sub(when(r.cpu.SlowTried)) >= slowAgain {
		res, err = run(sshx.CheckSlow)
		if errors.Is(err, errLater) {
			return "", false, nil // at the next round
		}
		if err == nil {
			if x, ok := servertools.ParseCheckSlow(string(res.Output)); ok {
				r.cpu.SlowTried = ""
				judgeSlow(x, st.Rules, now, found)
				return "", true, nil
			}
		}
		r.cpu.SlowTried = now.UTC().Format(timeFormat)
	}
	// The host was reached a moment ago: the slow part stays as it was, but not
	// for ever.
	if now.Sub(r.slowAt) > 2*slowEvery {
		for k := range slowKinds {
			found[k] = Finding{State: Unknown, Detail: "the last looks at this failed"}
		}
	}
	return "", false, nil
}

// unsettled: an answer of the slow check waits for its second look.
func unsettled(results map[Kind]Finding) bool {
	for k, f := range results {
		if slowKinds[k] && f.State != Unknown && f.Row < inARow && (f.State == Bad) != (f.Problem != "") {
			return true
		}
	}
	return false
}

func judgeState(c servertools.CheckState, rules Rules, r *row, found map[Kind]Finding) {
	var full []string
	for _, d := range c.Disks {
		if d.Percent >= rules[Disk].Level {
			full = append(full, "disk "+plain(d.Mount)+" is "+strconv.Itoa(d.Percent)+" % full")
		}
	}
	switch {
	case len(full) > 0:
		found[Disk] = Finding{State: Bad, Detail: some(full)}
	case c.DisksCut:
		found[Disk] = Finding{State: Unknown, Detail: "the host has more disks than are looked at"}
	case len(c.Disks) == 0:
		found[Disk] = Finding{State: Unknown, Detail: "the host did not name its disks"}
	default:
		found[Disk] = Finding{State: OK}
	}
	found[Memory] = Finding{State: Unknown, Detail: "the host did not give its memory"}
	if c.MemTotal > 0 {
		used := int(c.MemUsed * 100 / c.MemTotal)
		found[Memory] = Finding{State: OK}
		if used >= rules[Memory].Level {
			found[Memory] = Finding{State: Bad, Detail: "memory is " + strconv.Itoa(used) + " % used"}
		}
	}
	found[CPU] = Finding{State: Unknown, Detail: "this needs two checks since the host's last start"}
	was := r.cpu
	r.cpu = counters{c.Boot, c.CPUTotal, c.CPUIdle, was.SlowTried}
	if span := c.CPUTotal - was.Total; c.Boot != "" && was.Boot == c.Boot && c.CPUTotal > 0 && was.Total > 0 && span > 0 && c.CPUIdle >= was.Idle {
		busy := int((span - (c.CPUIdle - was.Idle)) * 100 / span)
		found[CPU] = Finding{State: OK}
		if busy >= rules[CPU].Level {
			found[CPU] = Finding{State: Bad, Detail: "the processor was " + strconv.Itoa(busy) + " % busy since the last check"}
		}
	}
	switch {
	case !c.FailedKnown:
		found[Services] = Finding{State: Unknown, Detail: "the host or this login does not show its services"}
	case len(c.Failed) > 0:
		names := make([]string, 0, len(c.Failed))
		for _, n := range c.Failed {
			names = append(names, plain(strings.TrimSuffix(n, ".service")))
		}
		found[Services] = Finding{State: Bad, Detail: "failed services: " + some(names)}
	default:
		found[Services] = Finding{State: OK}
	}
	switch c.Restart {
	case servertools.RestartYes:
		found[Restart] = Finding{State: Bad, Detail: "a restart is needed to finish updates"}
	case servertools.RestartNo:
		found[Restart] = Finding{State: OK}
	default:
		found[Restart] = Finding{State: Unknown, Detail: "this system does not say it"}
	}
}

func judgeSlow(c servertools.CheckSlow, rules Rules, now time.Time, found map[Kind]Finding) {
	switch {
	case c.Security < 0:
		found[Security] = Finding{State: Unknown, Detail: "this system does not say it"}
	case c.Security > 0:
		found[Security] = Finding{State: Bad, Detail: strconv.Itoa(c.Security) + " security updates are waiting"}
		if c.Security == 1 {
			found[Security] = Finding{State: Bad, Detail: "1 security update is waiting"}
		}
	case c.Listed > 7*24*time.Hour:
		found[Security] = Finding{State: Unknown, Detail: "the host's package list is older than a week"}
	default:
		found[Security] = Finding{State: OK}
	}
	switch {
	case c.CronFailed < 0:
		found[Cron] = Finding{State: Unknown, Detail: "this host or login does not show it"}
	case c.CronFailed > 0:
		found[Cron] = Finding{State: Bad, Detail: "a cron job failed in the last 24 hours"}
	default:
		found[Cron] = Finding{State: OK}
	}
	switch left := c.CertEnds.Sub(now); {
	case c.CertEnds.IsZero():
		found[Certificate] = Finding{State: Unknown, Detail: "the host serves none on port 443"}
	case left <= 0:
		found[Certificate] = Finding{State: Bad, Detail: "the certificate on port 443 has expired"}
	case left < time.Duration(rules[Certificate].Level)*24*time.Hour:
		found[Certificate] = Finding{State: Bad, Detail: "the certificate on port 443 ends on " + c.CertEnds.Format("2006-01-02")}
	default:
		found[Certificate] = Finding{State: OK}
	}
}

// plainName is what a mount or a service is usually called.
var plainName = regexp.MustCompile(`^[A-Za-z0-9/@._:+=,~\\-]+$`)

// plain is a name from a host for a message. The host chooses it, so one that
// could be read as a sentence or a link is not repeated (T204).
func plain(name string) string {
	if !plainName.MatchString(name) || strings.Contains(name, "//") || strings.Contains(strings.ToLower(name), "www.") {
		return "(an unusual name)"
	}
	if len(name) > 80 {
		name = name[:77] + "…"
	}
	return name
}

// clip bounds a finding's words, as the table does.
func clip(s string) string {
	if r := []rune(s); len(r) > 390 {
		return string(r[:389]) + "…"
	}
	return s
}

// some names the first three of a list.
func some(list []string) string {
	if len(list) > 3 {
		return strings.Join(list[:3], ", ") + " and " + strconv.Itoa(len(list)-3) + " more"
	}
	return strings.Join(list, ", ")
}

// uncheckedWords are the reasons that somebody must look at.
var uncheckedWords = map[string]string{
	"host_key_changed":     "the host could not be checked: its host key is not the confirmed one. Find out why before anybody logs in",
	"host_key_unconfirmed": "the host could not be checked: nobody has confirmed its host key",
	"new_address":          "the host could not be checked: the saved login is not confirmed for its address",
	"login_refused":        "the host could not be checked: it refused the saved login",
	"login_stopped":        "the host is not checked: its saved login was refused on other hosts",
	"no_login":             "the host could not be checked: it has no saved login",
	"key_locked":           "the host could not be checked: nobody has entered the passphrase of its SSH key",
	"second_password":      "the host could not be checked: it wants a password after the SSH key, and nobody has entered it",
	"jump_chain":           "the host could not be checked: its chain of jump hosts cannot be used",
	"jump_unreachable":     "the host could not be checked: its jump host does not answer",
	"denied_address":       "the host could not be checked: its address is not allowed",
	"unreachable":          "the host could not be checked: its address was not found",
	"handshake":            "the host could not be checked: no SSH connection could be set up",
	"not_allowed":          "the host could not be checked: the admin the checks run for may not connect to it",
	"timeout":              "the host could not be checked: it took too long to answer",
	"not_understood":       "the host could not be checked: its answer was not understood",
	"refused":              "the host could not be checked: it refused to run the check",
	"error":                "the host could not be checked: something went wrong, the server log says more",
}

// whyNot is a constant word for a check that could not be made.
func whyNot(err error) string {
	for _, c := range []struct {
		err  error
		word string
	}{
		{sshx.ErrHostKeyChanged, "host_key_changed"}, {sshx.ErrHostKeyUnconfirmed, "host_key_unconfirmed"}, {sshx.ErrCheckKey, "host_key_changed"},
		{credential.ErrNewAddress, "new_address"}, {sshx.ErrAuthFailed, "login_refused"}, {sshx.ErrKeyLocked, "key_locked"}, {sshx.ErrPasswordNeeded, "second_password"}, {sshx.ErrNoCredential, "no_login"}, {sshx.ErrJumpChain, "jump_chain"},
		{sshx.ErrDeniedAddress, "denied_address"}, {sshx.ErrUnreachable, "unreachable"}, {sshx.ErrHandshake, "handshake"}, {sshx.ErrSealed, "sealed"},
		{sshx.ErrPinRevoked, "host_key_unconfirmed"}, {sshx.ErrNotFound, "not_allowed"}, {rbac.ErrForbidden, "not_allowed"}, {rbac.ErrNotMember, "not_allowed"},
		{sshx.ErrExecTimeout, "timeout"}, {context.DeadlineExceeded, "timeout"}, {sshx.ErrToolOutput, "not_understood"}, {sshx.ErrExecTooLarge, "not_understood"},
		{sshx.ErrExecRefused, "refused"},
	} {
		if errors.Is(err, c.err) {
			return c.word
		}
	}
	return "error"
}

// --- logins (T203) ---

// login is one saved login on its way to hosts. One that worked a moment ago
// may be sent to two hosts at once, any other to one, and never to more than
// may still refuse it: a password that was changed is refused twice, not on
// every host. Only the sign-in counts, not the check after it.
type login struct {
	inUse int
	okAt  time.Time
	// refused counts here, too: a refusal that the database could not take must
	// not be forgotten.
	refused int
}

var errStopped = errors.New("the login was refused on several hosts")

// take waits for the turn of a login. done must be called.
func (s *Service) take(ctx context.Context, ws, name string) (func(accepted, refused bool), error) {
	over := time.Now().Add(s.turn)
	for {
		ok, err := s.tryTake(ctx, ws, name)
		if err != nil {
			return nil, err
		}
		if ok {
			return func(accepted, refused bool) { s.give(ctx, ws, name, accepted, refused) }, nil
		}
		if time.Now().After(over) {
			return nil, errLater
		}
		select {
		case <-ctx.Done():
			return nil, errLater
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (s *Service) tryTake(ctx context.Context, ws, name string) (bool, error) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	var refused int
	err := s.cfg.DB.QueryRowContext(ctx, `SELECT refused FROM alert_logins WHERE workspace_id = ? AND login = ?`, ws, name).Scan(&refused)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("reading refused logins: %w", err)
	}
	if l := s.logins[ws+"\x00"+name]; l != nil {
		refused = max(refused, l.refused)
	}
	if refused >= maxRefused {
		return false, errStopped
	}
	now := s.cfg.Now()
	for k, l := range s.logins {
		if l.inUse == 0 && l.refused == 0 && now.Sub(l.okAt) > loginFresh {
			delete(s.logins, k)
		}
	}
	l := s.logins[ws+"\x00"+name]
	if l == nil {
		l = &login{}
		s.logins[ws+"\x00"+name] = l
	}
	if l.inUse > 0 && now.Sub(l.okAt) > loginFresh || l.inUse >= maxRefused-refused {
		return false, nil
	}
	l.inUse++
	return true, nil
}

func (s *Service) give(ctx context.Context, ws, name string, accepted, refused bool) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	l := s.logins[ws+"\x00"+name]
	l.inUse--
	if accepted {
		l.okAt = s.cfg.Now()
	}
	if !refused {
		return
	}
	l.okAt = time.Time{}
	l.refused++
	if err := s.refusal(context.WithoutCancel(ctx), ws, name); err != nil {
		s.cfg.Logger.Error("recording a refused login", "err", err)
	}
}

// allowAgain forgets the refusals of logins, as an admin asked.
func (s *Service) allowAgain(ws string, names []string) {
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	for _, n := range names {
		if l := s.logins[ws+"\x00"+n]; l != nil {
			l.refused = 0
		}
	}
}

func (s *Service) refusal(ctx context.Context, ws, name string) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		var refused int
		if err := tx.QueryRowContext(ctx, `INSERT INTO alert_logins (workspace_id, login, refused, refused_at) VALUES (?, ?, 1, ?)
			ON CONFLICT (workspace_id, login) DO UPDATE SET refused = refused + 1, refused_at = excluded.refused_at RETURNING refused`, ws, name, s.now()).Scan(&refused); err != nil {
			return fmt.Errorf("recording a refused login: %w", err)
		}
		if refused != maxRefused {
			return nil
		}
		return s.cfg.Outbox.EnqueueTx(ctx, tx, ws, notify.Item{Event: notify.EventPaused, At: s.cfg.Now(), What: loginStopped}, "", time.Time{})
	})
}

// loginStopped is told once, not for each host that shares the login.
const loginStopped = "A saved login was refused on two hosts. No host is checked with it any more until it is changed, or an admin chooses to try it again"

// --- results ---

// record merges what was found into the host's state, opens and ends problems
// and queues their messages, in one transaction.
func (s *Service) record(ctx context.Context, ws string, st Settings, h host, env string, r row, found map[Kind]Finding, reason string, slow bool) error {
	ctx, cancel := context.WithTimeout(ctx, s.recordFor)
	defer cancel()
	now := s.cfg.Now()
	s.mu.Lock()
	c := s.counts[ws]
	if c == nil {
		c = &count{}
		s.counts[ws] = c
	}
	c.checks++
	if reason != "" {
		c.failed++
	}
	// At most one an hour for a host that comes and goes; what was not told then
	// is told later, and a refused login or another key always.
	speak := !r.checked || reason != r.told && (now.Sub(s.spoken[h.id]) >= eventEvery || reason == "login_refused" || reason == "host_key_changed")
	if speak {
		s.spoken[h.id] = now
	}
	s.mu.Unlock()

	if words := uncheckedWords[reason]; words != "" {
		found[Unchecked] = Finding{State: Bad, Detail: words}
	} else if reason == "" && found[Reachable].State == OK {
		found[Unchecked] = Finding{State: OK}
	}
	told := r.told
	if speak {
		told = reason
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		// What an admin turned off meanwhile must not come back.
		var raw string
		err := tx.QueryRowContext(ctx, `SELECT results FROM alert_hosts WHERE host_id = ? AND workspace_id = ?`, h.id, ws).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading a check: %w", err)
		}
		r.results = map[Kind]Finding{}
		if err := json.Unmarshal([]byte(raw), &r.results); err != nil {
			return fmt.Errorf("reading a check: %w", err)
		}
		// Turned off, or not chosen any more, since the check began.
		live, err := settings(ctx, tx, ws)
		if err != nil {
			return err
		}
		if !live.Enabled {
			return nil
		}
		for _, k := range kinds {
			f, seen := found[k]
			old := r.results[k]
			if !live.Rules[k].On {
				delete(r.results, k)
				continue
			}
			if !seen {
				if reason == "" && (k != Reachable) && (slowKinds[k] || found[Reachable].State != Bad) {
					continue // nothing new
				}
				f = Finding{State: Unknown, Detail: "the host could not be checked"}
				if found[Reachable].State == Bad {
					f.Detail = "the host does not answer"
				}
				if k == Hardware && old.State == "" {
					continue // it has none
				}
			}
			f.Detail = clip(f.Detail)
			n, err := s.merge(ctx, tx, ws, live, h, env, k, old, f, now)
			if err != nil {
				return err
			}
			r.results[k] = n
		}
		results, err := json.Marshal(r.results)
		if err != nil {
			return fmt.Errorf("encoding the results: %w", err)
		}
		cpu, err := json.Marshal(r.cpu)
		if err != nil {
			return fmt.Errorf("encoding the counters: %w", err)
		}
		var slowAt, okAt any
		if slow {
			slowAt = s.now()
		}
		if reason == "" {
			okAt = s.now()
		}
		// A little earlier or later each time, so that hosts drift apart.
		next := now.Add(Interval - 15*time.Second + s.cfg.Jitter(30*time.Second))
		if _, err := tx.ExecContext(ctx, `UPDATE alert_hosts SET checked_at = ?, ok_at = coalesce(?, ok_at), reason = ?, told = ?, stopped = ?, next_at = ?,
			slow_at = coalesce(?, slow_at), results = ?, counters = ? WHERE host_id = ? AND workspace_id = ?`,
			s.now(), okAt, reason, told, r.stopped, next.UTC().Format(timeFormat), slowAt, string(results), string(cpu), h.id, ws); err != nil {
			return fmt.Errorf("recording a check: %w", err)
		}
		if !speak {
			return nil
		}
		ev := event(ActionHost, "", ws, "host:"+h.id)
		ev.Details["first"], ev.Details["on_behalf_of"] = !r.checked, st.OwnerID
		if reason != "" {
			ev.Result, ev.Details["error"] = "failure", reason
		}
		return s.cfg.Audit.AppendTx(ctx, tx, ev)
	})
}

func (s *Service) merge(ctx context.Context, tx *sql.Tx, ws string, st Settings, h host, env string, k Kind, old, f Finding, now time.Time) (Finding, error) {
	f.Problem, f.Last, f.Row = old.Problem, old.Last, old.Row
	if f.State == Unknown {
		// It neither ends nor begins anything, and breaks no row.
		return f, nil
	}
	if f.State == old.Last {
		f.Row = min(old.Row+1, 1000)
	} else {
		f.Row = 1
	}
	f.Last = f.State
	switch {
	case f.State == Bad && f.Problem == "" && f.Row >= inARow:
		p := id.New()
		if _, err := tx.ExecContext(ctx, `INSERT INTO alert_problems (id, workspace_id, host_id, kind, detail, started_at) VALUES (?, ?, ?, ?, ?, ?)`,
			p, ws, h.id, string(k), f.Detail, s.now()); err != nil {
			return f, fmt.Errorf("recording a problem: %w", err)
		}
		f.Problem = p
		if f.Detail == uncheckedWords["login_stopped"] {
			return f, nil // told once for the login
		}
		if err := s.cfg.Audit.AppendTx(ctx, tx, problemEvent(ws, h.id, k, "start", f.Detail)); err != nil {
			return f, err
		}
		return f, s.cfg.Outbox.EnqueueTx(ctx, tx, ws, notify.Item{Event: notify.EventProblem, Host: h.name, Env: env, What: f.Detail, At: now}, p, s.quiet(st, now))
	case f.State == Bad && f.Problem != "" && f.Detail != old.Detail:
		var was string
		if err := tx.QueryRowContext(ctx, `SELECT detail FROM alert_problems WHERE id = ?`, f.Problem).Scan(&was); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return f, fmt.Errorf("reading a problem: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE alert_problems SET detail = ? WHERE id = ?`, f.Detail, f.Problem); err != nil {
			return f, fmt.Errorf("updating a problem: %w", err)
		}
		// Another reason why a host cannot be looked at can be worse than the one
		// that was told, or the first that is.
		if silent := uncheckedWords["login_stopped"]; k == Unchecked && was != f.Detail && f.Detail != silent &&
			(was == silent || f.Detail == uncheckedWords["host_key_changed"] || f.Detail == uncheckedWords["login_refused"]) {
			if err := s.cfg.Audit.AppendTx(ctx, tx, problemEvent(ws, h.id, k, "start", f.Detail)); err != nil {
				return f, err
			}
			return f, s.cfg.Outbox.EnqueueTx(ctx, tx, ws, notify.Item{Event: notify.EventProblem, Host: h.name, Env: env, What: f.Detail, At: now}, f.Problem, s.quiet(st, now))
		}
	case f.State == OK && f.Problem != "" && f.Row >= inARow:
		var detail string
		if err := tx.QueryRowContext(ctx, `UPDATE alert_problems SET ended_at = ?, end_reason = 'solved' WHERE id = ? AND ended_at IS NULL RETURNING detail`,
			s.now(), f.Problem).Scan(&detail); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return f, fmt.Errorf("ending a problem: %w", err)
		}
		p := f.Problem
		f.Problem = ""
		if detail == "" || detail == uncheckedWords["login_stopped"] {
			return f, nil // ended by hand of an admin meanwhile, or never told
		}
		if err := s.cfg.Audit.AppendTx(ctx, tx, problemEvent(ws, h.id, k, "end", detail)); err != nil {
			return f, err
		}
		return f, s.cfg.Outbox.EnqueueEndTx(ctx, tx, ws, notify.Item{Event: notify.EventResolved, Host: h.name, Env: env, What: detail, At: now}, p, s.quiet(st, now))
	}
	return f, nil
}

func problemEvent(ws, hostID string, k Kind, phase, detail string) audit.Event {
	ev := event(ActionProblem, "", ws, "host:"+hostID)
	ev.Details["phase"], ev.Details["alert"], ev.Details["detail"] = phase, string(k), detail
	return ev
}
