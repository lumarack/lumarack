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
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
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
	for _, ws := range spaces {
		if ctx.Err() != nil {
			return
		}
		if err := s.round(ctx, ws); err != nil && ctx.Err() == nil {
			s.cfg.Logger.Error("checking hosts", "workspace", ws, "err", err)
		}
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
		if err := s.cfg.Users.Unattended(ctx, owner); err != nil {
			return PausedOwner, nil //nolint:nilerr // who cannot be read counts as gone
		}
	}
	return "", nil
}

func (s *Service) round(ctx context.Context, ws string) error {
	st, err := settings(ctx, s.cfg.DB, ws)
	if err != nil {
		return err
	}
	now := s.cfg.Now()
	why, err := s.may(ctx, ws, st)
	if err != nil {
		return err
	}
	if why != "" {
		return s.pause(ctx, ws, st, why, now)
	}
	if st.PausedReason != "" || !st.LastRound.IsZero() && now.Sub(st.LastRound) > longGap {
		if err := s.resume(ctx, ws, st, now); err != nil {
			return err
		}
	}
	if now.Sub(st.LastRound) >= time.Minute {
		if _, err := s.cfg.DB.ExecContext(ctx, `UPDATE alert_settings SET last_round_at = ? WHERE workspace_id = ?`, s.now(), ws); err != nil {
			return fmt.Errorf("recording a round: %w", err)
		}
	}
	if err := s.summary(ctx, ws, now); err != nil {
		return err
	}
	return s.dispatch(ctx, ws, st, now)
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

// dispatch begins the checks that are due, as far as there is room.
func (s *Service) dispatch(ctx context.Context, ws string, st Settings, now time.Time) error {
	hosts, err := s.chosen(ctx, ws)
	if err != nil {
		return err
	}
	hosts = hosts[:min(len(hosts), MaxHosts)]
	next := map[string]time.Time{}
	rows, err := s.cfg.DB.QueryContext(ctx, `SELECT host_id, next_at FROM alert_hosts WHERE workspace_id = ?`, ws)
	if err != nil {
		return fmt.Errorf("reading the checks: %w", err)
	}
	for rows.Next() {
		var h, at string
		if err := rows.Scan(&h, &at); err != nil {
			_ = rows.Close()
			return fmt.Errorf("reading the checks: %w", err)
		}
		next[h] = when(at)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("reading the checks: %w", err)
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
			return err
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
			return err
		}
	}
	slices.SortStableFunc(due, func(a, b host) int { return next[a.id].Compare(next[b.id]) })
	hw := s.hardware(ctx, ws, st.OwnerID)
	for _, h := range due {
		select {
		case s.slots <- struct{}{}:
		default:
			return nil // the rest at the next tick, oldest first
		}
		s.mu.Lock()
		taken := s.busy[h.id]
		s.busy[h.id] = true
		s.mu.Unlock()
		if taken {
			<-s.slots
			continue
		}
		s.wg.Go(func() {
			defer func() {
				s.mu.Lock()
				delete(s.busy, h.id)
				s.mu.Unlock()
				<-s.slots
			}()
			cctx, cancel := context.WithTimeout(ctx, checkFor)
			defer cancel()
			if err := s.check(cctx, ws, st, h, hw); err != nil && ctx.Err() == nil {
				s.cfg.Logger.Error("checking a host", "host", h.id, "err", err)
			}
		})
	}
	return nil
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
	slowAt  time.Time
	results map[Kind]Finding
	cpu     counters
}

func (s *Service) load(ctx context.Context, ws, hostID string) (row, error) {
	r := row{results: map[Kind]Finding{}}
	var checked, slow sql.NullString
	var results, cpu string
	err := s.cfg.DB.QueryRowContext(ctx, `SELECT stopped, checked_at, reason, slow_at, results, counters FROM alert_hosts WHERE host_id = ? AND workspace_id = ?`, hostID, ws).
		Scan(&r.stopped, &checked, &r.reason, &slow, &results, &cpu)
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
				_, err = s.cfg.DB.ExecContext(ctx, `UPDATE alert_hosts SET next_at = ? WHERE host_id = ?`, s.cfg.Now().Add(tickEvery).UTC().Format(timeFormat), h.id)
			}
			return err
		}
	} else if len(found) == 0 {
		reason = "nothing_to_check"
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

// look logs in and reads. reason says why the host could not be checked, or
// "" when it was; a host that does not answer was.
func (s *Service) look(ctx context.Context, ws string, st Settings, hostID, ep string, r *row, found map[Kind]Finding) (reason string, slow bool, err error) {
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
		if err := s.take(ctx, ws, p.Logins); err != nil {
			return sshx.CheckResult{Refused: -1, Failed: -1}, err
		}
		res, err := s.cfg.SSH.RunCheck(ctx, p, op)
		s.give(ws, p.Logins, res)
		if res.Refused >= 0 {
			// Whatever becomes of ctx: a refusal that is forgotten is repeated.
			if rerr := s.refusal(context.WithoutCancel(ctx), ws, p.Logins[res.Refused]); rerr != nil {
				s.cfg.Logger.Error("recording a refused login", "err", rerr)
			}
			r.stopped = path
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

	if s.cfg.Now().Sub(r.slowAt) < slowEvery && !unsettled(r.results) {
		return "", false, nil
	}
	if res, err = run(sshx.CheckSlow); err != nil {
		// The host was reached a moment ago: the slow part stays as it was.
		return "", false, nil
	}
	if x, ok := servertools.ParseCheckSlow(string(res.Output)); ok {
		judgeSlow(x, st.Rules, s.cfg.Now(), found)
		return "", true, nil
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
			full = append(full, d.Mount+" is "+strconv.Itoa(d.Percent)+" % full")
		}
	}
	switch {
	case len(full) > 0:
		found[Disk] = Finding{State: Bad, Detail: "disk " + some(full)}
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
	r.cpu = counters{c.Boot, c.CPUTotal, c.CPUIdle}
	if span := c.CPUTotal - was.Total; c.Boot != "" && was.Boot == c.Boot && c.CPUTotal > 0 && was.Total > 0 && span > 0 && c.CPUIdle >= was.Idle {
		busy := int((span - (c.CPUIdle - was.Idle)) * 100 / span)
		found[CPU] = Finding{State: OK}
		if busy >= rules[CPU].Level {
			found[CPU] = Finding{State: Bad, Detail: "the processor was " + strconv.Itoa(busy) + " % busy since the last check"}
		}
	}
	switch {
	case !c.FailedKnown:
		found[Services] = Finding{State: Unknown, Detail: "the host has no systemd"}
	case len(c.Failed) > 0:
		names := make([]string, 0, len(c.Failed))
		for _, n := range c.Failed {
			names = append(names, strings.TrimSuffix(n, ".service"))
		}
		found[Services] = Finding{State: Bad, Detail: "failed service " + some(names)}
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

// some names the first three of a list.
func some(list []string) string {
	if len(list) > 3 {
		return strings.Join(list[:3], ", ") + " and " + strconv.Itoa(len(list)-3) + " more"
	}
	return strings.Join(list, ", ")
}

// whyNot is a constant word for a check that could not be made.
func whyNot(err error) string {
	for _, c := range []struct {
		err  error
		word string
	}{
		{sshx.ErrHostKeyChanged, "host_key_changed"}, {sshx.ErrHostKeyUnconfirmed, "host_key_unconfirmed"}, {sshx.ErrCheckKey, "host_key_changed"},
		{credential.ErrNewAddress, "new_address"}, {sshx.ErrAuthFailed, "login_refused"}, {sshx.ErrNoCredential, "no_login"}, {sshx.ErrJumpChain, "jump_chain"},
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

// login is one saved login in use. A login that worked a moment ago may be used
// on a few hosts at once; any other is tried on one host at a time, so that a
// password that was changed is refused once or twice, not on every host.
type login struct {
	inUse int
	okAt  time.Time
}

var errStopped = errors.New("the login was refused on several hosts")

func (s *Service) take(ctx context.Context, ws string, names []string) error {
	for _, n := range names {
		var refused int
		err := s.cfg.DB.QueryRowContext(ctx, `SELECT refused FROM alert_logins WHERE workspace_id = ? AND login = ?`, ws, n).Scan(&refused)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("reading refused logins: %w", err)
		}
		if refused >= maxRefused {
			return errStopped
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now()
	for _, n := range unique(names) {
		l := s.logins[ws+"\x00"+n]
		if l != nil && l.inUse > 0 && (now.Sub(l.okAt) > loginFresh || l.inUse >= loginsAtOnce) {
			return errLater
		}
	}
	for _, n := range unique(names) {
		l := s.logins[ws+"\x00"+n]
		if l == nil {
			l = &login{}
			s.logins[ws+"\x00"+n] = l
		}
		l.inUse++
	}
	return nil
}

func (s *Service) give(ws string, names []string, res sshx.CheckResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now()
	for _, n := range unique(names) {
		s.logins[ws+"\x00"+n].inUse--
	}
	for i, n := range names[:min(res.Tried, len(names))] {
		l := s.logins[ws+"\x00"+n]
		if i == res.Refused {
			l.okAt = time.Time{}
		} else if res.Refused < 0 && (res.Failed < 0 || i < res.Failed) {
			l.okAt = now
		}
	}
	for k, l := range s.logins {
		if l.inUse == 0 && now.Sub(l.okAt) > time.Hour {
			delete(s.logins, k)
		}
	}
}

func unique(names []string) []string {
	out := slices.Clone(names)
	slices.Sort(out)
	return slices.Compact(out)
}

func (s *Service) refusal(ctx context.Context, ws, name string) error {
	if _, err := s.cfg.DB.ExecContext(ctx, `INSERT INTO alert_logins (workspace_id, login, refused, refused_at) VALUES (?, ?, 1, ?)
		ON CONFLICT (workspace_id, login) DO UPDATE SET refused = refused + 1, refused_at = excluded.refused_at`, ws, name, s.now()); err != nil {
		return fmt.Errorf("recording a refused login: %w", err)
	}
	return nil
}

// --- results ---

// record merges what was found into the host's state, opens and ends problems
// and queues their messages, in one transaction.
func (s *Service) record(ctx context.Context, ws string, st Settings, h host, env string, r row, found map[Kind]Finding, reason string, slow bool) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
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
	speak := reason != r.reason && now.Sub(s.spoken[h.id]) >= eventEvery || !r.checked
	if speak {
		s.spoken[h.id] = now
	}
	s.mu.Unlock()

	return s.write(ctx, func(tx *sql.Tx) error {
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
		if _, err := tx.ExecContext(ctx, `UPDATE alert_hosts SET checked_at = ?, ok_at = coalesce(?, ok_at), reason = ?, stopped = ?, next_at = ?,
			slow_at = coalesce(?, slow_at), results = ?, counters = ? WHERE host_id = ? AND workspace_id = ?`,
			s.now(), okAt, reason, r.stopped, next.UTC().Format(timeFormat), slowAt, string(results), string(cpu), h.id, ws); err != nil {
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
		if err := s.cfg.Audit.AppendTx(ctx, tx, problemEvent(ws, h.id, k, "start", f.Detail)); err != nil {
			return f, err
		}
		return f, s.cfg.Outbox.EnqueueTx(ctx, tx, ws, notify.Item{Event: notify.EventProblem, Host: h.name, Env: env, What: f.Detail, At: now}, p, s.quiet(st, now))
	case f.State == Bad && f.Problem != "" && f.Detail != old.Detail:
		if _, err := tx.ExecContext(ctx, `UPDATE alert_problems SET detail = ? WHERE id = ?`, f.Detail, f.Problem); err != nil {
			return f, fmt.Errorf("updating a problem: %w", err)
		}
	case f.State == OK && f.Problem != "" && f.Row >= inARow:
		var detail string
		if err := tx.QueryRowContext(ctx, `UPDATE alert_problems SET ended_at = ?, end_reason = 'solved' WHERE id = ? AND ended_at IS NULL RETURNING detail`,
			s.now(), f.Problem).Scan(&detail); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return f, fmt.Errorf("ending a problem: %w", err)
		}
		p := f.Problem
		f.Problem = ""
		if detail == "" {
			return f, nil // ended by hand of an admin meanwhile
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
