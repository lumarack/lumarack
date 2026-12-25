package notify

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Sending from the outbox.
const (
	// gather is how long the oldest item waits for others, so that a broken
	// switch sends one message, not two hundred.
	gather = 20 * time.Second
	// keep bounds what waits: older items are dropped unsent.
	keep = 24 * time.Hour
	// maxWaiting bounds the outbox of one channel.
	maxWaiting = 1000
)

// pauses are the waits before the second and later tries; then the message is
// given up.
var pauses = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour}

// EnqueueTx puts item into the outbox of each enabled channel of the
// workspace, not to be sent before notBefore. pair names a problem, so that
// EnqueueEndTx finds its beginning.
func (s *Service) EnqueueTx(ctx context.Context, tx *sql.Tx, ws string, item Item, pair string, notBefore time.Time) error {
	return s.enqueue(ctx, tx, ws, item, pair, notBefore, nil)
}

func (s *Service) enqueue(ctx context.Context, tx *sql.Tx, ws string, item Item, pair string, notBefore time.Time, except []string) error {
	not, err := json.Marshal(append([]string{}, except...))
	if err != nil {
		return fmt.Errorf("encoding channels: %w", err)
	}
	raw, err := json.Marshal(item.clean())
	if err != nil {
		return fmt.Errorf("encoding a message: %w", err)
	}
	now := s.cfg.Now()
	if notBefore.Before(now) {
		notBefore = now
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO notify_outbox (workspace_id, channel_id, item, pair, created_at, not_before)
		SELECT workspace_id, id, ?2, ?3, ?4, ?5 FROM notify_channels c WHERE workspace_id = ?1 AND enabled = 1
		AND (SELECT count(*) FROM notify_outbox o WHERE o.channel_id = c.id) < ?6 AND id NOT IN (SELECT value FROM json_each(?7))`,
		ws, string(raw), pair, now.UTC().Format(time.RFC3339), notBefore.UTC().Format(time.RFC3339), maxWaiting, string(not)); err != nil {
		return fmt.Errorf("queueing a message: %w", err)
	}
	return s.full(ctx, tx, ws, now)
}

// full records, once an hour, that a channel takes no more messages.
func (s *Service) full(ctx context.Context, tx *sql.Tx, ws string, now time.Time) error {
	rows, err := tx.QueryContext(ctx, `SELECT channel_id FROM notify_outbox WHERE workspace_id = ? GROUP BY channel_id HAVING count(*) >= ?`, ws, maxWaiting)
	if err != nil {
		return fmt.Errorf("counting messages: %w", err)
	}
	var list []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			_ = rows.Close()
			return fmt.Errorf("counting messages: %w", err)
		}
		list = append(list, c)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("counting messages: %w", err)
	}
	for _, c := range list {
		s.mu.Lock()
		told := now.Sub(s.fullAt[c]) < time.Hour
		if !told {
			s.fullAt[c] = now
		}
		s.mu.Unlock()
		if told {
			continue
		}
		if err := s.cfg.Audit.AppendTx(ctx, tx, audit.Event{WorkspaceID: ws, Target: "channel:" + c, Action: ActionFailed, Result: "failure",
			Details: map[string]any{"error": "full", "messages": maxWaiting}}); err != nil {
			return err
		}
	}
	return nil
}

// EnqueueEndTx is EnqueueTx for the end of a problem whose beginning may never
// have been sent: then the end is not told either.
func (s *Service) EnqueueEndTx(ctx context.Context, tx *sql.Tx, ws string, item Item, pair string, notBefore time.Time) error {
	// Channel by channel: one may have sent the beginning, another not yet.
	rows, err := tx.QueryContext(ctx, `DELETE FROM notify_outbox WHERE workspace_id = ? AND pair = ? AND attempts = 0 RETURNING channel_id`, ws, pair)
	if err != nil {
		return fmt.Errorf("dropping a message: %w", err)
	}
	var unsent []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			_ = rows.Close()
			return fmt.Errorf("dropping a message: %w", err)
		}
		unsent = append(unsent, c)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("dropping a message: %w", err)
	}
	if err := s.enqueue(ctx, tx, ws, item, "", notBefore, unsent); err != nil {
		return err
	}
	// A beginning that failed and waits for its next try leaves with the end:
	// told after it, the problem would look open.
	if _, err := tx.ExecContext(ctx, `UPDATE notify_outbox SET not_before = ?1 WHERE workspace_id = ?2 AND pair = ?3 AND not_before > ?1`,
		s.cfg.Now().UTC().Format(time.RFC3339), ws, pair); err != nil {
		return fmt.Errorf("queueing a message: %w", err)
	}
	return nil
}

// Start sends what waits until Close.
func (s *Service) Start(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return
	}
	s.started = true
	ctx, s.stop = context.WithCancel(context.WithoutCancel(ctx))
	s.wg.Go(func() {
		t := time.NewTicker(s.cfg.Every)
		defer t.Stop()
		for {
			s.Flush(ctx)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	})
}

// Close ends sending; what waits is sent after the next start.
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

type due struct{ ws, workspace, channel string }

// Flush sends one message to each channel that has something due.
func (s *Service) Flush(ctx context.Context) {
	if s.cfg.Ready != nil && !s.cfg.Ready(ctx) {
		return
	}
	if st, err := s.cfg.Vault.Status(ctx); err != nil || st.State != vault.StateUnsealed {
		return // the addresses are in the vault
	}
	now := s.cfg.Now().UTC()
	if err := s.dropOld(ctx, now); err != nil && ctx.Err() == nil {
		s.cfg.Logger.Error("cleaning the outbox", "err", err)
	}
	rows, err := s.cfg.DB.QueryContext(ctx, `SELECT o.workspace_id, w.name, o.channel_id FROM notify_outbox o
		JOIN workspaces w ON w.id = o.workspace_id JOIN notify_channels c ON c.id = o.channel_id AND c.enabled = 1
		WHERE o.not_before <= ?1 GROUP BY o.channel_id HAVING min(o.created_at) <= ?2 ORDER BY min(o.id) LIMIT 50`,
		now.Format(time.RFC3339), now.Add(-gather).Format(time.RFC3339))
	if err != nil {
		if ctx.Err() == nil {
			s.cfg.Logger.Error("reading the outbox", "err", err)
		}
		return
	}
	var list []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.ws, &d.workspace, &d.channel); err == nil {
			list = append(list, d)
		}
	}
	_ = rows.Close()
	var wg sync.WaitGroup
	slots := make(chan struct{}, 4)
	for _, d := range list {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			if err := s.deliver(ctx, d); err != nil && ctx.Err() == nil {
				s.cfg.Logger.Error("sending messages", "channel", d.channel, "err", err)
			}
		})
	}
	wg.Wait()
}

// dropOld gives up what waited for days, in a channel that is off or while the
// vault was sealed, and says so in the audit log.
func (s *Service) dropOld(ctx context.Context, now time.Time) error {
	old := now.Add(-keep - 24*time.Hour).Format(time.RFC3339)
	rows, err := s.cfg.DB.QueryContext(ctx, `SELECT workspace_id, channel_id, count(*) FROM notify_outbox WHERE created_at < ? GROUP BY channel_id`, old)
	if err != nil {
		return fmt.Errorf("reading old messages: %w", err)
	}
	type drop struct {
		ws, channel string
		n           int
	}
	var list []drop
	for rows.Next() {
		var d drop
		if err := rows.Scan(&d.ws, &d.channel, &d.n); err != nil {
			_ = rows.Close()
			return fmt.Errorf("reading old messages: %w", err)
		}
		list = append(list, d)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("reading old messages: %w", err)
	}
	for _, d := range list {
		if err := s.append(ctx, audit.Event{WorkspaceID: d.ws, Target: "channel:" + d.channel, Action: ActionFailed, Result: "failure",
			Details: map[string]any{"messages": d.n, "error": "too_old"}}); err != nil {
			return err
		}
		if _, err := s.cfg.DB.ExecContext(ctx, `DELETE FROM notify_outbox WHERE channel_id = ? AND created_at < ?`, d.channel, old); err != nil {
			return fmt.Errorf("removing old messages: %w", err)
		}
	}
	return nil
}

// deliver sends what is due for one channel in one message.
func (s *Service) deliver(ctx context.Context, d due) error {
	c, err := one(ctx, s.cfg.DB, d.ws, d.channel)
	if errors.Is(err, ErrNotFound) || err == nil && !c.Enabled {
		return nil
	}
	if err != nil {
		return err
	}
	now := s.cfg.Now().UTC()
	rows, err := s.cfg.DB.QueryContext(ctx, `SELECT id, item, attempts FROM notify_outbox WHERE channel_id = ? AND not_before <= ? ORDER BY id`,
		d.channel, now.Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("reading messages: %w", err)
	}
	var ids []int64
	var items []Item
	attempts := map[int][]int64{} // by how often they were tried
	for rows.Next() {
		var n int64
		var raw string
		var tries int
		var it Item
		if err := rows.Scan(&n, &raw, &tries); err != nil {
			_ = rows.Close()
			return fmt.Errorf("reading messages: %w", err)
		}
		if json.Unmarshal([]byte(raw), &it) == nil {
			items = append(items, it)
		}
		ids, attempts[tries] = append(ids, n), append(attempts[tries], n)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("reading messages: %w", err)
	}
	if len(items) == 0 {
		return s.forget(ctx, ids)
	}
	// Counted before it is sent: a crash in between sends it once too often at
	// most, never without end.
	var last []int64 // this is their last try
	for tries, some := range attempts {
		if tries >= len(pauses) {
			last = append(last, some...)
		}
		next := now.Add(pauses[min(tries, len(pauses)-1)])
		if _, err := s.cfg.DB.ExecContext(ctx, `UPDATE notify_outbox SET attempts = ?, not_before = ? WHERE id IN (`+marks(len(some))+`)`, // #nosec G202 -- placeholders only
			append([]any{tries + 1, next.Format(time.RFC3339)}, anys(some)...)...); err != nil {
			return fmt.Errorf("counting a try: %w", err)
		}
	}
	err = s.send(ctx, d.ws, c, d.workspace, items)
	s.outcome(ctx, c.ID, err)
	switch {
	case err == nil:
		return s.forget(context.WithoutCancel(ctx), ids)
	case len(last) > 0:
		return s.giveUp(context.WithoutCancel(ctx), d, c, last)
	}
	return nil // tried again later; the channel shows why
}

func (s *Service) giveUp(ctx context.Context, d due, c Channel, ids []int64) error {
	if err := s.append(ctx, audit.Event{WorkspaceID: d.ws, Target: "channel:" + c.ID, Action: ActionFailed, Result: "failure",
		Details: map[string]any{"messages": len(ids), "tries": len(pauses) + 1, "name": c.Name}}); err != nil {
		return err
	}
	return s.forget(ctx, ids)
}

func (s *Service) forget(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	if _, err := s.cfg.DB.ExecContext(ctx, `DELETE FROM notify_outbox WHERE id IN (`+marks(len(ids))+`)`, anys(ids)...); err != nil { // #nosec G202 -- placeholders only
		return fmt.Errorf("removing sent messages: %w", err)
	}
	return nil
}

func marks(n int) string { return strings.TrimSuffix(strings.Repeat("?,", n), ",") }

func anys(ids []int64) []any {
	out := make([]any, len(ids))
	for i, v := range ids {
		out[i] = v
	}
	return out
}
