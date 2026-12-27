package session

import (
	"context"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/drivers"
	"github.com/lumarack/lumarack/internal/bmc/proxy"
	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
)

// Detection timings (T4.4 item 3).
const (
	// detectTimeout bounds one detection, all family members included.
	detectTimeout = 10 * time.Second
	// detectTTL is how long a detection result is reused.
	detectTTL = time.Hour
)

// detectKey is what a detection is valid for: the device behind one
// endpoint's address, port and pin. Unlike the session key it has no
// profile, because detection uses no credential.
type detectKey struct {
	workspaceID, hostID, endpointID string
	driver                          string
	address                         string
	port                            int
	fingerprint                     string
}

func detectKeyOf(k key) detectKey {
	return detectKey{workspaceID: k.workspaceID, hostID: k.hostID, endpointID: k.endpointID, driver: k.driver, address: k.address,
		port: k.port, fingerprint: k.fingerprint}
}

// detected is a detection result, or one in flight (done open).
type detected struct {
	done chan struct{}
	// drv is the family member that matched; nil means none did, or
	// failed means the BMC could not be read.
	drv    drivers.Driver
	det    drivers.Detection
	failed bool
	// err is a refusal the proxy answers (permission, seal, pin); it is
	// never cached.
	err   error
	until time.Time
	wait  time.Duration
}

// detect returns the driver of family that recognises the BMC of k, or
// a *proxy.LoginFailure when none does or the BMC could not be read. It runs behind
// the pin (SessionClient refuses an unconfirmed or changed one, G7) and
// before any credential is read, with no jar and no session, so it sends
// neither a credential nor a cookie (T31). Concurrent calls for one
// device share one detection, and results are reused for detectTTL.
func (p *Pool) detect(ctx context.Context, s proxy.Session, k key, family []drivers.Driver) (drivers.Driver, drivers.Detection, error) {
	dk := detectKeyOf(k)
	for {
		now := p.cfg.Now()
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, drivers.Detection{}, proxy.ErrBMCSessions
		}
		d := p.detected[dk]
		if d != nil && d.done != nil {
			done := d.done
			p.mu.Unlock()
			select {
			case <-done:
				continue
			case <-ctx.Done():
				return nil, drivers.Detection{}, ctx.Err()
			}
		}
		if d != nil && now.Before(d.until) {
			drv, det, failed, until := d.drv, d.det, d.failed, d.until
			p.mu.Unlock()
			if drv == nil {
				return nil, det, p.miss(ctx, s, k, failed, until)
			}
			return drv, det, nil
		}
		if p.logins >= p.t.logins {
			p.mu.Unlock()
			p.auditLogin(ctx, s, k, "", "limit", nil)
			return nil, drivers.Detection{}, proxy.ErrBMCSessions
		}
		var wait time.Duration
		if d != nil {
			wait = d.wait
		}
		d = &detected{done: make(chan struct{}), wait: wait}
		if !p.storeDetectedLocked(dk, d) {
			d.done = nil // not shared: the table is full
		}
		p.logins++
		p.loggingIn.Add(1)
		p.mu.Unlock()

		drv, det, failed, err := p.runDetect(ctx, k, family)

		p.mu.Lock()
		p.logins--
		p.loggingIn.Done()
		d.drv, d.det, d.failed, d.err = drv, det, failed, err
		switch {
		case err != nil:
			// Not the BMC's answer: never cached.
			if p.detected[dk] == d {
				delete(p.detected, dk)
			}
		case failed:
			// Back off like a failed login.
			d.wait = min(max(2*d.wait, p.t.backoffMin), p.t.backoffMax)
			d.until = p.cfg.Now().Add(d.wait)
		default:
			d.wait, d.until = 0, p.cfg.Now().Add(p.t.detectTTL)
		}
		if d.done != nil {
			close(d.done)
			d.done = nil
		}
		until := d.until
		p.mu.Unlock()
		if err != nil {
			return nil, drivers.Detection{}, err
		}
		if drv == nil {
			return nil, det, p.miss(ctx, s, k, failed, until)
		}
		return drv, det, nil
	}
}

// storeDetectedLocked keeps d for dk, dropping expired results when the
// table is full. It reports false when there is still no room.
func (p *Pool) storeDetectedLocked(dk detectKey, d *detected) bool {
	if _, ok := p.detected[dk]; !ok && len(p.detected) >= maxBackoffKeys {
		now := p.cfg.Now()
		for old, v := range p.detected {
			if v.done == nil && !now.Before(v.until) {
				delete(p.detected, old)
			}
		}
		if len(p.detected) >= maxBackoffKeys {
			return false
		}
	}
	p.detected[dk] = d
	return true
}

// forgetDetected drops k's detection, so the next attach detects again:
// after a login the driver did not understand.
func (p *Pool) forgetDetected(k key) {
	p.mu.Lock()
	defer p.mu.Unlock()
	dk := detectKeyOf(k)
	if d := p.detected[dk]; d != nil && d.done == nil {
		delete(p.detected, dk)
	}
}

// runDetect asks each family member in order; the first match wins.
func (p *Pool) runDetect(ctx context.Context, k key, family []drivers.Driver) (drivers.Driver, drivers.Detection, bool, error) {
	// The detection outlives the request that started it, since others
	// may wait for it.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.t.detect)
	defer cancel()
	sc, err := p.cfg.Pins.SessionClient(ctx, k.workspaceID, k.hostID, k.endpointID, k.fingerprint,
		tlslegacy.ClientConfig{MaxBodyBytes: drivers.MaxDetectBody})
	if err != nil {
		return nil, drivers.Detection{}, false, err
	}
	// No jar: nothing is sent or kept.
	sc.Jar = nil
	target := targetOf(k)
	for _, drv := range family {
		var det drivers.Detection
		err := safe(func() (err error) {
			det, err = drv.Detect(ctx, sc, target)
			return err
		})
		switch {
		case err != nil && proxyAnswers(err):
			return nil, drivers.Detection{}, false, err
		case err != nil:
			return nil, drivers.Detection{}, true, nil
		case det.Match:
			return drv, det.Clean(), false, nil
		}
	}
	return nil, drivers.Detection{}, false, nil
}

// miss records that no driver of the family fits the card, and is the
// refusal the user is shown. Neither reason sent a credential, so both are
// limited to one event per key and minute.
func (p *Pool) miss(ctx context.Context, s proxy.Session, k key, failed bool, until time.Time) error {
	f := &proxy.LoginFailure{Reason: proxy.ReasonOtherCard}
	if failed {
		f.Reason, f.Until = proxy.ReasonUnreadable, until
	}
	p.auditLogin(ctx, s, k, "", f.Reason, nil)
	p.setState(k.state(), proxy.LoginState{Reason: f.Reason, At: p.cfg.Now(), Until: f.Until})
	return f
}
