package proxy

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	// TicketTTL is how long a ticket can be redeemed (T23).
	TicketTTL = 30 * time.Second
	// maxTicketsPerUser and maxTickets bound the open tickets.
	maxTicketsPerUser = 8
	maxTickets        = 1024
	// purposePanel is the only ticket purpose: a BMC or HTTPS panel.
	purposePanel = "bmc.panel"
	secretBytes  = 32
)

// ErrTooManyTickets refuses a ticket beyond the per-user or global limit.
var ErrTooManyTickets = errors.New("too many open BMC tickets")

// ticket is an issued, unredeemed ticket. Only the SHA-256 of its value is
// kept (T23).
type ticket struct {
	hash                          [sha256.Size]byte
	userID, appRef                string
	workspaceID, hostID, endpoint string
	purpose                       string
	check                         SessionCheck
	expires                       time.Time
}

// tickets holds the open tickets in memory; a restart drops them, which at
// 30 s is harmless.
type tickets struct {
	mu   sync.Mutex
	open map[[sha256.Size]byte]*ticket
}

func newTickets() *tickets {
	return &tickets{open: map[[sha256.Size]byte]*ticket{}}
}

// newSecret returns 32 bytes from crypto/rand, base64url, and their
// SHA-256.
func newSecret() (string, [sha256.Size]byte, error) {
	b := make([]byte, secretBytes)
	if _, err := rand.Read(b); err != nil {
		return "", [sha256.Size]byte{}, fmt.Errorf("generating secret: %w", err)
	}
	v := base64.RawURLEncoding.EncodeToString(b)
	return v, sha256.Sum256([]byte(v)), nil
}

// add stores t under a new value and returns the value.
func (ts *tickets) add(t *ticket, now time.Time) (string, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.sweep(now)
	mine := 0
	for _, o := range ts.open {
		if o.userID == t.userID {
			mine++
		}
	}
	if mine >= maxTicketsPerUser || len(ts.open) >= maxTickets {
		return "", ErrTooManyTickets
	}
	v, h, err := newSecret()
	if err != nil {
		return "", err
	}
	t.hash = h
	ts.open[h] = t
	return v, nil
}

// take removes and returns the ticket named by value, expired or not, so a
// refused redemption still uses it up. It returns nil for an unknown
// value.
func (ts *tickets) take(value string) *ticket {
	if len(value) != base64.RawURLEncoding.EncodedLen(secretBytes) {
		return nil
	}
	h := sha256.Sum256([]byte(value))
	ts.mu.Lock()
	defer ts.mu.Unlock()
	t, ok := ts.open[h]
	if !ok || subtle.ConstantTimeCompare(t.hash[:], h[:]) != 1 {
		return nil
	}
	delete(ts.open, h)
	return t
}

// sweep drops expired tickets; the caller holds mu.
func (ts *tickets) sweep(now time.Time) {
	for h, t := range ts.open {
		if !now.Before(t.expires) {
			delete(ts.open, h)
		}
	}
}

// dropApp drops the tickets of an app session, at logout.
func (ts *tickets) dropApp(appRef string) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	for h, t := range ts.open {
		if t.appRef == appRef {
			delete(ts.open, h)
		}
	}
}
