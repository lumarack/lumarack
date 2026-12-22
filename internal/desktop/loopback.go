package desktop

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"
)

// ErrForeignPeer is returned by a peer check for a connection whose
// process does not run as this OS user.
var ErrForeignPeer = errors.New("the connection comes from another user's process")

// ErrPortInUse is returned by ListenLoopback when the port is taken.
var ErrPortInUse = errors.New("the port is in use")

// refusalLogEvery bounds how often refused connections are logged.
const refusalLogEvery = time.Minute

// bindAttempts bounds how often ListenLoopback picks a new free port when
// [::1] is taken on the port 127.0.0.1 got.
const bindAttempts = 8

// Listener is a loopback listener (T8.D2 Decisions 1 and 5): it binds
// 127.0.0.1 and [::1] on one port, exclusively on Windows, and its Accept
// returns only
// connections whose Peer check passes. A refused connection is closed
// before a byte is read, and refusals are logged at most once a minute,
// as counts.
type Listener struct {
	net.Listener
	// Peer checks an accepted connection; an error closes it.
	Peer   func(net.Conn) error
	logger *slog.Logger

	mu       sync.Mutex
	refused  int
	lastLog  time.Time
	loggedAt func() time.Time
}

// ListenLoopback listens on 127.0.0.1:port and [::1]:port (0 for a free
// port), with the same-user check (SameUser) on every connection. Both
// addresses are bound because browsers and most clients try ::1 first for
// localhost names: another user must not be able to take [::1] on the
// same port (T65). On Windows no other socket can bind either address
// while it is open (SO_EXCLUSIVEADDRUSE). Only a computer without IPv6
// loopback, where no one can bind [::1], gets 127.0.0.1 alone. A port that
// is taken is ErrPortInUse.
func ListenLoopback(ctx context.Context, port int, logger *slog.Logger) (*Listener, error) {
	if port < 0 || port > 65535 {
		return nil, fmt.Errorf("port %d out of range", port)
	}
	for range bindAttempts {
		ln, err := listenPair(ctx, port)
		if errors.Is(err, ErrPortInUse) && port == 0 {
			continue // [::1] was taken on the free 127.0.0.1 port: pick another
		}
		if err != nil {
			return nil, err
		}
		return &Listener{Listener: ln, Peer: SameUser, logger: logger, loggedAt: time.Now}, nil
	}
	return nil, errors.New("listening on loopback: no port free on both 127.0.0.1 and [::1]")
}

// tunnelHost is where a tunnel for this computer's own Remote Desktop
// client listens: a loopback address other than 127.0.0.1, which that
// client takes for this computer's console and refuses.
const tunnelHost = "127.0.0.2"

// ListenTunnel listens on a free port of tunnelHost with the same-user
// check (SameUser) on every connection (R0.11, T124).
func ListenTunnel(ctx context.Context, logger *slog.Logger) (*Listener, error) {
	ln, err := listenExclusive(ctx, "tcp4", net.JoinHostPort(tunnelHost, "0"))
	if err != nil {
		return nil, fmt.Errorf("listening on %s: %w", tunnelHost, err)
	}
	return &Listener{Listener: ln, Peer: SameUser, logger: logger, loggedAt: time.Now}, nil
}

// listenPair binds 127.0.0.1:port, then [::1] on the same port.
func listenPair(ctx context.Context, port int) (net.Listener, error) {
	v4, err := listenExclusive(ctx, "tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		if portInUse(err) {
			return nil, ErrPortInUse
		}
		return nil, fmt.Errorf("listening on 127.0.0.1: %w", err)
	}
	p := v4.Addr().(*net.TCPAddr).Port
	v6, err := listenExclusive(ctx, "tcp6", net.JoinHostPort("::1", strconv.Itoa(p)))
	switch {
	case err == nil:
		return newDualListener(v4, v6), nil
	case noIPv6Loopback(err):
		return v4, nil
	case portInUse(err):
		_ = v4.Close()
		return nil, ErrPortInUse
	default:
		_ = v4.Close()
		return nil, fmt.Errorf("listening on [::1]: %w", err)
	}
}

// Port is the listener's port, the same on both addresses.
func (l *Listener) Port() int { return l.Addr().(*net.TCPAddr).Port }

// dualListener merges two listeners on one port. Addr is the 127.0.0.1
// one.
type dualListener struct {
	net.Listener
	v6    net.Listener
	conns chan accepted
	done  chan struct{}
	once  sync.Once
}

type accepted struct {
	c   net.Conn
	err error
}

func newDualListener(v4, v6 net.Listener) *dualListener {
	d := &dualListener{Listener: v4, v6: v6, conns: make(chan accepted), done: make(chan struct{})}
	go d.feed(v4)
	go d.feed(v6)
	return d
}

func (d *dualListener) feed(ln net.Listener) {
	for {
		c, err := ln.Accept()
		select {
		case d.conns <- accepted{c, err}:
		case <-d.done:
			if c != nil {
				_ = c.Close()
			}
			return
		}
		if errors.Is(err, net.ErrClosed) {
			return
		}
	}
}

func (d *dualListener) Accept() (net.Conn, error) {
	select {
	case a := <-d.conns:
		return a.c, a.err
	case <-d.done:
		return nil, net.ErrClosed
	}
}

func (d *dualListener) Close() error {
	err := net.ErrClosed
	d.once.Do(func() {
		close(d.done)
		err = errors.Join(d.Listener.Close(), d.v6.Close())
	})
	return err
}

// Accept returns the next connection that passes the peer check.
func (l *Listener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if err := l.Peer(c); err != nil {
			_ = c.Close()
			l.refusal(err)
			continue
		}
		return c, nil
	}
}

func (l *Listener) refusal(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.refused++
	now := l.loggedAt()
	if l.logger == nil || now.Sub(l.lastLog) < refusalLogEvery {
		return
	}
	l.logger.Warn("refused loopback connections from other users' processes", "port", l.Port(),
		"count", l.refused, "last_err", err.Error())
	l.refused, l.lastLog = 0, now
}
