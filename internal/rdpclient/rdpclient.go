// Package rdpclient starts this computer's own Remote Desktop client for an
// RDP endpoint (R0.11, T122–T125). Only the desktop app imports it.
package rdpclient

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/core/remotex"
)

// Tunnel limits.
const (
	// fileLife is how long an .rdp file stays when the client does not end:
	// it reads the file when it starts.
	fileLife = time.Minute
	// firstConnect ends a tunnel the client never used.
	firstConnect = 10 * time.Minute
	// tunnelIdle ends a tunnel this long after its last connection closed.
	tunnelIdle   = 2 * time.Minute
	recheckEvery = 15 * time.Second
	maxTunnels   = 8
	maxConns     = 8
	// maxDials bounds how often one tunnel connects in a minute: each
	// connection logs in over SSH.
	maxDials = 30
	// handedOver is how long a tunnel waits after a client that ended at
	// once, as one that passed the work to a running one does.
	handedOver = time.Minute
	// dirName holds the .rdp files, inside the private data directory.
	dirName = "rdp"
)

// Remote is what a tunnel needs from remotex.
type Remote interface {
	Dial(ctx context.Context, t remotex.Target) (net.Conn, remotex.Tunnel, error)
	Recheck(ctx context.Context, t remotex.Target, tunnel remotex.Tunnel) error
}

// Config configures New.
type Config struct {
	// Env is the client's environment on Linux: what the app was started
	// with, not the directories it moved its own data to. Nil inherits.
	Env []string
	// Dir is the private data directory.
	Dir    string
	Remote Remote
	// Listen opens a loopback listener that serves only this user's
	// processes.
	Listen func(ctx context.Context) (net.Listener, error)
	Logger *slog.Logger
}

// Client starts the computer's Remote Desktop client.
type Client struct {
	cfg  Config
	dir  string
	name string
	path string
	// handsOver says that the client may pass the work to one that is
	// running, and end: only Remmina does.
	handsOver bool
	fileLife  time.Duration
	// start runs the client with a file or address and returns a channel
	// closed when it ends.
	start func(path, file string, t remotex.RDPSettings) (<-chan struct{}, error)
	// content is the file the client is started with, and its extension.
	content func(t remotex.RDPSettings) ([]byte, string, error)

	mu      sync.Mutex
	tunnels map[*tunnel]bool
	files   map[string]bool
}

// New finds the computer's client and removes files left from before.
func New(cfg Config) *Client {
	c := &Client{cfg: cfg, dir: filepath.Join(cfg.Dir, dirName), tunnels: map[*tunnel]bool{}, files: map[string]bool{},
		content: clientFile, handsOver: runtime.GOOS == "linux",
		fileLife: fileLife}
	c.start = func(path, file string, t remotex.RDPSettings) (<-chan struct{}, error) {
		return startClient(path, file, t, cfg.Env)
	}
	c.name, c.path = findClient()
	// Only regular files this package named.
	old, _ := filepath.Glob(filepath.Join(c.dir, "*.rdp"))
	profiles, _ := filepath.Glob(filepath.Join(c.dir, "*.remmina"))
	for _, f := range append(old, profiles...) {
		if fi, err := os.Lstat(f); err == nil && fi.Mode().IsRegular() {
			_ = os.Remove(f)
		}
	}
	return c
}

// Client is the client's name, or "".
func (c *Client) Client() string { return c.name }

// Launch starts the client for t, through a tunnel on loopback when t is
// reached through SSH or a jump host.
func (c *Client) Launch(ctx context.Context, t remotex.Target) error {
	if c.path == "" {
		return errors.New("no Remote Desktop client on this computer")
	}
	e := t.Endpoint
	s := remotex.RDPSettings{Address: e.Address, Port: e.Port, Username: e.Username, Domain: e.Domain, Share: e.Share}
	var tun *tunnel
	if t.Path != remotex.PathDirect {
		var err error
		if tun, err = c.openTunnel(ctx, t); err != nil {
			return err
		}
		addr := tun.ln.Addr().(*net.TCPAddr)
		s.Address, s.Port = addr.IP.String(), addr.Port
	}
	data, ext, err := c.content(s)
	if err != nil {
		tun.close()
		return err
	}
	file, err := c.write(data, ext)
	if err != nil {
		tun.close()
		return err
	}
	done, err := c.start(c.path, file, s)
	if err != nil {
		c.remove(file)
		tun.close()
		return fmt.Errorf("starting %s: %w", c.name, err)
	}
	go func() {
		timer := time.NewTimer(c.fileLife)
		defer timer.Stop()
		started := time.Now()
		select {
		case <-done:
			// A client that handed over to a running one ends at once; that
			// one still has to read the file and use the tunnel, which then
			// ends only by being idle.
			if time.Since(started) <= 10*time.Second {
				tun.hurry()
				if c.handsOver {
					<-timer.C
				}
				c.remove(file)
				return
			}
			tun.close()
		case <-timer.C:
		}
		c.remove(file)
		if done != nil && tun != nil {
			select {
			case <-done:
				if time.Since(started) > 10*time.Second {
					tun.close()
				}
			case <-tun.ended:
			}
		}
	}()
	return nil
}

// write puts data in a new file with a random name, which nobody else may
// read.
func (c *Client) write(data []byte, ext string) (string, error) {
	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		return "", fmt.Errorf("creating the .rdp directory: %w", err)
	}
	var b [16]byte
	_, _ = rand.Read(b[:])
	path := filepath.Join(c.dir, hex.EncodeToString(b[:])+ext)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- a random name in the private directory
	if err != nil {
		return "", fmt.Errorf("creating the .rdp file: %w", err)
	}
	_, werr := f.Write(data)
	if err := errors.Join(werr, f.Close()); err != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("writing the .rdp file: %w", err)
	}
	c.mu.Lock()
	c.files[path] = true
	c.mu.Unlock()
	return path, nil
}

func (c *Client) remove(path string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.files[path] {
		delete(c.files, path)
		_ = os.Remove(path)
	}
}

// CloseAll ends every tunnel and removes the files.
func (c *Client) CloseAll() {
	c.mu.Lock()
	var open []*tunnel
	for t := range c.tunnels {
		open = append(open, t)
	}
	var files []string
	for f := range c.files {
		files = append(files, f)
	}
	c.mu.Unlock()
	for _, t := range open {
		t.close()
	}
	for _, f := range files {
		c.remove(f)
	}
}

// tunnel pipes each loopback connection to the target over its path.
type tunnel struct {
	c      *Client
	target remotex.Target
	ln     net.Listener
	ctx    context.Context
	cancel context.CancelFunc
	ended  chan struct{}
	once   sync.Once

	mu    sync.Mutex
	conns map[io.Closer]bool
	// legs are the SSH connections in use, which are rechecked too: a
	// revoked key ends an open session.
	legs  map[remotex.Tunnel]bool
	open  int
	used  bool
	quiet time.Time
	// unusedFor is how long the tunnel waits for its first connection.
	unusedFor time.Duration
	since     time.Time
	dials     int
}

func (c *Client) openTunnel(ctx context.Context, target remotex.Target) (*tunnel, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.tunnels) >= maxTunnels {
		return nil, errors.New("too many Remote Desktop tunnels are open")
	}
	ln, err := c.cfg.Listen(ctx)
	if err != nil {
		return nil, fmt.Errorf("opening the tunnel: %w", err)
	}
	t := &tunnel{c: c, target: target, ln: ln, ended: make(chan struct{}), conns: map[io.Closer]bool{},
		legs: map[remotex.Tunnel]bool{}, quiet: time.Now(), unusedFor: firstConnect}
	t.ctx, t.cancel = context.WithCancel(context.WithoutCancel(ctx))
	c.tunnels[t] = true
	go t.accept()
	go t.watch()
	return t, nil
}

func (t *tunnel) accept() {
	for {
		local, err := t.ln.Accept()
		if err != nil {
			return
		}
		go t.pipe(local)
	}
}

func (t *tunnel) track(c io.Closer) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ctx.Err() != nil {
		return false
	}
	t.conns[c] = true
	return true
}

func (t *tunnel) pipe(local net.Conn) {
	defer func() { _ = local.Close() }()
	t.mu.Lock()
	if now := time.Now(); now.Sub(t.since) >= time.Minute {
		t.since, t.dials = now, 0
	}
	if t.open >= maxConns || t.dials >= maxDials {
		t.mu.Unlock()
		return
	}
	t.dials++
	t.open++
	t.used = true
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		t.open--
		t.quiet = time.Now()
		t.mu.Unlock()
	}()
	// Every connection is authorized on its own.
	if err := t.c.cfg.Remote.Recheck(t.ctx, t.target, nil); err != nil {
		t.c.cfg.Logger.Info("Remote Desktop tunnel refused", "err", err)
		return
	}
	remote, leg, err := t.c.cfg.Remote.Dial(t.ctx, t.target)
	if err != nil {
		t.c.cfg.Logger.Info("Remote Desktop tunnel", "err", err)
		return
	}
	defer func() { _ = remote.Close() }()
	if !t.track(local) || !t.track(remote) {
		return
	}
	if leg != nil {
		t.mu.Lock()
		t.legs[leg] = true
		t.mu.Unlock()
		defer func() {
			t.mu.Lock()
			delete(t.legs, leg)
			t.mu.Unlock()
		}()
	}
	defer func() {
		t.mu.Lock()
		delete(t.conns, local)
		delete(t.conns, remote)
		t.mu.Unlock()
	}()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(remote, local); done <- struct{}{} }()
	go func() { _, _ = io.Copy(local, remote); done <- struct{}{} }()
	<-done
}

// watch ends the tunnel when the user may no longer use it, or nothing does.
func (t *tunnel) watch() {
	tick := time.NewTicker(recheckEvery)
	defer tick.Stop()
	for {
		select {
		case <-t.ctx.Done():
			return
		case <-tick.C:
		}
		if t.over() {
			t.close()
			return
		}
	}
}

// over reports whether the tunnel is idle, or the user or one of its SSH
// connections may no longer go on.
func (t *tunnel) over() bool {
	t.mu.Lock()
	limit := tunnelIdle
	if !t.used {
		limit = t.unusedFor
	}
	idle := t.open == 0 && time.Since(t.quiet) >= limit
	legs := []remotex.Tunnel{nil}
	for l := range t.legs {
		legs = append(legs, l)
	}
	t.mu.Unlock()
	if idle {
		return true
	}
	for _, l := range legs {
		if t.c.cfg.Remote.Recheck(t.ctx, t.target, l) != nil {
			return true
		}
	}
	return false
}

// hurry shortens the wait for the first connection, after a client that
// ended at once.
func (t *tunnel) hurry() {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.unusedFor, t.quiet = handedOver, time.Now()
}

// close ends the tunnel and its connections. A nil tunnel is none.
func (t *tunnel) close() {
	if t == nil {
		return
	}
	t.once.Do(func() {
		t.mu.Lock()
		t.cancel()
		for c := range t.conns {
			_ = c.Close()
		}
		t.mu.Unlock()
		_ = t.ln.Close()
		t.c.mu.Lock()
		delete(t.c.tunnels, t)
		t.c.mu.Unlock()
		close(t.ended)
	})
}
