package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
)

// The demo server is the real one with two lines of its source replaced for
// this build alone (go build -overlay): the files on disk do not change, and no
// switch for it exists in Lumarack.

const demoDialer = `

// demoDialer brings SSH to the invented hosts and refuses everything else.
type demoDialer struct{}

func (demoDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port != "22" {
		return nil, errors.New("the demo server contacts invented hosts only")
	}
	c, err := (&net.Dialer{}).DialContext(ctx, network, %q)
	if err != nil {
		return nil, err
	}
	if _, err := c.Write([]byte(host + "\n")); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}
`

const demoNoDialer = `

// demoDialer contacts nothing: there is no invented management card.
type demoDialer struct{}

func (demoDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("the demo server contacts invented hosts only")
}
`

func build(ctx context.Context, hosts, out string) error {
	if host, _, err := net.SplitHostPort(hosts); err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		return fmt.Errorf("%q is not a loopback address with a port", hosts)
	}
	dir, err := os.MkdirTemp("", "lumarack-demo-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	replace := map[string]string{}
	for i, f := range []struct{ path, was, add string }{
		{"internal/core/sshx/sshx.go", "&net.Dialer{Timeout: DialTimeout}", fmt.Sprintf(demoDialer, hosts)},
		{"internal/bmc/tlslegacy/pins.go", "&net.Dialer{Timeout: DialTimeout}", demoNoDialer},
	} {
		src, err := os.ReadFile(f.path)
		if err != nil {
			return fmt.Errorf("run it in the repository: %w", err)
		}
		if bytes.Count(src, []byte(f.was)) != 1 {
			return fmt.Errorf("%s changed: the dialler is not where it was", f.path)
		}
		src = append(bytes.Replace(src, []byte(f.was), []byte("demoDialer{}"), 1), f.add...)
		at := filepath.Join(dir, fmt.Sprintf("%d.go", i))
		if err := os.WriteFile(at, src, 0o600); err != nil { //nolint:gosec // a developer's tool, in a folder it just made
			return err
		}
		full, err := filepath.Abs(f.path)
		if err != nil {
			return err
		}
		replace[full] = at
	}
	data, err := json.Marshal(map[string]any{"Replace": replace})
	if err != nil {
		return err
	}
	overlay := filepath.Join(dir, "overlay.json")
	if err := os.WriteFile(overlay, data, 0o600); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "go", "build", "-overlay", overlay, "-o", out, "./cmd/server") //nolint:gosec // a developer's tool: its arguments are the developer's
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}
