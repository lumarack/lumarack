package sshx

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// syncBuffer is an io.Writer safe for the session's two copies.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestRunCommand: RunCommand checks run_fleet itself (T9.3 Decision 4,
// T73), runs only on a client of the same user and workspace, bounds its
// input, and sends stdout and stderr to the writer.
func TestRunCommand(t *testing.T) {
	t.Parallel()
	d := &device{run: func(cmd string, ch ssh.Channel) (uint32, bool) {
		_, _ = io.WriteString(ch, "out:"+cmd)
		_, _ = io.WriteString(ch.Stderr(), " err")
		return 4, true
	}}
	e, c := execClient(t, d)
	ctx := t.Context()
	var out syncBuffer
	// The operator may connect, but has no grant.
	if _, err := e.s.RunCommand(ctx, e.oper, e.ws, c, "uptime", time.Minute, &out); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("no grant: %v", err)
	}
	yes := true
	if err := e.rbac.SetMembershipFleet(ctx, e.admin, e.oper, e.ws, rbac.RoleOperator, &yes); err != nil {
		t.Fatal(err)
	}
	for name, run := range map[string]func() error{
		"NUL": func() error { _, err := e.s.RunCommand(ctx, e.oper, e.ws, c, "a\x00b", time.Minute, &out); return err },
		"too long": func() error {
			_, err := e.s.RunCommand(ctx, e.oper, e.ws, c, string(make([]byte, 8193)), time.Minute, &out)
			return err
		},
		"empty":      func() error { _, err := e.s.RunCommand(ctx, e.oper, e.ws, c, "", time.Minute, &out); return err },
		"short time": func() error { _, err := e.s.RunCommand(ctx, e.oper, e.ws, c, "x", time.Second, &out); return err },
		"long time":  func() error { _, err := e.s.RunCommand(ctx, e.oper, e.ws, c, "x", 31*time.Minute, &out); return err },
		"no writer":  func() error { _, err := e.s.RunCommand(ctx, e.oper, e.ws, c, "x", time.Minute, nil); return err },
		"other user": func() error { _, err := e.s.RunCommand(ctx, e.admin, e.ws, c, "x", time.Minute, &out); return err },
		"other ws":   func() error { _, err := e.s.RunCommand(ctx, e.oper, "other", c, "x", time.Minute, &out); return err },
		"no client":  func() error { _, err := e.s.RunCommand(ctx, e.oper, e.ws, nil, "x", time.Minute, &out); return err },
		"empty client": func() error {
			_, err := e.s.RunCommand(ctx, e.oper, e.ws, &Client{}, "x", time.Minute, &out)
			return err
		},
	} {
		if err := run(); !errors.Is(err, ErrInvalidCommand) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if cmds, _ := d.ran(); len(cmds) != 0 {
		t.Fatalf("device ran %v", cmds)
	}
	res, err := e.s.RunCommand(ctx, e.oper, e.ws, c, "uptime\nhostname", time.Minute, &out)
	if err != nil || res.Exit != 4 {
		t.Fatalf("run %+v, %v", res, err)
	}
	if got := out.String(); got != "out:uptime\nhostname err" && got != " errout:uptime\nhostname" {
		t.Fatalf("output %q", got)
	}
	if cmds, reqs := d.ran(); !slices.Equal(cmds, []string{"uptime\nhostname"}) || !slices.Equal(reqs, []string{"exec"}) {
		t.Fatalf("device saw %v, requests %v", cmds, reqs)
	}
	// A pin reset since the connection ends it.
	if err := e.s.ResetHostKey(ctx, e.admin, e.ws, e.host.ID, e.ep.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.RunCommand(ctx, e.oper, e.ws, c, "uptime", time.Minute, &out); !errors.Is(err, ErrPinRevoked) {
		t.Fatalf("after reset: %v", err)
	}
}
