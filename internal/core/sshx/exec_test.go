package sshx

import (
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// execClient connects as the operator to a device that answers exec with
// run.
func execClient(t *testing.T, d *device) (*env, *Client) {
	t.Helper()
	e, _ := terminalEnv(t, d)
	c, err := e.s.Connect(t.Context(), e.oper, e.ws, e.host.ID, e.ep.ID)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return e, c
}

var testLimits = execLimits{Output: 64, Timeout: 2 * time.Second}

// exec opens a plain session: exec only, no PTY, environment or agent,
// with stdin at EOF, and returns stdout and the exit status.
func TestExecPlainSession(t *testing.T) {
	t.Parallel()
	d := &device{run: func(cmd string, ch ssh.Channel) (uint32, bool) {
		// Stdin must reach EOF without the client sending anything.
		in, _ := io.ReadAll(ch)
		_, _ = io.WriteString(ch, "ran "+cmd+" stdin="+string(in))
		_, _ = io.WriteString(ch.Stderr(), "noise on stderr")
		return 7, true
	}}
	_, c := execClient(t, d)
	res, err := exec(t.Context(), c, "true", testLimits, nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != "ran true stdin=" || res.Exit != 7 {
		t.Fatalf("result %q %d", res.Stdout, res.Exit)
	}
	cmds, reqs := d.ran()
	if !slices.Equal(cmds, []string{"true"}) || !slices.Equal(reqs, []string{"exec"}) {
		t.Fatalf("device saw %v, requests %v", cmds, reqs)
	}
}

func TestExecBounds(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		run  func(string, ssh.Channel) (uint32, bool)
		want error
		exit int
	}{
		"output over the bound": {run: func(_ string, ch ssh.Channel) (uint32, bool) {
			_, _ = io.WriteString(ch, strings.Repeat("x", 65))
			return 0, true
		}, want: ErrExecTooLarge},
		"stderr over the bound": {run: func(_ string, ch ssh.Channel) (uint32, bool) {
			_, _ = io.WriteString(ch.Stderr(), strings.Repeat("x", 200))
			return 0, true
		}, want: ErrExecTooLarge},
		"no exit status": {run: func(_ string, ch ssh.Channel) (uint32, bool) {
			_, _ = io.WriteString(ch, "x")
			return 0, false
		}, exit: -1},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, c := execClient(t, &device{run: tc.run})
			res, err := exec(t.Context(), c, "true", testLimits, nil)
			if !errors.Is(err, tc.want) || (tc.want == nil && res.Exit != tc.exit) {
				t.Fatalf("got %+v, %v", res, err)
			}
		})
	}
}

// A command that never ends is cut off at the time bound without waiting
// for the device, and its session goroutines end once the channel closes.
func TestExecTimeout(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	d := &device{run: func(string, ssh.Channel) (uint32, bool) {
		<-release
		return 0, true
	}}
	_, c := execClient(t, d)
	done := make(chan struct{})
	start := time.Now()
	_, err := exec(t.Context(), c, "sleep", execLimits{Output: 64, Timeout: 100 * time.Millisecond}, done)
	if !errors.Is(err, ErrExecTimeout) || time.Since(start) > 2*time.Second {
		t.Fatalf("err %v after %v", err, time.Since(start))
	}
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("session goroutines did not end")
	}
}

// A refused session channel (MaxSessions) is ErrExecRefused, with no
// device text.
func TestExecRefused(t *testing.T) {
	t.Parallel()
	_, c := execClient(t, &device{maxSessions: 1, run: func(string, ssh.Channel) (uint32, bool) {
		time.Sleep(time.Second)
		return 0, true
	}})
	go func() { _, _ = exec(t.Context(), c, "hold", testLimits, nil) }()
	time.Sleep(100 * time.Millisecond)
	_, err := exec(t.Context(), c, "true", testLimits, nil)
	if !errors.Is(err, ErrExecRefused) || strings.Contains(err.Error(), "no more sessions") {
		t.Fatalf("err %v", err)
	}
}
