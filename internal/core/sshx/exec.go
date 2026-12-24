package sshx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Errors exec returns. None carries device text.
var (
	// ErrExecRefused: the device refused the exec channel or the command
	// (MaxSessions, a restricted shell, a closed connection).
	ErrExecRefused = errors.New("the device refused to run the command")
	// ErrExecNotStarted is an ErrExecRefused before the command began: none of
	// its input was sent (R0.16, T197).
	ErrExecNotStarted = fmt.Errorf("%w before it began", ErrExecRefused)
	// ErrExecTimeout: the command did not finish within its time bound.
	ErrExecTimeout = errors.New("the command did not finish in time")
	// ErrExecTooLarge: the command wrote more than its output bound.
	ErrExecTooLarge = errors.New("the command wrote too much output")
	// ErrExecBusy: the previous command on the connection has not ended
	// yet (its channel was abandoned after a timeout).
	ErrExecBusy = errors.New("a previous command has not ended yet")
)

// execLimits bound one command.
type execLimits struct {
	// Output is the most bytes of stdout kept; stderr is discarded but
	// bounded the same way.
	Output int
	// Timeout bounds the whole command, from opening the channel to its
	// exit status.
	Timeout time.Duration
	// Sink, when set, receives stdout and stderr interleaved as they
	// arrive, one write at a time, instead of the capped buffers; Output
	// is then unused and the sink bounds what it keeps (RunCommand).
	Sink io.Writer
	// Input, when set, is the command's standard input (RunTool); without
	// it, stdin is closed at once.
	Input []byte
}

// execResult is what one command returned. Stdout is at most the output
// limit; Exit is -1 when the device sent no exit status.
type execResult struct {
	Stdout []byte
	Exit   int
}

// exec runs cmd on its own new session of c: no PTY, no environment, no
// agent or X11 forwarding, and stdin closed at once or after the input. Only sshx calls it,
// with a constant (T9.1 Decision 5, G11); T9.3 adds an exported, audited
// wrapper. Over its output bound the channel is closed and the command
// fails; after its time bound exec returns ErrExecTimeout and closes the
// channel without waiting for the device. The device's error text is never
// returned. done, if not nil, is closed once the session's goroutines have
// ended, which may be after exec returned.
func exec(ctx context.Context, c *Client, cmd string, lim execLimits, done chan<- struct{}) (execResult, error) {
	ctx, cancel := context.WithTimeout(ctx, lim.Timeout)
	defer cancel()
	type result struct {
		res execResult
		err error
	}
	out := make(chan result, 1)
	go func() {
		if done != nil {
			defer close(done)
		}
		res, err := runSession(ctx, c, cmd, lim)
		out <- result{res, err}
	}()
	select {
	case r := <-out:
		return r.res, r.err
	case <-ctx.Done():
		// runSession closes the channel when ctx ends; a device that
		// never answers the close is not waited for.
		return execResult{}, ErrExecTimeout
	}
}

// runSession does exec's work on the calling goroutine.
func runSession(ctx context.Context, c *Client, cmd string, lim execLimits) (execResult, error) {
	sess, err := c.newSession()
	if err != nil {
		return execResult{}, ErrExecNotStarted
	}
	var closeOnce sync.Once
	closeSess := func() { closeOnce.Do(func() { _ = sess.Close() }) }
	defer closeSess()
	stop := context.AfterFunc(ctx, closeSess)
	defer stop()
	stdout := &cappedBuffer{max: lim.Output, over: closeSess}
	stderr := &cappedBuffer{max: lim.Output, over: closeSess, discard: true}
	if lim.Sink != nil {
		w := &lockedWriter{w: lim.Sink}
		sess.Stdout, sess.Stderr = w, w
	} else {
		sess.Stdout, sess.Stderr = stdout, stderr
	}
	// Without input Stdin stays nil: x/crypto/ssh then sends EOF at once.
	if lim.Input != nil {
		sess.Stdin = bytes.NewReader(lim.Input)
	}
	if err := sess.Start(cmd); err != nil {
		return execResult{}, ErrExecNotStarted
	}
	werr := sess.Wait()
	if stdout.overflowed() || stderr.overflowed() {
		return execResult{}, ErrExecTooLarge
	}
	if ctx.Err() != nil {
		return execResult{}, ErrExecTimeout
	}
	res := execResult{Stdout: stdout.bytes(), Exit: -1}
	var ee *ssh.ExitError
	var missing *ssh.ExitMissingError
	switch {
	case werr == nil:
		res.Exit = 0
	case errors.As(werr, &ee):
		res.Exit = ee.ExitStatus()
	case errors.As(werr, &missing):
	default:
		// The channel broke before the command ended.
		return execResult{}, ErrExecRefused
	}
	return res, nil
}

// cappedBuffer keeps at most max bytes. A write past max calls over once
// and fails, which stops the session's copy.
type cappedBuffer struct {
	mu      sync.Mutex
	max     int
	buf     []byte
	n       int
	over    func()
	full    bool
	discard bool
}

var errOutputLimit = errors.New("output limit")

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	if b.full || b.n+len(p) > b.max {
		b.full = true
		b.mu.Unlock()
		b.over()
		return 0, errOutputLimit
	}
	b.n += len(p)
	if !b.discard {
		b.buf = append(b.buf, p...)
	}
	b.mu.Unlock()
	return len(p), nil
}

func (b *cappedBuffer) overflowed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.full
}

func (b *cappedBuffer) bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf
}

// lockedWriter passes writes from the session's stdout and stderr copies to
// w one at a time.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
