package sshx

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Bounds of a command RunCommand runs (T9.3 Decisions 4 and 5).
const (
	// MaxRunCommandBytes is the longest command text.
	MaxRunCommandBytes = 8 << 10
	// MinRunTimeout and MaxRunTimeout bound one command's time.
	MinRunTimeout = 5 * time.Second
	MaxRunTimeout = 30 * time.Minute
)

// ErrInvalidCommand means the command text, its time bound or the client
// is not valid for RunCommand.
var ErrInvalidCommand = errors.New("the command is not valid")

// RunResult is what one command returned. Exit is -1 when the device sent
// no exit status.
type RunResult struct {
	Exit int
}

// ValidCommand reports whether command may be run: 1 to MaxRunCommandBytes
// of UTF-8 without NUL. Several lines are one shell input string.
func ValidCommand(command string) bool {
	return command != "" && len(command) <= MaxRunCommandBytes && utf8.ValidString(command) &&
		!strings.ContainsRune(command, 0)
}

// RunCommand runs a user's command once on c, a connection that Connect
// opened for actorID in workspaceID (T9.3 Decision 4, T73). It checks
// run_fleet itself through rbac.Authorize, then connect, the seal and every
// hop's pin again, as the terminal's rechecks do. The command runs on its
// own exec channel: no PTY, no environment, no agent or forwarding, stdin
// closed. stdout and stderr go to out interleaved as they arrive, one
// write at a time; out bounds what it keeps and should not fail, since a
// failed write ends the channel. After timeout the channel is closed and
// ErrExecTimeout returned; so it is when ctx ends. The device's text is
// never returned. Only internal/core/fleet may call it, and it audits each
// call as fleet.run.host (TestSessionCallers).
func (s *Service) RunCommand(ctx context.Context, actorID, workspaceID string, c *Client, command string,
	timeout time.Duration, out io.Writer) (RunResult, error) {
	if c == nil || c.client == nil || out == nil || !ValidCommand(command) || timeout < MinRunTimeout ||
		timeout > MaxRunTimeout {
		return RunResult{}, ErrInvalidCommand
	}
	if c.actorID != actorID || c.workspaceID != workspaceID {
		return RunResult{}, ErrInvalidCommand
	}
	// run_fleet on the host the connection is for (T10.1b2c): a folder-
	// scoped member's grant decides per host, and a hidden host answers
	// rbac.ErrNotVisible, which wraps ErrForbidden.
	if err := s.authorizeHost(ctx, actorID, rbac.PermRunFleet, workspaceID, c.forHostID); err != nil {
		return RunResult{}, err
	}
	if err := s.recheck(ctx, actorID, workspaceID, c); err != nil {
		return RunResult{}, err
	}
	res, err := exec(ctx, c, command, execLimits{Timeout: timeout, Sink: out}, nil)
	if err != nil {
		return RunResult{}, err
	}
	return RunResult{Exit: res.Exit}, nil
}

// HostKeyPinned reports whether the endpoint of workspaceID has a
// confirmed SSH host key, for a run's preview (T9.3 Decision 2). It reads
// only; Connect checks the key itself before any credential is sent.
func (s *Service) HostKeyPinned(ctx context.Context, workspaceID, endpointID string) (bool, error) {
	p, err := loadPins(ctx, s.db, workspaceID, endpointID)
	if err != nil {
		return false, err
	}
	return p.pinned != nil, nil
}
