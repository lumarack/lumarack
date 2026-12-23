package api

import (
	"context"
	"io"
)

// LocalShell is one shell of this computer: an opaque ID and a name. The
// page never learns or sends a path.
type LocalShell struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// LocalSession is an open local shell. Close ends its process tree.
type LocalSession interface {
	io.ReadWriter
	Resize(cols, rows int) error
	Close(reason string) error
	// SessionID names the session in the audit log and its recording.
	SessionID() string
}

// LocalTerminal is the desktop's local shells (R0.11, T111). Only the
// desktop build serves it: its routes and handlers are in a file with the
// desktop build tag, so the server has neither (T113).
type LocalTerminal interface {
	Shells() ([]LocalShell, error)
	// Enabled says whether the user turned local terminals on.
	Enabled() bool
	Elevated() bool
	// SetEnabled turns them on, after a dialog of the operating system
	// that the page cannot answer, or off.
	SetEnabled(ctx context.Context, actorID string, on bool) error
	Open(ctx context.Context, actorID, workspaceID, shellID string, cols, rows int, prompt string) (LocalSession, error)
	// Code is the constant word for an error of this interface.
	Code(err error) string
	// CloseAll ends every open shell.
	CloseAll(reason string)
}
