//go:build desktop

package desktopapp

import (
	"context"
	"fmt"

	"github.com/lumarack/lumarack/internal/api"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/localterm"
	"github.com/lumarack/lumarack/internal/shellprompt"
)

// addLocalTerminal gives the API the shells of this computer (R0.11) and
// returns what ends them all at quit. Only the desktop build has this.
func addLocalTerminal(cfg *api.Config, opts Options, auditLog *audit.Log) (func(), error) {
	svc, err := localterm.New(localterm.Config{Backend: localterm.NewBackend(opts.LaunchEnv), Audit: auditLog,
		Dir: opts.DataDir, Confirm: opts.ConfirmLocalTerminal})
	if err != nil {
		return nil, fmt.Errorf("building the local terminal: %w", err)
	}
	cfg.LocalTerminal = localAdapter{svc}
	return svc.Shutdown, nil
}

// localAdapter is localterm.Service as the API sees it.
type localAdapter struct{ *localterm.Service }

func (a localAdapter) Shells() ([]api.LocalShell, error) {
	shells, err := a.Service.Shells()
	if err != nil {
		return nil, err
	}
	out := make([]api.LocalShell, len(shells))
	for i, s := range shells {
		out[i] = api.LocalShell{ID: s.ID, Label: s.Label}
	}
	return out, nil
}

func (a localAdapter) Open(ctx context.Context, actorID, workspaceID, shellID string, cols, rows int, prompt string) (api.LocalSession, error) {
	style, _ := shellprompt.ParseStyle(prompt)
	s, err := a.Service.Open(ctx, localterm.Request{ActorID: actorID, WorkspaceID: workspaceID, ShellID: shellID,
		Cols: cols, Rows: rows, Prompt: style})
	if err != nil {
		return nil, err // never a nil *Session in a non-nil interface
	}
	return s, nil
}

func (localAdapter) Code(err error) string { return localterm.Code(err) }
