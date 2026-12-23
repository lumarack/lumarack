//go:build desktop

package desktopapp

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"sync"
	"time"

	"github.com/lumarack/lumarack/internal/api"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/localfs"
	"github.com/lumarack/lumarack/internal/transfer"
)

// actionFolder is the audit record of a folder of this computer being
// opened to the file view (R0.11).
const actionFolder = "local.folder"

// actionDelete is the audit record of something of this computer being
// deleted from the file view.
const actionDelete = "local.delete"

// addLocalFiles gives the API the folders of this computer the user opens,
// and returns what closes them at quit. Only the desktop build has this.
func addLocalFiles(cfg *api.Config, opts Options, auditLog *audit.Log) func() {
	if opts.ChooseFolder == nil {
		return func() {}
	}
	a := &localFilesAdapter{open: localfs.New(opts.DataDir), choose: opts.ChooseFolder, audit: auditLog}
	cfg.LocalFiles = a
	return a.CloseAll
}

// localFilesAdapter is localfs as the API sees it.
type localFilesAdapter struct {
	open   *localfs.Folders
	choose func(ctx context.Context) (string, error)
	audit  *audit.Log
	// dialog keeps one folder dialog open at a time.
	dialog sync.Mutex
	// cancels counts dialogs closed without a choice in a row; until is
	// when the next may open. Both are the dialog's.
	cancels int
	until   time.Time
}

// Pauses after a closed dialog, so that the page cannot keep opening it
// under the user's typing (T126).
const (
	pauseAfterCancel = 5 * time.Second
	pauseAfterThree  = time.Minute
)

func (a *localFilesAdapter) Choose(ctx context.Context, actorID string) (api.LocalFolder, bool, error) {
	if !a.dialog.TryLock() {
		return api.LocalFolder{}, false, nil
	}
	defer a.dialog.Unlock()
	if time.Now().Before(a.until) {
		return api.LocalFolder{}, false, nil
	}
	generation := a.open.Generation()
	dir, err := a.choose(ctx)
	if err != nil {
		return api.LocalFolder{}, false, fmt.Errorf("folder dialog: %w", err)
	}
	// An answer after the request gave up, such as after Lock, is void.
	if dir == "" || ctx.Err() != nil {
		pause := pauseAfterCancel
		if a.cancels++; a.cancels >= 3 {
			pause = pauseAfterThree
		}
		a.until = time.Now().Add(pause)
		return api.LocalFolder{}, false, nil
	}
	a.cancels = 0
	f, err := a.open.Add(dir, generation)
	if err != nil {
		return api.LocalFolder{}, false, err
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := a.audit.Append(actx, audit.Event{UserID: actorID, Target: "local-files", Action: actionFolder,
		Result: "success", Details: map[string]any{"path": f.Path}}); err != nil {
		a.open.Remove(f.ID)
		return api.LocalFolder{}, false, fmt.Errorf("writing audit event: %w", err)
	}
	return api.LocalFolder(f), true, nil
}

func (a *localFilesAdapter) Folders() []api.LocalFolder {
	out := []api.LocalFolder{}
	for _, f := range a.open.All() {
		out = append(out, api.LocalFolder(f))
	}
	return out
}

func (a *localFilesAdapter) Remove(folder string) { a.open.Remove(folder) }

func (a *localFilesAdapter) CloseAll() { a.open.CloseAll() }

func (a *localFilesAdapter) Entries(folder, dir string) ([]api.LocalEntry, bool, error) {
	l, err := a.open.FS(folder)
	if err != nil {
		return nil, false, err
	}
	es, truncated, err := l.Entries(dir)
	if err != nil {
		return nil, false, err
	}
	out := make([]api.LocalEntry, len(es))
	for i, e := range es {
		out[i] = api.LocalEntry{Name: e.Name, Kind: e.Kind, Size: e.Size, Modified: e.Modified, Hidden: e.Hidden,
			Unsafe: e.Unsafe}
	}
	return out, truncated, nil
}

func (a *localFilesAdapter) FS(folder string) (transfer.FS, error) {
	l, err := a.open.FS(folder)
	if err != nil {
		return nil, err
	}
	return l, nil
}

func (a *localFilesAdapter) Mkdir(ctx context.Context, folder, dir, name string) error {
	l, err := a.open.FS(folder)
	if err != nil {
		return err
	}
	return l.Mkdir(ctx, dir, name)
}

func (a *localFilesAdapter) Rename(folder, dir, name, to string) error {
	l, err := a.open.FS(folder)
	if err != nil {
		return err
	}
	return l.Rename(dir, name, to)
}

func (a *localFilesAdapter) Delete(ctx context.Context, actorID, folder, dir, name string, recursive bool) error {
	l, err := a.open.FS(folder)
	if err != nil {
		return err
	}
	// Recorded first: a removal that cannot be recorded does not happen.
	record := func(phase, result string) error {
		actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return a.audit.Append(actx, audit.Event{UserID: actorID, Target: "local-files", Action: actionDelete,
			Result: result, Details: map[string]any{"path": filepath.Join(l.Folder().Path, dir, name),
				"recursive": recursive, "phase": phase}})
	}
	if err := record("start", "success"); err != nil {
		return fmt.Errorf("writing audit event: %w", err)
	}
	if err := l.Delete(dir, name, recursive); err != nil {
		if aerr := record("end", "failure"); aerr != nil {
			return fmt.Errorf("%w (writing audit event: %w)", err, aerr)
		}
		return err
	}
	return nil
}

// Code is the constant word for an error of this computer's files, or ""
// for another error.
func (a *localFilesAdapter) Code(err error) string {
	switch {
	case errors.Is(err, localfs.ErrBadName):
		return "bad_name"
	case errors.Is(err, localfs.ErrNoFolder):
		return "no_folder"
	case errors.Is(err, localfs.ErrLimit):
		return "limit"
	case errors.Is(err, localfs.ErrNotRegular):
		return "not_regular"
	case errors.Is(err, localfs.ErrProtected):
		return "protected"
	case errors.Is(err, localfs.ErrNotEmpty):
		return "not_empty"
	case errors.Is(err, transfer.ErrExists):
		return "exists"
	case errors.Is(err, transfer.ErrNotFound):
		return "no_such_file"
	case errors.Is(err, fs.ErrPermission):
		return "permission_denied"
	}
	return ""
}
