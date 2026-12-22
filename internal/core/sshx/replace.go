package sshx

import (
	"context"

	"github.com/pkg/sftp"
)

// Replace moves tmp, a finished upload in dir, over the file name, which
// keeps its permissions. Until then the old file is whole, also when it is
// the source of the copy.
func (f *Files) Replace(ctx context.Context, dir, tmp, name string) error {
	from, ok1 := entryPath(dir, tmp)
	to, ok2 := entryPath(dir, name)
	ev := f.event(ActionRename)
	ev.Details["path"] = auditPath(from)
	ev.Details["to"] = auditPath(to)
	ev.Details["replace"] = true
	return f.op(ctx, ev, ok1 && ok2, func(_ context.Context, sc *sftp.Client) error {
		old, err := sc.Lstat(to)
		if err == nil && !old.Mode().IsRegular() {
			return ErrNotRegular
		}
		if err == nil {
			// Best effort: a file system without modes keeps its own.
			_ = sc.Chmod(from, old.Mode().Perm())
		}
		if err := sc.PosixRename(from, to); err == nil {
			return nil
		}
		// A server without the extension replaces in two steps.
		if old != nil {
			if err := sc.Remove(to); err != nil {
				return err
			}
		}
		return sc.Rename(from, to)
	})
}

// TempName is a name for an upload that Replace moves into place.
func TempName() string { return tempName() }
