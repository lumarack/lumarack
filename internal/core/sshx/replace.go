package sshx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/pkg/sftp"
)

var (
	// ErrOwner is a replacement that would change whose file it is.
	ErrOwner = errors.New("the file belongs to another user")
	// ErrLeftBehind is a change that stopped half way: the files the error
	// names are on the host, and nothing was deleted.
	ErrLeftBehind = errors.New("the change did not finish and a copy was left on the host")
)

// Left names the file that ErrLeftBehind left.
type Left struct{ Name string }

func (l *Left) Error() string { return ErrLeftBehind.Error() + ": " + l.Name }
func (l *Left) Unwrap() error { return ErrLeftBehind }

// finishTimeout bounds the last steps of a change, which a cancel no longer
// stops.
const finishTimeout = 30 * time.Second

// ReplaceUpload writes size bytes of r over the file name in dir, or makes
// it. The bytes go into a new file beside it that only the owner can read,
// which gets the old file's permissions and owner and is then moved over
// it: until then the old file is whole, also when it is the source of the
// copy. It is audited as an upload.
func (f *Files) ReplaceUpload(ctx context.Context, dir, name string, size int64, r io.Reader) (int64, error) {
	full, ok := entryPath(dir, name)
	ev := f.event(ActionUpload)
	ev.Details["path"] = auditPath(full)
	ev.Details["size"] = size
	ev.Details["overwrite"] = true
	if !ok {
		return 0, f.fail(ctx, ctx, ev, ErrBadPath)
	}
	if size < 0 || size > MaxUploadSize {
		return 0, f.fail(ctx, ctx, ev, ErrUploadSize)
	}
	octx, done, err := f.begin(ctx)
	if err != nil {
		return 0, err
	}
	defer done()
	f.uploads.Add(1)
	start := f.s.now()
	tmp := join(dir, tempName())
	n, err := f.writeBeside(octx, full, tmp, size, r)
	ev.Details["bytes"] = n
	if err == nil {
		err = octx.Err()
	}
	if err != nil {
		ev.Details["removed"] = f.remove(tmp, false)
		return n, f.fail(ctx, octx, ev, err)
	}
	if err := f.moveOver(octx, tmp, full); err != nil {
		if !errors.Is(err, ErrLeftBehind) {
			ev.Details["removed"] = f.remove(tmp, false)
		}
		return n, f.fail(ctx, octx, ev, err)
	}
	ev.Details["duration_ms"] = f.s.now().Sub(start).Milliseconds()
	return n, f.append(ctx, ev)
}

// writeBeside fills tmp for target, on a session that ctx ends.
func (f *Files) writeBeside(ctx context.Context, target, tmp string, size int64, r io.Reader) (int64, error) {
	sc, release, err := f.open(ctx, 0)
	if err != nil {
		return 0, err
	}
	defer release()
	old, err := sc.Lstat(target)
	switch {
	case errors.Is(err, os.ErrNotExist):
		old = nil
	case err != nil:
		return 0, err
	case !old.Mode().IsRegular():
		return 0, ErrNotRegular
	}
	fh, err := sc.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return 0, err
	}
	mode := os.FileMode(0o644)
	if now, serr := fh.Stat(); serr == nil {
		mode = now.Mode().Perm()
	}
	// Nobody else reads the content before it has its final permissions.
	err = fh.Chmod(0o600)
	var n int64
	if err == nil {
		n, err = fh.ReadFromWithConcurrency(abortable(ctx, io.LimitReader(r, size)), uploadConcurrency)
	}
	if err == nil && n < size {
		err = ErrShortUpload
	}
	if err == nil && old != nil {
		mode = old.Mode() & (os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
		err = keepOwner(fh, old)
	}
	if err == nil {
		err = fh.Chmod(mode)
	}
	return n, errors.Join(err, fh.Close())
}

// keepOwner gives fh the owner of old, where it differs.
func keepOwner(fh *sftp.File, old os.FileInfo) error {
	now, err := fh.Stat()
	if err != nil {
		return err
	}
	was, ok1 := old.Sys().(*sftp.FileStat)
	is, ok2 := now.Sys().(*sftp.FileStat)
	if !ok1 || !ok2 || was.UID == is.UID && was.GID == is.GID {
		return nil
	}
	if fh.Chown(int(was.UID), int(was.GID)) != nil {
		return ErrOwner
	}
	return nil
}

// moveOver renames tmp over target. It no longer stops when ctx is
// cancelled, so that a cancel cannot leave the target missing.
func (f *Files) moveOver(ctx context.Context, tmp, target string) error {
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finishTimeout)
	defer cancel()
	sc, release, err := f.open(fctx, 0)
	if err != nil {
		return err
	}
	defer release()
	if _, ok := sc.HasExtension("posix-rename@openssh.com"); ok {
		return sc.PosixRename(tmp, target)
	}
	// Without it the old file steps aside first and comes back when the new
	// one cannot take its place.
	if _, err := sc.Lstat(target); errors.Is(err, os.ErrNotExist) {
		return sc.Rename(tmp, target)
	}
	backup := target + ".lumarack-old"
	if err := sc.Rename(target, backup); err != nil {
		return err
	}
	if err := sc.Rename(tmp, target); err != nil {
		if rerr := sc.Rename(backup, target); rerr != nil {
			return fmt.Errorf("%w: %w", &Left{Name: backup}, err)
		}
		return err
	}
	// The new file is in place; an old one that stays does not undo that.
	_ = sc.Remove(backup)
	return nil
}
