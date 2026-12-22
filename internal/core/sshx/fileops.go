package sshx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sync/atomic"
	"unicode/utf8"

	"github.com/pkg/sftp"
)

// Audit actions for changes made in the file view (R0.11). Reading and
// saving a file in the editor are sftp.download and sftp.upload.
const (
	ActionMkdir  = "sftp.mkdir"
	ActionRename = "sftp.rename"
	ActionDelete = "sftp.delete"
	ActionChmod  = "sftp.chmod"
)

// Limits of the editor and of recursive deletion.
const (
	// MaxTextFile is the largest file the editor opens or saves.
	MaxTextFile = 1 << 20
	// maxTreeEntries and maxTreeDepth bound one recursive delete.
	maxTreeEntries = MaxListEntries
	maxTreeDepth   = 32
)

var (
	// ErrNotText is a file the editor does not open: too large, or not
	// UTF-8 text.
	ErrNotText = errors.New("not a small text file")
	// ErrChangedMeanwhile is a save over a file that changed since it was
	// read.
	ErrChangedMeanwhile = errors.New("the file changed since it was opened")
	// ErrNotEmpty is a folder that is not empty, deleted without saying so.
	ErrNotEmpty = errors.New("the folder is not empty")
	// ErrTreeTooLarge is a folder too large or too deep to delete at once.
	ErrTreeTooLarge = errors.New("too many files or folders to delete at once")
)

// Text is a file opened in the editor.
type Text struct {
	Content []byte
	// Hash is what a save names to prove the file is still this one.
	Hash string
}

// op runs one audited operation on an SFTP session of its own, whose
// replies are bounded.
func (f *Files) op(ctx context.Context, ev auditEvent, valid bool, fn func(context.Context, *sftp.Client) error) error {
	if !valid {
		return f.fail(ctx, ctx, ev, ErrBadPath)
	}
	octx, done, err := f.begin(ctx)
	if err != nil {
		return err
	}
	defer done()
	var capped atomic.Bool
	sc, release, err := f.openCapped(octx, 4*f.s.listBytes, &capped)
	if err != nil {
		return f.fail(ctx, octx, ev, err)
	}
	defer release()
	if err := fn(octx, sc); err != nil {
		return f.fail(ctx, octx, ev, err)
	}
	return f.append(ctx, ev)
}

// entryPath reports whether dir and name are a valid path below dir.
func entryPath(dir, name string) (string, bool) {
	full := join(dir, name)
	return full, ValidPath(dir) == nil && ValidName(name) == nil && ValidPath(full) == nil
}

// Mkdir makes the folder name in dir, or returns ErrExists.
func (f *Files) Mkdir(ctx context.Context, dir, name string) error {
	full, ok := entryPath(dir, name)
	ev := f.event(ActionMkdir)
	ev.Details["path"] = auditPath(full)
	return f.op(ctx, ev, ok, func(_ context.Context, sc *sftp.Client) error {
		err := sc.Mkdir(full)
		if err != nil {
			if _, serr := sc.Lstat(full); serr == nil {
				return ErrExists
			}
		}
		return err
	})
}

// Rename renames name in dir. A name that is taken is ErrExists.
func (f *Files) Rename(ctx context.Context, dir, name, newName string) error {
	from, ok1 := entryPath(dir, name)
	to, ok2 := entryPath(dir, newName)
	ev := f.event(ActionRename)
	ev.Details["path"] = auditPath(from)
	ev.Details["to"] = auditPath(to)
	return f.op(ctx, ev, ok1 && ok2, func(_ context.Context, sc *sftp.Client) error {
		if _, err := sc.Lstat(to); err == nil {
			return ErrExists
		}
		return sc.Rename(from, to) // the protocol's rename does not replace
	})
}

// Chmod sets the permission bits of name in dir. A link is refused: the
// change would reach its target.
func (f *Files) Chmod(ctx context.Context, dir, name string, mode uint32) error {
	full, ok := entryPath(dir, name)
	ev := f.event(ActionChmod)
	ev.Details["path"] = auditPath(full)
	ev.Details["mode"] = mode
	return f.op(ctx, ev, ok && mode <= 0o7777, func(_ context.Context, sc *sftp.Client) error {
		st, err := sc.Lstat(full)
		if err != nil {
			return err
		}
		if !st.Mode().IsRegular() && !st.IsDir() {
			return ErrNotRegular
		}
		m := os.FileMode(mode & 0o777)
		if mode&0o4000 != 0 {
			m |= os.ModeSetuid
		}
		if mode&0o2000 != 0 {
			m |= os.ModeSetgid
		}
		if mode&0o1000 != 0 {
			m |= os.ModeSticky
		}
		return sc.Chmod(full, m)
	})
}

// Delete removes name in dir: a file, a link (never its target) or a
// folder, which must be empty unless recursive is set.
func (f *Files) Delete(ctx context.Context, dir, name string, recursive bool) error {
	full, ok := entryPath(dir, name)
	ev := f.event(ActionDelete)
	ev.Details["path"] = auditPath(full)
	ev.Details["recursive"] = recursive
	return f.op(ctx, ev, ok, func(octx context.Context, sc *sftp.Client) error {
		st, err := sc.Lstat(full)
		if err != nil {
			return err
		}
		if !st.IsDir() {
			return sc.Remove(full)
		}
		if !recursive {
			infos, err := sc.ReadDirContext(octx, full)
			if err != nil {
				return err
			}
			if len(infos) > 0 {
				return ErrNotEmpty
			}
			return sc.RemoveDirectory(full)
		}
		removed := 0
		defer func() { ev.Details["removed"] = removed }()
		return removeTree(octx, sc, full, 0, &removed)
	})
}

// removeTree deletes a folder and what is below it. Links are removed, not
// followed. A name the server makes up cannot lead out of dir: it must be
// one path element.
func removeTree(ctx context.Context, sc *sftp.Client, dir string, depth int, removed *int) error {
	if depth > maxTreeDepth {
		return ErrTreeTooLarge
	}
	infos, err := sc.ReadDirContext(ctx, dir)
	if err != nil {
		return err
	}
	for _, fi := range infos {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if *removed >= maxTreeEntries {
			return ErrTreeTooLarge
		}
		full, ok := entryPath(dir, fi.Name())
		if !ok {
			return ErrBadPath
		}
		if fi.Mode()&fs.ModeDir != 0 {
			// The listing may lie about a link: only a real folder is
			// entered.
			st, err := sc.Lstat(full)
			if err != nil {
				return err
			}
			if st.IsDir() {
				if err := removeTree(ctx, sc, full, depth+1, removed); err != nil {
					return err
				}
				continue
			}
		}
		if err := sc.Remove(full); err != nil {
			return err
		}
		*removed++
	}
	if err := sc.RemoveDirectory(dir); err != nil {
		return err
	}
	*removed++
	return nil
}

// readText reads a regular file of at most MaxTextFile bytes of UTF-8.
func readText(sc *sftp.Client, p string) (Text, error) {
	st, err := sc.Stat(p)
	if err != nil {
		return Text{}, err
	}
	if !st.Mode().IsRegular() {
		return Text{}, ErrNotRegular
	}
	if st.Size() > MaxTextFile {
		return Text{}, ErrNotText
	}
	fh, err := sc.Open(p)
	if err != nil {
		return Text{}, err
	}
	defer func() { _ = fh.Close() }()
	b, err := io.ReadAll(io.LimitReader(fh, MaxTextFile+1))
	if err != nil {
		return Text{}, err
	}
	if len(b) > MaxTextFile || !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
		return Text{}, ErrNotText
	}
	return Text{Content: b, Hash: hashText(b)}, nil
}

func hashText(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// ReadText opens name in dir for the editor.
func (f *Files) ReadText(ctx context.Context, dir, name string) (Text, error) {
	full, ok := entryPath(dir, name)
	ev := f.event(ActionDownload)
	ev.Details["path"] = auditPath(full)
	ev.Details["editor"] = true
	var out Text
	err := f.op(ctx, ev, ok, func(_ context.Context, sc *sftp.Client) error {
		var err error
		out, err = readText(sc, full)
		ev.Details["bytes"] = len(out.Content)
		return err
	})
	if err != nil {
		return Text{}, err
	}
	return out, nil
}

// WriteText saves content over name in dir, in place, so that the file
// keeps its owner and permissions. It is refused when the file is no longer
// the one with hash (T131). The new content is first written whole beside
// the file, which also shows that there is room; that copy stays when the
// save stops half way.
func (f *Files) WriteText(ctx context.Context, dir, name string, content []byte, hash string) (string, error) {
	full, ok := entryPath(dir, name)
	ev := f.event(ActionUpload)
	ev.Details["path"] = auditPath(full)
	ev.Details["editor"] = true
	ev.Details["bytes"] = len(content)
	ok = ok && len(content) <= MaxTextFile && utf8.Valid(content)
	// Once started, a closed tab does not stop the save between its steps.
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), finishTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	err := f.op(fctx, ev, ok, func(_ context.Context, sc *sftp.Client) error {
		now, err := readText(sc, full)
		if errors.Is(err, ErrNotText) || err == nil && now.Hash != hash {
			return ErrChangedMeanwhile
		}
		if err != nil {
			return err
		}
		copyName := tempName()
		beside := join(dir, copyName)
		if err := writeNew(sc, beside, content); err != nil {
			_ = sc.Remove(beside)
			return err
		}
		fh, err := sc.OpenFile(full, os.O_WRONLY)
		if err != nil {
			_ = sc.Remove(beside)
			return err
		}
		_, err = fh.Write(content)
		if err == nil {
			err = fh.Truncate(int64(len(content)))
		}
		if err := errors.Join(err, fh.Close()); err != nil {
			return fmt.Errorf("%w: %w", &Left{Name: copyName}, err)
		}
		_ = sc.Remove(beside)
		return nil
	})
	if err != nil {
		return "", err
	}
	return hashText(content), nil
}

// writeNew makes p, readable by its owner only, with content.
func writeNew(sc *sftp.Client, p string, content []byte) error {
	fh, err := sc.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return err
	}
	err = fh.Chmod(0o600)
	if err == nil {
		_, err = fh.Write(content)
	}
	return errors.Join(err, fh.Close())
}
