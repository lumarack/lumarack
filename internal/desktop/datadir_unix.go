//go:build !windows

package desktop

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

func refuseReparse(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return ErrReparsePoint
	}
	return nil
}

func createPrivate(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil
}

func restrict(dir string) error {
	if err := refuseReparse(dir); err != nil {
		return err
	}
	// Owner check and chmod through one descriptor that does not follow a
	// link, so the directory cannot be swapped in between.
	f, err := openNoFollow(dir)
	if err != nil {
		return fmt.Errorf("%w (%w)", ErrReparsePoint, err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return errors.New("is not a directory")
	}
	if !ownedByMe(fi) {
		return errors.New("is owned by another user")
	}
	if err := f.Chmod(0o700); err != nil {
		return fmt.Errorf("setting mode 0700: %w", err)
	}
	return checkTree(dir)
}

// checkTree vets every entry under dir at every launch (T57, T91): none may
// be a link or special file, be owned by another user, or (a file) have
// another hard link, which would share it with a place outside the
// directory. A mode wider than 0700 (directory) or 0600 (file) is narrowed
// through a descriptor opened without following links.
func checkTree(dir string) error {
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == dir {
			return nil
		}
		if d.Type()&(os.ModeSymlink|os.ModeIrregular|os.ModeDevice|os.ModeNamedPipe|os.ModeSocket) != 0 {
			return fmt.Errorf("%s: %w", path, ErrReparsePoint)
		}
		if err := checkEntry(path, d.IsDir()); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		return nil
	})
}

func checkEntry(path string, isDir bool) error {
	f, err := openNoFollow(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !ownedByMe(fi) {
		return errors.New("is owned by another user")
	}
	if isDir != fi.IsDir() || (!isDir && !fi.Mode().IsRegular()) {
		return ErrReparsePoint // swapped for another kind since the walk read it
	}
	if !isDir && linkCount(fi) > 1 {
		return errors.New("has another hard link")
	}
	want := os.FileMode(0o600)
	if isDir {
		want = 0o700
	}
	if fi.Mode().Perm()&^want != 0 {
		if err := f.Chmod(fi.Mode().Perm() & want); err != nil {
			return fmt.Errorf("narrowing the mode: %w", err)
		}
	}
	return nil
}
