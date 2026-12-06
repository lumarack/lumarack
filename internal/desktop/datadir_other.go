//go:build !windows

package desktop

import (
	"errors"
	"fmt"
	"os"
)

// DefaultDataDir fails: the desktop is Windows only in v1.1.
func DefaultDataDir() (string, error) {
	return "", errors.New("the desktop app is Windows only; pass --data-dir")
}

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
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !ownedByMe(fi) {
		return errors.New("is owned by another user")
	}
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- a directory needs x
		return fmt.Errorf("setting mode 0700: %w", err)
	}
	return nil
}
