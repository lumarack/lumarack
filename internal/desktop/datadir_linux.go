//go:build linux

package desktop

import (
	"errors"
	"os"
	"path/filepath"
)

// DefaultDataDir is $XDG_DATA_HOME/lumarack, or ~/.local/share/lumarack
// when the variable is unset or not an absolute path (as the XDG spec
// says) (T10.4 Decision 2).
func DefaultDataDir() (string, error) {
	if base := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(base) {
		return filepath.Join(base, "lumarack"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return "", errors.Join(errors.New("finding the home directory"), err)
	}
	return filepath.Join(home, ".local", "share", "lumarack"), nil
}
