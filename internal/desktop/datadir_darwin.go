//go:build darwin

package desktop

import (
	"errors"
	"os"
	"path/filepath"
)

// DefaultDataDir is ~/Library/Application Support/Lumarack (T10.4
// Decision 2).
func DefaultDataDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return "", errors.Join(errors.New("finding the home directory"), err)
	}
	return filepath.Join(home, "Library", "Application Support", "Lumarack"), nil
}
