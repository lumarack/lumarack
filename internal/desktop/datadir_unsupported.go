//go:build !windows && !linux && !darwin

package desktop

import "errors"

// DefaultDataDir fails: the desktop runs on Windows, macOS and Linux.
func DefaultDataDir() (string, error) {
	return "", errors.New("the desktop app does not support this system; pass --data-dir")
}
