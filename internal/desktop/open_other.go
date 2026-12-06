//go:build !windows

package desktop

import "errors"

// OpenBrowser is not available: the desktop is Windows only in v1.1.
func OpenBrowser(string) error { return errors.New("opening a browser is not supported here") }
