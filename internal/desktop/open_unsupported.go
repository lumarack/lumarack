//go:build !windows && !linux && !darwin

package desktop

import "errors"

// OpenBrowser is not available on this system.
func OpenBrowser(string) error { return errors.New("opening a browser is not supported here") }

// OpenReleasePage is not available on this system.
func OpenReleasePage(string) error { return errors.New("opening a browser is not supported here") }
