//go:build !windows && !linux && !darwin

package desktop

import "errors"

// OpenBrowser is not available on this system.
func OpenBrowser(string) error { return errors.New("opening a browser is not supported here") }

// OpenReleasePage is not available on this system.
func OpenReleasePage(string) error { return errors.New("opening a browser is not supported here") }

// OpenFolder is not available on this system.
func OpenFolder(string) error { return errors.New("opening a folder is not supported here") }

// OpenLink is not available on this system.
func OpenLink(string) error { return errors.New("opening a browser is not supported here") }

// OpenBMC is not available on this system.
func OpenBMC(string) error { return errors.New("opening a browser is not supported here") }
