//go:build windows

package desktop

import (
	"errors"
	"net/url"

	"golang.org/x/sys/windows"

	"github.com/lumarack/lumarack/internal/update"
)

// OpenBrowser opens an http URL in the user's default browser through
// ShellExecuteW, without a shell or a helper found on PATH (T8.D2
// Decision 3). Only http URLs are opened.
func OpenBrowser(u string) error {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "http" || p.Host == "" {
		return errors.New("only http URLs are opened")
	}
	return shellOpen(u)
}

// OpenReleasePage opens a Lumarack release page in the default browser
// (T8.D6 Decision 4): only a URL that update.ValidReleaseURL accepts, that
// is https://github.com/lumarack/lumarack/releases/tag/v<version>.
func OpenReleasePage(u string) error {
	if !update.ValidReleaseURL(u) {
		return errors.New("only Lumarack release pages are opened")
	}
	return shellOpen(u)
}

// OpenLink opens a terminal's link in the default browser (R0.10).
func OpenLink(u string) error {
	if err := checkLinkURL(u); err != nil {
		return err
	}
	return shellOpen(u)
}

// OpenBMC opens a management card's own address in the default browser.
func OpenBMC(u string) error {
	if err := checkBMCURL(u); err != nil {
		return err
	}
	return shellOpen(u)
}

// OpenFolder shows dir, a folder of this app, in Explorer.
func OpenFolder(dir string) error {
	if err := checkFolder(dir); err != nil {
		return err
	}
	// With the separator it can only be the folder, never a program of the
	// same name beside it.
	return shellOpen(dir + `\`)
}

// shellOpen hands u to ShellExecuteW's "open" verb.
func shellOpen(u string) error {
	verb, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	file, err := windows.UTF16PtrFromString(u)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, file, nil, nil, windows.SW_SHOWNORMAL)
}
