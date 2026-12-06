//go:build windows

package desktop

import (
	"errors"
	"net/url"

	"golang.org/x/sys/windows"
)

// OpenBrowser opens an http URL in the user's default browser through
// ShellExecuteW, without a shell or a helper found on PATH (T8.D2
// Decision 3). Only http URLs are opened.
func OpenBrowser(u string) error {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "http" || p.Host == "" {
		return errors.New("only http URLs are opened")
	}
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
