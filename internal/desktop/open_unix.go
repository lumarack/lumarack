//go:build darwin || linux

package desktop

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"
)

// ErrNoOpener is returned when the platform's opener is missing; the
// caller shows the URL to copy instead.
var ErrNoOpener = errors.New("no browser opener is installed; copy the address instead")

// openTimeout bounds the opener; it returns as soon as it has handed the
// URL on.
const openTimeout = 10 * time.Second

// runOpener starts the opener at its absolute path (never found on PATH,
// T8.D2 Decision 3), with no shell and a minimal environment, passing u as
// the last argument. u was validated by the caller and starts with "http", so
// it cannot be read as an option.
func runOpener(path string, args ...string) error {
	if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() {
		return ErrNoOpener
	}
	ctx, cancel := context.WithTimeout(context.Background(), openTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...) // #nosec G204 -- absolute path, URL validated by the caller
	cmd.Env = openerEnv()
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("opening the browser: %w", err)
	}
	return nil
}

// openerEnv passes only what a desktop opener needs to find the session.
func openerEnv() []string {
	var env []string
	for _, k := range []string{"HOME", "DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS",
		"XDG_CURRENT_DESKTOP", "XDG_DATA_DIRS", "XDG_CONFIG_HOME", "XDG_CONFIG_DIRS", "LANG"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// OpenBrowser opens an http URL in the user's default browser.
func OpenBrowser(u string) error {
	if err := checkBrowserURL(u); err != nil {
		return err
	}
	return openURL(u)
}

// OpenLink opens a terminal's link in the default browser (R0.10).
func OpenLink(u string) error {
	if err := checkLinkURL(u); err != nil {
		return err
	}
	return openURL(u)
}

// OpenBMC opens a management card's own address in the default browser.
func OpenBMC(u string) error {
	if err := checkBMCURL(u); err != nil {
		return err
	}
	return openURL(u)
}

// OpenFolder shows dir, a folder of this app, in the file manager. The path is
// absolute, so it cannot be read as an option.
func OpenFolder(dir string) error {
	if err := checkFolder(dir); err != nil {
		return err
	}
	return openDir(dir)
}

// OpenReleasePage opens a Lumarack release page in the default browser.
func OpenReleasePage(u string) error {
	if err := checkReleaseURL(u); err != nil {
		return err
	}
	return openURL(u)
}
