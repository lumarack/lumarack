//go:build linux

package desktop

// openURL runs /usr/bin/xdg-open <url> (T10.4 Decision 7). The URL starts
// with "http" so it cannot be read as an option.
func openURL(u string) error { return runOpener("/usr/bin/xdg-open", u) }

func openDir(dir string) error { return runOpener("/usr/bin/xdg-open", dir) }
