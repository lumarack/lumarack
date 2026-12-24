//go:build darwin

package desktop

// openURL runs /usr/bin/open -u <url>: -u treats the argument as a URL,
// never a file path (T10.4 Decision 7).
func openURL(u string) error { return runOpener("/usr/bin/open", "-u", u) }

func openDir(dir string) error { return runOpener("/usr/bin/open", dir) }
