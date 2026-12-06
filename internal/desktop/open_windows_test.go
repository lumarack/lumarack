//go:build windows

package desktop

import "testing"

// TestOpenersRefuse checks that the openers refuse before ShellExecuteW
// sees anything; an accepted URL would open a real browser, so none is
// tried here (update.ValidReleaseURL has the allowlist's own tests).
func TestOpenersRefuse(t *testing.T) {
	t.Parallel()
	for _, u := range []string{
		"", "https://github.com/lumarack/lumarack/releases/tag/v1.2.0?x=1",
		"https://github.com/lumarack/lumarack/releases/download/v1.2.0/lumarack-desktop_1.2.0_windows_amd64_setup.exe",
		"https://evil.example/lumarack/lumarack/releases/tag/v1.2.0", "file:///C:/Windows/System32/calc.exe",
		"http://github.com/lumarack/lumarack/releases/tag/v1.2.0", `C:\Windows\System32\calc.exe`,
	} {
		if err := OpenReleasePage(u); err == nil {
			t.Errorf("OpenReleasePage(%q) accepted", u)
		}
	}
	for _, u := range []string{"", "https://github.com/", "file:///C:/x", `C:\Windows\System32\calc.exe`} {
		if err := OpenBrowser(u); err == nil {
			t.Errorf("OpenBrowser(%q) accepted", u)
		}
	}
}
