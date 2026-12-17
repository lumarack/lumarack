package desktop

import "testing"

func TestOpenerURLChecks(t *testing.T) {
	t.Parallel()
	for _, u := range []string{"http://bmc.lumarack.localhost:8080/r?t=1", "http://127.0.0.1:1/x"} {
		if err := checkBrowserURL(u); err != nil {
			t.Errorf("checkBrowserURL(%q) = %v", u, err)
		}
	}
	for _, u := range []string{"", "https://x.test/", "file:///etc/passwd", "-a Calculator", "javascript:alert(1)", "/usr/bin/id", "http://", "--help"} {
		if err := checkBrowserURL(u); err == nil {
			t.Errorf("checkBrowserURL(%q) accepted", u)
		}
		if err := checkReleaseURL(u); err == nil {
			t.Errorf("checkReleaseURL(%q) accepted", u)
		}
	}
	if err := checkReleaseURL("https://github.com/lumarack/lumarack/releases/tag/v1.3.0"); err != nil {
		t.Errorf("release URL refused: %v", err)
	}
}
