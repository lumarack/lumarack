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

func TestCheckLinkURL(t *testing.T) {
	t.Parallel()
	for u, ok := range map[string]bool{
		"https://example.com/a?b=c#d": true,
		"http://10.0.0.1:8080/":       true,
		"ftp://example.com/":          false,
		"file:///etc/passwd":          false,
		"javascript:alert(1)":         false,
		"https://user@example.com/":   false,
		"https:///path":               false,
		"https://example.com/a b":     false,
		"https://example.com/\"x":     false,
		`https://example.com\evil`:    false,
		"https://exämple.com/":        false,
		"ms-msdt:/id":                 false,
	} {
		if err := checkLinkURL(u); (err == nil) != ok {
			t.Errorf("checkLinkURL(%q) = %v, want ok %v", u, err, ok)
		}
	}
}

// TestCheckBMCURL (T218): only the address of a card itself is opened.
func TestCheckBMCURL(t *testing.T) {
	t.Parallel()
	for u, ok := range map[string]bool{
		"https://192.0.2.10/":          true,
		"https://192.0.2.10:8443/":     true,
		"https://[2001:db8::1]:444/":   true,
		"https://bmc-01.example.test/": true,
		"":                             false,
		"http://192.0.2.10/":           false,
		"https://192.0.2.10":           false,
		"https://192.0.2.10/x":         false,
		"https://192.0.2.10/?a=b":      false,
		"https://192.0.2.10/?":         false,
		"https://192.0.2.10/#x":        false,
		"https://root@192.0.2.10/":     false,
		"HTTPS://192.0.2.10/":          false,
		"https:///":                    false,
		"https://a b/":                 false,
		"https://a\"b/":                false,
		"file:///etc/passwd":           false,
		"javascript:alert(1)":          false,
		"--help":                       false,
	} {
		if err := checkBMCURL(u); (err == nil) != ok {
			t.Errorf("checkBMCURL(%q) = %v, want ok %v", u, err, ok)
		}
	}
}
