package webkitguard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPolicyValidate(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		p  Policy
		ok bool
	}{
		{Policy{"wails://wails", 4000}, true},
		{Policy{"wails://app.example", 1}, true},
		{Policy{"wails://wails", 0}, false},
		{Policy{"wails://wails", 65536}, false},
		{Policy{"wails://wails/", 4000}, false},
		{Policy{"wails://WAILS", 4000}, false},
		{Policy{"wails://", 4000}, false},
		{Policy{"wails://wails:80", 4000}, false},
		{Policy{"wails://u@wails", 4000}, false},
		{Policy{"http://wails.localhost", 4000}, false},
		{Policy{"", 4000}, false},
		{Policy{"wails://.*", 4000}, false},
	} {
		if err := tc.p.Validate(); (err == nil) != tc.ok {
			t.Errorf("%+v: err=%v, want ok=%v", tc.p, err, tc.ok)
		}
	}
}

// Only the app's own origin is allowed, however a URL is dressed (T59).
func TestAllowedURI(t *testing.T) {
	t.Parallel()
	p := Policy{"wails://wails", 4000}
	for uri, want := range map[string]bool{
		"wails://wails":                    true,
		"wails://wails/":                   true,
		"wails://wails/popout?w=abc":       true,
		"wails://wails/api/x#frag":         true,
		"wails://wails/@evil.example/":     true,  // a path, the host is wails
		"wails://localhost/":               false, // another Wails app's origin
		"wails://wails@evil.example/":      false,
		"wails://wails.evil.example/":      false,
		"wails://wailsx/":                  false,
		"wails://wails:80/":                false,
		"WAILS://wails/":                   false,
		"http://wails/":                    false,
		"https://example.com/":             false,
		"http://127.0.0.1:4000/":           false,
		"ws://127.0.0.1:4000/api/terminal": false, // not a navigation
		"about:blank":                      false,
		"data:text/html,<p>":               false,
		"blob:wails://wails/uuid":          false,
		"file:///etc/passwd":               false,
		"javascript:alert(1)":              false,
		"":                                 false,
		"wails://wails\\@evil.example/":    false,
		"wails://wails/\x00":               false,
		" wails://wails/":                  false,
		"wails://wails\t.evil.example/":    false,
		"wails://wails%2F@evil.example/":   false,
		"wails://wails#@evil.example":      false,
		"wails://wails?@evil.example":      false,
		"wails://wails/../../etc":          true, // still the app's host
		"view-source:wails://wails/":       false,
		"wails://wails/\n":                 false,
		"wails://wails\\evil.example/":     false,
		"wails://wails.:443/":              false,
		"wails://[::1]/":                   false,
		"wails://wails\u3002evil.example/": false,
		"wails://wails%00.evil.example/":   false,
		"wails:wails//wails/":              false,
		"wails:///wails/":                  false,
		"wails://wails/\r\nHost: evil":     false,
		"//wails/":                         false,
		"wails://wails ":                   false,
		"wails://wails/ ":                  true,
		"wails://wails;evil/":              false,
		"wails://wails\u00a0evil/":         false,
		"wails://wails/\u202e":             true,
		"wails://wails#":                   false,
		"wails://wails?":                   false,
		"wails://wails/?":                  true,
		"wails://wails/#":                  true,
		"wails://wails:":                   false,
		"wails://wails:/":                  false,
		"wails://wails\\":                  false,
		"wails://wails/%":                  false,
	} {
		if got := p.AllowedURI(uri); got != want {
			t.Errorf("AllowedURI(%q) = %v, want %v", uri, got, want)
		}
	}
}

type testRule struct {
	Trigger struct {
		URLFilter     string `json:"url-filter"`
		CaseSensitive bool   `json:"url-filter-is-case-sensitive"`
	} `json:"trigger"`
	Action struct {
		Type string `json:"type"`
	} `json:"action"`
}

func TestFilterRules(t *testing.T) {
	t.Parallel()
	raw, err := Policy{"wails://app.example", 41234}.FilterRules()
	if err != nil {
		t.Fatal(err)
	}
	var rules []testRule
	if err := json.Unmarshal(raw, &rules); err != nil {
		t.Fatal(err)
	}
	var got [][2]string
	for _, r := range rules {
		if !r.Trigger.CaseSensitive {
			t.Errorf("rule %q is case-insensitive", r.Trigger.URLFilter)
		}
		got = append(got, [2]string{r.Trigger.URLFilter, r.Action.Type})
	}
	want := [][2]string{
		{".*", "block"},
		{`^wails://app\.example/`, "ignore-previous-rules"},
		{`^wails://app\.example$`, "ignore-previous-rules"},
		{`^ws://127\.0\.0\.1:41234/`, "ignore-previous-rules"},
	}
	if len(got) != len(want) {
		t.Fatalf("rules: %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("rule %d: %v, want %v", i, got[i], want[i])
		}
	}
	// Block first: a later "ignore" only lifts what the first rule blocked.
	if got[0][1] != "block" {
		t.Fatal("the first rule must block everything")
	}
	if _, err := (Policy{"http://x", 1}).FilterRules(); err == nil {
		t.Fatal("rules for an invalid policy")
	}
}

func TestEnvironment(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "webview")
	env, err := Environment(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(env) != 2 || env["XDG_DATA_HOME"] != filepath.Join(dir, "xdg-data") || env["XDG_CACHE_HOME"] != filepath.Join(dir, "xdg-cache") {
		t.Fatalf("environment: %v", env)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Fatal("Environment created a directory")
	}
	if _, err := Environment("relative/dir"); err == nil {
		t.Fatal("a relative directory was accepted")
	}
	if err := MakeDirs(dir); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{env["XDG_DATA_HOME"], env["XDG_CACHE_HOME"], FilterDir(dir)} {
		fi, err := os.Stat(d)
		if err != nil || !fi.IsDir() {
			t.Fatalf("%s not created: %v", d, err)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
			t.Errorf("%s mode %v", d, fi.Mode().Perm())
		}
	}
}
