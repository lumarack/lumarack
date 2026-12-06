package update

import (
	"strings"
	"testing"
)

func TestParseVersion(t *testing.T) {
	t.Parallel()
	valid := map[string]string{
		"1.1.0":                "1.1.0",
		"0.0.0":                "0.0.0",
		"10.20.30":             "10.20.30",
		"1.2.3-rc.1":           "1.2.3-rc.1",
		"1.2.3-0":              "1.2.3-0",
		"1.2.3-alpha-1.0a.x-y": "1.2.3-alpha-1.0a.x-y",
	}
	for in, want := range valid {
		v, err := ParseVersion(in)
		if err != nil || v.String() != want {
			t.Errorf("ParseVersion(%q) = %v, %v; want %s", in, v, err, want)
		}
	}
	invalid := []string{
		"", "v1.2.3", "1.2", "1.2.3.4", "01.2.3", "1.02.3", "1.2.03", "1.2.3-", "1.2.3-rc..1", "1.2.3-01",
		"1.2.3+build", "1.2.3-rc+build", "1.2.3-rc_1", "1.2.3 ", " 1.2.3", "1.2.x", "-1.2.3", "1..3",
		"(devel)", "dev", "1.2.3-rc.1/../x", "1.2.3-é", "99999999999999999999.0.0",
		"1.2.3-" + strings.Repeat("a", 60),
	}
	for _, in := range invalid {
		if v, err := ParseVersion(in); err == nil {
			t.Errorf("ParseVersion(%q) = %v, want an error", in, v)
		}
	}
	if _, err := ParseTag("1.2.3"); err == nil {
		t.Error("a tag without v was accepted")
	}
	if v, err := ParseTag("v1.2.3-rc.1"); err != nil || v.String() != "1.2.3-rc.1" {
		t.Errorf("ParseTag: %v, %v", v, err)
	}
}

func TestCompare(t *testing.T) {
	t.Parallel()
	// Ascending, from the SemVer 2.0 specification's examples and more.
	order := []string{
		"0.9.9", "1.0.0-0", "1.0.0-2", "1.0.0-10", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta",
		"1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.1.0", "1.10.0", "2.0.0",
	}
	for i := range order {
		for j := range order {
			a, b := mustVersion(t, order[i]), mustVersion(t, order[j])
			want := cmpUint(uint64(i), uint64(j))
			if got := a.Compare(b); got != want {
				t.Errorf("Compare(%s, %s) = %d, want %d", order[i], order[j], got, want)
			}
		}
	}
}

func mustVersion(t *testing.T, s string) Version {
	t.Helper()
	v, err := ParseVersion(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func FuzzParseVersion(f *testing.F) {
	for _, s := range []string{"1.2.3", "1.2.3-rc.1", "01.2.3", "1.2.3-a.b-c.0"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v, err := ParseVersion(s)
		if err != nil {
			return
		}
		// A parsed version formats back to its input, and its release page
		// passes the allowlist.
		if v.String() != s {
			t.Fatalf("%q formats as %q", s, v.String())
		}
		if !ValidReleaseURL(ReleaseURL(v)) {
			t.Fatalf("release URL of %q refused", s)
		}
	})
}
