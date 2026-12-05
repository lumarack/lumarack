package main

import (
	"strings"
	"testing"
)

func TestPickVersion(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, stamped, module, want string
	}{
		{"stamped wins", "1.0.0", "v1.0.0-0.20261205-abcdef", "1.0.0"},
		{"pre-release", "1.0.0-rc.1", "", "1.0.0-rc.1"},
		{"module when not stamped", "", "v1.2.3", "v1.2.3"},
		{"devel", "", "(devel)", "(devel)"},
		{"nothing", "", "", "unknown"},
		{"too long", strings.Repeat("1", 65), "v1.2.3", "unknown"},
		{"64 bytes", strings.Repeat("1", 64), "", strings.Repeat("1", 64)},
		{"space", "1.0 .0", "v1.2.3", "unknown"},
		{"control", "1.0.0\n", "", "unknown"},
		{"non-ASCII", "1.0.0é", "", "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := pickVersion(tt.stamped, tt.module); got != tt.want {
				t.Errorf("pickVersion(%q, %q) = %q, want %q", tt.stamped, tt.module, got, tt.want)
			}
		})
	}
}

// TestAppVersion: a test binary has no stamped version, so the result is
// the build info's (or "unknown") and always passes the checks.
func TestAppVersion(t *testing.T) {
	t.Parallel()
	v := appVersion()
	if v == "" || len(v) > 64 || strings.ContainsAny(v, " \t\r\n") {
		t.Fatalf("appVersion() = %q", v)
	}
}
