package prefs

import (
	"strings"
	"testing"
)

func TestLocalPanes(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", 64)
	tests := []struct {
		name string
		pane string // the pane's fields besides the workspace
		ok   bool
	}{
		{"shell", `"kind":"local","shell":"windows-powershell"`, true},
		{"longest id", `"kind":"local","shell":"` + long + `"`, true},
		{"no shell", `"kind":"local"`, false},
		{"long id", `"kind":"local","shell":"` + long + `a"`, false},
		{"upper case", `"kind":"local","shell":"CMD"`, false},
		{"path", `"kind":"local","shell":"../cmd"`, false},
		{"dot", `"kind":"local","shell":"cmd.exe"`, false},
		{"with host", `"kind":"local","shell":"cmd","host":"h1"`, false},
		{"with endpoint", `"kind":"local","shell":"cmd","endpoint":"e1"`, false},
		{"unknown field", `"kind":"local","shell":"cmd","args":"/c"`, false},
		{"shell on a terminal", `"kind":"terminal","host":"h1","endpoint":"e1","shell":"cmd"`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			layout := `{"windows":[{"tabs":[{"root":{"pane":{` + tc.pane + `}}}]}]}`
			if _, err := ParseDocument([]byte(layout)); (err == nil) != tc.ok {
				t.Errorf("layout: err = %v, want ok %v", err, tc.ok)
			}
			session := `{"windows":[{"tabs":[{"root":{"pane":{"workspace":"w1",` + tc.pane + `}}}]}]}`
			if _, err := ParseLastSession([]byte(session)); (err == nil) != tc.ok {
				t.Errorf("last session: err = %v, want ok %v", err, tc.ok)
			}
		})
	}
	// A local terminal has no serial port either.
	bad := `{"windows":[{"tabs":[{"root":{"pane":{"workspace":"w1","kind":"local","shell":"cmd","port":"COM3"}}}]}]}`
	if _, err := ParseLastSession([]byte(bad)); err == nil {
		t.Error("a local pane with a port was accepted")
	}
}
