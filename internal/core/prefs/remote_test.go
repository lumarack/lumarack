package prefs

import "testing"

// A VNC pane (R0.11) is saved as a host and its endpoint, like a terminal.
func TestVNCPanes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		pane string // the pane's fields besides the workspace
		ok   bool
	}{
		{"screen", `"kind":"vnc","host":"h1","endpoint":"e1"`, true},
		{"no host", `"kind":"vnc","endpoint":"e1"`, false},
		{"no endpoint", `"kind":"vnc","host":"h1"`, false},
		{"with a shell", `"kind":"vnc","host":"h1","endpoint":"e1","shell":"cmd"`, false},
		{"with a password", `"kind":"vnc","host":"h1","endpoint":"e1","password":"x"`, false},
		{"remote desktop", `"kind":"rdp","host":"h1","endpoint":"e1"`, true},
		{"remote desktop with a user", `"kind":"rdp","host":"h1","endpoint":"e1","username":"x"`, false},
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
}
