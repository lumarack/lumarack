package prefs

import (
	"strings"
	"testing"
)

func TestParseSettings(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, in string
		ok       bool
	}{
		{"empty", `{}`, true},
		{"all", `{"theme":"midnight","terminalTheme":"nord","fontSize":14,"cursorStyle":"bar","cursorBlink":true,` +
			`"scrollback":5000,"copyOnSelect":true,"rightClickPaste":false,"bell":"visual","hostClick":"details",` +
			`"newHostEnvironment":"lab","recover":false,"reconnect":true,"statsBar":true,"statsPlacement":"top",` +
			`"macroBar":true,"macroBarPlacement":"bottom","showRecent":false,"showFavourites":true,` +
			`"newHostFolders":{"w1":"f1"}}`, true},
		{"show recent not a bool", `{"showRecent":"no"}`, false},
		{"unknown field", `{"nope":1}`, false},
		{"unknown theme", `{"theme":"pink"}`, false},
		{"font too small", `{"fontSize":7}`, false},
		{"scrollback too large", `{"scrollback":50001}`, false},
		{"bad folder ref", `{"newHostFolders":{"w 1":"f1"}}`, false},
		{"trailing data", `{}{}`, false},
		{"too large", `{"theme":"` + strings.Repeat("a", maxSettingsValue) + `"}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := ParseSettings([]byte(tt.in)); (err == nil) != tt.ok {
				t.Fatalf("ParseSettings(%s) error = %v, want ok %v", tt.name, err, tt.ok)
			}
		})
	}
}

func TestParseLastSession(t *testing.T) {
	t.Parallel()
	doc := func(pane string) string { return `{"windows":[{"tabs":[{"root":{"pane":` + pane + `}}]}]}` }
	tests := []struct {
		name, in string
		ok       bool
	}{
		{"terminal", doc(`{"workspace":"w1","host":"h1","endpoint":"e1","kind":"terminal"}`), true},
		{"telnet", doc(`{"workspace":"w1","host":"h1","endpoint":"t1","kind":"telnet"}`), true},
		{"serial untied", doc(`{"workspace":"w1","kind":"serial","port":"COM3 (USB Serial)"}`), true},
		{"serial without port", doc(`{"workspace":"w1","kind":"serial"}`), false},
		{"serial with endpoint", doc(`{"workspace":"w1","kind":"serial","port":"COM3","endpoint":"e1"}`), false},
		{"control in port", doc(`{"workspace":"w1","kind":"serial","port":"a\u0007"}`), false},
		{"no workspace", doc(`{"host":"h1","endpoint":"e1","kind":"terminal"}`), false},
		{"name not accepted", doc(`{"workspace":"w1","host":"h1","endpoint":"e1","kind":"terminal","name":"db"}`), false},
		{"unknown kind", doc(`{"workspace":"w1","host":"h1","endpoint":"e1","kind":"kvm"}`), false},
		{"no panes", `{"windows":[{"tabs":[]}]}`, false},
		{"no windows", `{"windows":[]}`, false},
		{"empty pop-out", `{"windows":[{"tabs":[]},{"tabs":[]}]}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if _, err := ParseLastSession([]byte(tt.in)); (err == nil) != tt.ok {
				t.Fatalf("ParseLastSession(%s) error = %v, want ok %v", tt.name, err, tt.ok)
			}
		})
	}
}
