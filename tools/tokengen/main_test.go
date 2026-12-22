package main

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
)

// TestTokensCSSInSync fails when design/tokens.css was edited by hand or
// tokens.json changed without regenerating: run `go run ./tools/tokengen`.
func TestTokensCSSInSync(t *testing.T) {
	t.Parallel()

	src, err := os.ReadFile("../../design/tokens.json")
	if err != nil {
		t.Fatalf("read tokens.json: %v", err)
	}
	want, err := os.ReadFile("../../design/tokens.css")
	if err != nil {
		t.Fatalf("read tokens.css: %v", err)
	}
	got, err := generate(src)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	if !bytes.Equal(got, want) {
		gotLines, wantLines := strings.Split(string(got), "\n"), strings.Split(string(want), "\n")
		for i := 0; i < len(gotLines) || i < len(wantLines); i++ {
			var g, w string
			if i < len(gotLines) {
				g = gotLines[i]
			}
			if i < len(wantLines) {
				w = wantLines[i]
			}
			if g != w {
				t.Fatalf("design/tokens.css is out of date at line %d (run go run ./tools/tokengen)\n got: %q\nwant: %q", i+1, g, w)
			}
		}
	}
}

func TestGenerateRejectsInvalidTokens(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"not JSON":       `{`,
		"wrong themes":   `{"color": {"themes": [{"id": "dark"}, {"id": "light"}]}}`,
		"no scheme":      `{"color": {"themes": [{"id": "light"}, {"id": "dark"}, {"id": "paper"}]}}`,
		"missing dark":   `{"color": {"themes": [{"id": "light"}, {"id": "dark"}], "tokens": [{"name": "x", "value": {"light": "#fff"}}]}}`,
		"unknown family": `{"color": {"themes": [{"id": "light"}, {"id": "dark"}]}, "type": {"families": {}, "groups": [{"family": "serif", "styles": []}]}}`,
		"families array": `{"color": {"themes": [{"id": "light"}, {"id": "dark"}]}, "type": {"families": []}}`,
	}
	for name, src := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := generate([]byte(src)); err == nil {
				t.Fatal("generate succeeded, want error")
			}
		})
	}
}

// TestThemeContrast holds every app theme to the contrast the design
// promises: 4.5:1 for text, 3:1 for the edges of controls and status dots.
func TestThemeContrast(t *testing.T) {
	t.Parallel()

	src, err := os.ReadFile("../../design/tokens.json")
	if err != nil {
		t.Fatalf("read tokens.json: %v", err)
	}
	var tok tokens
	if err := json.Unmarshal(src, &tok); err != nil {
		t.Fatal(err)
	}
	for _, th := range tok.Color.Themes {
		color := map[string]string{}
		for _, c := range tok.Color.Tokens {
			color[c.Name] = c.Value[th.ID]
			if color[c.Name] == "" {
				color[c.Name] = c.Value[th.Scheme]
			}
		}
		check := func(fg, bg string, want float64) {
			if got := contrast(t, color[fg], color[bg]); got < want {
				t.Errorf("%s: %s %s on %s %s is %.2f:1, want %.1f:1", th.ID, fg, color[fg], bg, color[bg], got, want)
			}
		}
		for _, bg := range []string{"bg-000", "bg-100", "bg-200"} {
			for _, fg := range []string{"ink-100", "ink-200", "env-prod", "env-staging", "env-lab", "broadcast"} {
				check(fg, bg, 4.5)
			}
		}
		check("accent-text", "bg-000", 4.5)
		check("accent-text", "bg-100", 4.5)
		check("ink-100", "accent-subtle", 4.5)
		check("on-accent", "accent", 4.5)
		check("on-status-crit", "status-crit", 4.5)
		check("border-200", "bg-100", 3)
		check("focus", "bg-100", 3)
		check("focus", "bg-000", 3)
		for _, dot := range []string{"status-ok", "status-warn", "status-crit", "status-unknown"} {
			check(dot, "bg-100", 3)
		}
		for name := range color {
			switch name {
			case "terminal-bg", "terminal-selection", "terminal-cursor":
			default:
				if strings.HasPrefix(name, "terminal-") {
					check(name, "terminal-bg", 4.5)
				}
			}
		}
		check("terminal-fg", "terminal-selection", 4.5)
		check("terminal-cursor", "terminal-bg", 3)
	}
	// The well-known schemes keep their own colours; their plain text must
	// still be readable.
	for _, s := range tok.Terminal.Schemes {
		c := s.Colors.values
		if len(c) != 20 {
			t.Errorf("%s: %d colours, want 20", s.ID, len(c))
		}
		if got := contrast(t, c["fg"], c["bg"]); got < 4.5 {
			t.Errorf("%s: fg on bg is %.2f:1", s.ID, got)
		}
	}
}

// contrast is the WCAG contrast ratio of two #RRGGBB colours.
func contrast(t *testing.T, a, b string) float64 {
	t.Helper()
	luminance := func(hex string) float64 {
		n, err := strconv.ParseUint(strings.TrimPrefix(hex, "#"), 16, 32)
		if err != nil || len(hex) != 7 {
			t.Fatalf("colour %q is not #RRGGBB", hex)
		}
		var out float64
		for i, weight := range []float64{0.2126, 0.7152, 0.0722} {
			c := float64(n>>(16-8*i)&0xff) / 255
			if c <= 0.04045 {
				c /= 12.92
			} else {
				c = math.Pow((c+0.055)/1.055, 2.4)
			}
			out += weight * c
		}
		return out
	}
	hi, lo := luminance(a), luminance(b)
	if lo > hi {
		hi, lo = lo, hi
	}
	return (hi + 0.05) / (lo + 0.05)
}
