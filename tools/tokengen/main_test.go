package main

import (
	"bytes"
	"os"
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
