// Command tokengen generates design/tokens.css from design/tokens.json, the
// single source of the design tokens.
//
//	go run ./tools/tokengen
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
)

type themed map[string]string

type colorToken struct {
	Name  string `json:"name"`
	Value themed `json:"value"`
}

type plainToken struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type typeStyle struct {
	Name          string      `json:"name"`
	FontSize      string      `json:"fontSize"`
	LineHeight    string      `json:"lineHeight"`
	FontWeight    json.Number `json:"fontWeight"`
	LetterSpacing string      `json:"letterSpacing"`
}

type tokens struct {
	Color struct {
		Themes []struct {
			ID string `json:"id"`
		} `json:"themes"`
		Tokens []colorToken `json:"tokens"`
	} `json:"color"`
	Type struct {
		Fonts []struct {
			Family string `json:"family"`
			File   string `json:"file"`
			Weight string `json:"weight"`
			Style  string `json:"style"`
		} `json:"fonts"`
		Families orderedStrings `json:"families"`
		Groups   []struct {
			Family string      `json:"family"`
			Styles []typeStyle `json:"styles"`
		} `json:"groups"`
	} `json:"type"`
	Spacing struct {
		Tokens []plainToken `json:"tokens"`
	} `json:"spacing"`
	Radius struct {
		Tokens []plainToken `json:"tokens"`
	} `json:"radius"`
	Shadow struct {
		Tokens []colorToken `json:"tokens"`
	} `json:"shadow"`
}

// orderedStrings is a JSON object of strings that keeps its key order.
type orderedStrings struct {
	keys   []string
	values map[string]string
}

func (o *orderedStrings) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return errors.New("families: want a JSON object")
	}
	o.values = map[string]string{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return fmt.Errorf("families: %w", err)
		}
		key, _ := t.(string)
		var value string
		if err := dec.Decode(&value); err != nil {
			return fmt.Errorf("families.%s: %w", key, err)
		}
		o.keys = append(o.keys, key)
		o.values[key] = value
	}
	return nil
}

const (
	lightTheme = "light"
	darkTheme  = "dark"
)

func generate(src []byte) ([]byte, error) {
	var t tokens
	if err := json.Unmarshal(src, &t); err != nil {
		return nil, fmt.Errorf("parsing tokens: %w", err)
	}
	if len(t.Color.Themes) != 2 || t.Color.Themes[0].ID != lightTheme || t.Color.Themes[1].ID != darkTheme {
		return nil, errors.New("color.themes must be [light, dark]")
	}

	themedTokens := append(append([]colorToken{}, t.Color.Tokens...), t.Shadow.Tokens...)
	for _, tok := range themedTokens {
		if tok.Value[lightTheme] == "" || tok.Value[darkTheme] == "" {
			return nil, fmt.Errorf("token %s: needs a light and a dark value", tok.Name)
		}
	}

	var b strings.Builder
	b.WriteString("/* Lumarack — generated from design/tokens.json. Do not edit by hand. */\n\n")
	for _, f := range t.Type.Fonts {
		fmt.Fprintf(&b, "@font-face { font-family: %q; src: url(\"./%s\") format(\"truetype\"); font-weight: %s; font-style: %s; font-display: swap; }\n",
			f.Family, f.File, f.Weight, f.Style)
	}
	b.WriteString("\n")

	writeVars := func(indent, theme string) {
		for _, tok := range themedTokens {
			fmt.Fprintf(&b, "%s--%s: %s;\n", indent, tok.Name, tok.Value[theme])
		}
	}
	b.WriteString(":root, [data-theme=\"light\"] {\n")
	writeVars("  ", lightTheme)
	b.WriteString("}\n[data-theme=\"dark\"] {\n")
	writeVars("  ", darkTheme)
	b.WriteString("}\n@media (prefers-color-scheme: dark) {\n  :root:not([data-theme=\"light\"]) {\n")
	writeVars("    ", darkTheme)
	b.WriteString("  }\n}\n")

	b.WriteString(":root {\n")
	for _, tok := range append(append([]plainToken{}, t.Spacing.Tokens...), t.Radius.Tokens...) {
		fmt.Fprintf(&b, "  --%s: %s;\n", tok.Name, tok.Value)
	}
	for _, key := range t.Type.Families.keys {
		fmt.Fprintf(&b, "  --font-%s: %s;\n", key, t.Type.Families.values[key])
	}
	b.WriteString("}\n")

	for _, g := range t.Type.Groups {
		if _, ok := t.Type.Families.values[g.Family]; !ok {
			return nil, fmt.Errorf("type group uses unknown family %q", g.Family)
		}
		for _, s := range g.Styles {
			fmt.Fprintf(&b, ".%s { font-family: var(--font-%s); font-size: %s; line-height: %s; font-weight: %s;",
				s.Name, g.Family, s.FontSize, s.LineHeight, s.FontWeight)
			if s.LetterSpacing != "" {
				fmt.Fprintf(&b, " letter-spacing: %s;", s.LetterSpacing)
			}
			b.WriteString(" }\n")
		}
	}
	return []byte(b.String()), nil
}

func main() {
	in := flag.String("in", "design/tokens.json", "token source")
	out := flag.String("out", "design/tokens.css", "generated CSS")
	flag.Parse()

	src, err := os.ReadFile(*in)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	css, err := generate(src)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, css, 0o644); err != nil { // #nosec G306 -- a public stylesheet in the repository
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
