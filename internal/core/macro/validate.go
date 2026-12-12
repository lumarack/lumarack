package macro

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Bounds (T9.5 Decisions 1 and 3).
const (
	// MaxNameRunes bounds a macro's name.
	MaxNameRunes = 64
	// MaxBodyBytes bounds a body in bytes of UTF-8.
	MaxBodyBytes = 4096
	// MaxLines bounds a body's lines.
	MaxLines = 20
	// MaxParams bounds a macro's parameters.
	MaxParams = 8
	// MaxParamNameLen bounds a parameter's name.
	MaxParamNameLen = 32
	// MaxChoices bounds a parameter's fixed choice list.
	MaxChoices = 32
	// MaxValueRunes bounds a parameter value: a default, a choice, and
	// what the client lets a user type.
	MaxValueRunes = 256
	// MaxDescriptionRunes bounds a parameter's description.
	MaxDescriptionRunes = 128
	// MaxPersonal is how many personal macros a user keeps in a workspace.
	MaxPersonal = 200
	// MaxShared is how many shared macros a workspace keeps.
	MaxShared = 500
	// KeepRevisions is how many previous revisions of a shared macro are
	// kept.
	KeepRevisions = 10
	// maxParamsJSON bounds the stored parameter list: 8 parameters with 32
	// choices of 256 characters, each up to 4 bytes and escaped.
	maxParamsJSON = 32 << 10
)

var (
	// placeholderPattern finds anything shaped like a placeholder: two
	// braces around a lower-case word. Text that is not shaped like one,
	// such as Go or Docker templates ({{.Names}}, {{ json . }}), is plain
	// text.
	placeholderPattern = regexp.MustCompile(`\{\{([a-z][a-z0-9_]*)\}\}`)
	// paramNamePattern is a parameter's name.
	paramNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	// shortcutPattern is a personal shortcut: Ctrl+Alt and one letter or
	// digit (Decision 7). The client checks it against the app's own
	// shortcuts.
	shortcutPattern = regexp.MustCompile(`^Ctrl\+Alt\+[A-Z0-9]$`)
)

// Param is one parameter: its name in the body, an optional default, an
// optional fixed list of choices and a description.
type Param struct {
	Name        string   `json:"name"`
	Default     string   `json:"default,omitempty"`
	Choices     []string `json:"choices,omitempty"`
	Description string   `json:"description,omitempty"`
}

// ValidName reports whether name is a macro name: 1 to 64 characters of
// text without control or format characters and without surrounding
// space.
func ValidName(name string) bool {
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > MaxNameRunes ||
		strings.TrimSpace(name) != name {
		return false
	}
	return !strings.ContainsFunc(name, forbidden)
}

// forbidden is a character no stored text may hold: a control character
// (C0, DEL, C1), a format character (zero-width, bidirectional and tag
// characters, which could make a shared macro read as something else than
// what runs) or a line or paragraph separator.
func forbidden(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}

// ValidBody reports whether body is a macro body: 1 to 4096 bytes of
// UTF-8 in at most 20 lines, not blank, with no character that forbidden
// refuses but LF (no CR, TAB or ESC), and no trailing line break.
func ValidBody(body string) bool {
	if body == "" || len(body) > MaxBodyBytes || !utf8.ValidString(body) || strings.TrimSpace(body) == "" ||
		strings.HasSuffix(body, "\n") || strings.Count(body, "\n")+1 > MaxLines {
		return false
	}
	return !strings.ContainsFunc(body, func(r rune) bool { return r != '\n' && forbidden(r) })
}

// ValidValue reports whether v is a parameter value: one line of at most
// 256 characters with no control or format character. The client checks
// what a user types with the same rules; the server checks defaults and
// choices.
func ValidValue(v string) bool {
	return utf8.ValidString(v) && utf8.RuneCountInString(v) <= MaxValueRunes && !strings.ContainsFunc(v, forbidden)
}

// ValidShortcut reports whether s is a personal shortcut, or "" for none.
func ValidShortcut(s string) bool { return s == "" || shortcutPattern.MatchString(s) }

// Placeholders returns the parameter names the body uses, each once, in
// the order they first appear. A placeholder whose name is too long is
// ErrInvalid.
func Placeholders(body string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, m := range placeholderPattern.FindAllStringSubmatch(body, -1) {
		name := m[1]
		if !paramNamePattern.MatchString(name) {
			return nil, invalid("placeholder")
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out, nil
}

// checkParams validates params against body: every placeholder of the
// body is declared once, every parameter is used, and each default,
// choice and description is bounded. A default must be one of the
// choices when there are choices.
func checkParams(body string, params []Param) error {
	used, err := Placeholders(body)
	if err != nil {
		return err
	}
	if len(params) > MaxParams || len(used) > MaxParams {
		return invalid("params")
	}
	declared := map[string]bool{}
	for _, p := range params {
		if !paramNamePattern.MatchString(p.Name) || declared[p.Name] {
			return invalid("params")
		}
		declared[p.Name] = true
		if !ValidValue(p.Default) || len(p.Choices) > MaxChoices ||
			utf8.RuneCountInString(p.Description) > MaxDescriptionRunes || !utf8.ValidString(p.Description) ||
			strings.ContainsFunc(p.Description, forbidden) {
			return invalid("params")
		}
		seen := map[string]bool{}
		for _, c := range p.Choices {
			if !ValidValue(c) || seen[c] {
				return invalid("params")
			}
			seen[c] = true
		}
		if len(p.Choices) > 0 && p.Default != "" && !seen[p.Default] {
			return invalid("params")
		}
	}
	if len(used) != len(params) {
		return fmt.Errorf("%w: placeholder", ErrInvalid)
	}
	for _, u := range used {
		if !declared[u] {
			return fmt.Errorf("%w: placeholder", ErrInvalid)
		}
	}
	return nil
}

// orderParams returns params in the order the body first uses them, so a
// macro's form always reads like its body.
func orderParams(body string, params []Param) []Param {
	used, _ := Placeholders(body)
	byName := make(map[string]Param, len(params))
	for _, p := range params {
		byName[p.Name] = p
	}
	out := make([]Param, 0, len(used))
	for _, u := range used {
		out = append(out, byName[u])
	}
	return out
}

// encodeParams is the stored form of params: a JSON array, never null.
func encodeParams(params []Param) (string, error) {
	if params == nil {
		params = []Param{}
	}
	data, err := json.Marshal(params)
	if err != nil {
		return "", fmt.Errorf("encoding parameters: %w", err)
	}
	if len(data) > maxParamsJSON {
		return "", invalid("params")
	}
	return string(data), nil
}

// decodeParams reads a stored parameter list strictly.
func decodeParams(raw string) ([]Param, error) {
	if len(raw) > maxParamsJSON {
		return nil, ErrCorrupt
	}
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.DisallowUnknownFields()
	var ps []Param
	if err := dec.Decode(&ps); err != nil {
		return nil, ErrCorrupt
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrCorrupt
	}
	if ps == nil {
		ps = []Param{}
	}
	return ps, nil
}
