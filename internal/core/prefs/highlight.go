package prefs

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Bounds on keyword highlighting rules (T9.6 Decisions 1 and 4).
const (
	// MaxHighlightRules bounds the user's rules.
	MaxHighlightRules = 64
	// MaxHighlightTermRunes bounds one rule's term.
	MaxHighlightTermRunes = 64
	// maxHighlightValue bounds the stored value.
	maxHighlightValue = 16 << 10
)

// highlightColors are the design tokens a rule may name. The client maps
// each to its own theme colour; no other value is stored.
var highlightColors = map[string]bool{
	"danger": true, "warning": true, "success": true, "info": true, "accent": true,
}

// HighlightRule colours a literal term in terminal output. The term is
// matched as text, never as a regular expression (T76).
type HighlightRule struct {
	Term          string `json:"term"`
	Color         string `json:"color"`
	WholeWord     bool   `json:"wholeWord"`
	CaseSensitive bool   `json:"caseSensitive"`
	Enabled       bool   `json:"enabled"`
}

// HighlightRules is the user's list, global to all their workspaces.
type HighlightRules struct {
	Rules []HighlightRule `json:"rules"`
}

// validHighlightTerm reports whether a term is 1 to MaxHighlightTermRunes
// characters of valid UTF-8 without control or format characters, and
// without leading or trailing space.
func validHighlightTerm(s string) bool {
	if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > MaxHighlightTermRunes ||
		strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Co, r) ||
			r == utf8.RuneError || r == ' ' || r == ' ' {
			return false
		}
	}
	return true
}

// Validate checks the shape and bounds. A term appears at most once.
func (h HighlightRules) Validate() error {
	if h.Rules == nil || len(h.Rules) > MaxHighlightRules {
		return invalid("highlight_rules")
	}
	seen := make(map[string]bool, len(h.Rules))
	for _, r := range h.Rules {
		if !validHighlightTerm(r.Term) || !highlightColors[r.Color] || seen[r.Term] {
			return invalid("highlight_rules")
		}
		seen[r.Term] = true
	}
	return nil
}

func validHighlightValue(data []byte) error {
	_, err := parseHighlightRules(data)
	return err
}

func parseHighlightRules(data []byte) (HighlightRules, error) {
	var h HighlightRules
	if err := decodeStrict(data, &h); err != nil {
		return HighlightRules{}, invalid("highlight_rules")
	}
	if err := h.Validate(); err != nil {
		return HighlightRules{}, err
	}
	return h, nil
}

// ParseHighlightRules decodes a rule list strictly and validates it.
func ParseHighlightRules(data []byte) (HighlightRules, error) {
	if len(data) > maxHighlightValue {
		return HighlightRules{}, invalid("highlight_rules")
	}
	return parseHighlightRules(data)
}

// HighlightRules returns the user's saved rules, and false when they have
// saved none (the client then applies its built-in rules).
func (s *Service) HighlightRules(ctx context.Context, userID string) (HighlightRules, bool, error) {
	if userID == "" {
		return HighlightRules{}, false, invalid("user")
	}
	raw, err := get(ctx, s.db, userID, "", KeyHighlightRules)
	if err != nil || raw == nil {
		return HighlightRules{Rules: []HighlightRule{}}, false, err
	}
	h, err := parseHighlightRules(raw)
	if err != nil {
		return HighlightRules{}, false, err
	}
	return h, true, nil
}

// SetHighlightRules replaces the user's rules. An empty list is kept: it
// means no highlighting, not the built-in rules.
func (s *Service) SetHighlightRules(ctx context.Context, userID string, h HighlightRules) error {
	if userID == "" {
		return invalid("user")
	}
	if err := h.Validate(); err != nil {
		return err
	}
	data, err := json.Marshal(h)
	if err != nil {
		return fmt.Errorf("encoding highlight rules: %w", err)
	}
	return s.update(ctx, userID, "", KeyHighlightRules, func([]byte) ([]byte, error) { return data, nil })
}

// ResetHighlightRules deletes the user's rules, so that the built-in rules
// apply again.
func (s *Service) ResetHighlightRules(ctx context.Context, userID string) error {
	if userID == "" {
		return invalid("user")
	}
	return s.update(ctx, userID, "", KeyHighlightRules, func([]byte) ([]byte, error) { return nil, nil })
}
