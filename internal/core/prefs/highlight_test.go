package prefs

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestHighlightRules(t *testing.T) {
	t.Parallel()
	s, _ := newTestService(t)
	ctx := t.Context()
	h, saved, err := s.HighlightRules(ctx, "u-1")
	if err != nil || saved || h.Rules == nil || len(h.Rules) != 0 {
		t.Fatalf("unset: %+v %v %v", h, saved, err)
	}
	want := HighlightRules{Rules: []HighlightRule{
		{Term: "error", Color: "danger", WholeWord: true, Enabled: true},
		{Term: "Kernel panic", Color: "accent", CaseSensitive: true},
	}}
	if err := s.SetHighlightRules(ctx, "u-1", want); err != nil {
		t.Fatal(err)
	}
	h, saved, err = s.HighlightRules(ctx, "u-1")
	if err != nil || !saved || len(h.Rules) != 2 || h.Rules[1] != want.Rules[1] || h.Rules[0] != want.Rules[0] {
		t.Fatalf("read: %+v %v %v", h, saved, err)
	}
	// Another user has none; the key is global, so no workspace is used.
	if _, saved, err := s.HighlightRules(ctx, "u-2"); err != nil || saved {
		t.Fatalf("other user: %v %v", saved, err)
	}
	// An empty list is kept: it means no highlighting.
	if err := s.SetHighlightRules(ctx, "u-1", HighlightRules{Rules: []HighlightRule{}}); err != nil {
		t.Fatal(err)
	}
	if h, saved, err := s.HighlightRules(ctx, "u-1"); err != nil || !saved || len(h.Rules) != 0 {
		t.Fatalf("empty list: %+v %v %v", h, saved, err)
	}
	if err := s.ResetHighlightRules(ctx, "u-1"); err != nil {
		t.Fatal(err)
	}
	if _, saved, err := s.HighlightRules(ctx, "u-1"); err != nil || saved {
		t.Fatalf("after reset: %v %v", saved, err)
	}

	tooMany := make([]HighlightRule, MaxHighlightRules+1)
	for i := range tooMany {
		tooMany[i] = HighlightRule{Term: fmt.Sprintf("t%d", i), Color: "info"}
	}
	rule := func(term, color string) HighlightRules {
		return HighlightRules{Rules: []HighlightRule{{Term: term, Color: color}}}
	}
	for name, bad := range map[string]HighlightRules{
		"nil list":      {},
		"too many":      {Rules: tooMany},
		"empty term":    rule("", "info"),
		"long term":     rule(strings.Repeat("é", MaxHighlightTermRunes+1), "info"),
		"control":       rule("a\x1b[31m", "info"),
		"newline":       rule("a\nb", "info"),
		"bidi":          rule("a\u202eb", "info"),
		"zero width":    rule("a\u200bb", "info"),
		"padded":        rule(" error", "info"),
		"bad utf8":      rule("a\xffb", "info"),
		"unknown color": rule("error", "red"),
		"css color":     rule("error", "#f00"),
		"duplicate":     {Rules: []HighlightRule{{Term: "x", Color: "info"}, {Term: "x", Color: "danger"}}},
	} {
		if err := s.SetHighlightRules(ctx, "u-1", bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := s.SetHighlightRules(ctx, "u-1", rule(strings.Repeat("é", MaxHighlightTermRunes), "info")); err != nil {
		t.Errorf("longest term: %v", err)
	}
}

func TestParseHighlightRules(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{
		``, `null`, `{}`, `{"rules":null}`, `{"rules":[],"other":1}`, `{"rules":[]} {}`,
		`{"rules":[{"term":"x","color":"info","style":"bold"}]}`,
		`{"rules":[{"term":"x","color":"info"}],"rules2":[]}`,
		`{"rules":[` + strings.Repeat(`{"term":"x","color":"info"},`, 600) + `{"term":"y","color":"info"}]}`,
	} {
		if _, err := ParseHighlightRules([]byte(bad)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%.60s: %v", bad, err)
		}
	}
	h, err := ParseHighlightRules([]byte(`{"rules":[{"term":"denied","color":"warning","wholeWord":true,"caseSensitive":false,"enabled":true}]}`))
	if err != nil || len(h.Rules) != 1 || !h.Rules[0].WholeWord || !h.Rules[0].Enabled {
		t.Fatalf("good: %+v %v", h, err)
	}
}

// TestHighlightCorruptRow: a stored value that fails validation is never
// served, and saving again replaces it.
func TestHighlightCorruptRow(t *testing.T) {
	t.Parallel()
	s, _ := newTestService(t)
	ctx := t.Context()
	if _, err := s.db.ExecContext(ctx, `INSERT INTO user_prefs (user_id, workspace_id, key, value, updated_at)
		VALUES ('u-1', NULL, 'highlight_rules', '{"rules":[{"term":"x","color":"url(x)"}]}', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.HighlightRules(ctx, "u-1"); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("corrupt: %v", err)
	}
	if err := s.SetHighlightRules(ctx, "u-1", HighlightRules{Rules: []HighlightRule{}}); err != nil {
		t.Fatal(err)
	}
}
