package org

import (
	"strings"
	"testing"
)

func TestCopyName(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		in    string
		taken []string
		want  string
	}{
		{"first", "db", nil, "db (copy)"},
		{"second", "db", []string{"db (copy)"}, "db (copy 2)"},
		{"of a copy", "db (copy)", []string{"db (copy)"}, "db (copy 2)"},
		{"of a numbered copy", "db (copy 7)", nil, "db (copy)"},
		{"long", strings.Repeat("é", 64), nil, strings.Repeat("é", 60) + " (copy)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := CopyName(tt.in, func(s string) (bool, error) {
				for _, u := range tt.taken {
					if u == s {
						return true, nil
					}
				}
				return false, nil
			})
			if err != nil || got != tt.want {
				t.Fatalf("CopyName(%q) = %q, %v; want %q", tt.in, got, err, tt.want)
			}
			if _, err := CleanName(got); err != nil {
				t.Fatalf("CopyName(%q) = %q is not a clean name", tt.in, got)
			}
		})
	}
}
