package id

import (
	"regexp"
	"testing"
	"time"
)

var uuidV7 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestNewFormat(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for range 1000 {
		u := New()
		if !uuidV7.MatchString(u) {
			t.Fatalf("%q is not a UUIDv7", u)
		}
		if seen[u] {
			t.Fatalf("duplicate id %q", u)
		}
		seen[u] = true
	}
}

func TestTimestampPrefix(t *testing.T) {
	t.Parallel()
	at := time.UnixMilli(0x0193_7a2b_3c4d)
	if got := newAt(at)[:13]; got != "01937a2b-3c4d" {
		t.Fatalf("timestamp prefix = %q, want %q", got, "01937a2b-3c4d")
	}
	earlier, later := newAt(at), newAt(at.Add(time.Millisecond))
	if earlier >= later {
		t.Fatalf("ids do not sort by time: %q >= %q", earlier, later)
	}
}
