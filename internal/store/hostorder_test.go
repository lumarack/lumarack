package store

import (
	"path/filepath"
	"slices"
	"testing"
)

func TestHostOrder(t *testing.T) {
	t.Parallel()
	want := []string{"10.0.0.300", "Alpha", "beta", "web-10", "web-2", "Ärger", "9.9.9.9", "10.0.0.2", "10.0.0.10", "192.0.2.1",
		"::1", "2001:db8::2", "2001:db8::10"}
	got := slices.Clone(want)
	slices.Reverse(got)
	slices.SortFunc(got, func(a, b string) int {
		if HostOrder(a) < HostOrder(b) {
			return -1
		}
		return 1
	})
	if !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
	db, err := Open(t.Context(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	for _, n := range append(want, "") {
		var s string
		if err := db.QueryRowContext(t.Context(), `SELECT host_order(?)`, n).Scan(&s); err != nil || s != HostOrder(n) {
			t.Fatalf("%q: %q, %v", n, s, err)
		}
	}
	var null *string
	if err := db.QueryRowContext(t.Context(), `SELECT host_order(NULL)`).Scan(&null); err != nil || null != nil {
		t.Fatalf("NULL: %v, %v", null, err)
	}
}
