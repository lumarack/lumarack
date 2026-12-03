package drivers

import (
	"strings"
	"testing"
)

// TestDetectionClean: a BMC's model and firmware reach audit only as
// printable ASCII of at most 64 bytes (X4, T48).
func TestDetectionClean(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ in, want string }{
		{"iDRAC9", "iDRAC9"},
		{"a\x00b\nc\x1b[31méd", "abc[31md"},
		{strings.Repeat("x", 100), strings.Repeat("x", 64)},
		{"", ""},
	} {
		d := Detection{Match: true, Model: tc.in, Firmware: tc.in}.Clean()
		if d.Model != tc.want || d.Firmware != tc.want || !d.Match {
			t.Errorf("Clean(%q) = %q, %q", tc.in, d.Model, d.Firmware)
		}
	}
}

// TestRegistryLookup: a family by endpoint driver name; "" never has one.
func TestRegistryLookup(t *testing.T) {
	t.Parallel()
	r := Registry{"": {nil}, "idrac": {nil, nil}}
	if r.Lookup("") != nil || len(r.Lookup("idrac")) != 2 || r.Lookup("ilo") != nil {
		t.Fatal("lookup")
	}
}
