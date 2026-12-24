package recording

import (
	"errors"
	"slices"
	"testing"
	"time"
)

func TestText(t *testing.T) {
	t.Parallel()
	cast := slices.Concat(headerLine(Size{Cols: 80, Rows: 24}, time.Unix(0, 0)),
		eventLine(0, "o", "\x1b[32m$ \x1b[0mec"), eventLine(time.Second, "r", "100x30"),
		eventLine(2*time.Second, "o", "ho hi\r\nhi\r\n\x1b]0;x"), eventLine(3*time.Second, "o", "\x07$ "))
	got, err := Text(t.Context(), cast)
	if err != nil || string(got) != "$ echo hi\nhi\n$\n" {
		t.Fatalf("%q, %v", got, err)
	}
	if got, err := Text(t.Context(), headerLine(Size{Cols: 80, Rows: 24}, time.Unix(0, 0))); err != nil || len(got) != 0 {
		t.Fatalf("no output: %q, %v", got, err)
	}
	if _, err := Text(t.Context(), []byte("{}\nnot json\n")); !errors.Is(err, ErrTampered) {
		t.Fatalf("damaged: %v", err)
	}
}
