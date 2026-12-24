package csvsafe

import (
	"bufio"
	"encoding/csv"
	"strings"
	"testing"
)

func TestWriteValues(t *testing.T) {
	t.Parallel()
	in := []string{"=1+1", "+1", "-1", "@x", "\tx", "\rx", "\nx", "'x", "＝1", "a;=1", `say "hi", ok`, "", "plain"}
	var b strings.Builder
	w := bufio.NewWriter(&b)
	WriteValues(w, in...)
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	got, err := csv.NewReader(strings.NewReader(b.String())).Read()
	if err != nil {
		t.Fatal(err)
	}
	for i, v := range in {
		want := v
		if i < 9 {
			want = "'" + v
		}
		// encoding/csv reads \r\n as \n only; a lone \r stays.
		if got[i] != want {
			t.Errorf("cell %q read back as %q, want %q", v, got[i], want)
		}
	}
	// Every field is quoted, so that a ";" separator splits none.
	if strings.Count(b.String(), `"`) < 2*len(in) {
		t.Errorf("a field is not quoted: %s", b.String())
	}
}
