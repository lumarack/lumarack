package runbook

import (
	"testing"

	"github.com/lumarack/lumarack/internal/core/sshx"
)

// sshx quotes the paths of a sudo copy with its own copy of Quote (the
// packages cannot import each other's quoting without a cycle); the two must
// stay the same function (T10.2a review: CopyFile quotes DEST and TMP as
// Quote does).
func TestQuoteMatchesSSHX(t *testing.T) {
	t.Parallel()
	for _, s := range []string{"", "a", "a b", "a'b", "'", "''", "$(id)", "`id`", "a;b", "a\nb", "a';id;'", `a\b`, "-rf", "é", "a\x00b"} {
		if got, want := sshx.ShellQuote(s), Quote(s); got != want {
			t.Errorf("ShellQuote(%q) = %s, Quote = %s", s, got, want)
		}
	}
}
