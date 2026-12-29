package tlslegacy

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

// TestCleanErr: an error of the client stays the same one after http.Client
// wrapped it, and the text of any other is gone.
func TestCleanErr(t *testing.T) {
	t.Parallel()
	if CleanErr(nil) != nil {
		t.Error("nil became an error")
	}
	for _, e := range append([]error{ErrHTTP}, clientErrors...) {
		if got := CleanErr(&url.Error{Op: "Get", URL: "https://192.0.2.1/?t=a-token", Err: e}); !errors.Is(got, e) || strings.Contains(got.Error(), "a-token") {
			t.Errorf("%v became %v", e, got)
		}
	}
	if got := CleanErr(&url.Error{Op: "Get", URL: "https://192.0.2.1/", Err: errors.New("failed to parse a-token")}); !errors.Is(got, ErrHTTP) ||
		strings.Contains(got.Error(), "a-token") {
		t.Errorf("another error became %v", got)
	}
}
