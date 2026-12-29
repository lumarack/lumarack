package drivers

import (
	"net/http"
	"testing"
)

// TestPicture: only what no browser reads as a document, said once.
func TestPicture(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		types []string
		want  bool
	}{
		"bmp":           {[]string{"image/bmp"}, true},
		"with a detail": {[]string{"Image/JPEG; x=y"}, true},
		"none":          {nil, false},
		"empty":         {[]string{""}, false},
		"page":          {[]string{"text/html"}, false},
		"svg":           {[]string{"image/svg+xml"}, false},
		"other xml":     {[]string{"image/x+xml"}, false},
		"two lines":     {[]string{"image/bmp", "text/html"}, false},
		"two in one":    {[]string{"image/bmp, text/html"}, false},
	} {
		if got := Picture(&http.Response{Header: http.Header{"Content-Type": tc.types}}); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
