//go:build !unix

package vmedia

import "os"

// openNoFollow opens path read-only. Windows has no O_NOFOLLOW here: the
// caller lstats the name first (a link or other reparse point is not a
// regular file) and checks with os.SameFile that the opened descriptor is
// that same file, so a link swapped in between is refused.
func openNoFollow(path string) (*os.File, error) {
	return os.Open(path) // #nosec G304 -- a validated name inside a configured directory
}
