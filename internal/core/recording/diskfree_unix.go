//go:build !windows

package recording

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// diskFree returns the bytes available to this process on dir's file
// system.
func diskFree(dir string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, fmt.Errorf("reading free disk space: %w", err)
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil //nolint:gosec,unconvert // non-negative; field types differ by OS
}
