//go:build unix

package vmedia

import (
	"os"
	"syscall"
)

// openNoFollow opens path read-only and fails if its last element is a
// symbolic link (O_NOFOLLOW). O_NONBLOCK keeps a FIFO swapped in after the
// lstat from blocking the open; regular files ignore it.
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- a validated name inside a configured directory
}
