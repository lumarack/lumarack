//go:build unix

package auditexport

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// openFlags never follow a symbolic link and never block on a FIFO: a
// FIFO without a reader fails to open, and any other non-regular file is
// refused after the open (T56).
const openFlags = os.O_WRONLY | os.O_APPEND | os.O_CREATE | syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// checkPlace refuses an export file that another local user could swap
// or rewrite: one owned by a user other than the server's or root, or one
// in a directory that group or others can write, unless that directory is
// sticky (like /tmp) and owned by root or the server's user.
func checkPlace(path string, info os.FileInfo) error {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != 0 && int64(st.Uid) != int64(os.Geteuid()) { // #nosec G115 -- a uid fits in int64
		return fmt.Errorf("%w: %s is owned by uid %d, not by the server's user", ErrUnsafeFile, path, st.Uid)
	}
	dir := filepath.Dir(path)
	di, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("reading audit export directory: %w", err)
	}
	if di.Mode().Perm()&0o022 == 0 {
		return nil
	}
	st, ok := di.Sys().(*syscall.Stat_t)
	if di.Mode()&os.ModeSticky != 0 && ok && (st.Uid == 0 || int64(st.Uid) == int64(os.Geteuid())) { // #nosec G115 -- a uid fits in int64
		return nil
	}
	return fmt.Errorf("%w: directory %s is writable by other users (mode %04o); restrict it with: chmod go-w %s",
		ErrUnsafeFile, dir, di.Mode().Perm(), dir)
}
