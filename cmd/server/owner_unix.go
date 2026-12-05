//go:build unix

package main

import (
	"io/fs"
	"os"
	"syscall"
)

// ownedBySelf reports whether this process's effective user owns fi.
func ownedBySelf(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int64(st.Uid) == int64(os.Geteuid()) // #nosec G115 -- a uid fits in int64
}

// foreignOwner names the owner of fi when it is neither this process's
// effective user nor root: that user could rewrite the file, or chmod it
// open again (T39). It returns false where ownership cannot be read.
func foreignOwner(fi fs.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 || int64(st.Uid) == int64(os.Geteuid()) { // #nosec G115 -- a uid fits in int64
		return 0, false
	}
	return st.Uid, true
}
