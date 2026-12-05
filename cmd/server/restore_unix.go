//go:build unix

package main

import (
	"io/fs"
	"os"
	"syscall"
)

// restoreSignals end a restore cleanly: Ctrl+C, a stop, and a closed
// terminal (a dropped SSH session).
func restoreSignals() []os.Signal { return []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} }

// ownedBySelf reports whether this process's effective user owns fi.
func ownedBySelf(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int64(st.Uid) == int64(os.Geteuid()) // #nosec G115 -- a uid fits in int64
}
