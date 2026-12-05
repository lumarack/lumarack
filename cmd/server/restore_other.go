//go:build !unix

package main

import (
	"io/fs"
	"os"
	"syscall"
)

// restoreSignals end a restore cleanly: Ctrl+C and a stop.
func restoreSignals() []os.Signal { return []os.Signal{os.Interrupt, syscall.SIGTERM} }

// ownedBySelf is always true where file ownership is an ACL matter
// (Windows); the operator restricts the directory's ACL.
func ownedBySelf(fs.FileInfo) bool { return true }
