//go:build unix

package main

import (
	"os"
	"syscall"
)

// restoreSignals end a restore cleanly: Ctrl+C, a stop, and a closed
// terminal (a dropped SSH session).
func restoreSignals() []os.Signal { return []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} }

// promptSignals end a hidden prompt after restoring the terminal: the
// restore signals and Ctrl+\.
func promptSignals() []os.Signal { return append(restoreSignals(), syscall.SIGQUIT) }
