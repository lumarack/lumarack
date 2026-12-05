//go:build !unix

package main

import (
	"os"
	"syscall"
)

// restoreSignals end a restore cleanly: Ctrl+C and a stop.
func restoreSignals() []os.Signal { return []os.Signal{os.Interrupt, syscall.SIGTERM} }

// promptSignals end a hidden prompt after restoring the terminal.
func promptSignals() []os.Signal { return restoreSignals() }
