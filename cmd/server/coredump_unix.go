//go:build unix

package main

import (
	"errors"
	"fmt"
	"syscall"
)

// disableCoreDumps sets the core file size limit to zero, so a crash cannot
// write the DEK, passwords or session tokens to disk (T10). On Linux the
// process is also marked non-dumpable.
func disableCoreDumps() error {
	var errs []error
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0}); err != nil {
		errs = append(errs, fmt.Errorf("setting RLIMIT_CORE: %w", err))
	}
	if err := setNotDumpable(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
