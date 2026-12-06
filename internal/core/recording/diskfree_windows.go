//go:build windows

package recording

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// diskFree returns the bytes available to this process on dir's volume.
func diskFree(dir string) (uint64, error) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, fmt.Errorf("reading free disk space: %w", err)
	}
	var avail, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(p, &avail, &total, &free); err != nil {
		return 0, fmt.Errorf("reading free disk space: %w", err)
	}
	return avail, nil
}
