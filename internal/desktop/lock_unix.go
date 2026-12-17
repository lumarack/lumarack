//go:build unix

package desktop

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// LockFileName is the in-use lock in the data directory.
const LockFileName = "lumarack.lock"

// DataLock is the lock a running desktop app holds on its data directory.
// Windows needs none: it refuses to rename a directory with open files.
type DataLock struct{ f *os.File }

// LockDataDir takes an exclusive, non-blocking flock on lumarack.lock in
// dir and holds it until Release or the process ends (T10.4 Decision 8).
// A second app on the same directory, or --remove-data while the app
// runs, gets ErrDataInUse. The file is opened without following links.
func LockDataDir(dir string) (*DataLock, error) {
	f, err := os.OpenFile(filepath.Join(dir, LockFileName), // #nosec G304 -- fixed name in the data directory
		os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening the lock file: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { // #nosec G115 -- a file descriptor
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrDataInUse
		}
		return nil, fmt.Errorf("locking the data directory: %w", err)
	}
	return &DataLock{f: f}, nil
}

// Release drops the lock. Safe on nil and repeatedly.
func (l *DataLock) Release() {
	if l != nil && l.f != nil {
		_ = l.f.Close() // closing the descriptor releases the flock
		l.f = nil
	}
}
