//go:build !unix

package desktop

// DataLock is not needed here: Windows refuses to rename a directory that
// has open files, which RemoveData relies on.
type DataLock struct{}

// LockDataDir does nothing.
func LockDataDir(string) (*DataLock, error) { return &DataLock{}, nil }

// Release does nothing.
func (*DataLock) Release() {}
