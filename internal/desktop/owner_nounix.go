//go:build !unix && !windows

package desktop

import "os"

func ownedByMe(os.FileInfo) bool { return true }

func linkCount(os.FileInfo) uint64 { return 1 }

func openNoFollow(path string) (*os.File, error) { return os.Open(path) } // #nosec G304 -- see owner_unix.go
