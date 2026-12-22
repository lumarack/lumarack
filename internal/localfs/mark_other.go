//go:build !windows

package localfs

import (
	"io/fs"
	"os"
	"strings"
)

// finish gives a whole file its permissions.
func finish(f *os.File, mode fs.FileMode) error { return f.Chmod(mode) }

func hidden(name string, _ fs.FileInfo) bool { return strings.HasPrefix(name, ".") }
