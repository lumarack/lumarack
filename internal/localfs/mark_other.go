//go:build !windows

package localfs

import (
	"io/fs"
	"strings"
)

func (l *FS) mark(string) {}

func hidden(name string, _ fs.FileInfo) bool { return strings.HasPrefix(name, ".") }
