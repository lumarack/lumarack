//go:build windows

package localfs

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// mark gives p the Mark of the Web. File systems without alternate data
// streams, such as FAT, have no place for it, as for any download there.
func (l *FS) mark(p string) {
	// os.Root takes no stream names; p was just made through it, under a
	// random name.
	_ = os.WriteFile(filepath.Join(l.folder.Path, p)+":Zone.Identifier", []byte(markOfTheWeb), 0o600)
}

func hidden(name string, fi fs.FileInfo) bool {
	if a, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok && a.FileAttributes&syscall.FILE_ATTRIBUTE_HIDDEN != 0 {
		return true
	}
	return strings.HasPrefix(name, ".")
}
