//go:build windows

package localfs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// finish gives the file the Mark of the Web, through a stream opened from
// the file's own handle, so that no name is looked up again (T128). File
// systems without alternate data streams, such as FAT, have no place for
// it, as for any download there.
func finish(f *os.File, _ fs.FileMode) error {
	name, err := windows.NewNTUnicodeString(":Zone.Identifier")
	if err != nil {
		return err
	}
	attrs := windows.OBJECT_ATTRIBUTES{RootDirectory: windows.Handle(f.Fd()), ObjectName: name}
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	var stream windows.Handle
	var status windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&stream, windows.FILE_GENERIC_WRITE, &attrs, &status, nil, windows.FILE_ATTRIBUTE_NORMAL,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OVERWRITE_IF,
		windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_NON_DIRECTORY_FILE, 0, 0)
	if errors.Is(err, windows.STATUS_OBJECT_NAME_INVALID) || errors.Is(err, windows.STATUS_NOT_SUPPORTED) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("marking the file as downloaded: %w", err)
	}
	var n uint32
	err = windows.WriteFile(stream, []byte(markOfTheWeb), &n, nil)
	if cerr := windows.CloseHandle(stream); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("marking the file as downloaded: %w", err)
	}
	return nil
}

func hidden(name string, fi fs.FileInfo) bool {
	if a, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok && a.FileAttributes&syscall.FILE_ATTRIBUTE_HIDDEN != 0 {
		return true
	}
	return strings.HasPrefix(name, ".")
}

// realPath is where path leads through links and junctions, which only the
// system knows: the name of the file that opening it reaches.
func realPath(path string) (string, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	h, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	buf := make([]uint16, 1<<15)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0) //nolint:gosec // G115: the buffer is small
	if err != nil {
		return "", err
	}
	final := windows.UTF16ToString(buf[:n])
	if rest, ok := strings.CutPrefix(final, `\\?\UNC\`); ok {
		return `\\` + rest, nil
	}
	return strings.TrimPrefix(final, `\\?\`), nil
}
