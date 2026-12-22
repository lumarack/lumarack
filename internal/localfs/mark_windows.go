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
