//go:build !unix && !windows

package desktop

import "os"

func ownedByMe(os.FileInfo) bool { return true }
