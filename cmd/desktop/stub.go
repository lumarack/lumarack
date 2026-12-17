//go:build !((windows || (linux && cgo && gtk3)) && desktop && production)

// Command lumarack-desktop is the Lumarack desktop app (Windows and Linux).
// This build has no window: build it with make desktop (Windows) or
// make desktop-linux (Linux, cgo, -tags gtk3).
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "lumarack-desktop: built without the desktop and production tags; run make desktop (Windows, -tags desktop,production) or make desktop-linux (Linux, CGO_ENABLED=1, -tags desktop,production,gtk3)")
	os.Exit(2)
}
