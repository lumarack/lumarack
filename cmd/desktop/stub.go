//go:build !(windows && desktop && production)

// Command lumarack-desktop is the Lumarack desktop app (Windows only).
// This build has no window: build it with make desktop.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "lumarack-desktop: built without the desktop and production tags; run make desktop (Windows, -tags desktop,production)")
	os.Exit(2)
}
