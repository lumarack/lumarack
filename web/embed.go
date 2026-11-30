// Package web embeds the frontend build (web/build) into the server binary.
package web

import (
	"embed"
	"io/fs"
)

// build holds the SvelteKit static output. web/build/.gitkeep is committed
// so the package compiles before the frontend has been built.
//
//go:embed all:build
var build embed.FS

// UI returns the frontend build, rooted at its index.html.
func UI() fs.FS {
	ui, err := fs.Sub(build, "build")
	if err != nil {
		// "build" is a valid path embedded at compile time; this cannot fail.
		panic(err)
	}
	return ui
}
