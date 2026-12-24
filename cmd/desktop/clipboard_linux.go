//go:build linux && cgo && gtk3 && desktop && production

package main

import "github.com/wailsapp/wails/v3/pkg/application"

// pasteAsked reports whether a window of this app has the focus: script in
// the page cannot read the clipboard while the user works elsewhere.
func pasteAsked(app *application.App) func() bool {
	return func() bool {
		for _, w := range app.Window.GetAll() {
			if w.IsFocused() {
				return true
			}
		}
		return false
	}
}
