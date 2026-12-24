//go:build (windows || (linux && cgo && gtk3)) && desktop && production

package main

import (
	"context"
	"errors"

	"github.com/lumarack/lumarack/internal/api"
)

// clipboardText gives a paste with the right mouse button its text (R0.14,
// T176). The WebView's own ClipboardRead permission stays denied
// (windowOptions): Wails maps it by kind only, so allowing it would allow it
// to every page and at any time. Here the text is read only when asked says
// that a user of this app can have asked for it just now, and read is not
// called otherwise.
func clipboardText(asked func() bool, read func() (string, bool)) func(context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if !asked() {
			return "", api.ErrClipboardNotAsked
		}
		text, ok := read()
		if !ok {
			return "", errors.New("the clipboard has no text or is in use")
		}
		return text, nil
	}
}
