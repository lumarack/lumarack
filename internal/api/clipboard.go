package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"
)

// ErrClipboardNotAsked is what Config.DesktopClipboard answers when no user
// can have asked for a paste: no window of the app is in front, or nobody
// used the mouse or keyboard just now.
var ErrClipboardNotAsked = errors.New("no user asked for the clipboard")

const (
	// maxClipboardBytes is the largest clipboard handed to the page, which
	// refuses larger pastes too. A text of exactly this size is refused as
	// well: Windows' reader cuts longer ones there.
	maxClipboardBytes = 1 << 20
	// Reads of the clipboard in clipboardWindow: more than a hand can click.
	clipboardReads  = 20
	clipboardWindow = 10 * time.Second
	clipboardWait   = 5 * time.Second
)

// clipboardHandlers gives the app's own page the clipboard's text for one
// paste with the right mouse button (R0.14, T176). The WebView keeps denying
// ClipboardRead to everything it shows, because Wails cannot tell pages or
// deliberate pastes apart there. This route exists only in the desktop's
// in-process handler, which no other origin, BMC page or program can reach,
// behind the session, Origin and CSRF checks. The text is never logged.
type clipboardHandlers struct {
	read   func(ctx context.Context) (string, error)
	logger *slog.Logger
	busy   atomic.Bool
	reads  *limiter
}

func newClipboardHandlers(read func(context.Context) (string, error), logger *slog.Logger, now func() time.Time) *clipboardHandlers {
	return &clipboardHandlers{read: read, logger: logger, reads: newLimiter(clipboardReads, clipboardWindow, 1, now)}
}

func (h *clipboardHandlers) register(rt *router) {
	rt.handle("POST /api/desktop/clipboard", authenticated(), h.paste)
}

func (h *clipboardHandlers) paste(w http.ResponseWriter, r *http.Request) {
	if !decodeJSON(w, r, &struct{}{}) {
		return
	}
	if !h.busy.CompareAndSwap(false, true) {
		writeError(w, http.StatusTooManyRequests, "The clipboard is being read already.")
		return
	}
	defer h.busy.Store(false)
	if ok, _ := h.reads.take(""); !ok {
		writeError(w, http.StatusTooManyRequests, "The clipboard was read too often. Wait a few seconds.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), clipboardWait)
	defer cancel()
	text, err := h.read(ctx)
	switch {
	case errors.Is(err, ErrClipboardNotAsked):
		writeError(w, http.StatusConflict, "Lumarack reads the clipboard only for a paste in its own window.")
		return
	case err != nil:
		// Only the fact: the error could name what holds the clipboard.
		h.logger.Warn("reading the clipboard failed")
		writeError(w, http.StatusBadGateway, "The clipboard could not be read.")
		return
	case len(text) >= maxClipboardBytes:
		writeError(w, http.StatusRequestEntityTooLarge, "The clipboard holds more than 1 MiB of text.")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"text": text})
}
