package api

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	ie "github.com/lumarack/lumarack/internal/core/importexport"
)

// maxDialogWait is how long the Save panel may stay open before the
// request ends.
const maxDialogWait = 10 * time.Minute

// The export is written to a hidden temporary file (.lumarack-export-*,
// mode 0600) beside the chosen file and renamed when complete. A crash
// between the two leaves that file behind; the docs say so.

// maxSavePath bounds the path the panel returns.
const maxSavePath = 4096

type exportDialogBody struct {
	Format string `json:"format"`
}

type exportDialogJSON struct {
	Saved bool `json:"saved"`
	// Name is the file's base name, for the page to show; the page never
	// learns the folder.
	Name string `json:"name,omitempty"`
}

// exportDialog is Export for a WebView without showSaveFilePicker (T10.4,
// brief decision 6). It opens the native Save panel from Go; the path the
// user picks comes from the operating system, never from the page (T60:
// Go never opens a path the page chooses), and the export is written to a
// private temporary file beside it and renamed into place only when it is
// complete, so a refusal or a failure never leaves a partial or empty file
// at the chosen name. The export itself goes through the same service as
// the download route, so its permission check and audit event are the
// same (T91).
func (h *importExportHandlers) exportDialog(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	var body exportDialogBody
	if !decodeJSON(w, r, &body) {
		return
	}
	if body.Format != ie.FormatCSV && body.Format != ie.FormatJSON {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Choose the json or csv format.", "code": "invalid"})
		return
	}
	if h.dialog == nil {
		writeError(w, http.StatusServiceUnavailable, "Saving a file is not available here.")
		return
	}
	// One panel at a time: the page cannot stack native dialogs.
	if !h.dialogOpen.CompareAndSwap(false, true) {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "A Save dialog is already open.", "code": "busy"})
		return
	}
	defer h.dialogOpen.Store(false)
	// Outside the API's request timeout: the panel waits for the user.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Now().Add(maxDialogWait + maxExportTime + streamIdle))

	ctx, cancel := context.WithTimeout(r.Context(), maxDialogWait)
	path, err := h.dialog(ctx, "lumarack-inventory-"+time.Now().UTC().Format("20060102T150405Z")+"."+body.Format)
	cancel()
	if err != nil {
		h.logger.Warn("opening the save panel", "err", err)
		writeError(w, http.StatusInternalServerError, "The Save dialog could not be opened. Try again.")
		return
	}
	if path == "" {
		writeJSON(w, http.StatusOK, exportDialogJSON{})
		return
	}
	// The panel may have stayed open while the app was locked or the
	// session ended: nothing is written for a session that is gone.
	if live, ok := liveFrom(r.Context()); !ok {
		writeError(w, http.StatusUnauthorized, "Log in to continue.")
		return
	} else if _, err := live.check(r.Context(), false); err != nil {
		writeError(w, http.StatusUnauthorized, "Log in to continue.")
		return
	}
	if !validSavePath(path) {
		h.logger.Warn("the save panel returned an unusable path")
		writeError(w, http.StatusInternalServerError, "That place cannot be written. Choose another.")
		return
	}

	var tmp *os.File
	cleanup := func() {
		if tmp != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}
	var openErr error
	exportCtx, stop := context.WithTimeout(r.Context(), maxExportTime)
	defer stop()
	err = h.s.Export(exportCtx, actor(r), ws, body.Format, func(_, _ string, _ int64) io.Writer {
		tmp, openErr = os.CreateTemp(filepath.Dir(path), ".lumarack-export-*")
		if openErr != nil {
			return io.Discard
		}
		return tmp
	})
	switch {
	case err != nil:
		cleanup()
		if openErr == nil {
			h.fail(w, "exporting inventory to a file", err)
			return
		}
	case openErr != nil, tmp == nil:
	default:
		if err = tmp.Close(); err == nil {
			err = os.Rename(tmp.Name(), path)
		}
		if err == nil {
			writeJSON(w, http.StatusOK, exportDialogJSON{Saved: true, Name: filepath.Base(path)})
			return
		}
		cleanup()
		openErr = err
	}
	h.logger.Warn("writing the export file", "workspace_id", ws, "err", openErr)
	writeError(w, http.StatusInternalServerError, "The file could not be written there. Choose another place.")
}

// validSavePath accepts what an operating system panel returns: an
// absolute, clean, bounded path that names a file, with no NUL.
func validSavePath(p string) bool {
	return len(p) <= maxSavePath && filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsRune(p, 0) &&
		filepath.Base(p) != string(filepath.Separator)
}
