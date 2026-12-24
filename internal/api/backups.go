package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	ie "github.com/lumarack/lumarack/internal/core/importexport"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Backups is what the HTTP layer needs from the backup service (T6.1c,
// T6.1d2). The service checks manage_vault through rbac.Authorize and
// audits every backup.create and backup.download outcome.
type Backups interface {
	Create(ctx context.Context, actorID, kind string) (ie.BackupEntry, error)
	// CreateEncrypted: confirmedBy is how the user just confirmed who they
	// are; with none, ErrBackupUnconfirmed asks for it first.
	CreateEncrypted(ctx context.Context, actorID string, exportPassphrase []byte, confirmedBy string) (ie.BackupEntry, error)
	List(ctx context.Context, actorID string) ([]ie.BackupEntry, error)
	Open(ctx context.Context, actorID, name string) (io.ReadCloser, ie.BackupEntry, error)
}

// maxBackupBody bounds the create request (T6.1 Decision 8): an export
// passphrase and a proof of who the user is.
const maxBackupBody = 8 << 10

// Download bounds: how long one download may take in all (its idle
// deadline is streamIdle), and how many run at once per process.
const (
	maxBackupDownloadTime = 30 * time.Minute
	maxBackupDownloads    = 2
)

type backupHandlers struct {
	s Backups
	// confirm asks the user to prove again who they are before an encrypted
	// backup, which holds every stored credential (T189).
	confirm   *confirmer
	logger    *slog.Logger
	downloads chan struct{}
}

func newBackupHandlers(s Backups, confirm *confirmer, logger *slog.Logger) *backupHandlers {
	return &backupHandlers{s: s, confirm: confirm, logger: logger, downloads: make(chan struct{}, maxBackupDownloads)}
}

// register declares the backup routes. No route serves a .db file and no
// input names a path: the server picks every name, and a download name
// must be in the listing (T53).
func (h *backupHandlers) register(rt *router) {
	rt.handle("GET /api/admin/backups", instance(rbac.PermManageVault), h.with(h.list))
	rt.handle("POST /api/admin/backups", instance(rbac.PermManageVault), h.with(h.create))
	rt.stream("GET /api/admin/backups/{name}", instance(rbac.PermManageVault), h.with(h.download))
}

func (h *backupHandlers) with(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if h.s == nil {
			h.fail(w, "serving backups", errors.New("no backup service configured"))
			return
		}
		fn(w, r)
	}
}

type backupJSON struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Reason    string `json:"reason"`
	Size      int64  `json:"size"`
	CreatedAt string `json:"created_at"`
}

func toBackupJSON(e ie.BackupEntry) backupJSON {
	return backupJSON{Name: e.Name, Kind: e.Kind, Reason: e.Reason, Size: e.Size,
		CreatedAt: e.Created.UTC().Format(time.RFC3339)}
}

func (h *backupHandlers) list(w http.ResponseWriter, r *http.Request) {
	entries, err := h.s.List(r.Context(), actor(r))
	if err != nil {
		h.fail(w, "listing backups", err)
		return
	}
	out := make([]backupJSON, 0, len(entries))
	for _, e := range entries {
		out = append(out, toBackupJSON(e))
	}
	writeJSON(w, http.StatusOK, map[string]any{"backups": out})
}

// createBackupBody is the POST /api/admin/backups request. It formats and
// logs redacted.
type createBackupBody struct {
	Kind       string  `json:"kind"`
	Passphrase *string `json:"passphrase"`
	// Confirm is the proof of who the user is, for an encrypted backup.
	Confirm confirmBody `json:"confirm"`
}

func (b createBackupBody) String() string {
	return "api.createBackupBody{Kind:" + strconv.Quote(b.Kind) + ", Passphrase:" + redacted + "}"
}

// GoString implements fmt.GoStringer for %#v.
func (b createBackupBody) GoString() string { return b.String() }

// LogValue implements slog.LogValuer.
func (b createBackupBody) LogValue() slog.Value { return slog.StringValue(b.String()) }

// Format writes the redacted form for every verb.
func (b createBackupBody) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, b.String()) }

// MarshalJSON encodes the redacted form.
func (b createBackupBody) MarshalJSON() ([]byte, error) { return json.Marshal(b.String()) }

const msgBackupBody = `Send {"kind":"db"}, or {"kind":"encrypted"} with a passphrase.`

func (h *backupHandlers) create(w http.ResponseWriter, r *http.Request) {
	// Unknown fields, such as a path or a name, are refused.
	var body createBackupBody
	if !decodeJSONMax(w, r, &body, maxBackupBody) {
		return
	}
	var e ie.BackupEntry
	var err error
	switch {
	case body.Kind == ie.BackupKindDB && body.Passphrase == nil && body.Confirm == (confirmBody{}):
		e, err = h.s.Create(r.Context(), actor(r), body.Kind)
	case body.Kind == ie.BackupKindEncrypted && body.Passphrase != nil:
		by, ok := h.confirm.confirmed(w, r, body.Confirm)
		if !ok {
			return
		}
		// The request body and the string cannot be wiped reliably; this
		// copy is cleared once the backup is written.
		p := []byte(*body.Passphrase)
		e, err = h.s.CreateEncrypted(r.Context(), actor(r), p, string(by))
		clear(p)
		if errors.Is(err, ie.ErrBackupUnconfirmed) {
			h.confirm.ask(w, r)
			return
		}
	default:
		// The service refuses and audits an unknown kind as invalid_kind;
		// a kind with the wrong fields is sent as no kind.
		kind := body.Kind
		if kind == ie.BackupKindDB || kind == ie.BackupKindEncrypted {
			kind = ""
		}
		e, err = h.s.Create(r.Context(), actor(r), kind)
	}
	if err != nil {
		h.fail(w, "creating backup", err)
		return
	}
	writeJSON(w, http.StatusCreated, toBackupJSON(e))
}

// download streams an encrypted backup as an attachment. router.stream has
// checked Sec-Fetch-Site (same-origin only), the session and manage_vault.
func (h *backupHandlers) download(w http.ResponseWriter, r *http.Request) {
	select {
	case h.downloads <- struct{}{}:
		defer func() { <-h.downloads }()
	default:
		writeJSON(w, http.StatusConflict, map[string]string{
			"error": "Other backup downloads are running. Try again shortly.", "code": "busy"})
		return
	}
	rc, e, err := h.s.Open(r.Context(), actor(r), r.PathValue("name"))
	if err != nil {
		h.fail(w, "opening backup", err)
		return
	}
	defer func() { _ = rc.Close() }()
	hd := w.Header()
	hd.Set("Content-Type", "application/octet-stream")
	hd.Set("Content-Disposition", attachment(e.Name))
	hd.Set("Content-Length", strconv.FormatInt(e.Size, 10))
	hd.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	dw := &deadlineWriter{w: w, rc: http.NewResponseController(w), end: time.Now().Add(maxBackupDownloadTime)}
	if _, err := io.Copy(dw, io.LimitReader(rc, e.Size)); err != nil {
		// The status is sent; the download ends short.
		h.logger.Warn("writing backup download", "file", e.Name, "err", err)
	}
}

func (h *backupHandlers) fail(w http.ResponseWriter, doing string, err error) {
	var status int
	var code, msg string
	switch {
	case errors.Is(err, ie.ErrNotAudited):
	case errors.Is(err, rbac.ErrForbidden):
		status, code, msg = http.StatusForbidden, "forbidden", "You do not have permission to do this."
	case errors.Is(err, ie.ErrBackupNotFound):
		status, code, msg = http.StatusNotFound, "not_found", "No such encrypted backup."
	case errors.Is(err, ie.ErrBackupKind):
		status, code, msg = http.StatusBadRequest, "invalid", msgBackupBody
	case errors.Is(err, ie.ErrBackupPassphrase):
		status, code, msg = http.StatusBadRequest, "weak_passphrase",
			fmt.Sprintf("The export passphrase must be %d to %d bytes.", vault.MinExportPassphraseLen, vault.MaxPassphraseLen)
	case errors.Is(err, vault.ErrExportPassphraseReused):
		status, code, msg = http.StatusBadRequest, "passphrase_reused",
			"The export passphrase must differ from the vault's unseal passphrase."
	case errors.Is(err, vault.ErrSealed):
		status, code, msg = http.StatusLocked, "sealed", "Unseal the vault before creating an encrypted backup."
	case errors.Is(err, ie.ErrBackupTooSoon):
		status, code, msg = http.StatusTooManyRequests, "too_soon", "A backup was tried less than a minute ago. Try again shortly."
	case errors.Is(err, ie.ErrBackupBusy):
		status, code, msg = http.StatusConflict, "busy", "Another backup is running. Try again shortly."
	}
	if status == 0 {
		h.logger.Error(doing, "err", err)
		writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
		return
	}
	writeJSON(w, status, map[string]string{"error": msg, "code": code})
}
