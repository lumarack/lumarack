package importexport

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/id"
)

// Audit actions (T6.1 Decision 8). No event holds file contents.
const (
	ActionImport = "inventory.import"
	ActionExport = "inventory.export"
)

// File formats.
const (
	FormatCSV       = "csv"
	FormatJSON      = "json"
	FormatSSHConfig = "ssh_config"
)

// Service errors. Their texts are constant.
var (
	ErrInvalidOptions = errors.New("format, folder or conflict mode is not valid")
	ErrBusy           = errors.New("another import or export of this workspace is running")
	ErrChanged        = errors.New("the workspace or file changed since the preview")
	ErrInvalid        = errors.New("the import file has errors")
	ErrNotAudited     = errors.New("the import or export could not be audited")
)

// Process-wide bounds (T38): exports and previews or imports held in
// memory at once, and how often a busy refusal is audited per user,
// workspace and action.
const (
	maxExports  = 2
	maxPrepares = 4
	busyWindow  = time.Minute
	maxBusyKeys = 10000
)

// idPattern accepts the IDs the service creates (UUIDv7, lower-case).
var idPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// auditTimeout bounds writing a failure event after the request is gone.
const auditTimeout = 5 * time.Second

// Authorizer decides permissions. *rbac.Service implements it.
type Authorizer interface {
	Authorize(ctx context.Context, userID string, perm rbac.Permission, workspaceID string) error
}

// Org is what the service reads from the org service.
type Org interface {
	Workspace(ctx context.Context, workspaceID string) (org.Workspace, error)
	FoldersWithSettings(ctx context.Context, workspaceID string) ([]org.FolderWithSettings, error)
}

// Inventory is what the service needs from the inventory service.
type Inventory interface {
	HostRecords(ctx context.Context, workspaceID, after string, limit int) ([]inventory.HostRecord, string, error)
	HostSettings(ctx context.Context, workspaceID, hostID string) (org.Settings, org.ResolvedSettings, error)
	ApplyImport(ctx context.Context, actorID, workspaceID string, p inventory.ImportPlan, done audit.Event) error
}

// Config holds a Service's dependencies.
type Config struct {
	Org       Org
	Inventory Inventory
	Audit     *audit.Log
	Authz     Authorizer
	// Limits bound the files read; zero means DefaultLimits.
	Limits Limits
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Service imports and exports a workspace's inventory (T6.1b). Every
// method checks its permission through rbac.Authorize; exports and
// imports are audited, refusals included.
type Service struct {
	cfg     Config
	mu      sync.Mutex
	busy    map[string]bool // workspaces with an import or preview running
	users   map[string]bool // users with an export running
	busyAt  map[string]time.Time
	exports chan struct{}
	prep    chan struct{}
}

// New returns a Service.
func New(cfg Config) *Service {
	if cfg.Limits == (Limits{}) {
		cfg.Limits = DefaultLimits
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Service{cfg: cfg, busy: map[string]bool{}, users: map[string]bool{}, busyAt: map[string]time.Time{},
		exports: make(chan struct{}, maxExports), prep: make(chan struct{}, maxPrepares)}
}

// Options are an import's choices: the format, the target folder (empty
// for the workspace root) and the conflict mode.
type Options struct {
	Format     string
	FolderID   string
	OnConflict string
}

func (o Options) valid() bool {
	return slices.Contains([]string{FormatCSV, FormatJSON, FormatSSHConfig, FormatPuTTY, FormatMobaXterm}, o.Format) &&
		(o.OnConflict == OnConflictSkip || o.OnConflict == OnConflictFail || o.OnConflict == OnConflictCopy) && len(o.FolderID) <= 64 && printable(o.FolderID)
}

// Preview is the outcome of planning a file. PlanHash is empty when the
// file has errors, since it cannot be applied.
type Preview struct {
	Summary
	Errors       []Issue
	Warnings     []Issue
	ErrorCount   int
	WarningCount int
	PlanHash     string
}

// Preview parses and plans a file without writing anything. It is a read
// and is not audited.
func (s *Service) Preview(ctx context.Context, actorID, workspaceID string, o Options, body io.Reader) (Preview, error) {
	if err := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermEdit, workspaceID); err != nil {
		return Preview{}, err
	}
	if !o.valid() {
		return Preview{}, ErrInvalidOptions
	}
	if !s.lock(workspaceID) {
		return Preview{}, ErrBusy
	}
	defer s.unlock(workspaceID)
	pv, _, _, err := s.prepare(ctx, workspaceID, o, body)
	return pv, err
}

// prepare reads and plans a file.
func (s *Service) prepare(ctx context.Context, workspaceID string, o Options, body io.Reader) (Preview, inventory.ImportPlan, string, error) {
	select {
	case s.prep <- struct{}{}:
		defer func() { <-s.prep }()
	default:
		return Preview{}, inventory.ImportPlan{}, "", ErrBusy
	}
	data, err := readAll(body, s.cfg.Limits)
	if err != nil {
		return Preview{}, inventory.ImportPlan{}, "", err
	}
	sum := sha256.Sum256(data)
	fileSum := hex.EncodeToString(sum[:])
	var d Doc
	switch o.Format {
	case FormatCSV:
		d, err = ReadCSV(bytes.NewReader(data), s.cfg.Limits)
	case FormatJSON:
		d, err = ReadJSON(bytes.NewReader(data), s.cfg.Limits)
	case FormatPuTTY:
		d, err = ReadPuTTY(bytes.NewReader(data), s.cfg.Limits)
	case FormatMobaXterm:
		d, err = ReadMobaXterm(bytes.NewReader(data), s.cfg.Limits)
	default:
		d, err = ReadSSHConfig(bytes.NewReader(data), s.cfg.Limits)
	}
	if err != nil {
		return Preview{}, inventory.ImportPlan{}, fileSum, err
	}
	var plan inventory.ImportPlan
	var counts Summary
	// A file with parse errors is not planned: its records are not all
	// clean.
	if d.ErrorCount == 0 {
		if plan, counts, err = s.plan(ctx, workspaceID, o.FolderID, &d, o.OnConflict); err != nil {
			return Preview{}, inventory.ImportPlan{}, fileSum, err
		}
	}
	pv := Preview{Summary: counts, Errors: d.Errors, Warnings: d.Warnings, ErrorCount: d.ErrorCount, WarningCount: d.WarningCount}
	if d.ErrorCount == 0 {
		if pv.PlanHash, err = planHash(workspaceID, fileSum, o.Format, o.FolderID, o.OnConflict, plan, d.Warnings, d.WarningCount); err != nil {
			return Preview{}, inventory.ImportPlan{}, fileSum, err
		}
	}
	return pv, plan, fileSum, nil
}

// Import plans the file again and applies it in one transaction if the
// plan's hash is planHash and the file has no errors. Every outcome is
// audited as inventory.import.
func (s *Service) Import(ctx context.Context, actorID, workspaceID string, o Options, planHash string, body io.Reader) (Preview, error) {
	ev := audit.Event{UserID: actorID, WorkspaceID: workspaceID, Target: "workspace:" + workspaceID, Action: ActionImport,
		Result: "failure", Details: map[string]any{}}
	if err := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermEdit, workspaceID); err != nil {
		return Preview{}, s.refused(ctx, ev, "forbidden", err)
	}
	if !o.valid() || len(planHash) != sha256.Size*2 {
		return Preview{}, s.refused(ctx, ev, "invalid", ErrInvalidOptions)
	}
	ev.Details["format"], ev.Details["folder"], ev.Details["on_conflict"] = o.Format, auditFolder(o.FolderID), o.OnConflict
	if !s.lock(workspaceID) {
		return Preview{}, s.refused(ctx, ev, "busy", ErrBusy)
	}
	defer s.unlock(workspaceID)
	pv, plan, fileSum, err := s.prepare(ctx, workspaceID, o, body)
	if fileSum != "" {
		ev.Details["file_sha256"] = fileSum
	}
	switch {
	case errors.Is(err, ErrBusy):
		return Preview{}, s.refused(ctx, ev, "busy", err)
	case errors.Is(err, ErrTooLarge):
		return Preview{}, s.refused(ctx, ev, "too_large", err)
	case errors.Is(err, ErrMalformed), errors.Is(err, ErrFormat), errors.Is(err, ErrNotFound):
		return Preview{}, s.refused(ctx, ev, "invalid", err)
	case err != nil:
		return Preview{}, s.refused(ctx, ev, "error", err)
	}
	counts(ev.Details, pv)
	if pv.ErrorCount > 0 {
		return pv, s.refused(ctx, ev, "invalid", ErrInvalid)
	}
	if pv.PlanHash != planHash {
		return pv, s.refused(ctx, ev, "changed", ErrChanged)
	}
	plan.ImportID = id.New()
	ev.Details["import"] = plan.ImportID
	done := ev
	done.Result = "success"
	if err := s.cfg.Inventory.ApplyImport(ctx, actorID, workspaceID, plan, done); err != nil {
		reason := "error"
		switch {
		case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrNotMember):
			reason = "forbidden"
		case refusal(err):
			// The workspace changed between planning and writing.
			reason = "changed"
			err = fmt.Errorf("%w: %w", ErrChanged, err)
		}
		return pv, s.refused(ctx, ev, reason, err)
	}
	return pv, nil
}

// refusal reports whether err is an inventory or org refusal rather than a
// server fault.
func refusal(err error) bool {
	for _, r := range []error{inventory.ErrNotFound, inventory.ErrNameTaken, inventory.ErrTooManyHosts,
		inventory.ErrTooManyEndpoints, inventory.ErrTooManyTags, org.ErrNotFound, org.ErrNameTaken, org.ErrTooMany,
		org.ErrTooDeep, org.ErrUnknownRef, org.ErrInvalidSettings} {
		if errors.Is(err, r) {
			return true
		}
	}
	return false
}

func counts(details map[string]any, pv Preview) {
	details["folders_created"], details["hosts_created"], details["hosts_skipped"] = pv.FoldersCreated, pv.HostsCreated, pv.HostsSkipped
	details["hosts_copied"] = pv.HostsCopied
	details["endpoints"], details["warnings"], details["errors"] = pv.Endpoints, pv.WarningCount, pv.ErrorCount
}

// auditFolder records a target folder only when it has the form of an ID.
func auditFolder(v string) string {
	if v == "" || idPattern.MatchString(v) {
		return v
	}
	return "invalid"
}

// busyPass reports whether a busy refusal is audited: at most one per
// user, workspace and action a minute, within maxBusyKeys.
func (s *Service) busyPass(ev audit.Event) bool {
	key := ev.UserID + "\x00" + ev.WorkspaceID + "\x00" + ev.Action
	now := s.cfg.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, at := range s.busyAt {
		if now.Sub(at) >= busyWindow {
			delete(s.busyAt, k)
		}
	}
	if _, seen := s.busyAt[key]; seen || len(s.busyAt) >= maxBusyKeys {
		return false
	}
	s.busyAt[key] = now
	return true
}

// refused writes ev as a failure with reason and returns err, joined with
// ErrNotAudited if the event could not be written. The event is written
// even if the request is gone. Busy refusals are rate limited (busyPass).
func (s *Service) refused(ctx context.Context, ev audit.Event, reason string, err error) error {
	if reason == "busy" && !s.busyPass(ev) {
		return err
	}
	ev.Result = "failure"
	ev.Details["reason"] = reason
	if errors.Is(err, rbac.ErrNotMember) {
		// Membership unverified: the workspace is only a detail.
		ev.Details["requested_workspace"] = auditSafe(ev.WorkspaceID)
		ev.WorkspaceID, ev.Target = "", "workspace"
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	if aerr := s.cfg.Audit.Append(actx, ev); aerr != nil {
		return fmt.Errorf("%w (%w: %w)", err, ErrNotAudited, aerr)
	}
	return err
}

// auditSafe returns v if the audit log accepts it as an ID, else
// "invalid".
func auditSafe(v string) string {
	if len(v) > 64 || !printable(v) {
		return "invalid"
	}
	return v
}

func printable(v string) bool {
	if !utf8.ValidString(v) {
		return false
	}
	for _, r := range v {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return false
		}
	}
	return true
}

func (s *Service) lock(workspaceID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.busy[workspaceID] {
		return false
	}
	s.busy[workspaceID] = true
	return true
}

func (s *Service) unlock(workspaceID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.busy, workspaceID)
}

func (s *Service) lockUser(userID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.users[userID] {
		return false
	}
	s.users[userID] = true
	return true
}

func (s *Service) unlockUser(userID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.users, userID)
}

// Export writes the workspace's inventory as CSV or JSON (T6.1 Decision
// 1): no secret, profile, pin, host key or ID. The file is rendered in
// memory first (it is bounded by the workspace caps), then audited, and
// only then is out called with the download's file name, content type and
// exact size, and returns where to write. So every failure but the write
// itself comes before any byte is sent, and the size lets a client tell a
// cut-short download from a complete one (T8.D4).
func (s *Service) Export(ctx context.Context, actorID, workspaceID, format string,
	out func(name, contentType string, size int64) io.Writer) error {
	ev := audit.Event{UserID: actorID, WorkspaceID: workspaceID, Target: "workspace:" + workspaceID, Action: ActionExport,
		Result: "failure", Details: map[string]any{}}
	if err := s.cfg.Authz.Authorize(ctx, actorID, rbac.PermView, workspaceID); err != nil {
		return s.refused(ctx, ev, "forbidden", err)
	}
	if format != FormatCSV && format != FormatJSON {
		return s.refused(ctx, ev, "invalid", ErrInvalidOptions)
	}
	ev.Details["format"] = format
	// One export per user, and maxExports in the process; the caller
	// bounds how long writing may take (T38).
	if !s.lockUser(actorID) {
		return s.refused(ctx, ev, "busy", ErrBusy)
	}
	defer s.unlockUser(actorID)
	select {
	case s.exports <- struct{}{}:
		defer func() { <-s.exports }()
	default:
		return s.refused(ctx, ev, "busy", ErrBusy)
	}
	ws, err := s.cfg.Org.Workspace(ctx, workspaceID)
	if err != nil {
		return s.refused(ctx, ev, "error", fmt.Errorf("reading workspace: %w", err))
	}
	d, err := s.exportDoc(ctx, workspaceID)
	if err != nil {
		return s.refused(ctx, ev, "error", err)
	}
	now := s.cfg.Now().UTC()
	d.Meta = Meta{Workspace: ws.Name, ExportedAt: now}
	endpoints := 0
	for _, h := range d.Hosts {
		endpoints += len(h.Endpoints)
	}
	var file bytes.Buffer
	contentType := "application/json"
	if format == FormatCSV {
		contentType = "text/csv; charset=utf-8"
		err = WriteCSV(&file, d)
	} else {
		err = WriteJSON(&file, d)
	}
	if err != nil {
		return s.refused(ctx, ev, "error", fmt.Errorf("writing export: %w", err))
	}
	ev.Result = "success"
	ev.Details["folders"], ev.Details["hosts"], ev.Details["endpoints"] = len(d.Folders), len(d.Hosts), endpoints
	if err := s.cfg.Audit.Append(ctx, ev); err != nil {
		return fmt.Errorf("%w: %w", ErrNotAudited, err)
	}
	name := ws.Name + "-inventory-" + now.Format("20060102T150405Z") + "." + format
	_, err = file.WriteTo(out(name, contentType, int64(file.Len())))
	return err
}

// exportDoc reads the workspace into a Doc: folders with their own
// settings, hosts with their own overrides, tags and endpoints. Jump hosts
// become host names; credential profiles, pins and IDs are left out.
func (s *Service) exportDoc(ctx context.Context, workspaceID string) (Doc, error) {
	snap, err := s.loadSnapshot(ctx, workspaceID)
	if err != nil {
		return Doc{}, err
	}
	conv := func(st org.Settings) (Settings, error) {
		out := Settings{DefaultTags: st.DefaultTags}
		if st.Environment != nil {
			out.Environment = *st.Environment
		}
		if st.SSHUser != nil {
			out.SSHUser = *st.SSHUser
		}
		if st.SSHPort != nil {
			out.SSHPort = *st.SSHPort
		}
		if st.TerminalFontSize != nil {
			out.TerminalFontSize = *st.TerminalFontSize
		}
		if st.HostStats != nil {
			v := *st.HostStats
			out.HostStats = &v
		}
		if st.ShellPrompt != nil {
			v := *st.ShellPrompt
			out.ShellPrompt = &v
		}
		if st.JumpHost != nil {
			h, ok := snap.byID[*st.JumpHost]
			if !ok {
				return Settings{}, org.ErrCorrupt
			}
			out.JumpHost = h.Name
		}
		return out, nil
	}
	var d Doc
	for _, f := range snap.folders {
		path, err := snap.path(f.ID)
		if err != nil {
			return Doc{}, err
		}
		st, err := conv(f.Settings)
		if err != nil {
			return Doc{}, err
		}
		d.Folders = append(d.Folders, Folder{Path: path, Settings: st})
	}
	slices.SortFunc(d.Folders, func(a, b Folder) int { return comparePaths(a.Path, b.Path) })
	for _, h := range snap.hosts {
		path, err := snap.path(h.FolderID)
		if err != nil {
			return Doc{}, err
		}
		st, err := conv(h.Overrides)
		if err != nil {
			return Doc{}, err
		}
		x := Host{Name: h.Name, Folder: nilIfEmpty(path), Notes: h.Notes, Tags: nilIfEmpty(h.Tags), Settings: st}
		for _, e := range h.Endpoints {
			out := Endpoint{Kind: e.Kind, Address: e.Address, Port: e.Port, Driver: e.Driver,
				Username: e.Username, Domain: e.Domain}
			if e.Via == inventory.ViaSSH {
				out.Via = e.Via
			}
			x.Endpoints = append(x.Endpoints, out)
		}
		d.Hosts = append(d.Hosts, x)
	}
	return d, nil
}

func comparePaths(a, b []string) int {
	for i := range min(len(a), len(b)) {
		if c := cmp.Compare(a[i], b[i]); c != 0 {
			return c
		}
	}
	return cmp.Compare(len(a), len(b))
}
