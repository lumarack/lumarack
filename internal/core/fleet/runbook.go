package fleet

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/runbook"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Runbooks is what fleet reads of the runbook service (T10.2b). Both methods
// filter on the workspace (T12).
type Runbooks interface {
	Get(ctx context.Context, workspaceID, runbookID string) (runbook.Runbook, error)
	FileContent(ctx context.Context, workspaceID, runbookID string, revision int, name string) ([]byte, error)
}

// Folders lists the folders a caller may list, to resolve a runbook's default
// folder and to order the hosts of a run by folder path.
type Folders interface {
	Folders(ctx context.Context, vis rbac.VisibleSet) ([]org.Folder, error)
}

// Errors of runbook runs. Their texts are constant.
var (
	ErrRunbookChanged = errors.New("the runbook changed since the preview; preview again")
	ErrRunbookFiles   = errors.New("the runbook copies files that are not attached; attach them first")
	ErrRunbooksOff    = errors.New("runbooks are not configured")
	ErrSpecTooLarge   = errors.New("the parameters and expanded steps are larger than 64 KiB")
	errRunTimeout     = errors.New("run timeout")
)

// Bounds of a runbook run (T10.2 Decision 7).
const (
	// maxSpecBytes is the most the parameters and expanded steps of a run
	// may take: they are one vault secret.
	maxSpecBytes = vault.MaxSecretSize
	// maxDefaultTargets bounds the folder path walk when ordering hosts.
	maxFolderDepth = 32
)

// RunbookPreviewRequest asks for the dry run of a runbook (T10.2 Decision 6).
type RunbookPreviewRequest struct {
	RunbookID string
	// Revision is the revision the user looked at; the preview is refused
	// with ErrRunbookChanged if the runbook is at another one.
	Revision int
	Params   map[string]string
	// Targets overrides the runbook's default selection; nil takes it.
	Targets *Targets
	// Concurrency is the hosts of a batch run at once: 1 to 32 and at most
	// the batch size; 0 takes the smaller of 8 and the batch size.
	Concurrency int
}

// StepView is one step's final text, as the preview shows it and as the
// engine runs it.
type StepView struct {
	Index   int
	Name    string
	Kind    string // "run" or "copy"
	Sudo    bool
	Timeout time.Duration
	// Command is the exact command a run step sends, sudo wrapper included.
	Command string
	// File, FileSHA256, FileSize, Dest and Mode describe a copy step; Dest
	// is after expansion.
	File, FileSHA256, Dest, Mode string
	FileSize                     int
	// Destructive: the step matches a destructive pattern or writes a file
	// that grants access (sudoers, authorized_keys).
	Destructive bool
}

// RunbookPreviewResult is the dry run.
type RunbookPreviewResult struct {
	ID             string
	ExpiresAt      time.Time
	RunbookID      string
	Name           string
	Revision       int
	ManifestSHA256 string
	Hosts          []Target // in run order: folder path, then name
	Skipped        []Target
	// Batches are the host IDs of each batch, in order.
	Batches     [][]string
	Steps       []StepView
	Strategy    runbook.Strategy
	Concurrency int
	Prod        bool
	Destructive bool
}

// runbookPreview is what a stored preview holds of a runbook (T10.2
// Decision 6): the revision, its manifest SHA-256, the parameters and the
// expanded steps. They are what runs; nothing is expanded again.
type runbookPreview struct {
	id, name    string
	revision    int
	manifest    string
	params      map[string]string
	paramsSHA   string
	steps       []runbook.Resolved
	files       map[string]runbook.File // by name, for the copy steps
	strategy    runbook.Strategy
	specJSON    []byte
	specSHA     string
	description string
}

// destructiveCopy reports whether a copy to dest grants access or changes
// who may become root: sudoers, root's or a user's authorized_keys (T10.2
// design review, "Copy as a write primitive").
func destructiveCopy(dest string) bool {
	for _, p := range []string{"/etc/sudoers", "/etc/ssh/", "/etc/pam.d/", "/etc/cron", "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"} {
		if strings.HasPrefix(dest, p) {
			return true
		}
	}
	return dest == "/etc/ssh" || dest == "/root/.ssh" || strings.HasPrefix(dest, "/root/.ssh/") ||
		strings.HasSuffix(dest, "/.ssh/authorized_keys") || strings.HasSuffix(dest, "/.ssh/authorized_keys2")
}

// stepViews turns the expanded steps into what the preview shows.
func stepViews(steps []runbook.Resolved, files map[string]runbook.File) ([]StepView, bool) {
	out := make([]StepView, 0, len(steps))
	destructive := false
	for i, st := range steps {
		v := StepView{Index: i, Name: st.Name, Sudo: st.Sudo, Timeout: st.Timeout}
		if st.File != "" {
			f := files[st.File]
			v.Kind, v.File, v.FileSHA256, v.FileSize, v.Dest, v.Mode = "copy", st.File, f.SHA256, f.Size, st.Dest, st.Mode
			v.Destructive = destructiveCopy(st.Dest)
		} else {
			v.Kind, v.Command = "run", st.Command
			v.Destructive = Destructive(st.Command)
		}
		destructive = destructive || v.Destructive
		out = append(out, v)
	}
	return out, destructive
}

// specDoc is the text of a run's vault secret: the parameter values and every
// step's final text, which are never in an event.
type specDoc struct {
	Runbook  string            `json:"runbook"`
	Name     string            `json:"name"`
	Revision int               `json:"revision"`
	Salt     string            `json:"salt"` // keys the hashes an event carries
	Manifest string            `json:"manifest_sha256"`
	Params   map[string]string `json:"params"`
	Steps    []specStep        `json:"steps"`
}

type specStep struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Sudo      bool   `json:"sudo"`
	TimeoutMS int64  `json:"timeout_ms"`
	Command   string `json:"command,omitempty"`
	File      string `json:"file,omitempty"`
	FileSHA   string `json:"file_sha256,omitempty"`
	Dest      string `json:"dest,omitempty"`
	Mode      string `json:"mode,omitempty"`
}

// paramsHash is the HMAC-SHA-256, keyed with the run's random salt, of the
// sorted "name NUL value" lines: the only trace of the values an event
// carries. The salt lives in the run's vault secret, so a reader of the audit
// export cannot guess low-entropy values against it.
func paramsHash(salt []byte, params map[string]string) string {
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	b.WriteString("lumarack/runbook/params/v1\n")
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte(0)
		b.WriteString(params[k])
		b.WriteByte('\n')
	}
	return saltedHash(salt, []byte(b.String()))
}

func saltedHash(salt, data []byte) string {
	m := hmac.New(sha256.New, salt)
	m.Write(data)
	return hex.EncodeToString(m.Sum(nil))
}

func buildSpec(rb runbook.Runbook, salt []byte, params map[string]string, steps []runbook.Resolved, files map[string]runbook.File) ([]byte, error) {
	doc := specDoc{Runbook: rb.ID, Name: rb.Name, Revision: rb.Revision, Manifest: rb.ManifestSHA256, Salt: hex.EncodeToString(salt), Params: params,
		Steps: make([]specStep, 0, len(steps))}
	for _, st := range steps {
		s := specStep{Name: st.Name, Sudo: st.Sudo, TimeoutMS: st.Timeout.Milliseconds()}
		if st.File != "" {
			s.Kind, s.File, s.FileSHA, s.Dest, s.Mode = "copy", st.File, files[st.File].SHA256, st.Dest, st.Mode
		} else {
			s.Kind, s.Command = "run", st.Command
		}
		doc.Steps = append(doc.Steps, s)
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("encoding run spec: %w", err)
	}
	if len(data) > maxSpecBytes {
		return nil, ErrSpecTooLarge
	}
	return data, nil
}

// folderPaths maps each folder ID the caller may list to its path ("A/B").
func (s *Service) folderPaths(ctx context.Context, userID, workspaceID string) (map[string]string, error) {
	if s.cfg.Folders == nil {
		return nil, nil
	}
	vis, err := s.cfg.Authz.Visible(ctx, userID, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("reading visible hosts: %w", err)
	}
	fs, err := s.cfg.Folders.Folders(ctx, vis)
	if err != nil {
		return nil, fmt.Errorf("listing folders: %w", err)
	}
	byID := make(map[string]org.Folder, len(fs))
	for _, f := range fs {
		if f.WorkspaceID == workspaceID {
			byID[f.ID] = f
		}
	}
	paths := make(map[string]string, len(byID))
	for id := range byID {
		var parts []string
		cur, ok := id, true
		for n := 0; ok && cur != "" && n < maxFolderDepth; n++ {
			var f org.Folder
			if f, ok = byID[cur]; ok {
				parts = append(parts, f.Name)
				cur = f.ParentID
			}
		}
		if !ok || cur != "" {
			continue // a folder whose ancestors the caller may not list has no path
		}
		slices.Reverse(parts)
		paths[id] = strings.Join(parts, "/")
	}
	return paths, nil
}

// errNoDefault means a runbook's default targets select nothing the caller
// can name: the preview answers as for no runnable hosts, without saying why
// (a hidden folder looks like an empty one, T10.2 review M1).
var errNoDefault = errors.New("no default targets")

// defaultTargets compiles the runbook's targets block to a filter: every
// tag, one of the environments, under the folder.
func (s *Service) defaultTargets(ctx context.Context, userID, workspaceID string, t *runbook.Targets) (Targets, error) {
	if t == nil || (len(t.Tags) == 0 && len(t.Environment) == 0 && t.Folder == "") {
		return Targets{}, ErrInvalidTargets
	}
	conds := []map[string]any{}
	for _, tag := range t.Tags {
		conds = append(conds, map[string]any{"field": "tag", "op": "has", "value": tag})
	}
	if len(t.Environment) > 0 {
		conds = append(conds, map[string]any{"field": "environment", "op": "in", "value": t.Environment})
	}
	if t.Folder != "" {
		paths, err := s.folderPaths(ctx, userID, workspaceID)
		if err != nil {
			return Targets{}, err
		}
		id := ""
		for fid, p := range paths {
			if strings.EqualFold(p, t.Folder) && (id == "" || fid < id) {
				id = fid
			}
		}
		if id == "" {
			return Targets{}, errNoDefault
		}
		conds = append(conds, map[string]any{"field": "folder", "op": "under", "value": id})
	}
	raw, err := json.Marshal(map[string]any{"all": conds})
	if err != nil {
		return Targets{}, fmt.Errorf("encoding default targets: %w", err)
	}
	f, err := inventory.ParseFilter(raw)
	if err != nil {
		return Targets{}, err
	}
	return Targets{Filter: &f}, nil
}

// sortHosts puts hosts in run order: folder path, then name, then ID, each
// compared ignoring case. A host whose folder the caller may not list sorts
// with no folder.
func (s *Service) sortHosts(ctx context.Context, userID, workspaceID string, hosts []Target) error {
	paths, err := s.folderPaths(ctx, userID, workspaceID)
	if err != nil {
		return err
	}
	key := func(h Target) string {
		return strings.ToLower(paths[h.FolderID]) + "\x00" + strings.ToLower(h.HostName) + "\x00" + h.HostID
	}
	sort.SliceStable(hosts, func(a, b int) bool { return key(hosts[a]) < key(hosts[b]) })
	return nil
}

// batches splits hosts into runs of size, in order.
func batches(hosts []Target, size int) [][]string {
	out := [][]string{}
	for i := 0; i < len(hosts); i += size {
		var b []string
		for _, h := range hosts[i:min(i+size, len(hosts))] {
			b = append(b, h.HostID)
		}
		out = append(out, b)
	}
	return out
}

// PreviewRunbook is the dry run of a runbook (T10.2 Decision 6): it checks
// that the runbook is at the revision the user saw and that every file its
// copy steps send is attached, expands the steps with the parameters,
// resolves the hosts as Preview does, and stores a single-use preview bound
// to the user, session and workspace. Nothing reaches a host. It needs
// run_fleet; a folder-scoped member is checked per host. Refusals are
// audited as fleet.run with phase preview and kind runbook.
func (s *Service) PreviewRunbook(ctx context.Context, c Caller, workspaceID string, q RunbookPreviewRequest) (RunbookPreviewResult, error) {
	ev := newEvent(ActionRun, c.UserID, workspaceID, "workspace:"+auditID(workspaceID))
	ev.Details["phase"], ev.Details["kind"], ev.Details["runbook"] = "preview", "runbook", auditID(q.RunbookID)
	if s.cfg.Runbooks == nil {
		return RunbookPreviewResult{}, ErrRunbooksOff
	}
	if err := rbac.AuthorizePerHost(ctx, s.cfg.Authz, c.UserID, rbac.PermRunFleet, workspaceID); err != nil {
		return RunbookPreviewResult{}, s.refuse(ctx, ev, "forbidden", err)
	}
	if !validID(q.RunbookID) {
		return RunbookPreviewResult{}, s.refuse(ctx, ev, "not_found", runbook.ErrNotFound)
	}
	rb, err := s.cfg.Runbooks.Get(ctx, workspaceID, q.RunbookID)
	switch {
	case errors.Is(err, runbook.ErrNotFound):
		return RunbookPreviewResult{}, s.refuse(ctx, ev, "not_found", err)
	case err != nil:
		return RunbookPreviewResult{}, fmt.Errorf("reading runbook: %w", err)
	case rb.Revision != q.Revision:
		return RunbookPreviewResult{}, s.refuse(ctx, ev, "runbook_changed", ErrRunbookChanged)
	case len(rb.Missing) > 0:
		return RunbookPreviewResult{}, s.refuse(ctx, ev, "files_missing", ErrRunbookFiles)
	}
	params := make(map[string]string, len(q.Params))
	for k, v := range q.Params {
		params[k] = v
	}
	steps, err := rb.Spec.Expand(params)
	switch {
	case errors.Is(err, runbook.ErrParam):
		return RunbookPreviewResult{}, s.refuse(ctx, ev, "invalid_params", err)
	case errors.Is(err, runbook.ErrTooLong):
		return RunbookPreviewResult{}, s.refuse(ctx, ev, "step_too_long", err)
	case err != nil:
		return RunbookPreviewResult{}, fmt.Errorf("expanding runbook: %w", err)
	}
	files := make(map[string]runbook.File, len(rb.Files))
	for _, f := range rb.Files {
		files[f.Name] = f
	}
	var salt [32]byte
	_, _ = rand.Read(salt[:]) // never fails; see crypto/rand
	spec, err := buildSpec(rb, salt[:], params, steps, files)
	if err != nil {
		return RunbookPreviewResult{}, s.refuse(ctx, ev, "spec_too_large", err)
	}
	bs := rb.Spec.Strategy.BatchSize
	conc := q.Concurrency
	if conc == 0 {
		conc = min(DefaultConcurrency, bs)
	}
	if conc < 1 || conc > MaxConcurrency || conc > bs {
		return RunbookPreviewResult{}, s.refuse(ctx, ev, "invalid_options", ErrInvalidOptions)
	}
	var t Targets
	if q.Targets != nil {
		t = cloneTargets(*q.Targets)
	} else if t, err = s.defaultTargets(ctx, c.UserID, workspaceID, rb.Spec.Targets); err != nil {
		switch {
		case errors.Is(err, errNoDefault):
			return RunbookPreviewResult{}, s.refuse(ctx, ev, "no_runnable_hosts", ErrNoRunnableHosts)
		case errors.Is(err, ErrInvalidTargets), errors.Is(err, inventory.ErrInvalidFilter):
			return RunbookPreviewResult{}, s.refuse(ctx, ev, "invalid_targets", ErrInvalidTargets)
		}
		return RunbookPreviewResult{}, err
	}
	all, err := s.resolve(ctx, c.UserID, workspaceID, t)
	if err != nil {
		if errors.Is(err, ErrInvalidTargets) || errors.Is(err, ErrTooManyTargets) || errors.Is(err, inventory.ErrInvalidFilter) ||
			errors.Is(err, inventory.ErrNotFound) {
			return RunbookPreviewResult{}, s.refuse(ctx, ev, "invalid_targets", err)
		}
		return RunbookPreviewResult{}, err
	}
	views, destructive := stepViews(steps, files)
	res := RunbookPreviewResult{RunbookID: rb.ID, Name: rb.Name, Revision: rb.Revision, ManifestSHA256: rb.ManifestSHA256,
		Hosts: []Target{}, Skipped: []Target{}, Steps: views, Strategy: rb.Spec.Strategy, Concurrency: conc,
		Destructive: destructive}
	for _, h := range all {
		if h.Reason != "" {
			res.Skipped = append(res.Skipped, h)
			continue
		}
		res.Hosts = append(res.Hosts, h)
		res.Prod = res.Prod || h.Environment == envProd
	}
	if len(res.Hosts) == 0 {
		return RunbookPreviewResult{}, s.refuse(ctx, ev, "no_runnable_hosts", ErrNoRunnableHosts)
	}
	if err := s.sortHosts(ctx, c.UserID, workspaceID, res.Hosts); err != nil {
		return RunbookPreviewResult{}, err
	}
	res.Batches = batches(res.Hosts, bs)
	var raw [32]byte
	_, _ = rand.Read(raw[:]) // never fails; see crypto/rand
	res.ID = base64.RawURLEncoding.EncodeToString(raw[:])
	now := s.cfg.Now()
	res.ExpiresAt = now.Add(PreviewTTL)
	rp := &runbookPreview{id: rb.ID, name: rb.Name, revision: rb.Revision, manifest: rb.ManifestSHA256, params: params,
		paramsSHA: paramsHash(salt[:], params), steps: steps, files: files, strategy: rb.Spec.Strategy, specJSON: spec,
		specSHA: saltedHash(salt[:], spec), description: "runbook " + rb.Name + " revision " + strconv.Itoa(rb.Revision)}
	maxStep := time.Duration(0)
	for _, st := range steps {
		maxStep = max(maxStep, st.Timeout)
	}
	p := &preview{userID: c.UserID, sessionKey: c.SessionKey, workspaceID: workspaceID, command: rp.description,
		targets: cloneTargets(t), hosts: res.Hosts, opts: Options{Concurrency: conc, Timeout: maxStep}, prod: res.Prod,
		destructive: res.Destructive, created: now, expires: res.ExpiresAt, rb: rp}
	s.storePreview(sha256.Sum256([]byte(res.ID)), p, now)
	return res, nil
}

// runbookRun is what a running runbook holds: the pinned revision, the
// expanded steps and the bytes of the files they copy, read when the run
// started so that an edit mid-run cannot change them.
type runbookRun struct {
	id, name           string
	revision           int
	manifest           string
	paramsSHA, specSHA string
	specJSON           []byte
	steps              []runbook.Resolved
	files              map[string][]byte
	fileSHA            map[string]string
	strategy           runbook.Strategy
	timeout            time.Duration

	// stopped and failingBatch are set by the engine when the failure
	// threshold ends the run (guarded by run.mu).
	stopped      bool
	failingBatch int
}

// loadRunbook checks, as the run starts, that the runbook is still at the
// previewed revision with the previewed manifest and every file attached,
// and reads the files the steps copy, each checked against its SHA-256
// (T10.2 review M2). ErrRunbookChanged covers an edit and a deletion
// between the preview and the start.
func (s *Service) loadRunbook(ctx context.Context, workspaceID string, p *runbookPreview) (*runbookRun, error) {
	rb, err := s.cfg.Runbooks.Get(ctx, workspaceID, p.id)
	switch {
	case errors.Is(err, runbook.ErrNotFound):
		return nil, ErrRunbookChanged
	case err != nil:
		return nil, fmt.Errorf("reading runbook: %w", err)
	case rb.Revision != p.revision || rb.ManifestSHA256 != p.manifest:
		return nil, ErrRunbookChanged
	case len(rb.Missing) > 0:
		return nil, ErrRunbookFiles
	}
	run := &runbookRun{id: p.id, name: p.name, revision: p.revision, manifest: p.manifest, paramsSHA: p.paramsSHA,
		specSHA: p.specSHA, specJSON: p.specJSON, steps: p.steps, files: map[string][]byte{}, fileSHA: map[string]string{},
		strategy: p.strategy, timeout: p.strategy.Timeout}
	for _, st := range p.steps {
		if st.File == "" || run.files[st.File] != nil {
			continue
		}
		want, ok := p.files[st.File]
		if !ok {
			return nil, ErrRunbookChanged
		}
		data, err := s.cfg.Runbooks.FileContent(ctx, workspaceID, p.id, p.revision, st.File)
		switch {
		case errors.Is(err, runbook.ErrChanged), errors.Is(err, runbook.ErrNotFound):
			return nil, ErrRunbookChanged
		case err != nil:
			return nil, fmt.Errorf("reading runbook file: %w", err)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != want.SHA256 || len(data) != want.Size {
			return nil, ErrRunbookChanged
		}
		run.files[st.File], run.fileSHA[st.File] = data, want.SHA256
	}
	return run, nil
}

// runbookBinding binds a run's spec secret to the workspace and run.
func runbookBinding(workspaceID, runID string) []byte {
	return []byte("fleet-runbook-spec\x00" + workspaceID + "\x00" + runID)
}

// stepKeyBinding and stepAAD name the owner of one step's output stream.
func stepKeyBinding(workspaceID, runID, hostID string, step int) []byte {
	return []byte("fleet-output-key\x00" + workspaceID + "\x00" + runID + "\x00" + hostID + "\x00" + strconv.Itoa(step))
}

func stepHeadBinding(workspaceID, runID, hostID string, step int) []byte {
	return []byte("fleet-head\x00" + workspaceID + "\x00" + runID + "\x00" + hostID + "\x00" + strconv.Itoa(step))
}

func stepAAD(workspaceID, runID, hostID string, step int) []byte {
	return []byte("lumarack/fleet/output/v1\x00" + workspaceID + "\x00" + runID + "\x00" + hostID + "\x00" + strconv.Itoa(step))
}

// runbookEvent adds what a runbook run's start event carries: the runbook's
// ID, name, revision and manifest SHA-256, the hash of the parameters (never
// their values), and the strategy (T10.2 Decision 8).
func runbookEvent(ev *audit.Event, rr *runbookRun, conc int) {
	ev.Details["kind"], ev.Details["runbook"] = "runbook", auditID(rr.id)
	ev.Details["runbook_name"] = clip(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, rr.name), 64)
	ev.Details["runbook_revision"], ev.Details["manifest_sha256"] = rr.revision, rr.manifest
	ev.Details["params_sha256"], ev.Details["spec_sha256"] = rr.paramsSHA, rr.specSHA
	ev.Details["steps"], ev.Details["batch_size"] = len(rr.steps), rr.strategy.BatchSize
	ev.Details["max_fail_percent"], ev.Details["run_timeout_ms"] = rr.strategy.MaxFailPercent, rr.timeout.Milliseconds()
	ev.Details["concurrency"] = conc
}
