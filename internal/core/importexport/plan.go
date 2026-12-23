package importexport

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"

	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
)

// Per-import bounds (T6.1 Decision 4, T38); the workspace limits apply to
// the result as well.
const (
	MaxNewHosts   = 5000
	MaxNewFolders = 1000
)

// Plan issue codes, besides the parsers'.
const (
	CodeAddressInUse          = "address_in_use"          // warning
	CodeFolderSettingsIgnored = "folder_settings_ignored" // warning
	CodeTooManyHosts          = "too_many_hosts"
	CodeTooManyFolders        = "too_many_folders"
	CodeHostCopied            = "host_copied" // warning; Ref is the new name
)

// Conflict modes for a host whose name already exists.
const (
	OnConflictSkip = "skip"
	OnConflictFail = "fail"
	// OnConflictCopy keeps both: the file's host is added as
	// "name (copy)", then "(copy 2)" and so on (R0.10).
	OnConflictCopy = "copy"
)

// ErrNotFound means the target folder is not in the workspace (T12).
var ErrNotFound = errors.New("folder not found")

// Summary counts what an import does.
type Summary struct {
	FoldersCreated int
	HostsCreated   int
	HostsSkipped   int
	HostsCopied    int
	Endpoints      int
}

// snapshot is what the planner reads of a workspace, through service
// methods that filter on its ID.
type snapshot struct {
	folders map[string]org.FolderWithSettings
	// children maps a parent ID ("" for the root) and a lower-cased name
	// to a folder ID.
	children map[string]string
	hosts    []inventory.HostRecord
	byName   map[string]*inventory.HostRecord // lower-cased name
	byAddr   map[string][]*inventory.HostRecord
	byID     map[string]*inventory.HostRecord
}

func childKey(parent, name string) string { return parent + "\x00" + asciiLower(name) }

// loadSnapshot reads the workspace's folders and every host, in pages.
func (s *Service) loadSnapshot(ctx context.Context, workspaceID string) (*snapshot, error) {
	fs, err := s.cfg.Org.FoldersWithSettings(ctx, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("reading folders: %w", err)
	}
	snap := &snapshot{folders: make(map[string]org.FolderWithSettings, len(fs)), children: make(map[string]string, len(fs)),
		byName: map[string]*inventory.HostRecord{}, byAddr: map[string][]*inventory.HostRecord{}, byID: map[string]*inventory.HostRecord{}}
	for _, f := range fs {
		snap.folders[f.ID] = f
		snap.children[childKey(f.ParentID, f.Name)] = f.ID
	}
	after := ""
	for {
		page, next, err := s.cfg.Inventory.HostRecords(ctx, workspaceID, after, inventory.MaxPage)
		if err != nil {
			return nil, fmt.Errorf("reading hosts: %w", err)
		}
		snap.hosts = append(snap.hosts, page...)
		if next == "" {
			break
		}
		if len(snap.hosts) > inventory.MaxHosts {
			return nil, errors.New("reading hosts: more hosts than the workspace may hold")
		}
		after = next
	}
	for i := range snap.hosts {
		h := &snap.hosts[i]
		snap.byName[asciiLower(h.Name)] = h
		snap.byID[h.ID] = h
		seen := map[string]bool{}
		for _, e := range h.Endpoints {
			if !seen[e.Address] {
				snap.byAddr[e.Address] = append(snap.byAddr[e.Address], h)
				seen[e.Address] = true
			}
		}
	}
	return snap, nil
}

// chain returns folderID and its ancestors, nearest first, with the
// bounds of the tree.
func (snap *snapshot) chain(folderID string) ([]org.FolderWithSettings, error) {
	var out []org.FolderWithSettings
	for id := folderID; id != ""; {
		f, ok := snap.folders[id]
		if !ok || len(out) >= org.MaxDepth {
			return nil, org.ErrCorrupt
		}
		out = append(out, f)
		id = f.ParentID
	}
	return out, nil
}

// path returns a folder's names from the top level down.
func (snap *snapshot) path(folderID string) ([]string, error) {
	c, err := snap.chain(folderID)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(c))
	for i, f := range c {
		out[len(c)-1-i] = f.Name
	}
	return out, nil
}

// planner builds an inventory.ImportPlan from a Doc.
type planner struct {
	ctx    context.Context
	s      *Service
	ws     string
	snap   *snapshot
	target string
	depth  int // of the target folder; 0 for the root
	doc    *Doc
	plan   inventory.ImportPlan
	sum    Summary
	// newFolders maps a lower-cased path below the target to its 1-based
	// position in plan.Folders.
	newFolders map[string]int
	// newHosts maps a lower-cased host name to its position in plan.Hosts.
	newHosts map[string]int
	// reserved holds the lower-cased names a copy must avoid: the file's
	// own and the copies already planned.
	reserved map[string]bool
	copies   org.Copies
	// docHosts are the file records of plan.Hosts.
	docHosts []*Host
	// folderJumps are the file's jump host names of new folders.
	folderJumps map[int]folderJump
	resolved    map[string]org.ResolvedSettings // existing hosts' settings, by ID
	// newAddrs maps an endpoint address to the plan hosts that have it.
	newAddrs map[string][]int
	// facts memoises chainFacts by host.
	memo map[inventory.ImportRef]chainFacts
}

// chainFacts is what a ProxyJump chain is checked against for one host.
type chainFacts struct {
	jump  inventory.ImportRef
	user  string
	ports []int
}

type folderJump struct {
	line int
	name string
}

// plan resolves d against the workspace: folders, duplicates, jump hosts
// and limits. Problems become errors and warnings of d.
func (s *Service) plan(ctx context.Context, workspaceID, folderID string, d *Doc, mode string) (inventory.ImportPlan, Summary, error) {
	snap, err := s.loadSnapshot(ctx, workspaceID)
	if err != nil {
		return inventory.ImportPlan{}, Summary{}, err
	}
	p := &planner{ctx: ctx, s: s, ws: workspaceID, snap: snap, target: folderID, doc: d,
		newFolders: map[string]int{}, newHosts: map[string]int{}, folderJumps: map[int]folderJump{},
		resolved: map[string]org.ResolvedSettings{}, newAddrs: map[string][]int{}, memo: map[inventory.ImportRef]chainFacts{}}
	if folderID != "" {
		if _, ok := snap.folders[folderID]; !ok {
			return inventory.ImportPlan{}, Summary{}, ErrNotFound
		}
		c, err := snap.chain(folderID)
		if err != nil {
			return inventory.ImportPlan{}, Summary{}, err
		}
		p.depth = len(c)
	}
	for i := range d.Folders {
		p.folderRecord(&d.Folders[i])
	}
	if mode == OnConflictCopy {
		p.reserved = make(map[string]bool, len(d.Hosts))
		for i := range d.Hosts {
			p.reserved[asciiLower(d.Hosts[i].Name)] = true
		}
	}
	for i := range d.Hosts {
		p.host(&d.Hosts[i], mode)
	}
	// The caps refuse before any jump is resolved, so a file past them
	// costs no resolution work (T38).
	if p.overCaps() {
		return p.plan, p.sum, nil
	}
	for i := range p.plan.Hosts {
		if err := ctx.Err(); err != nil {
			return inventory.ImportPlan{}, Summary{}, fmt.Errorf("planning import: %w", err)
		}
		if err := p.hostJump(i); err != nil {
			return inventory.ImportPlan{}, Summary{}, err
		}
	}
	for idx, fj := range p.folderJumps {
		ref, ok := p.byName(fj.name)
		if !ok {
			d.addError(fj.line, "jump_host", CodeInvalidJumpHost)
			continue
		}
		p.plan.Folders[idx-1].JumpHost = ref
	}
	return p.plan, p.sum, nil
}

// overCaps counts the plan and reports, as errors, the per-import and
// workspace caps it exceeds.
func (p *planner) overCaps() bool {
	p.sum.FoldersCreated = len(p.plan.Folders)
	p.sum.HostsCreated = len(p.plan.Hosts)
	over := false
	if p.sum.HostsCreated > MaxNewHosts || len(p.snap.hosts)+p.sum.HostsCreated > inventory.MaxHosts {
		p.doc.addError(0, "hosts", CodeTooManyHosts)
		over = true
	}
	if p.sum.FoldersCreated > MaxNewFolders || len(p.snap.folders)+p.sum.FoldersCreated > org.MaxFolders {
		p.doc.addError(0, "folders", CodeTooManyFolders)
		over = true
	}
	return over
}

// folderRef resolves path below the target, adding the folders that do
// not exist to the plan. ok is false when the result is too deep.
func (p *planner) folderRef(path []string) (inventory.ImportRef, bool) {
	if len(path) == 0 {
		return inventory.ImportRef{ID: p.target}, true
	}
	if p.depth+len(path) > org.MaxDepth {
		return inventory.ImportRef{}, false
	}
	ref := inventory.ImportRef{ID: p.target}
	key := ""
	for _, name := range path {
		key += "\x00" + asciiLower(name)
		if ref.New == 0 {
			if id, ok := p.snap.children[childKey(ref.ID, name)]; ok {
				ref = inventory.ImportRef{ID: id}
				continue
			}
		}
		if n, ok := p.newFolders[key]; ok {
			ref = inventory.ImportRef{New: n}
			continue
		}
		p.plan.Folders = append(p.plan.Folders, inventory.ImportFolder{Parent: ref, Name: name})
		n := len(p.plan.Folders)
		p.newFolders[key] = n
		ref = inventory.ImportRef{New: n}
	}
	return ref, true
}

// folderRecord plans a JSON folder with its settings. An existing folder
// keeps its own settings.
func (p *planner) folderRecord(f *Folder) {
	ref, ok := p.folderRef(f.Path)
	if !ok {
		p.doc.addError(f.Line, "path", CodeInvalidFolder)
		return
	}
	st := orgSettings(f.Settings)
	if st == (org.Settings{}) && f.Settings.JumpHost == "" {
		return
	}
	if ref.New == 0 {
		p.doc.addWarning(Issue{Line: f.Line, Field: "settings", Code: CodeFolderSettingsIgnored})
		return
	}
	p.plan.Folders[ref.New-1].Settings = &st
	if f.Settings.JumpHost != "" {
		p.folderJumps[ref.New] = folderJump{line: f.Line, name: f.Settings.JumpHost}
	}
}

// orgSettings converts file settings, without the jump host, to stored
// settings. They never hold a credential profile.
func orgSettings(s Settings) org.Settings {
	var st org.Settings
	if s.Environment != "" {
		v := s.Environment
		st.Environment = &v
	}
	if s.SSHUser != "" {
		v := s.SSHUser
		st.SSHUser = &v
	}
	if s.SSHPort != 0 {
		v := s.SSHPort
		st.SSHPort = &v
	}
	if s.TerminalFontSize != 0 {
		v := s.TerminalFontSize
		st.TerminalFontSize = &v
	}
	if s.HostStats != nil {
		v := *s.HostStats
		st.HostStats = &v
	}
	if s.ShellPrompt != nil {
		v := *s.ShellPrompt
		st.ShellPrompt = &v
	}
	if s.DefaultTags != nil {
		v := slices.Clone(*s.DefaultTags)
		if v == nil {
			v = []string{}
		}
		st.DefaultTags = &v
	}
	return st
}

// host plans one host, or skips, refuses or renames a name already in use.
func (p *planner) host(h *Host, mode string) {
	name, copied := h.Name, false
	if _, taken := p.snap.byName[asciiLower(h.Name)]; taken {
		switch mode {
		case OnConflictFail:
			p.doc.addError(h.Line, "name", CodeHostConflict)
			return
		case OnConflictCopy:
			var err error
			name, err = p.copies.Name(h.Name, func(n string) (bool, error) {
				_, used := p.snap.byName[asciiLower(n)]
				return used || p.reserved[asciiLower(n)], nil
			})
			if err != nil {
				p.doc.addError(h.Line, "name", CodeInvalidName)
				return
			}
			p.reserved[asciiLower(name)] = true
			copied = true
		default:
			p.doc.addWarning(Issue{Line: h.Line, Field: "name", Code: CodeHostConflict})
			p.sum.HostsSkipped++
			return
		}
	}
	folder, ok := p.folderRef(h.Folder)
	if !ok {
		p.doc.addError(h.Line, "folder", CodeInvalidFolder)
		return
	}
	if copied {
		p.doc.addWarning(Issue{Line: h.Line, Field: "name", Code: CodeHostCopied, Ref: name})
		p.sum.HostsCopied++
	}
	ih := inventory.ImportHost{Folder: folder, Name: name, Notes: h.Notes, Tags: slices.Clone(h.Tags),
		Settings: orgSettings(h.Settings)}
	n := len(p.plan.Hosts)
	for _, e := range h.Endpoints {
		if l := p.newAddrs[e.Address]; len(l) == 0 || l[len(l)-1] != n {
			p.newAddrs[e.Address] = append(l, n)
		}
		if len(p.snap.byAddr[e.Address]) > 0 {
			p.doc.addWarning(Issue{Line: h.Line, Field: "address", Code: CodeAddressInUse})
		}
		ih.Endpoints = append(ih.Endpoints, inventory.NewEndpoint{Kind: e.Kind, Address: e.Address, Port: e.Port, Driver: e.Driver,
			Remote: inventory.Remote{Via: e.Via, Username: e.Username, Domain: e.Domain}})
	}
	p.sum.Endpoints += len(ih.Endpoints)
	p.plan.Hosts = append(p.plan.Hosts, ih)
	p.docHosts = append(p.docHosts, h)
	p.newHosts[asciiLower(h.Name)] = len(p.plan.Hosts)
}

// byName resolves a jump host name: a host of the file, then one of the
// workspace (T34).
func (p *planner) byName(name string) (inventory.ImportRef, bool) {
	if n, ok := p.newHosts[asciiLower(name)]; ok {
		return inventory.ImportRef{New: n}, true
	}
	if h, ok := p.snap.byName[asciiLower(name)]; ok {
		return inventory.ImportRef{ID: h.ID}, true
	}
	return inventory.ImportRef{}, false
}

// hostJump resolves the jump host of plan host i: a name (CSV, JSON) or
// an ssh_config ProxyJump chain.
func (p *planner) hostJump(i int) error {
	h := p.docHosts[i]
	self := inventory.ImportRef{New: i + 1}
	switch {
	case h.Settings.JumpHost != "":
		ref, ok := p.byName(h.Settings.JumpHost)
		if !ok || ref == self {
			p.doc.addError(h.Line, "jump_host", CodeInvalidJumpHost)
			return nil
		}
		p.plan.Hosts[i].JumpHost = ref
	case len(h.Jump) > 0:
		ref, ok, err := p.chain(h.Jump)
		if err != nil {
			return err
		}
		if !ok || ref == self {
			p.doc.addError(h.Line, "ProxyJump", CodeInvalidJumpHost)
			return nil
		}
		p.plan.Hosts[i].JumpHost = ref
	}
	return nil
}

// chain resolves a ProxyJump chain to its last hop. Each hop must name
// one host, agree with its user and SSH port, and the chain must be the
// one those hosts already form: hop k jumps through hop k-1, and the
// first hop through none (T34).
func (p *planner) chain(hops []JumpHop) (inventory.ImportRef, bool, error) {
	prev := inventory.ImportRef{}
	for _, hop := range hops {
		ref, ok := p.hop(hop)
		if !ok {
			return inventory.ImportRef{}, false, nil
		}
		jump, user, ports, err := p.facts(ref)
		if err != nil {
			return inventory.ImportRef{}, false, err
		}
		if jump != prev || (hop.User != "" && hop.User != user) || (hop.Port != 0 && !slices.Contains(ports, hop.Port)) {
			return inventory.ImportRef{}, false, nil
		}
		prev = ref
	}
	return prev, true, nil
}

// hop resolves one hop: an alias of the file by name; an address by host
// name, then by the one host that has an endpoint at it.
func (p *planner) hop(hop JumpHop) (inventory.ImportRef, bool) {
	if hop.Alias != "" {
		return p.byName(hop.Alias)
	}
	if ref, ok := p.byName(hop.Address); ok {
		return ref, true
	}
	news, olds := p.newAddrs[hop.Address], p.snap.byAddr[hop.Address]
	switch {
	case len(news) == 1 && len(olds) == 0:
		return inventory.ImportRef{New: news[0] + 1}, true
	case len(news) == 0 && len(olds) == 1:
		return inventory.ImportRef{ID: olds[0].ID}, true
	}
	return inventory.ImportRef{}, false
}

// facts returns what a chain is checked against for host ref: the jump
// host it resolves (its own, else its folder's), its resolved SSH user and
// its SSH endpoints' ports.
func (p *planner) facts(ref inventory.ImportRef) (inventory.ImportRef, string, []int, error) {
	if f, ok := p.memo[ref]; ok {
		return f.jump, f.user, f.ports, nil
	}
	jump, user, ports, err := p.computeFacts(ref)
	if err == nil {
		p.memo[ref] = chainFacts{jump: jump, user: user, ports: ports}
	}
	return jump, user, ports, err
}

func (p *planner) computeFacts(ref inventory.ImportRef) (inventory.ImportRef, string, []int, error) {
	var ports []int
	if ref.New > 0 {
		ih := p.plan.Hosts[ref.New-1]
		h := p.docHosts[ref.New-1]
		for _, e := range ih.Endpoints {
			if e.Kind == "ssh" {
				ports = append(ports, portOr(e.Port, 22))
			}
		}
		jump, user := p.folderFacts(ih.Folder)
		if h.Settings.SSHUser != "" {
			user = h.Settings.SSHUser
		}
		// Only the host's own hop is resolved here, never its chain.
		switch {
		case h.Settings.JumpHost != "":
			jump, _ = p.byName(h.Settings.JumpHost)
		case len(h.Jump) > 0:
			jump, _ = p.hop(h.Jump[len(h.Jump)-1])
		}
		return jump, user, ports, nil
	}
	rs, ok := p.resolved[ref.ID]
	if !ok {
		var err error
		if _, rs, err = p.s.cfg.Inventory.HostSettings(p.ctx, p.ws, ref.ID); err != nil {
			return inventory.ImportRef{}, "", nil, fmt.Errorf("reading host settings: %w", err)
		}
		p.resolved[ref.ID] = rs
	}
	for _, e := range p.snap.byID[ref.ID].Endpoints {
		if e.Kind == "ssh" {
			ports = append(ports, e.Port)
		}
	}
	var jump inventory.ImportRef
	if rs.JumpHost.Value != nil {
		jump = inventory.ImportRef{ID: *rs.JumpHost.Value}
	}
	user := ""
	if rs.SSHUser.Value != nil {
		user = *rs.SSHUser.Value
	}
	return jump, user, ports, nil
}

// folderFacts returns the jump host and SSH user a host in folder ref
// inherits: from new folders' settings, then the existing chain.
func (p *planner) folderFacts(ref inventory.ImportRef) (inventory.ImportRef, string) {
	var jump *inventory.ImportRef
	var user *string
	for ref.New > 0 {
		f := p.plan.Folders[ref.New-1]
		if f.Settings != nil {
			if jump == nil && p.folderJumps[ref.New].name != "" {
				j, _ := p.byName(p.folderJumps[ref.New].name)
				jump = &j
			}
			if user == nil && f.Settings.SSHUser != nil {
				user = f.Settings.SSHUser
			}
		}
		ref = f.Parent
	}
	chain, _ := p.snap.chain(ref.ID) // checked when the snapshot's target was
	for _, f := range chain {
		if jump == nil && f.Settings.JumpHost != nil {
			jump = &inventory.ImportRef{ID: *f.Settings.JumpHost}
		}
		if user == nil && f.Settings.SSHUser != nil {
			user = f.Settings.SSHUser
		}
	}
	var j inventory.ImportRef
	u := ""
	if jump != nil {
		j = *jump
	}
	if user != nil {
		u = *user
	}
	return j, u
}

func portOr(p, def int) int {
	if p == 0 {
		return def
	}
	return p
}

// planHash binds a plan to its file and options: the SHA-256 of a
// versioned label, the file's SHA-256, the options and the plan's
// canonical encoding, which holds every existing ID it resolved.
func planHash(workspaceID, fileSum, format, folderID, mode string, p inventory.ImportPlan, warnings []Issue,
	warningCount int) (string, error) {
	p.ImportID = ""
	data, err := json.Marshal(struct {
		Plan         inventory.ImportPlan
		Warnings     []Issue
		WarningCount int
	}{p, warnings, warningCount})
	if err != nil {
		return "", fmt.Errorf("encoding plan: %w", err)
	}
	h := sha256.New()
	for _, part := range []string{"lumarack/import-plan/v1", workspaceID, fileSum, format, folderID, mode, strconv.Itoa(len(data))} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil)), nil
}
