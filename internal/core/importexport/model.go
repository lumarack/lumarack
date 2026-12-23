package importexport

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
)

// Errors for a file that is refused as a whole. Problems with single rows
// or hosts are Issues in Doc.Errors instead.
var (
	// ErrTooLarge: the file exceeds a size, row, line, token or depth bound.
	ErrTooLarge = errors.New("import file exceeds a size bound")
	// ErrMalformed: the file is not valid CSV, JSON or text.
	ErrMalformed = errors.New("import file is malformed")
	// ErrFormat: the file is valid syntax but not this format or version.
	ErrFormat = errors.New("import file is not in the expected format")
)

// FileError is a whole-file refusal at a line (1-based; 0 when unknown).
type FileError struct {
	Line int
	Err  error
}

func (e *FileError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("line %d: %v", e.Line, e.Err)
	}
	return e.Err.Error()
}

func (e *FileError) Unwrap() error { return e.Err }

func fileErr(line int, err error) error { return &FileError{Line: line, Err: err} }

// Limits bound what a reader accepts. DefaultLimits are the brief's values.
type Limits struct {
	MaxBytes      int64 // whole file
	MaxRows       int   // CSV data rows
	MaxCell       int   // CSV cell, bytes
	MaxDepth      int   // JSON nesting
	MaxTokens     int   // JSON tokens
	MaxLine       int   // ssh_config line, bytes
	MaxHostBlocks int   // ssh_config Host and Match blocks
	MaxPatterns   int   // ssh_config patterns per Host line
	MaxHosts      int   // hosts in one file
	MaxFolders    int   // folders in one file
	// MaxMatchSteps bounds the pattern-matching work of resolving an
	// ssh_config's hosts over its blocks.
	MaxMatchSteps int
}

// DefaultLimits are the bounds of T6.1 Decision 4 (T38).
var DefaultLimits = Limits{
	MaxBytes:      4 << 20,
	MaxRows:       20_000,
	MaxCell:       4 << 10,
	MaxDepth:      8,
	MaxTokens:     500_000,
	MaxLine:       4 << 10,
	MaxHostBlocks: 5_000,
	MaxPatterns:   64,
	MaxHosts:      inventory.MaxHosts,
	MaxFolders:    org.MaxFolders,
	MaxMatchSteps: 50_000_000,
}

// MaxIssues is how many errors and how many warnings a Doc keeps; the
// counts go on.
const MaxIssues = 200

// Issue codes. An Issue never holds a value from the file, except the
// cleaned IdentityFile path of CodeIdentityFile and an ssh_config keyword.
const (
	CodeInvalidName        = "invalid_name"
	CodeInvalidFolder      = "invalid_folder"
	CodeInvalidAddress     = "invalid_address"
	CodeInvalidPort        = "invalid_port"
	CodeInvalidKind        = "invalid_kind"
	CodeInvalidDriver      = "invalid_driver"
	CodeInvalidNotes       = "invalid_notes"
	CodeInvalidTags        = "invalid_tags"
	CodeInvalidEnvironment = "invalid_environment"
	CodeInvalidSSHUser     = "invalid_ssh_user"
	CodeInvalidJumpHost    = "invalid_jump_host"
	CodeInvalidFontSize    = "invalid_font_size"
	CodeIncompleteEndpoint = "incomplete_endpoint"
	CodeTooManyEndpoints   = "too_many_endpoints"
	CodeDuplicateHost      = "duplicate_host"
	CodeDuplicateFolder    = "duplicate_folder"
	CodeHostConflict       = "host_conflict"
	CodeColumnCount        = "column_count"
	CodeCellTooLong        = "cell_too_long"
	CodeInvalidLine        = "invalid_line"

	// Warnings.
	CodeIncludeIgnored = "include_ignored"
	CodeMatchSkipped   = "match_skipped"
	CodeCommandIgnored = "command_ignored"
	CodeKeywordIgnored = "keyword_ignored"
	CodeIdentityFile   = "identity_file"
	CodeProxyCommand   = "proxy_command_ignored"
)

// Issue is one problem in a file. Line is the CSV row's line, the JSON
// host's or folder's position (1-based index), or the ssh_config line.
type Issue struct {
	Line  int
	Field string
	Code  string
	// Ref is the cleaned IdentityFile path for CodeIdentityFile, or the new
	// name for CodeHostCopied; empty otherwise.
	Ref string
}

// Settings are the inheritable settings an import may carry. They never
// hold a credential profile. Empty strings and 0 are absent; JumpHost is a
// host name, not an ID.
type Settings struct {
	Environment string    `json:"environment,omitempty"`
	SSHUser     string    `json:"ssh_user,omitempty"`
	SSHPort     int       `json:"ssh_port,omitempty"`
	JumpHost    string    `json:"jump_host,omitempty"`
	DefaultTags *[]string `json:"default_tags,omitempty"`
	// TerminalFontSize is carried in JSON only (U1); CSV has no column.
	TerminalFontSize int `json:"terminal_font_size,omitempty"`
	// HostStats is carried in JSON only (T9.1); CSV has no column. Nil is
	// absent; false is set and turns statistics off below an "on" folder.
	HostStats *bool `json:"host_stats,omitempty"`
	// ShellPrompt is carried in JSON only, as HostStats is (R0.12).
	ShellPrompt *bool `json:"shell_prompt,omitempty"`
}

// Endpoint is one endpoint of an imported host. Port 0 means the kind's
// default port.
type Endpoint struct {
	Kind    string `json:"kind"`
	Address string `json:"address"`
	Port    int    `json:"port,omitempty"`
	Driver  string `json:"driver,omitempty"`
	// Via, Username and Domain are a VNC or RDP target's (R0.11). Via is
	// "ssh" or empty; a CSV file carries it in the driver column.
	Via      string `json:"via,omitempty"`
	Username string `json:"username,omitempty"`
	Domain   string `json:"domain,omitempty"`
}

// JumpHop is one hop of an ssh_config ProxyJump, resolved by T6.1b. Alias
// is set when the hop names a host of the same file; otherwise Address is
// a cleaned endpoint address. User and Port are as written (empty, 0 when
// absent).
type JumpHop struct {
	Alias   string
	Address string
	User    string
	Port    int
}

// Folder is a folder with settings (JSON only). Path is relative to the
// import's target folder.
type Folder struct {
	Line     int
	Path     []string
	Settings Settings
}

// Host is one host of the file.
type Host struct {
	Line      int
	Name      string
	Folder    []string
	Notes     string
	Tags      []string
	Settings  Settings
	Endpoints []Endpoint
	// Jump is the ssh_config ProxyJump chain, first hop first.
	Jump []JumpHop
	// IdentityFiles are ssh_config references, shown and never stored.
	IdentityFiles []string
}

// Meta describes an export.
type Meta struct {
	Workspace  string
	ExportedAt time.Time
}

// Doc is a parsed file: cleaned records plus the issues found. A file with
// any error must not be applied.
type Doc struct {
	Meta     Meta
	Folders  []Folder
	Hosts    []Host
	Errors   []Issue
	Warnings []Issue
	// ErrorCount and WarningCount include issues beyond MaxIssues.
	ErrorCount   int
	WarningCount int
}

func (d *Doc) addError(line int, field, code string) {
	d.ErrorCount++
	if len(d.Errors) < MaxIssues {
		d.Errors = append(d.Errors, Issue{Line: line, Field: field, Code: code})
	}
}

func (d *Doc) addWarning(i Issue) {
	d.WarningCount++
	if len(d.Warnings) < MaxIssues {
		d.Warnings = append(d.Warnings, i)
	}
}

// asciiLower lowercases ASCII letters only, as SQLite's NOCASE does for
// host name uniqueness.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// checkFolderPath cleans each name of a folder path.
func checkFolderPath(path []string) ([]string, bool) {
	if len(path) > org.MaxDepth {
		return nil, false
	}
	if len(path) == 0 {
		return nil, true
	}
	out := make([]string, len(path))
	for i, n := range path {
		c, err := org.CleanName(n)
		if err != nil {
			return nil, false
		}
		out[i] = c
	}
	return out, true
}

// checkSettings validates s and reports the first bad field's code.
func checkSettings(s *Settings, d *Doc, line int) {
	if s.Environment != "" && !slices.Contains(org.Environments, s.Environment) {
		d.addError(line, "environment", CodeInvalidEnvironment)
	}
	if s.SSHUser != "" && !org.ValidSSHUser(s.SSHUser) {
		d.addError(line, "ssh_user", CodeInvalidSSHUser)
	}
	if s.SSHPort != 0 && (s.SSHPort < 1 || s.SSHPort > 65535) {
		d.addError(line, "ssh_port", CodeInvalidPort)
	}
	if s.TerminalFontSize != 0 && (s.TerminalFontSize < org.MinTerminalFontSize || s.TerminalFontSize > org.MaxTerminalFontSize) {
		d.addError(line, "terminal_font_size", CodeInvalidFontSize)
	}
	if s.JumpHost != "" {
		if c, err := org.CleanName(s.JumpHost); err != nil {
			d.addError(line, "jump_host", CodeInvalidJumpHost)
		} else {
			s.JumpHost = c
		}
	}
	if s.DefaultTags != nil {
		tags := *s.DefaultTags
		if len(tags) > org.MaxDefaultTags || !uniqueValidTags(tags) {
			d.addError(line, "default_tags", CodeInvalidTags)
		}
	}
}

func uniqueValidTags(tags []string) bool {
	seen := make(map[string]bool, len(tags))
	for _, t := range tags {
		if !org.ValidTag(t) || seen[t] {
			return false
		}
		seen[t] = true
	}
	return true
}

// checkEndpoint validates and canonicalizes e.
func checkEndpoint(e *Endpoint, d *Doc, line int) {
	if !inventory.ValidKind(e.Kind) {
		d.addError(line, "kind", CodeInvalidKind)
		return
	}
	var addr string
	var err error
	if inventory.IsRemoteKind(e.Kind) {
		if e.Via == inventory.ViaNetwork {
			e.Via = ""
		}
		if e.Via != "" && e.Via != inventory.ViaSSH {
			d.addError(line, "via", CodeInvalidDriver)
		}
		if e.Kind != inventory.KindRDP && (e.Username != "" || e.Domain != "") ||
			!inventory.ValidRemoteUsername(e.Username) || !inventory.ValidRemoteDomain(e.Domain) {
			d.addError(line, "username", CodeInvalidSSHUser)
		}
		addr, err = inventory.CleanRemoteAddress(e.Address, e.Via)
	} else {
		if e.Via != "" || e.Username != "" || e.Domain != "" {
			d.addError(line, "via", CodeInvalidDriver)
		}
		addr, err = inventory.CleanAddress(e.Address)
	}
	if err != nil {
		d.addError(line, "address", CodeInvalidAddress)
	} else {
		e.Address = addr
	}
	if e.Port != 0 && (e.Port < 1 || e.Port > 65535) {
		d.addError(line, "port", CodeInvalidPort)
	}
	if !inventory.ValidDriver(e.Kind, e.Driver) {
		d.addError(line, "driver", CodeInvalidDriver)
	}
}

// checkHost validates a host's own fields.
func checkHost(h *Host, d *Doc) {
	if c, err := org.CleanName(h.Name); err != nil {
		d.addError(h.Line, "name", CodeInvalidName)
	} else {
		h.Name = c
	}
	if p, ok := checkFolderPath(h.Folder); ok {
		h.Folder = p
	} else {
		d.addError(h.Line, "folder", CodeInvalidFolder)
	}
	if !inventory.ValidNotes(h.Notes) {
		d.addError(h.Line, "notes", CodeInvalidNotes)
	}
	if !inventory.ValidHostTags(h.Tags) {
		d.addError(h.Line, "tags", CodeInvalidTags)
	}
	checkSettings(&h.Settings, d, h.Line)
	if len(h.Endpoints) > inventory.MaxEndpoints {
		d.addError(h.Line, "endpoints", CodeTooManyEndpoints)
	}
	for i := range h.Endpoints {
		checkEndpoint(&h.Endpoints[i], d, h.Line)
	}
}

// finish checks the file-wide rules: bounds, unique host names (ignoring
// ASCII case) and unique folder paths.
func finish(d *Doc, lim Limits) error {
	if len(d.Hosts) > lim.MaxHosts || len(d.Folders) > lim.MaxFolders {
		return fileErr(0, ErrTooLarge)
	}
	seen := make(map[string]bool, len(d.Hosts))
	for _, h := range d.Hosts {
		k := asciiLower(h.Name)
		if seen[k] {
			d.addError(h.Line, "name", CodeDuplicateHost)
		}
		seen[k] = true
	}
	paths := make(map[string]bool, len(d.Folders))
	for _, f := range d.Folders {
		k := asciiLower(strings.Join(f.Path, "\x00"))
		if paths[k] {
			d.addError(f.Line, "path", CodeDuplicateFolder)
		}
		paths[k] = true
	}
	return nil
}

// limitReader returns ErrTooLarge once more than n bytes were read.
type limitReader struct {
	r    io.Reader
	left int64
}

func newLimitReader(r io.Reader, n int64) *limitReader { return &limitReader{r: r, left: n} }

func (l *limitReader) Read(p []byte) (int, error) {
	if l.left < 0 {
		return 0, ErrTooLarge
	}
	if int64(len(p)) > l.left+1 {
		p = p[:l.left+1]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	if l.left < 0 {
		return n, ErrTooLarge
	}
	return n, err
}

// readAll reads r within lim.MaxBytes.
func readAll(r io.Reader, lim Limits) ([]byte, error) {
	b, err := io.ReadAll(newLimitReader(r, lim.MaxBytes))
	if errors.Is(err, ErrTooLarge) {
		return nil, fileErr(0, ErrTooLarge)
	}
	if err != nil {
		return nil, fmt.Errorf("reading import file: %w", err)
	}
	return b, nil
}

// stripBOM removes a leading UTF-8 byte order mark.
func stripBOM(b []byte) []byte {
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return b[3:]
	}
	return b
}

// lineOf returns the 1-based line of byte offset off in b.
func lineOf(b []byte, off int64) int {
	if off > int64(len(b)) {
		off = int64(len(b))
	}
	n := 1
	for _, c := range b[:off] {
		if c == '\n' {
			n++
		}
	}
	return n
}

// cleanRef makes a file reference safe to show: control, format and
// separator characters become "?", and it is cut to maxRefLen bytes.
func cleanRef(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co) {
			r = '?'
		}
		if b.Len()+utf8.RuneLen(r) > maxRefLen {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

const maxRefLen = 256

// parsePort parses an optional decimal port; "" is 0.
func parsePort(s string) (int, bool) {
	if s == "" {
		return 0, true
	}
	if len(s) > 5 {
		return 0, false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(s)
	return n, err == nil && n >= 1 && n <= 65535
}
