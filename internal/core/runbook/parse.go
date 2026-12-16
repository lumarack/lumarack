package runbook

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/lumarack/lumarack/internal/core/sshx"
)

// Bounds of the format (T10.2 Decision 1).
const (
	// MaxBodyBytes bounds a runbook's YAML text.
	MaxBodyBytes = 64 << 10
	// MaxDepth bounds the nesting of the YAML document.
	MaxDepth = 8
	// MaxNodes bounds the nodes of the YAML document.
	MaxNodes = 4096
	// MaxNameRunes bounds a runbook's, a step's and a parameter's name.
	MaxNameRunes = 64
	// MaxDescriptionBytes bounds a description.
	MaxDescriptionBytes = 512
	// MaxParams bounds a runbook's parameters.
	MaxParams = 8
	// MaxPatternBytes bounds a parameter's pattern.
	MaxPatternBytes = 128
	// MaxValueBytes bounds a parameter's value.
	MaxValueBytes = 256
	// MaxSteps bounds a runbook's steps.
	MaxSteps = 50
	// MaxTargetEntries bounds each list in the targets block.
	MaxTargetEntries = 32
	// MaxTargetBytes bounds one entry of the targets block.
	MaxTargetBytes = 256
)

// Defaults and limits of the strategy and the steps.
const (
	DefaultBatchSize      = 5
	MaxBatchSize          = 100
	DefaultTimeout        = time.Hour
	MinTimeout            = time.Minute
	MaxTimeout            = 4 * time.Hour
	DefaultStepTimeout    = 60 * time.Second
	MinStepTimeout        = 5 * time.Second
	MaxStepTimeout        = 30 * time.Minute
	maxEnvironmentEntries = 3
)

// ErrInvalid wraps every refusal of a runbook's text. An error that wraps
// it is a *ParseError when it comes from Parse.
var ErrInvalid = errors.New("runbook is not valid")

// ParseError says where Parse refused a document and why. Reason is a
// constant phrase; the document's own text is never in it (T10.2 Decision
// 1). Line and Column are 1-based, 0 when the place is not known.
type ParseError struct {
	Line, Column int
	Reason       string
	// Secret marks a text refused because it looks like it holds a secret.
	Secret bool
}

func (e *ParseError) Error() string {
	if e.Line == 0 {
		return "runbook: " + e.Reason
	}
	return fmt.Sprintf("runbook: line %d, column %d: %s", e.Line, e.Column, e.Reason)
}

// Unwrap makes errors.Is(err, ErrInvalid) true.
func (e *ParseError) Unwrap() error { return ErrInvalid }

// Is makes errors.Is(err, ErrSecret) true for a secret-looking text.
func (e *ParseError) Is(target error) bool { return e.Secret && target == ErrSecret }

// Param is a declared parameter. Pattern is "" for none, else the RE2
// source as written.
type Param struct {
	Name    string
	Pattern string
	re      *regexp.Regexp
}

// Targets is the default selection of a runbook. Folder is a path in the
// workspace, resolved when the runbook is previewed.
type Targets struct {
	Tags        []string
	Environment []string
	Folder      string
}

// Strategy is how a run walks its hosts.
type Strategy struct {
	BatchSize      int
	MaxFailPercent int
	Timeout        time.Duration
}

// Copy is a step that sends one of the runbook's attached files. Dest may
// hold {{param}} placeholders; File and Mode may not.
type Copy struct {
	File string
	Dest string
	Mode string
}

// Step is one step: exactly one of Run or Copy is set.
type Step struct {
	Name    string
	Run     string
	Copy    *Copy
	Sudo    bool
	Timeout time.Duration
}

// Spec is a parsed, validated runbook.
type Spec struct {
	Name        string
	Description string
	Params      []Param
	Targets     *Targets
	Strategy    Strategy
	Steps       []Step
}

// Files returns the names of the attached files the steps copy, each once,
// in the order of the steps.
func (s Spec) Files() []string {
	var out []string
	seen := map[string]bool{}
	for _, st := range s.Steps {
		if st.Copy != nil && !seen[st.Copy.File] {
			seen[st.Copy.File] = true
			out = append(out, st.Copy.File)
		}
	}
	return out
}

var (
	paramNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	placeholderRe    = regexp.MustCompile(`\{\{([a-z][a-z0-9_]*)\}\}`)
	modePattern      = regexp.MustCompile(`^0[0-7]{3}$`)
	fileNamePattern  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	durationPattern  = regexp.MustCompile(`^([1-9][0-9]{0,4})(s|m|h)$`)
	yamlLineRe       = regexp.MustCompile(`line ([0-9]{1,9})`)
	environments     = map[string]bool{"prod": true, "staging": true, "lab": true}
)

// forbidden is a character no stored text may hold: a control character
// (C0, DEL, C1), a format character (zero-width, bidirectional and tag
// characters, which could make a runbook read as something else than what
// runs) or a line or paragraph separator.
func forbidden(r rune) bool {
	return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
}

// cleanLine reports whether s is valid UTF-8 without any forbidden
// character.
func cleanLine(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, forbidden)
}

// cleanBlock is cleanLine, but allows LF.
func cleanBlock(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return r != '\n' && forbidden(r) })
}

// ValidName reports whether n is a name: 1 to 64 characters of one clean
// line without surrounding space.
func ValidName(n string) bool {
	return n != "" && utf8.RuneCountInString(n) <= MaxNameRunes && strings.TrimSpace(n) == n && cleanLine(n)
}

// ValidFileName reports whether n names an attached file.
func ValidFileName(n string) bool {
	return fileNamePattern.MatchString(n) && strings.Trim(n, ".") != ""
}

// ValidMode reports whether m is a copy mode: four octal digits, 0000 to
// 0777, without setuid, setgid or sticky bits.
func ValidMode(m string) bool { return modePattern.MatchString(m) }

// parser carries the document's nodes while it is walked.
type parser struct {
	nodes int
}

func refuse(n *yaml.Node, reason string) error {
	if n == nil {
		return &ParseError{Reason: reason}
	}
	return &ParseError{Line: n.Line, Column: n.Column, Reason: reason}
}

// Parse reads a runbook: one YAML document of at most 64 KiB in the closed
// schema of T10.2 Decision 1. The node tree is walked before anything is
// decoded: an alias, an anchor, a merge key, a custom tag, a duplicate or
// unknown key or a key that is not text is refused. Parse never echoes the
// document in an error.
func Parse(body string) (Spec, error) {
	switch {
	case len(body) > MaxBodyBytes:
		return Spec{}, &ParseError{Reason: "the document is too large"}
	case strings.TrimSpace(body) == "":
		return Spec{}, &ParseError{Reason: "the document is empty"}
	case !utf8.ValidString(body) || strings.ContainsRune(body, 0):
		return Spec{}, &ParseError{Reason: "the document is not valid UTF-8 text"}
	}
	dec := yaml.NewDecoder(bytes.NewReader([]byte(body)))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return Spec{}, yamlError(err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return Spec{}, &ParseError{Reason: "more than one document"}
		}
		return Spec{}, yamlError(err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 {
		return Spec{}, &ParseError{Reason: "the document is empty"}
	}
	p := &parser{}
	if err := p.check(doc.Content[0], 1); err != nil {
		return Spec{}, err
	}
	spec, err := p.spec(doc.Content[0])
	if err != nil {
		return Spec{}, err
	}
	return spec, nil
}

// yamlError turns the library's error into a constant reason with the
// line it names, if any: the library's text can quote the document.
func yamlError(err error) error {
	e := &ParseError{Reason: "the document is not valid YAML"}
	if m := yamlLineRe.FindStringSubmatch(err.Error()); m != nil {
		e.Line, _ = strconv.Atoi(m[1])
		e.Column = 1
	}
	return e
}

// check walks the whole tree once: bounds, and the node kinds that are
// never allowed.
func (p *parser) check(n *yaml.Node, depth int) error {
	if p.nodes++; p.nodes > MaxNodes {
		return refuse(n, "the document has too many nodes")
	}
	if depth > MaxDepth {
		return refuse(n, "the document is nested too deeply")
	}
	if n.Anchor != "" {
		return refuse(n, "anchors are not allowed")
	}
	if n.Kind == yaml.AliasNode {
		return refuse(n, "aliases are not allowed")
	}
	if n.Style&yaml.TaggedStyle != 0 {
		return refuse(n, "tags are not allowed")
	}
	switch n.Kind {
	case yaml.ScalarNode:
		if n.Tag == "!!merge" {
			return refuse(n, "merge keys are not allowed")
		}
		if !cleanBlock(n.Value) {
			return refuse(n, "text holds a control or invisible character")
		}
	case yaml.MappingNode:
		if len(n.Content)%2 != 0 {
			return refuse(n, "the document is not valid YAML")
		}
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			if k.Kind != yaml.ScalarNode || k.Tag != "!!str" {
				return refuse(k, "a key must be plain text")
			}
			if k.Value == "<<" {
				return refuse(k, "merge keys are not allowed")
			}
		}
		fallthrough
	case yaml.SequenceNode:
		for _, c := range n.Content {
			if err := p.check(c, depth+1); err != nil {
				return err
			}
		}
	default:
		return refuse(n, "the document is not valid YAML")
	}
	return nil
}

// fields is a mapping's entries by key, each key once.
type fields struct {
	n    *yaml.Node
	vals map[string]*yaml.Node
}

// mapping reads n as a mapping whose keys are all among allowed, each at
// most once.
func mapping(n *yaml.Node, allowed ...string) (fields, error) {
	if n.Kind != yaml.MappingNode {
		return fields{}, refuse(n, "a mapping is expected here")
	}
	f := fields{n: n, vals: map[string]*yaml.Node{}}
	for i := 0; i < len(n.Content); i += 2 {
		k := n.Content[i]
		ok := false
		for _, a := range allowed {
			ok = ok || a == k.Value
		}
		if !ok {
			return fields{}, refuse(k, "unknown field")
		}
		if _, dup := f.vals[k.Value]; dup {
			return fields{}, refuse(k, "duplicate field")
		}
		f.vals[k.Value] = n.Content[i+1]
	}
	return f, nil
}

func (f fields) get(key string) *yaml.Node { return f.vals[key] }

func (f fields) require(key string) (*yaml.Node, error) {
	v := f.vals[key]
	if v == nil {
		return nil, refuse(f.n, "a required field is missing")
	}
	return v, nil
}

// text reads a scalar that is text: not a number, bool, null or
// timestamp.
func text(n *yaml.Node) (string, error) {
	if n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
		return "", refuse(n, "text is expected here (quote it if it looks like a number)")
	}
	return n.Value, nil
}

// line reads one line of text of at most max bytes.
func line(n *yaml.Node, limit int) (string, error) {
	s, err := text(n)
	if err != nil {
		return "", err
	}
	if len(s) > limit {
		return "", refuse(n, "the text is too long")
	}
	if !cleanLine(s) {
		return "", refuse(n, "the text must be one line without control or invisible characters")
	}
	return s, nil
}

func name(n *yaml.Node) (string, error) {
	s, err := text(n)
	if err != nil {
		return "", err
	}
	if !ValidName(s) {
		return "", refuse(n, "a name has 1 to 64 characters on one line, without surrounding space")
	}
	return s, nil
}

func boolean(n *yaml.Node) (bool, error) {
	if n.Kind != yaml.ScalarNode || n.Tag != "!!bool" || (n.Value != "true" && n.Value != "false") {
		return false, refuse(n, "true or false is expected here")
	}
	return n.Value == "true", nil
}

func integer(n *yaml.Node, lo, hi int) (int, error) {
	if n.Kind != yaml.ScalarNode || n.Tag != "!!int" {
		return 0, refuse(n, "a number is expected here")
	}
	v, err := strconv.Atoi(n.Value)
	if err != nil || v < lo || v > hi || n.Value != strconv.Itoa(v) {
		return 0, refuse(n, "the number is out of range")
	}
	return v, nil
}

func duration(n *yaml.Node, lo, hi time.Duration) (time.Duration, error) {
	s, err := text(n)
	if err != nil {
		return 0, err
	}
	m := durationPattern.FindStringSubmatch(s)
	if m == nil {
		return 0, refuse(n, "a duration such as 30s, 10m or 1h is expected here")
	}
	v, _ := strconv.Atoi(m[1])
	unit := map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour}[m[2]]
	d := time.Duration(v) * unit
	if d < lo || d > hi {
		return 0, refuse(n, "the duration is out of range")
	}
	return d, nil
}

func sequence(n *yaml.Node, limit int) ([]*yaml.Node, error) {
	if n.Kind != yaml.SequenceNode {
		return nil, refuse(n, "a list is expected here")
	}
	if len(n.Content) > limit {
		return nil, refuse(n, "the list is too long")
	}
	return n.Content, nil
}

func (p *parser) spec(root *yaml.Node) (Spec, error) {
	f, err := mapping(root, "name", "description", "params", "targets", "strategy", "steps")
	if err != nil {
		return Spec{}, err
	}
	var s Spec
	n, err := f.require("name")
	if err != nil {
		return Spec{}, err
	}
	if s.Name, err = name(n); err != nil {
		return Spec{}, err
	}
	if n := f.get("description"); n != nil {
		if s.Description, err = line(n, MaxDescriptionBytes); err != nil {
			return Spec{}, err
		}
	}
	if n := f.get("params"); n != nil {
		if s.Params, err = params(n); err != nil {
			return Spec{}, err
		}
	}
	if n := f.get("targets"); n != nil {
		if s.Targets, err = targets(n); err != nil {
			return Spec{}, err
		}
	}
	s.Strategy = Strategy{BatchSize: DefaultBatchSize, Timeout: DefaultTimeout}
	if n := f.get("strategy"); n != nil {
		if s.Strategy, err = strategy(n); err != nil {
			return Spec{}, err
		}
	}
	if n, err = f.require("steps"); err != nil {
		return Spec{}, err
	}
	if s.Steps, err = steps(n); err != nil {
		return Spec{}, err
	}
	if err := checkPlaceholders(&s, f); err != nil {
		return Spec{}, err
	}
	return s, nil
}

func params(n *yaml.Node) ([]Param, error) {
	items, err := sequence(n, MaxParams)
	if err != nil {
		return nil, err
	}
	var out []Param
	seen := map[string]bool{}
	for _, it := range items {
		f, err := mapping(it, "name", "pattern")
		if err != nil {
			return nil, err
		}
		nn, err := f.require("name")
		if err != nil {
			return nil, err
		}
		nm, err := text(nn)
		if err != nil {
			return nil, err
		}
		if !paramNamePattern.MatchString(nm) {
			return nil, refuse(nn, "a parameter name is a lower-case letter and up to 31 letters, digits or underscores")
		}
		if seen[nm] {
			return nil, refuse(nn, "duplicate parameter")
		}
		seen[nm] = true
		p := Param{Name: nm}
		if pn := f.get("pattern"); pn != nil {
			if p.Pattern, err = line(pn, MaxPatternBytes); err != nil {
				return nil, err
			}
			if p.Pattern == "" {
				return nil, refuse(pn, "the pattern is empty")
			}
			// The whole value must match, never a part of it.
			if p.re, err = fullMatch(p.Pattern); err != nil {
				return nil, refuse(pn, "the pattern is not a valid RE2 expression")
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// fullMatch compiles p so that it matches a whole value only. The parsed
// tree is wrapped, never the text, so no pattern can close a wrapper.
func fullMatch(p string) (*regexp.Regexp, error) {
	tree, err := syntax.Parse(p, syntax.Perl)
	if err != nil {
		return nil, err
	}
	wrapped := &syntax.Regexp{Op: syntax.OpConcat, Sub: []*syntax.Regexp{
		{Op: syntax.OpBeginText}, tree, {Op: syntax.OpEndText}}}
	return regexp.Compile(wrapped.String())
}

func targets(n *yaml.Node) (*Targets, error) {
	f, err := mapping(n, "tags", "environment", "folder")
	if err != nil {
		return nil, err
	}
	t := &Targets{}
	list := func(key string) ([]string, error) {
		ln := f.get(key)
		if ln == nil {
			return nil, nil
		}
		items, err := sequence(ln, MaxTargetEntries)
		if err != nil {
			return nil, err
		}
		var out []string
		for _, it := range items {
			s, err := line(it, MaxTargetBytes)
			if err != nil {
				return nil, err
			}
			if s == "" || strings.TrimSpace(s) != s {
				return nil, refuse(it, "an entry is not empty and has no surrounding space")
			}
			out = append(out, s)
		}
		return out, nil
	}
	if t.Tags, err = list("tags"); err != nil {
		return nil, err
	}
	if t.Environment, err = list("environment"); err != nil {
		return nil, err
	}
	if en := f.get("environment"); en != nil {
		if len(t.Environment) > maxEnvironmentEntries {
			return nil, refuse(en, "the list is too long")
		}
		for i, e := range t.Environment {
			if !environments[e] {
				return nil, refuse(en.Content[i], "an environment is prod, staging or lab")
			}
		}
	}
	if fn := f.get("folder"); fn != nil {
		if t.Folder, err = line(fn, MaxTargetBytes); err != nil {
			return nil, err
		}
		if t.Folder == "" || strings.HasPrefix(t.Folder, "/") || strings.HasSuffix(t.Folder, "/") ||
			strings.Contains(t.Folder, "//") || strings.TrimSpace(t.Folder) != t.Folder {
			return nil, refuse(fn, "a folder is a path such as Frankfurt/DC1, without a leading or trailing slash")
		}
	}
	return t, nil
}

func strategy(n *yaml.Node) (Strategy, error) {
	s := Strategy{BatchSize: DefaultBatchSize, Timeout: DefaultTimeout}
	f, err := mapping(n, "batch_size", "max_fail_percent", "timeout")
	if err != nil {
		return s, err
	}
	if v := f.get("batch_size"); v != nil {
		if s.BatchSize, err = integer(v, 1, MaxBatchSize); err != nil {
			return s, err
		}
	}
	if v := f.get("max_fail_percent"); v != nil {
		if s.MaxFailPercent, err = integer(v, 0, 100); err != nil {
			return s, err
		}
	}
	if v := f.get("timeout"); v != nil {
		if s.Timeout, err = duration(v, MinTimeout, MaxTimeout); err != nil {
			return s, err
		}
	}
	return s, nil
}

func steps(n *yaml.Node) ([]Step, error) {
	items, err := sequence(n, MaxSteps)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, refuse(n, "a runbook needs at least one step")
	}
	out := make([]Step, 0, len(items))
	for _, it := range items {
		st, err := step(it)
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, nil
}

func step(n *yaml.Node) (Step, error) {
	f, err := mapping(n, "name", "run", "copy", "sudo", "timeout")
	if err != nil {
		return Step{}, err
	}
	st := Step{Timeout: DefaultStepTimeout}
	nn, err := f.require("name")
	if err != nil {
		return Step{}, err
	}
	if st.Name, err = name(nn); err != nil {
		return Step{}, err
	}
	run, cp := f.get("run"), f.get("copy")
	if (run == nil) == (cp == nil) {
		return Step{}, refuse(n, "a step has exactly one of run or copy")
	}
	if run != nil {
		s, err := text(run)
		if err != nil {
			return Step{}, err
		}
		// A block scalar ends in one line break; it is not part of the
		// command.
		s = strings.TrimRight(s, "\n")
		if strings.TrimSpace(s) == "" || !sshx.ValidCommand(s) {
			return Step{}, refuse(run, "a command has 1 to 8192 bytes of text")
		}
		st.Run = s
	} else {
		if st.Copy, err = copyStep(cp); err != nil {
			return Step{}, err
		}
	}
	if v := f.get("sudo"); v != nil {
		if st.Sudo, err = boolean(v); err != nil {
			return Step{}, err
		}
	}
	if v := f.get("timeout"); v != nil {
		if st.Timeout, err = duration(v, MinStepTimeout, MaxStepTimeout); err != nil {
			return Step{}, err
		}
	}
	return st, nil
}

func copyStep(n *yaml.Node) (*Copy, error) {
	f, err := mapping(n, "file", "dest", "mode")
	if err != nil {
		return nil, err
	}
	c := &Copy{}
	fn, err := f.require("file")
	if err != nil {
		return nil, err
	}
	if c.File, err = text(fn); err != nil {
		return nil, err
	}
	if !ValidFileName(c.File) {
		return nil, refuse(fn, "a file name has 1 to 64 letters, digits, dots, dashes or underscores")
	}
	dn, err := f.require("dest")
	if err != nil {
		return nil, err
	}
	if c.Dest, err = line(dn, sshx.MaxPathBytes); err != nil {
		return nil, err
	}
	if err := checkDest(placeholderRe.ReplaceAllString(c.Dest, "p")); err != nil {
		return nil, refuse(dn, "dest is an absolute path without . or .. components")
	}
	mn, err := f.require("mode")
	if err != nil {
		return nil, err
	}
	if c.Mode, err = text(mn); err != nil {
		return nil, err
	}
	if !ValidMode(c.Mode) {
		return nil, refuse(mn, "a mode is four octal digits, 0000 to 0777, in quotes")
	}
	return c, nil
}

// checkDest checks an expanded destination: an absolute path sshx accepts.
func checkDest(p string) error {
	if err := sshx.ValidPath(p); err != nil || p == "/" {
		return sshx.ErrBadPath
	}
	return nil
}

// checkPlaceholders ties the placeholders to the declared parameters:
// each use is declared, each declaration is used, and no placeholder is
// in a field that cannot take one.
func checkPlaceholders(s *Spec, root fields) error {
	declared := map[string]bool{}
	for _, p := range s.Params {
		declared[p.Name] = true
	}
	used := map[string]bool{}
	use := func(text string) bool {
		for _, m := range placeholderRe.FindAllStringSubmatch(text, -1) {
			if !declared[m[1]] {
				return false
			}
			used[m[1]] = true
		}
		return true
	}
	for _, st := range s.Steps {
		if !use(st.Run) {
			return refuse(root.get("steps"), "a placeholder names a parameter that is not declared")
		}
		if st.Copy != nil && !use(st.Copy.Dest) {
			return refuse(root.get("steps"), "a placeholder names a parameter that is not declared")
		}
	}
	for _, p := range s.Params {
		if !used[p.Name] {
			return refuse(root.get("params"), "a declared parameter is not used")
		}
	}
	return nil
}
