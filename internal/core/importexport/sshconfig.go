package importexport

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"net/netip"
	"strings"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
)

// ssh_config import (T36). The file is only parsed: nothing in it is ever
// executed, no file it names is opened, and Include and Match are never
// followed or evaluated. This package imports no os, os/exec or io/fs
// (TestNoFileOrExecImports).

// maxJumpHops bounds a ProxyJump chain.
const maxJumpHops = 8

// maxIdentityFiles bounds the IdentityFile references kept per host.
const maxIdentityFiles = 8

// maxAliasLen and maxPatternLen bound Host tokens, which bounds each
// pattern match; a host name is at most 128 bytes.
const (
	maxAliasLen   = 128
	maxPatternLen = 255
)

func longestArg(args []string) int {
	n := 0
	for _, a := range args {
		n = max(n, len(a))
	}
	return n
}

// commandKeywords run local or remote commands; they are ignored with
// their own warning.
var commandKeywords = map[string]bool{
	"proxycommand": true, "localcommand": true, "permitlocalcommand": true,
	"remotecommand": true, "knownhostscommand": true,
}

// usedKeywords are read; every other keyword is ignored with a warning.
var usedKeywords = map[string]bool{
	"hostname": true, "port": true, "user": true, "proxyjump": true, "identityfile": true,
}

type sshPattern struct {
	glob   string // lowercased
	negate bool
}

type sshBlock struct {
	line     int
	patterns []sshPattern
	// values holds the first value of each used keyword in the block, and
	// every IdentityFile.
	values    map[string]sshValue
	identity  []sshValue
	proxyCmd  bool
	proxyLine int
}

type sshValue struct {
	args []string
	line int
}

// matches reports whether the lowercased alias matches the block, charging
// the matching work to budget.
func (b *sshBlock) matches(alias string, budget *int) bool {
	hit := false
	for _, p := range b.patterns {
		if globMatch(p.glob, alias, budget) {
			if p.negate {
				return false
			}
			hit = true
		}
	}
	return hit
}

// ReadSSHConfig reads an OpenSSH client configuration. Each Host token
// without a wildcard or negation becomes a host with one ssh endpoint;
// values come from every matching block in file order, first value
// winning, as ssh does. Hosts are placed in the target folder.
func ReadSSHConfig(r io.Reader, lim Limits) (Doc, error) {
	data, err := readAll(r, lim)
	if err != nil {
		return Doc{}, err
	}
	data = stripBOM(data)
	if !utf8.Valid(data) {
		return Doc{}, fileErr(0, ErrMalformed)
	}
	var d Doc
	blocks, aliases, err := parseSSHBlocks(data, lim, &d)
	if err != nil {
		return Doc{}, err
	}
	if len(aliases) > lim.MaxHosts {
		return Doc{}, fileErr(0, ErrTooLarge)
	}
	aliasSet := make(map[string]string, len(aliases)) // lower -> alias
	for _, a := range aliases {
		if _, ok := aliasSet[asciiLower(a.name)]; !ok {
			aliasSet[asciiLower(a.name)] = a.name
		}
	}
	budget := lim.MaxMatchSteps
	for _, a := range aliases {
		h := sshHost(a, blocks, aliasSet, &d, &budget)
		if budget < 0 {
			return Doc{}, fileErr(0, ErrTooLarge)
		}
		checkHost(&h, &d)
		d.Hosts = append(d.Hosts, h)
	}
	if err := finish(&d, lim); err != nil {
		return Doc{}, err
	}
	return d, nil
}

type sshAlias struct {
	name string
	line int
}

// parseSSHBlocks splits the file into Host blocks. Lines before the first
// Host form a block that matches every host; Match blocks are skipped.
func parseSSHBlocks(data []byte, lim Limits, d *Doc) ([]*sshBlock, []sshAlias, error) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 4096), lim.MaxLine+1)
	cur := &sshBlock{line: 0, patterns: []sshPattern{{glob: "*"}}, values: map[string]sshValue{}}
	blocks := []*sshBlock{cur}
	var aliases []sshAlias
	seen := map[string]bool{}
	skipping := false
	line := 0
	for sc.Scan() {
		line++
		raw := sc.Bytes()
		if len(raw) > lim.MaxLine {
			return nil, nil, fileErr(line, ErrTooLarge)
		}
		text := strings.TrimSpace(strings.TrimSuffix(string(raw), "\r"))
		if text == "" || text[0] == '#' {
			continue
		}
		key, args, ok := splitSSHLine(text)
		if !ok {
			d.addError(line, "", CodeInvalidLine)
			continue
		}
		switch key {
		case "host", "match":
			if len(blocks) >= lim.MaxHostBlocks+1 {
				return nil, nil, fileErr(line, ErrTooLarge)
			}
			if key == "match" {
				d.addWarning(Issue{Line: line, Field: "Match", Code: CodeMatchSkipped})
				skipping = true
				continue
			}
			skipping = false
			if len(args) == 0 || len(args) > lim.MaxPatterns || longestArg(args) > maxPatternLen {
				d.addError(line, "Host", CodeInvalidLine)
				skipping = true
				continue
			}
			cur = &sshBlock{line: line, values: map[string]sshValue{}}
			blocks = append(blocks, cur)
			for _, a := range args {
				p := sshPattern{glob: asciiLower(a)}
				if strings.HasPrefix(p.glob, "!") {
					p.glob, p.negate = p.glob[1:], true
				}
				cur.patterns = append(cur.patterns, p)
				if p.negate || strings.ContainsAny(p.glob, "*?") || seen[a] {
					continue
				}
				seen[a] = true
				if len(a) > maxAliasLen {
					d.addError(line, "Host", CodeInvalidName) // no host name is that long
					continue
				}
				aliases = append(aliases, sshAlias{name: a, line: line})
			}
			continue
		}
		if skipping {
			continue
		}
		switch {
		case key == "include":
			d.addWarning(Issue{Line: line, Field: "Include", Code: CodeIncludeIgnored})
		case key == "proxycommand":
			if !cur.proxyCmd && (len(args) != 1 || asciiLower(args[0]) != "none") {
				cur.proxyCmd, cur.proxyLine = true, line
			}
			d.addWarning(Issue{Line: line, Field: "ProxyCommand", Code: CodeCommandIgnored})
		case commandKeywords[key]:
			d.addWarning(Issue{Line: line, Field: keywordField(key), Code: CodeCommandIgnored})
		case key == "identityfile":
			if len(args) > 0 {
				cur.identity = append(cur.identity, sshValue{args: args, line: line})
			}
		case usedKeywords[key]:
			if _, set := cur.values[key]; !set {
				cur.values[key] = sshValue{args: args, line: line}
			}
		default:
			d.addWarning(Issue{Line: line, Field: keywordField(key), Code: CodeKeywordIgnored})
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, nil, fileErr(line+1, ErrTooLarge)
		}
		return nil, nil, fileErr(line, ErrMalformed)
	}
	return blocks, aliases, nil
}

// keywordField is a keyword fit to show: ASCII letters and digits only.
func keywordField(k string) string {
	if len(k) > 32 {
		return "?"
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return "?"
		}
	}
	return k
}

// splitSSHLine splits "Keyword args" or "Keyword=args" into a lowercased
// keyword and its arguments. Double quotes group an argument; an
// unterminated quote refuses the line.
func splitSSHLine(text string) (string, []string, bool) {
	i := strings.IndexAny(text, " \t=")
	if i < 0 {
		return asciiLower(text), nil, true
	}
	key := asciiLower(text[:i])
	rest := strings.TrimLeft(text[i:], " \t")
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimLeft(rest[1:], " \t")
	}
	var args []string
	for rest != "" {
		var arg string
		if rest[0] == '"' {
			end := strings.IndexByte(rest[1:], '"')
			if end < 0 {
				return "", nil, false
			}
			arg, rest = rest[1:1+end], rest[2+end:]
		} else {
			end := strings.IndexAny(rest, " \t")
			if end < 0 {
				end = len(rest)
			}
			arg, rest = rest[:end], rest[end:]
		}
		args = append(args, arg)
		rest = strings.TrimLeft(rest, " \t")
	}
	return key, args, true
}

// globMatch matches s against an ssh pattern of "*" and "?", both
// lowercased. It runs in O(len(p)·len(s)) without recursion, and each step
// is charged to budget; once budget is below zero it reports no match.
func globMatch(p, s string, budget *int) bool {
	pi, si := 0, 0
	star, mark := -1, 0
	for si < len(s) {
		if *budget--; *budget < 0 {
			return false
		}
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == s[si]):
			pi++
			si++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// sshHost resolves an alias's values over the matching blocks.
func sshHost(a sshAlias, blocks []*sshBlock, aliases map[string]string, d *Doc, budget *int) Host {
	h := Host{Line: a.line, Name: a.name}
	lower := asciiLower(a.name)
	values := map[string]sshValue{}
	var identity []sshValue
	proxyCmd := false
	for _, b := range blocks {
		if !b.matches(lower, budget) {
			continue
		}
		for k, v := range b.values {
			if _, ok := values[k]; !ok {
				values[k] = v // blocks are in file order: the first value wins
			}
		}
		// Take only what fits: a block may hold many thousands of
		// IdentityFile lines, and every host would walk them all.
		room := maxIdentityFiles - len(identity)
		identity = append(identity, b.identity[:min(room, len(b.identity))]...)
		proxyCmd = proxyCmd || b.proxyCmd
	}
	ep := Endpoint{Kind: "ssh", Address: a.name}
	if v, ok := values["hostname"]; ok {
		ep.Address = single(v)
		if tokenised(ep.Address) {
			d.addError(a.line, "HostName", CodeInvalidAddress)
		}
	} else if tokenised(a.name) {
		d.addError(a.line, "Host", CodeInvalidAddress)
	}
	if v, ok := values["port"]; ok {
		p, ok := parsePort(single(v))
		if !ok || p == 0 {
			d.addError(a.line, "Port", CodeInvalidPort)
		}
		ep.Port = p
	}
	h.Endpoints = []Endpoint{ep}
	if v, ok := values["user"]; ok {
		h.Settings.SSHUser = single(v)
		if tokenised(h.Settings.SSHUser) || h.Settings.SSHUser == "" {
			d.addError(a.line, "User", CodeInvalidSSHUser)
		}
	}
	if v, ok := values["proxyjump"]; ok {
		hops, ok := parseProxyJump(single(v), aliases)
		if !ok {
			d.addError(a.line, "ProxyJump", CodeInvalidJumpHost)
		}
		h.Jump = hops
	}
	if proxyCmd && h.Jump == nil {
		d.addWarning(Issue{Line: a.line, Field: "ProxyCommand", Code: CodeProxyCommand})
	}
	for _, v := range identity {
		if len(h.IdentityFiles) >= maxIdentityFiles {
			break
		}
		ref := cleanRef(strings.Join(v.args, " "))
		h.IdentityFiles = append(h.IdentityFiles, ref)
		d.addWarning(Issue{Line: v.line, Field: "IdentityFile", Code: CodeIdentityFile, Ref: ref})
	}
	return h
}

// single returns a value's only argument, or "" when it has none or
// several (which then fails validation).
func single(v sshValue) string {
	if len(v.args) != 1 {
		return ""
	}
	return v.args[0]
}

// tokenised reports whether s holds an ssh percent token or environment
// reference, which Lumarack never expands.
func tokenised(s string) bool {
	return strings.ContainsAny(s, "%$")
}

// parseProxyJump parses "[user@]host[:port][,…]" or "none". A host naming
// an alias of the file becomes an alias hop; any other host must be a
// valid endpoint address, which T6.1b resolves against the inventory.
func parseProxyJump(v string, aliases map[string]string) ([]JumpHop, bool) {
	if asciiLower(v) == "none" {
		return nil, true
	}
	if v == "" || tokenised(v) || strings.Contains(v, "://") {
		return nil, false
	}
	parts := strings.Split(v, ",")
	if len(parts) > maxJumpHops {
		return nil, false
	}
	hops := make([]JumpHop, 0, len(parts))
	for _, p := range parts {
		hop, ok := parseHop(p, aliases)
		if !ok {
			return nil, false
		}
		hops = append(hops, hop)
	}
	return hops, true
}

func parseHop(p string, aliases map[string]string) (JumpHop, bool) {
	var hop JumpHop
	if at := strings.LastIndexByte(p, '@'); at >= 0 {
		hop.User = p[:at]
		if !org.ValidSSHUser(hop.User) {
			return JumpHop{}, false
		}
		p = p[at+1:]
	}
	host, port := p, ""
	if strings.HasPrefix(p, "[") {
		end := strings.IndexByte(p, ']')
		if end < 0 {
			return JumpHop{}, false
		}
		host, port = p[1:end], strings.TrimPrefix(p[end+1:], ":")
		if p[end+1:] != "" && !strings.HasPrefix(p[end+1:], ":") {
			return JumpHop{}, false
		}
	} else if i := strings.LastIndexByte(p, ':'); i >= 0 {
		if _, err := netip.ParseAddr(p); err != nil { // not a bare IPv6 address
			host, port = p[:i], p[i+1:]
		}
	}
	if port != "" {
		n, ok := parsePort(port)
		if !ok {
			return JumpHop{}, false
		}
		hop.Port = n
	}
	if name, ok := aliases[asciiLower(host)]; ok {
		hop.Alias = name
		return hop, true
	}
	addr, err := inventory.CleanAddress(host)
	if err != nil {
		return JumpHop{}, false
	}
	hop.Address = addr
	return hop, true
}
