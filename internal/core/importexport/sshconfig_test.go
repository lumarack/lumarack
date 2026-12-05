package importexport

import (
	"errors"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

const sampleSSHConfig = `# a typical file
Include ~/.ssh/config.d/*
Include /etc/shadow

Host bastion
    HostName bastion.example.com
    Port 2222
    User jump

Host web1 web2
    HostName=10.0.0.11
    ProxyJump bastion
    IdentityFile ~/.ssh/id_ed25519
    ForwardAgent yes

Host db1
    HostName "db1.internal"
    User root
    LocalCommand rm -rf /
    ProxyCommand nc %h %p

Match exec "touch /tmp/lumarack-pwned"
    HostName evil.example.com
    User evil

Host *.lab !secret.lab
    User labuser

Host a.lab secret.lab
    ProxyJump admin@[2001:db8::1]:2200,bastion

Host *
    User default
    IdentityFile "/home/me/My Keys/id_rsa"
`

func TestSSHConfig(t *testing.T) {
	t.Parallel()
	d, err := ReadSSHConfig(strings.NewReader(sampleSSHConfig), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if d.ErrorCount != 0 {
		t.Fatalf("errors: %+v", d.Errors)
	}
	byName := map[string]Host{}
	var names []string
	for _, h := range d.Hosts {
		byName[h.Name] = h
		names = append(names, h.Name)
	}
	if want := []string{"bastion", "web1", "web2", "db1", "a.lab", "secret.lab"}; !reflect.DeepEqual(names, want) {
		t.Fatalf("hosts %q, want %q", names, want)
	}
	ssh := func(addr string, port int) []Endpoint { return []Endpoint{{Kind: "ssh", Address: addr, Port: port}} }
	checks := []struct {
		name  string
		eps   []Endpoint
		user  string
		jump  []JumpHop
		ids   []string
		lines int
	}{
		{"bastion", ssh("bastion.example.com", 2222), "jump", nil, []string{"/home/me/My Keys/id_rsa"}, 5},
		{"web1", ssh("10.0.0.11", 0), "default", []JumpHop{{Alias: "bastion"}}, []string{"~/.ssh/id_ed25519", "/home/me/My Keys/id_rsa"}, 10},
		{"db1", ssh("db1.internal", 0), "root", nil, []string{"/home/me/My Keys/id_rsa"}, 16},
		{"a.lab", ssh("a.lab", 0), "labuser",
			[]JumpHop{{Address: "2001:db8::1", User: "admin", Port: 2200}, {Alias: "bastion"}}, []string{"/home/me/My Keys/id_rsa"}, 29},
		// secret.lab is excluded from "*.lab" by negation, so "*" applies.
		{"secret.lab", ssh("secret.lab", 0), "default",
			[]JumpHop{{Address: "2001:db8::1", User: "admin", Port: 2200}, {Alias: "bastion"}}, []string{"/home/me/My Keys/id_rsa"}, 29},
	}
	for _, c := range checks {
		h := byName[c.name]
		if !reflect.DeepEqual(h.Endpoints, c.eps) || h.Settings.SSHUser != c.user || !reflect.DeepEqual(h.Jump, c.jump) ||
			!reflect.DeepEqual(h.IdentityFiles, c.ids) || h.Line != c.lines {
			t.Errorf("%s: got %+v", c.name, h)
		}
		if h.Settings.JumpHost != "" || h.Folder != nil {
			t.Errorf("%s: jump host or folder set: %+v", c.name, h)
		}
	}

	codes := map[string]int{}
	for _, w := range d.Warnings {
		codes[w.Code+":"+w.Field]++
		if w.Code != CodeIdentityFile && w.Ref != "" {
			t.Errorf("warning carries a value: %+v", w)
		}
	}
	for _, want := range []string{CodeIncludeIgnored + ":Include", CodeMatchSkipped + ":Match",
		CodeCommandIgnored + ":localcommand", CodeCommandIgnored + ":ProxyCommand",
		CodeProxyCommand + ":ProxyCommand", CodeKeywordIgnored + ":forwardagent", CodeIdentityFile + ":IdentityFile"} {
		if codes[want] == 0 {
			t.Errorf("missing warning %s in %v", want, codes)
		}
	}
	if codes[CodeIncludeIgnored+":Include"] != 2 {
		t.Errorf("include warnings: %v", codes)
	}
	// The Match block's values reached no host.
	for _, h := range d.Hosts {
		if h.Settings.SSHUser == "evil" || h.Endpoints[0].Address == "evil.example.com" {
			t.Errorf("Match block applied to %s", h.Name)
		}
	}
}

func TestSSHConfigHostile(t *testing.T) {
	t.Parallel()
	var many strings.Builder
	for i := 0; i <= DefaultLimits.MaxHostBlocks; i++ {
		many.WriteString("Host h" + strconv.Itoa(i) + "\n")
	}
	fileErrs := []struct {
		name, data string
		want       error
	}{
		{"long line", "Host a\n  HostName " + strings.Repeat("a", DefaultLimits.MaxLine) + "\n", ErrTooLarge},
		{"blocks", many.String(), ErrTooLarge},
		{"size", strings.Repeat("#\n", int(DefaultLimits.MaxBytes)), ErrTooLarge},
		{"invalid utf-8", "Host a\xff\n", ErrMalformed},
	}
	for _, c := range fileErrs {
		if _, err := ReadSSHConfig(strings.NewReader(c.data), DefaultLimits); !errors.Is(err, c.want) {
			t.Errorf("%s: err %v, want %v", c.name, err, c.want)
		}
	}

	issues := []struct {
		name, data, code string
	}{
		{"percent token", "Host a\n HostName %h.evil\n", CodeInvalidAddress},
		{"env reference", "Host a\n HostName ${HOST}\n", CodeInvalidAddress},
		{"token alias", "Host a%h\n", CodeInvalidAddress},
		{"env user", "Host a\n User ${HOME}\n", CodeInvalidSSHUser},
		{"option user", "Host a\n User -oProxyCommand=x\n", CodeInvalidSSHUser},
		{"bad port", "Host a\n Port 22x\n", CodeInvalidPort},
		{"two hostnames", "Host a\n HostName x y\n", CodeInvalidAddress},
		{"loopback", "Host a\n HostName 127.0.0.1\n", CodeInvalidAddress},
		{"jump uri", "Host a\n ProxyJump ssh://b\n", CodeInvalidJumpHost},
		{"jump shell", "Host a\n ProxyJump b;rm\n", CodeInvalidJumpHost},
		{"jump token", "Host a\n ProxyJump %r@b\n", CodeInvalidJumpHost},
		{"jump loopback", "Host a\n ProxyJump 127.0.0.1\n", CodeInvalidJumpHost},
		{"jump bad port", "Host a\n ProxyJump b.example:99999\n", CodeInvalidJumpHost},
		{"jump bad user", "Host a\n ProxyJump -x@b.example\n", CodeInvalidJumpHost},
		{"jump bracket", "Host a\n ProxyJump [2001:db8::1\n", CodeInvalidJumpHost},
		{"jump long chain", "Host a\n ProxyJump " + strings.Repeat("b.example,", maxJumpHops) + "b.example\n", CodeInvalidJumpHost},
		{"unterminated quote", "Host a\n HostName \"b\n", CodeInvalidLine},
		{"too many patterns", "Host" + strings.Repeat(" p", DefaultLimits.MaxPatterns+1) + "\n", CodeInvalidLine},
		{"empty host", "Host\n", CodeInvalidLine},
		{"duplicate by case", "Host web WEB\n", CodeDuplicateHost},
	}
	for _, c := range issues {
		d, err := ReadSSHConfig(strings.NewReader(c.data), DefaultLimits)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if !hasCode(d.Errors, c.code) {
			t.Errorf("%s: errors %+v, want %s", c.name, d.Errors, c.code)
		}
	}

	// Accepted forms.
	d, err := ReadSSHConfig(strings.NewReader("HOST a\r\n\tHOSTNAME = 10.0.0.1\r\n\tProxyJump none\r\n\tProxyCommand none\r\n"+
		"Host b\n ProxyJump u@10.0.0.2:2022\n"), DefaultLimits)
	if err != nil || d.ErrorCount != 0 || len(d.Hosts) != 2 {
		t.Fatalf("accepted forms: %+v %v", d, err)
	}
	if d.Hosts[0].Jump != nil || d.Hosts[0].Endpoints[0].Address != "10.0.0.1" || hasCode(d.Warnings, CodeProxyCommand) {
		t.Errorf("a: %+v %+v", d.Hosts[0], d.Warnings)
	}
	if want := []JumpHop{{Address: "10.0.0.2", User: "u", Port: 2022}}; !reflect.DeepEqual(d.Hosts[1].Jump, want) {
		t.Errorf("b jump: %+v", d.Hosts[1].Jump)
	}
}

func TestGlobMatch(t *testing.T) {
	t.Parallel()
	cases := []struct {
		p, s string
		want bool
	}{
		{"*", "", true}, {"*", "abc", true}, {"a?c", "abc", true}, {"a?c", "ac", false},
		{"*.lab", "x.lab", true}, {"*.lab", "x.lab.com", false}, {"a*b*c", "aXbYc", true},
		{"a*b*c", "aXbY", false}, {"", "", true}, {"", "a", false},
		{strings.Repeat("*a", 30) + "b", strings.Repeat("a", 4000), false},
	}
	for _, c := range cases {
		budget := 1 << 30
		if got := globMatch(c.p, c.s, &budget); got != c.want {
			t.Errorf("globMatch(%q, %q) = %v", c.p, c.s, got)
		}
	}
	budget := 10
	if globMatch("*", strings.Repeat("a", 100), &budget) || budget >= 0 {
		t.Error("an exhausted budget still matched")
	}
}

// TestSSHConfigResolutionBound feeds files that would make resolving hosts
// over blocks cost hours of CPU or gigabytes of memory without the bounds.
func TestSSHConfigResolutionBound(t *testing.T) {
	t.Parallel()
	// Long tokens are refused before any matching.
	d, err := ReadSSHConfig(strings.NewReader("Host "+strings.Repeat("a", maxPatternLen+1)+"\n"+
		"Host "+strings.Repeat("b", maxAliasLen+1)+"\n"), DefaultLimits)
	if err != nil || !hasCode(d.Errors, CodeInvalidLine) || !hasCode(d.Errors, CodeInvalidName) || len(d.Hosts) != 0 {
		t.Fatalf("long tokens: %+v %v", d, err)
	}

	// Many long aliases against many backtracking patterns exhaust the
	// matching budget and refuse the file quickly.
	var b strings.Builder
	pats := strings.Repeat(" "+strings.Repeat("*a", 8)+"*b", DefaultLimits.MaxPatterns-1)
	for i := 0; i < 2000; i++ {
		b.WriteString("Host " + strings.Repeat("a", 100) + strconv.Itoa(i) + pats + "\n")
	}
	start := time.Now()
	if _, err := ReadSSHConfig(strings.NewReader(b.String()), DefaultLimits); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("adversarial patterns: %v", err)
	}
	if el := time.Since(start); el > 10*time.Second {
		t.Fatalf("adversarial patterns took %v", el)
	}

	// A Host * block with very many IdentityFile lines keeps 8 per host
	// without copying the rest for every host.
	b.Reset()
	for i := 0; i < 1000; i++ {
		b.WriteString("Host h" + strconv.Itoa(i) + "\n")
	}
	b.WriteString("Host *\n")
	for i := 0; i < 100_000; i++ {
		b.WriteString("IdentityFile k" + strconv.Itoa(i) + "\n")
	}
	start = time.Now()
	d, err = ReadSSHConfig(strings.NewReader(b.String()), DefaultLimits)
	if err != nil || len(d.Hosts) != 1000 {
		t.Fatalf("identity files: %v", err)
	}
	for _, h := range d.Hosts {
		if len(h.IdentityFiles) != maxIdentityFiles {
			t.Fatalf("%s keeps %d identity files", h.Name, len(h.IdentityFiles))
		}
	}
	if el := time.Since(start); el > 10*time.Second {
		t.Fatalf("identity files took %v", el)
	}
}

// TestNoFileOrExecImports proves that the parsers cannot open a file named
// in an import (Include, IdentityFile) or run a command (ProxyCommand,
// LocalCommand, Match exec): the package's non-test files import nothing
// that could (T36).
func TestNoFileOrExecImports(t *testing.T) {
	t.Parallel()
	forbidden := map[string]bool{"os": true, "os/exec": true, "io/fs": true, "path/filepath": true, "syscall": true,
		"plugin": true, "unsafe": true, "net": true, "net/http": true, "embed": true, "io/ioutil": true}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name) // #nosec G304 -- a source file of this package
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if forbidden[path] {
				t.Errorf("%s imports %s", name, path)
			}
		}
	}
}
