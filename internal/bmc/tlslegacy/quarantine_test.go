package tlslegacy

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Architecture rule 5: only this package may enable legacy protocols or
// ciphers. These checks run on every non-test Go file of the module
// outside internal/bmc/tlslegacy; the GODEBUG checks run on every file,
// this package included, because a GODEBUG setting is process-wide and
// would also weaken the application's own server.

const quarantineDir = "internal/bmc/tlslegacy/"

var (
	// forbiddenTLS are crypto/tls names that enable legacy TLS.
	forbiddenTLS = map[string]bool{"VersionSSL30": true, "VersionTLS10": true, "VersionTLS11": true,
		"InsecureCipherSuites": true}
	// forbiddenIdents are fields that choose suites or skip verification.
	forbiddenIdents = map[string]bool{"CipherSuites": true, "InsecureSkipVerify": true}
	// godebugKey matches GODEBUG settings of crypto/tls, crypto/rsa and
	// crypto/x509 (tlssha1, tls10server, rsa1024min, x509sha1, …) and
	// "default=", which restores an older release's settings wholesale.
	godebugKey = regexp.MustCompile(`(?i)\b(tls|rsa|x509|default)\w*\s*=`)
	// goDirective is go.mod's language version; below 1.25 the defaults
	// themselves turn on SHA-1 TLS 1.2 signatures (tlssha1=1).
	goDirective = regexp.MustCompile(`^go\s+1\.(\d+)`)
)

// minGoMinor is the lowest go directive whose GODEBUG defaults keep SHA-1
// signatures off in TLS 1.2 and RSA keys of at least 1,024 bits.
const minGoMinor = 25

// scanFile lists rule 5 violations in a non-test file outside this package.
func scanFile(fset *token.FileSet, f *ast.File) []string {
	var out []string
	report := func(pos token.Pos, what string) {
		out = append(out, fmt.Sprintf("%s: %s", fset.Position(pos), what))
	}
	tlsName := ""
	for _, imp := range f.Imports {
		if imp.Path.Value == `"crypto/tls"` {
			tlsName = "tls"
			if imp.Name != nil {
				tlsName = imp.Name.Name
			}
		}
	}
	if tlsName == "." {
		report(f.Package, "dot import of crypto/tls")
	}
	// Outside this package a TLS version may only be named, and only as
	// TLS 1.2 or 1.3.
	modernVersion := func(e ast.Expr) bool {
		sel, ok := e.(*ast.SelectorExpr)
		if !ok {
			return false
		}
		x, ok := sel.X.(*ast.Ident)
		return ok && tlsName != "" && x.Name == tlsName && (sel.Sel.Name == "VersionTLS12" || sel.Sel.Name == "VersionTLS13")
	}
	versionField := func(e ast.Expr) bool {
		switch e := e.(type) {
		case *ast.Ident:
			return e.Name == "MinVersion" || e.Name == "MaxVersion"
		case *ast.SelectorExpr:
			return e.Sel.Name == "MinVersion" || e.Sel.Name == "MaxVersion"
		}
		return false
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			if x, ok := n.X.(*ast.Ident); ok && tlsName != "" && x.Name == tlsName &&
				(forbiddenTLS[n.Sel.Name] || strings.HasPrefix(n.Sel.Name, "TLS_")) {
				report(n.Pos(), "tls."+n.Sel.Name)
			}
		case *ast.Ident:
			if forbiddenIdents[n.Name] {
				report(n.Pos(), n.Name)
			}
		case *ast.KeyValueExpr:
			if versionField(n.Key) && !modernVersion(n.Value) {
				report(n.Pos(), "TLS version other than tls.VersionTLS12 or tls.VersionTLS13")
			}
		case *ast.AssignStmt:
			for i, l := range n.Lhs {
				if i < len(n.Rhs) && versionField(l) && !modernVersion(n.Rhs[i]) {
					report(n.Pos(), "TLS version other than tls.VersionTLS12 or tls.VersionTLS13")
				}
			}
		}
		return true
	})
	return out
}

// scanDirectives lists //go:debug directives that name a TLS, RSA or X.509
// setting or "default", and calls that set GODEBUG at runtime.
func scanDirectives(fset *token.FileSet, f *ast.File) []string {
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if lit, isLit := call.Args[0].(*ast.BasicLit); ok && isLit && sel.Sel.Name == "Setenv" && lit.Value == `"GODEBUG"` {
			out = append(out, fmt.Sprintf("%s: Setenv(\"GODEBUG\")", fset.Position(call.Pos())))
		}
		return true
	})
	for _, g := range f.Comments {
		for _, c := range g.List {
			if strings.HasPrefix(c.Text, "//go:debug") && godebugKey.MatchString(c.Text) {
				out = append(out, fmt.Sprintf("%s: %s", fset.Position(c.Pos()), c.Text))
			}
		}
	}
	return out
}

// scanGoMod lists godebug directives in go.mod that name a TLS, RSA or
// X.509 setting or "default", and a go directive below 1.25.
func scanGoMod(data string) []string {
	var out []string
	inBlock := false
	for i, line := range strings.Split(data, "\n") {
		t := strings.TrimSpace(line)
		if m := goDirective.FindStringSubmatch(t); m != nil {
			if minor, err := strconv.Atoi(m[1]); err != nil || minor < minGoMinor {
				out = append(out, fmt.Sprintf("go.mod:%d: %s (below go 1.%d)", i+1, t, minGoMinor))
			}
		}
		switch {
		case strings.HasPrefix(t, "godebug") && strings.HasSuffix(t, "("):
			inBlock = true
			continue
		case inBlock && t == ")":
			inBlock = false
			continue
		}
		if (inBlock || strings.HasPrefix(t, "godebug")) && godebugKey.MatchString(t) {
			out = append(out, fmt.Sprintf("go.mod:%d: %s", i+1, t))
		}
	}
	return out
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

func TestLegacyTLSQuarantine(t *testing.T) {
	t.Parallel()
	root := moduleRoot(t)
	mod, err := os.ReadFile(filepath.Join(root, "go.mod")) //nolint:gosec // G304: the module's own go.mod
	if err != nil {
		t.Fatal(err)
	}
	bad := scanGoMod(string(mod))
	files := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			switch filepath.ToSlash(rel) {
			// .claude holds agent worktrees: other checkouts of this
			// repository, each with its own tlslegacy.
			case ".git", ".claude", "bin", "web/build", "web/.svelte-kit":
				return filepath.SkipDir
			}
			if d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		src, err := os.ReadFile(path) //nolint:gosec // G304: the module's own source files
		if err != nil {
			return err
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, rel, src, parser.ParseComments)
		if err != nil {
			return err
		}
		files++
		bad = append(bad, scanDirectives(fset, f)...)
		if !strings.HasSuffix(rel, "_test.go") && !strings.HasPrefix(rel, quarantineDir) {
			bad = append(bad, scanFile(fset, f)...)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 50 {
		t.Fatalf("scanned only %d files; is the module root right?", files)
	}
	for _, b := range bad {
		t.Errorf("legacy TLS outside internal/bmc/tlslegacy (AGENTS.md rule 5): %s", b)
	}
}

// TestQuarantineScanner proves the scanner finds planted violations.
func TestQuarantineScanner(t *testing.T) {
	t.Parallel()
	const src = `//go:debug tlssha1=1
package p

import ctls "crypto/tls"

func f() *ctls.Config {
	c := &ctls.Config{MinVersion: ctls.VersionTLS10, MaxVersion: 0x0302, CipherSuites: []uint16{ctls.TLS_RSA_WITH_AES_128_CBC_SHA}}
	c.InsecureSkipVerify = true
	c.MinVersion = 769
	_ = ctls.InsecureCipherSuites()
	c.MaxVersion = uint16(ctls.VersionTLS12 - 1)
	os.Setenv("GODEBUG", "tlssha1=1")
	return &ctls.Config{MinVersion: ctls.VersionTLS12, MaxVersion: ctls.VersionTLS13}
}
`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "p.go", src, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(append(scanDirectives(fset, f), scanFile(fset, f)...), "\n")
	for _, want := range []string{"//go:debug tlssha1=1", "tls.VersionTLS10", "p.go:7:", "CipherSuites",
		"tls.TLS_RSA_WITH_AES_128_CBC_SHA", "InsecureSkipVerify", "p.go:9:", "tls.InsecureCipherSuites",
		"p.go:11:", `p.go:12:2: Setenv("GODEBUG")`} {
		if !strings.Contains(got, want) {
			t.Errorf("scanner missed %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "p.go:13:") {
		t.Errorf("scanner flagged the modern config:\n%s", got)
	}
	if n := strings.Count(got, "TLS version other than"); n != 4 {
		t.Errorf("versions flagged %d times, want 4:\n%s", n, got)
	}

	const mod = "module m\n\ngo 1.27\n\ngodebug tls10server=1\n\ngodebug (\n\tdefault=go1.21\n\trsa1024min=0\n)\n"
	gotMod := strings.Join(scanGoMod(mod), "\n")
	for _, want := range []string{"tls10server", "default=go1.21", "rsa1024min"} {
		if !strings.Contains(gotMod, want) {
			t.Errorf("scanGoMod missed %q: %s", want, gotMod)
		}
	}
	if !strings.Contains(strings.Join(scanGoMod("module m\n\ngo 1.24\n"), ""), "below go 1.25") ||
		len(scanGoMod("module m\n\ngo 1.27.4\n")) != 0 {
		t.Error("scanGoMod go directive check")
	}
}
