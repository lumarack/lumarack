package redfish

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// unattended are the methods that act or read with no user and across
// workspaces (T49), each with the only directories or files whose non-test
// files may name it, as a call, a method value or a method expression; a
// subpackage is not its parent. tlslegacy, credential and inventory define
// them and never name them. In internal/core/redfish only the collector
// may: its request path (service.go and later files) never polls (T5.1c).
var unattended = map[string][]string{
	"CollectorClient": {"internal/bmc/redfish"},
	"UseUnattended":   {"internal/bmc/redfish"},
	// NewForTests leaves out the check where a password goes (T211).
	"NewForTests": {"internal/core/credential/testaddress.go", "internal/bmc/drivers/drivertest"},
	// Reader.Collect polls with the host's credential and no user.
	"Collect": {collectorGo},
	// BMCEndpoints lists every workspace's BMCs; PinState reads a pin
	// with no permission check.
	"BMCEndpoints": {collectorGo},
	"PinState":     {collectorGo, "internal/bmc/redfish"},
	// ProbeTLS talks to an unpinned device; only discovery's fixed,
	// credential-free probes may use it (T5.3 Decision 2, T31, T44).
	"ProbeTLS": {"internal/bmc/discovery"},
	// startUnattended starts a discovery scan with no user; only the
	// scheduler, after checking its creator is still a workspace admin,
	// may (T9.8 Decision 1).
	"startUnattended": {"internal/core/discovery/schedule.go"},
}

// collectorOnly are the collector's own poll paths: inside
// internal/core/redfish only collector.go may name them, so request-path
// code there cannot start a poll without naming Collect (T5.1 Decision 8).
// Other packages may use these common names freely.
var collectorOnly = []string{"poll", "dispatch", "readSet", "observe", "step", "refresh"}

const (
	coreRedfish = "internal/core/redfish"
	collectorGo = coreRedfish + "/collector.go"
)

// TestUnattendedCallers: no non-test file outside its allowed directories
// names one of the unattended methods, as a selector or a string (reflect),
// and no non-test file uses go:linkname. Only names are checked: calling
// one by method index through reflect is not caught.
func TestUnattendedCallers(t *testing.T) {
	t.Parallel()
	root, err := filepath.Abs("../../..")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root: %v", err)
	}
	files := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			switch rel {
			case ".git", ".claude", "bin", "design", "docs":
				return filepath.SkipDir
			}
			if d.Name() == "node_modules" || d.Name() == ".svelte-kit" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		files++
		dir := filepath.ToSlash(filepath.Dir(rel))
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			return err
		}
		// go:linkname could reach a method without naming it.
		for _, cg := range f.Comments {
			for _, c := range cg.List {
				if strings.Contains(c.Text, "go:linkname") {
					t.Errorf("%s: %s uses go:linkname", fset.Position(c.Pos()), rel)
				}
			}
		}
		check := func(pos token.Pos, name string) {
			if allowed, guarded := unattended[name]; guarded && !slices.Contains(allowed, dir) &&
				!slices.Contains(allowed, rel) {
				t.Errorf("%s: %s names %s; only %v may (T49)", fset.Position(pos), rel, name, allowed)
			}
			if dir == coreRedfish && rel != collectorGo && slices.Contains(collectorOnly, name) {
				t.Errorf("%s: %s names %s; in %s only %s may (T5.1 Decision 8)", fset.Position(pos), rel, name,
					coreRedfish, collectorGo)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				check(n.Sel.Pos(), n.Sel.Name)
			case *ast.BasicLit:
				// A string naming the method, as reflect's MethodByName
				// takes it.
				if n.Kind == token.STRING {
					if v, err := strconv.Unquote(n.Value); err == nil {
						check(n.Pos(), v)
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 50 {
		t.Fatalf("scanned only %d files", files)
	}
}
