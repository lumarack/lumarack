package redfish

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// unattended are the methods that act with no user (T49). Only this
// package's own files may name them, as a call, a method value or a
// method expression; tlslegacy and credential define them.
var unattended = map[string]bool{"CollectorClient": true, "UseUnattended": true}

// TestUnattendedCallers: no non-test file outside internal/bmc/redfish
// itself (not its subpackages) names CollectorClient or UseUnattended.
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
			case ".git", ".claude", "bin", "web", "design", "docs":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		files++
		if filepath.ToSlash(filepath.Dir(rel)) == "internal/bmc/redfish" {
			return nil
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok && unattended[sel.Sel.Name] {
				t.Errorf("%s: %s names %s; only internal/bmc/redfish may act with no user (T49)",
					fset.Position(sel.Pos()), rel, sel.Sel.Name)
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
