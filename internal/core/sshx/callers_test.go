package sshx

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const (
	sshxDir    = "internal/core/sshx"
	sshPackage = "golang.org/x/crypto/ssh"
)

// sessionMethods are what starts a command on a host: opening a session,
// and running anything on one. Outside sshx no non-test file may name them
// on an x/crypto/ssh value, and none may name NewSession at all.
var sessionMethods = map[string]bool{"NewSession": true, "Run": true, "Start": true, "Shell": true, "Output": true,
	"CombinedOutput": true, "RequestSubsystem": true}

// sshTypes are the x/crypto/ssh names that give a connection or a session
// to run commands on. Outside sshx no non-test file may name them.
var sshTypes = map[string]bool{"Client": true, "Session": true, "Conn": true, "Channel": true, "NewChannel": true,
	"Dial": true, "NewClient": true, "NewClientConn": true}

// TestSessionCallers makes G11's "only fixed or user-sent commands" a
// tested property (T9.1 Decision 5, T70): only internal/core/sshx may open
// an SSH session or run a command on one.
//
//   - Outside sshx, no non-test file names NewSession (as a call, a method
//     value or a string, as reflect takes it), and no file that imports
//     x/crypto/ssh names an ssh connection or session type, or calls Run,
//     Start, Shell, Output, CombinedOutput or RequestSubsystem.
//   - No non-test file uses go:linkname.
//   - sshx exports nothing whose type names an ssh client or session, so
//     no other package can get one to call those methods on.
func TestSessionCallers(t *testing.T) {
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
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			return err
		}
		for _, cg := range f.Comments {
			for _, c := range cg.List {
				if strings.Contains(c.Text, "go:linkname") {
					t.Errorf("%s uses go:linkname", fset.Position(c.Pos()))
				}
			}
		}
		sshName := ""
		for _, im := range f.Imports {
			if p, _ := strconv.Unquote(im.Path.Value); p == sshPackage {
				sshName = "ssh"
				if im.Name != nil {
					sshName = im.Name.Name
				}
			}
		}
		if filepath.ToSlash(filepath.Dir(rel)) == sshxDir {
			checkExports(t, fset, f, sshName)
			checkExecCalls(t, fset, f, rel)
			return nil
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				name := n.Sel.Name
				if name == "NewSession" {
					t.Errorf("%s: %s names NewSession; only %s may open a session", fset.Position(n.Pos()), rel, sshxDir)
				}
				if sshName == "" {
					return true
				}
				if x, ok := n.X.(*ast.Ident); ok && x.Name == sshName && sshTypes[name] {
					t.Errorf("%s: %s names %s.%s; only %s may hold an SSH connection", fset.Position(n.Pos()), rel,
						sshName, name, sshxDir)
				}
				if sessionMethods[name] {
					t.Errorf("%s: %s imports x/crypto/ssh and calls %s; only %s may run commands",
						fset.Position(n.Pos()), rel, name, sshxDir)
				}
			case *ast.BasicLit:
				if v, err := strconv.Unquote(n.Value); n.Kind == token.STRING && err == nil && v == "NewSession" {
					t.Errorf("%s: %s names NewSession in a string (reflect)", fset.Position(n.Pos()), rel)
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

// execCommands are the only arguments sshx's own code may pass to exec as
// the command: constants, never a value from a request, the host or the
// database (G11). T9.3 adds its audited wrapper here.
var execCommands = map[string]bool{"statsCommand": true}

// checkExecCalls fails for a call of exec in sshx whose command is not one
// of execCommands.
func checkExecCalls(t *testing.T, fset *token.FileSet, f *ast.File, rel string) {
	t.Helper()
	ast.Inspect(f, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if id, ok := c.Fun.(*ast.Ident); ok && id.Name == "exec" {
			arg := ""
			if len(c.Args) >= 3 {
				if a, ok := c.Args[2].(*ast.Ident); ok {
					arg = a.Name
				}
			}
			if !execCommands[arg] {
				t.Errorf("%s: %s calls exec with a command that is not a listed constant", fset.Position(c.Pos()), rel)
			}
		}
		return true
	})
}

// checkExports fails for an exported function, method, field, type,
// variable or constant in sshx whose type names an x/crypto/ssh client,
// connection or session. sshName is the file's name for the package.
func checkExports(t *testing.T, fset *token.FileSet, f *ast.File, sshName string) {
	t.Helper()
	if sshName == "" {
		return
	}
	leaks := func(n ast.Node) bool {
		found := false
		ast.Inspect(n, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok {
				if x, ok := s.X.(*ast.Ident); ok && x.Name == sshName && (s.Sel.Name == "Session" ||
					s.Sel.Name == "Client" || s.Sel.Name == "Conn" || s.Sel.Name == "Channel") {
					found = true
				}
			}
			return !found
		})
		return found
	}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Name.IsExported() && leaks(d.Type) {
				t.Errorf("%s: exported %s takes or returns an SSH client or session", fset.Position(d.Pos()), d.Name.Name)
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				if vs, ok := spec.(*ast.ValueSpec); ok {
					for _, name := range vs.Names {
						if name.IsExported() && (vs.Type != nil && leaks(vs.Type) || slicesAny(vs.Values, leaks)) {
							t.Errorf("%s: exported %s holds an SSH client or session", fset.Position(name.Pos()), name.Name)
						}
					}
					continue
				}
				ts, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				if st, ok := ts.Type.(*ast.StructType); ok {
					for _, fld := range st.Fields.List {
						for _, name := range fld.Names {
							if name.IsExported() && leaks(fld.Type) {
								t.Errorf("%s: exported field %s.%s holds an SSH client or session",
									fset.Position(name.Pos()), ts.Name.Name, name.Name)
							}
						}
						if len(fld.Names) == 0 && leaks(fld.Type) {
							t.Errorf("%s: %s embeds an SSH type", fset.Position(fld.Pos()), ts.Name.Name)
						}
					}
				} else if ts.Name.IsExported() && leaks(ts.Type) {
					t.Errorf("%s: exported type %s is an SSH type", fset.Position(ts.Pos()), ts.Name.Name)
				}
			}
		}
	}
}

func slicesAny(es []ast.Expr, f func(ast.Node) bool) bool {
	for _, e := range es {
		if f(e) {
			return true
		}
	}
	return false
}
