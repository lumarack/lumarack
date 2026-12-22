package localfs

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/transfer"
)

func TestValidName(t *testing.T) {
	t.Parallel()
	for _, n := range []string{"a", "a b.txt", ".profile", "conx", "com10", "Ünï", "nul_"} {
		if !validName(n, true) {
			t.Errorf("%q refused", n)
		}
	}
	for _, n := range []string{"", ".", "..", "a/b", `a\b`, "a:b", "a*", "x.", "x ", "CON", "nul.txt", "Com1", "lpt¹.a",
		"aux .x", "a\nb", "a\u202eb", "c:", strings.Repeat("a", 256)} {
		if validName(n, true) {
			t.Errorf("%q accepted", n)
		}
	}
	if !validName("CON", false) || !validName("a:b", false) || validName("..", false) || validName("a/b", false) {
		t.Error("Linux names")
	}
}

func FuzzValidName(f *testing.F) {
	f.Add("a")
	f.Add("..")
	f.Fuzz(func(t *testing.T, n string) {
		if validName(n, true) && (strings.ContainsAny(n, `/\:`) || n == ".." || filepath.Base(n) != n) {
			t.Errorf("%q", n)
		}
	})
}

func open(t *testing.T) (*FS, string) {
	t.Helper()
	base := t.TempDir()
	dir := filepath.Join(base, "open")
	for _, d := range []string{dir, filepath.Join(base, "outside")} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write(t, filepath.Join(base, "outside", "secret"), "secret")
	folders := New(filepath.Join(dir, "app", "data"))
	t.Cleanup(folders.CloseAll)
	folder, err := folders.Add(dir, folders.Generation())
	if err != nil {
		t.Fatal(err)
	}
	l, err := folders.FS(folder.ID)
	if err != nil {
		t.Fatal(err)
	}
	return l, dir
}

func write(t *testing.T, p, content string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// link makes a link out of the folder: a junction on Windows, which needs no
// privilege, and a symbolic link elsewhere.
func link(t *testing.T, target, at string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		out, err := exec.CommandContext(t.Context(), "cmd", "/c", "mklink", "/J", at, target).CombinedOutput() // #nosec G204 -- paths under the test's directory
		if err != nil {
			t.Fatalf("mklink: %v: %s", err, out)
		}
		return
	}
	if err := os.Symlink(target, at); err != nil {
		t.Fatal(err)
	}
}

// No path, link or junction leads out of the folder (T126).
func TestNoEscape(t *testing.T) {
	t.Parallel()
	l, dir := open(t)
	outside := filepath.Join(filepath.Dir(dir), "outside")
	link(t, outside, filepath.Join(dir, "out"))
	for _, bad := range []string{"..", "../outside", `..\outside`, "/etc", "a/../..", "C:"} {
		if _, _, err := l.Entries(bad); err == nil {
			t.Errorf("listed %q", bad)
		}
	}
	got := func(dir string) error {
		return l.Download(t.Context(), dir, "secret", func(int64) (io.Writer, error) { return io.Discard, nil })
	}
	if _, _, err := l.Entries("out"); err == nil {
		t.Error("listed through a link")
	}
	if got("out") == nil {
		t.Error("read through a link")
	}
	if l.Upload(t.Context(), "out", "new", 1, false, strings.NewReader("x")) == nil {
		t.Error("wrote through a link")
	}
	es, _, err := l.Entries("")
	if err != nil || len(es) != 1 || es[0].Kind == transfer.KindDir {
		t.Fatalf("%+v %v", es, err)
	}
	// Deleting the link, or a folder holding one, leaves the target.
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	link(t, outside, filepath.Join(dir, "d", "out"))
	if err := l.Delete("", "d", true); err != nil {
		t.Fatal(err)
	}
	if err := l.Delete("", "out", true); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(outside, "secret")); err != nil || string(b) != "secret" { // #nosec G304
		t.Fatalf("the target: %q %v", b, err)
	}
}

func TestUpload(t *testing.T) {
	t.Parallel()
	l, dir := open(t)
	put := func(name, content string, size int, overwrite bool) error {
		return l.Upload(t.Context(), "", name, int64(size), overwrite, strings.NewReader(content))
	}
	if err := put("f", "hello", 5, false); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		if b, err := os.ReadFile(filepath.Join(dir, "f") + ":Zone.Identifier"); err != nil || string(b) != markOfTheWeb {
			t.Errorf("mark of the web: %q %v", b, err)
		}
	}
	if err := put("f", "other", 5, false); !errors.Is(err, transfer.ErrExists) {
		t.Errorf("replaced: %v", err)
	}
	if err := put("f", "sho", 9, true); err == nil {
		t.Error("a short file was accepted")
	}
	if err := put("f", "newer", 5, true); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := l.Download(t.Context(), "", "f", func(int64) (io.Writer, error) { return &b, nil }); err != nil || b.String() != "newer" {
		t.Fatalf("%q %v", b.String(), err)
	}
	// A device or stream name is one only on Windows.
	if runtime.GOOS == "windows" {
		if err := put("NUL:x", "x", 1, true); !errors.Is(err, ErrBadName) {
			t.Errorf("stream name: %v", err)
		}
	}
	// Nothing partial stays.
	es, _, err := l.Entries("")
	if err != nil || len(es) != 1 {
		t.Fatalf("%+v %v", es, err)
	}
}

func TestOperations(t *testing.T) {
	t.Parallel()
	l, dir := open(t)
	if err := l.Mkdir(t.Context(), "", "d"); err != nil {
		t.Fatal(err)
	}
	if err := l.Mkdir(t.Context(), "", "d"); !errors.Is(err, transfer.ErrExists) {
		t.Error(err)
	}
	write(t, filepath.Join(dir, "d", "x"), "x")
	write(t, filepath.Join(dir, "y"), "y")
	if err := l.Rename("", "y", "d"); !errors.Is(err, transfer.ErrExists) {
		t.Errorf("rename over: %v", err)
	}
	if err := l.Rename("", "y", "Y"); err != nil {
		t.Errorf("case only: %v", err)
	}
	if err := l.Delete("", "d", false); !errors.Is(err, ErrNotEmpty) {
		t.Errorf("full folder: %v", err)
	}
	if err := l.Delete("", "d", true); err != nil {
		t.Fatal(err)
	}
	if err := l.Delete("", "", true); err == nil {
		t.Error("deleted the folder itself")
	}
	folders := New("")
	if _, err := folders.Add("relative", 0); !errors.Is(err, ErrBadName) {
		t.Error(err)
	}
	if _, err := folders.FS("x"); !errors.Is(err, ErrNoFolder) {
		t.Error(err)
	}
}

// The app's own folder cannot be opened, listed, written or taken along
// (T111, T126), and a choice made before Lock is void.
func TestProtected(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	data := filepath.Join(base, "app", "data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	folders := New(data)
	t.Cleanup(folders.CloseAll)
	if _, err := folders.Add(data, 0); !errors.Is(err, ErrProtected) {
		t.Error(err)
	}
	folder, err := folders.Add(base, 0)
	if err != nil {
		t.Fatal(err)
	}
	l, err := folders.FS(folder.ID)
	if err != nil {
		t.Fatal(err)
	}
	upper := "data"
	if runtime.GOOS == "windows" {
		upper = "DATA"
	}
	for name, err := range map[string]error{
		"list":   second(l.Entries("app/data")),
		"write":  l.Upload(t.Context(), "app/"+upper, "local-terminal.enabled", 0, false, strings.NewReader("")),
		"mkdir":  l.Mkdir(t.Context(), "app/data", "x"),
		"delete": l.Delete("", "app", true),
		"self":   l.Delete("app", "data", true),
		"rename": l.Rename("", "app", "other"),
	} {
		if !errors.Is(err, ErrProtected) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := l.Upload(t.Context(), "app", "beside", 1, false, strings.NewReader("x")); err != nil {
		t.Error(err)
	}
	gen := folders.Generation()
	folders.CloseAll()
	if _, err := folders.Add(base, gen); !errors.Is(err, ErrNoFolder) {
		t.Error("opened after CloseAll: ", err)
	}
}

func second(_ []Entry, _ bool, err error) error { return err }

// A link to the app's folder, or to a folder in it, is no way in.
func TestProtectedThroughLinks(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	data := filepath.Join(base, "real", "data")
	if err := os.MkdirAll(filepath.Join(data, "rdp"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Relative where the system has links, as dotfile managers make them.
	if runtime.GOOS == "windows" {
		link(t, data, filepath.Join(base, "alias"))
		link(t, filepath.Join(data, "rdp"), filepath.Join(base, "sub"))
	} else {
		link(t, filepath.Join("real", "data"), filepath.Join(base, "alias"))
		link(t, filepath.Join("real", "data", "rdp"), filepath.Join(base, "sub"))
	}
	folders := New(filepath.Join(base, "alias"))
	t.Cleanup(folders.CloseAll)
	for _, dir := range []string{"alias", "sub", filepath.Join("real", "data")} {
		if _, err := folders.Add(filepath.Join(base, dir), 0); !errors.Is(err, ErrProtected) {
			t.Errorf("opened %s: %v", dir, err)
		}
	}
	folder, err := folders.Add(base, 0)
	if err != nil {
		t.Fatal(err)
	}
	l, err := folders.FS(folder.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Upload(t.Context(), "alias", "local-terminal.enabled", 0, false, strings.NewReader("")); err == nil {
		t.Error("wrote through a link")
	}
	if err := l.Delete("", "real", true); !errors.Is(err, ErrProtected) {
		t.Errorf("took the folder above along: %v", err)
	}
}
