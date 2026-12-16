package sshx

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// chmods records the permission bits the client sets, in order, by path;
// the in-memory file system ignores them.
type chmods struct {
	sftp.FileCmder
	mu   sync.Mutex
	list []string
}

func (c *chmods) Filecmd(r *sftp.Request) error {
	if r.Method == "Setstat" && r.AttrFlags().Permissions {
		c.mu.Lock()
		c.list = append(c.list, fmt.Sprintf("%s:%04o", r.Filepath, r.Attributes().FileMode().Perm()))
		c.mu.Unlock()
	}
	return c.FileCmder.Filecmd(r)
}

// PosixRename passes on to the in-memory file system's replacing rename.
func (c *chmods) PosixRename(r *sftp.Request) error {
	return c.FileCmder.(sftp.PosixRenameFileCmder).PosixRename(r)
}

func (c *chmods) get() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.list...)
}

// copyEnv is a device with an in-memory SFTP file system and an exec
// handler that records the commands and answers with exit. The operator
// holds run_fleet.
func copyEnv(t *testing.T, exit uint32) (*env, *Client, *sftp.Client, *device, *chmods) {
	t.Helper()
	h := sftp.InMemHandler()
	rec := &chmods{FileCmder: h.FileCmd}
	h.FileCmd = rec
	d := &device{files: &h, home: filesHome, run: func(string, ssh.Channel) (uint32, bool) { return exit, true }}
	e, _ := terminalEnv(t, d)
	seed := direct(t, h)
	for _, p := range []string{"/home", filesHome, "/etc", "/tmp"} {
		if err := seed.Mkdir(p); err != nil {
			t.Fatal(err)
		}
	}
	yes := true
	if err := e.rbac.SetMembershipFleet(t.Context(), e.admin, e.oper, e.ws, rbac.RoleOperator, &yes); err != nil {
		t.Fatal(err)
	}
	c, err := e.s.Connect(t.Context(), e.oper, e.ws, e.host.ID, e.ep.ID)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return e, c, seed, d, rec
}

func readRemote(t *testing.T, c *sftp.Client, p string) string {
	t.Helper()
	f, err := c.Open(p)
	if err != nil {
		t.Fatalf("open %s: %v", p, err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// leftovers lists the temporary files CopyFile may have left in dir.
func leftovers(t *testing.T, c *sftp.Client, dir string) []string {
	t.Helper()
	infos, err := c.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, fi := range infos {
		if strings.HasPrefix(fi.Name(), ".lumarack-") {
			out = append(out, fi.Name())
		}
	}
	return out
}

// Without sudo the file arrives under a temporary name next to dest and is
// renamed over it: a symlink at dest is replaced, never written through.
func TestCopyFileReplacesSymlink(t *testing.T) {
	t.Parallel()
	e, c, seed, _, rec := copyEnv(t, 0)
	writeFile(t, seed, "/etc/real.conf", "precious")
	if err := seed.Symlink("/etc/real.conf", "/etc/app.conf"); err != nil {
		t.Fatal(err)
	}
	body := "listen 80;\n"
	if err := e.s.CopyFile(t.Context(), e.oper, e.ws, c, "/etc/app.conf", "0640", false, int64(len(body)),
		strings.NewReader(body), time.Minute); err != nil {
		t.Fatalf("copy: %v", err)
	}
	if got := readRemote(t, seed, "/etc/app.conf"); got != body {
		t.Fatalf("dest holds %q", got)
	}
	if got := readRemote(t, seed, "/etc/real.conf"); got != "precious" {
		t.Fatalf("the link's target was written through: %q", got)
	}
	st, err := seed.Lstat("/etc/app.conf")
	if err != nil {
		t.Fatal(err)
	}
	if !st.Mode().IsRegular() {
		t.Fatalf("dest is %v", st.Mode())
	}
	// Owner only before any byte, then the asked mode, both on the
	// temporary file.
	got := rec.get()
	if len(got) != 2 || !strings.HasSuffix(got[0], ":0600") || !strings.HasSuffix(got[1], ":0640") ||
		strings.Split(got[0], ":")[0] != strings.Split(got[1], ":")[0] ||
		!strings.HasPrefix(got[0], "/etc/.lumarack-") {
		t.Fatalf("modes set: %v", got)
	}
	if l := leftovers(t, seed, "/etc"); len(l) != 0 {
		t.Fatalf("temporary files left: %v", l)
	}
}

// A copy that ends short, or that the device cannot rename, leaves no
// temporary file.
func TestCopyFileCleansUp(t *testing.T) {
	t.Parallel()
	e, c, seed, _, _ := copyEnv(t, 0)
	err := e.s.CopyFile(t.Context(), e.oper, e.ws, c, "/etc/app.conf", "0644", false, 100,
		strings.NewReader("short"), time.Minute)
	if err == nil {
		t.Fatal("a short copy was accepted")
	}
	if _, err := seed.Lstat("/etc/app.conf"); err == nil {
		t.Fatal("dest exists after a failed copy")
	}
	// A directory at dest cannot be replaced by a file.
	if err := seed.Mkdir("/etc/dir"); err != nil {
		t.Fatal(err)
	}
	if err := e.s.CopyFile(t.Context(), e.oper, e.ws, c, "/etc/dir", "0644", false, 2, strings.NewReader("hi"),
		time.Minute); err == nil {
		t.Fatal("a file replaced a directory")
	}
	if l := leftovers(t, seed, "/etc"); len(l) != 0 {
		t.Fatalf("temporary files left: %v", l)
	}
}

func TestCopyFileRefusals(t *testing.T) {
	t.Parallel()
	e, c, _, d, _ := copyEnv(t, 0)
	ctx := t.Context()
	ok := func(dest, mode string, size int64, r io.Reader) error {
		return e.s.CopyFile(ctx, e.oper, e.ws, c, dest, mode, false, size, r, time.Minute)
	}
	for _, mode := range []string{"", "644", "0644 ", "4755", "2755", "1777", "0888", "0x44", "00644", "-644"} {
		if err := ok("/etc/a", mode, 1, strings.NewReader("x")); !errors.Is(err, ErrInvalidCopy) {
			t.Errorf("mode %q: %v", mode, err)
		}
	}
	for _, dest := range []string{"", "/", "etc/a", "/etc/../a", "/etc/./a", "/etc//a", "/etc/a/", "/etc/a\n", "/etc/\u202ea"} {
		if err := ok(dest, "0644", 1, strings.NewReader("x")); !errors.Is(err, ErrBadPath) {
			t.Errorf("dest %q: %v", dest, err)
		}
	}
	if err := ok("/etc/a", "0644", MaxCopyBytes+1, bytes.NewReader(nil)); !errors.Is(err, ErrInvalidCopy) {
		t.Errorf("too large: %v", err)
	}
	if err := ok("/etc/a", "0644", -1, bytes.NewReader(nil)); !errors.Is(err, ErrInvalidCopy) {
		t.Errorf("negative size: %v", err)
	}
	if err := e.s.CopyFile(ctx, e.oper, e.ws, c, "/etc/a", "0644", false, 1, strings.NewReader("x"), time.Second); !errors.Is(err, ErrInvalidCopy) {
		t.Errorf("short timeout: %v", err)
	}
	// Another user's client, and another workspace's.
	if err := e.s.CopyFile(ctx, e.admin, e.ws, c, "/etc/a", "0644", false, 1, strings.NewReader("x"), time.Minute); !errors.Is(err, ErrInvalidCopy) {
		t.Errorf("another user: %v", err)
	}
	if err := e.s.CopyFile(ctx, e.oper, e.ws, nil, "/etc/a", "0644", false, 1, strings.NewReader("x"), time.Minute); !errors.Is(err, ErrInvalidCopy) {
		t.Errorf("nil client: %v", err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.execs) != 0 {
		t.Fatalf("a refused copy ran %v", d.execs)
	}
}

// CopyFile checks run_fleet itself.
func TestCopyFilePermission(t *testing.T) {
	t.Parallel()
	e, c, seed, _, _ := copyEnv(t, 0)
	yes := false
	if err := e.rbac.SetMembershipFleet(t.Context(), e.admin, e.oper, e.ws, rbac.RoleOperator, &yes); err != nil {
		t.Fatal(err)
	}
	err := e.s.CopyFile(t.Context(), e.oper, e.ws, c, "/etc/a", "0644", false, 1, strings.NewReader("x"), time.Minute)
	if !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("no grant: %v", err)
	}
	if _, err := seed.Lstat("/etc/a"); err == nil {
		t.Fatal("a file was written without the grant")
	}
}

// With sudo the file goes to a fresh name in the home directory and one
// fixed command installs it; every argument is quoted, whatever dest holds,
// and the temporary file is removed when the install fails.
func TestCopyFileSudoQuoting(t *testing.T) {
	t.Parallel()
	for _, dest := range []string{"/tmp/a';id;'", "/tmp/$(id)", "/tmp/`id`", "/tmp/a b", "/tmp/a;b", "/tmp/-rf", "/tmp/a\\b"} {
		e, c, seed, d, rec := copyEnv(t, 0)
		body := "data"
		if err := e.s.CopyFile(t.Context(), e.oper, e.ws, c, dest, "0644", true, int64(len(body)), strings.NewReader(body),
			time.Minute); err != nil {
			t.Fatalf("%q: %v", dest, err)
		}
		d.mu.Lock()
		execs := append([]string(nil), d.execs...)
		d.mu.Unlock()
		if len(execs) != 1 {
			t.Fatalf("%q: %d commands: %v", dest, len(execs), execs)
		}
		left := leftovers(t, seed, filesHome)
		if len(left) != 1 {
			t.Fatalf("%q: temporary files %v", dest, left)
		}
		tmp := filesHome + "/" + left[0]
		want := "sudo -n install -T -m '0644' -- " + ShellQuote(tmp) + " " + ShellQuote(dest) + "; rc=$?; rm -f -- " +
			ShellQuote(tmp) + "; exit $rc"
		if execs[0] != want {
			t.Errorf("%q: command\n got %s\nwant %s", dest, execs[0], want)
		}
		// The quoted word is one shell argument: no unquoted quote remains
		// that could end it.
		if strings.Count(ShellQuote(dest), "'")%2 != 0 && !strings.Contains(dest, "'") {
			t.Errorf("%q: odd quoting", dest)
		}
		if got := rec.get(); len(got) != 1 || got[0] != tmp+":0600" {
			t.Errorf("%q: modes set %v", dest, got)
		}
		if got := readRemote(t, seed, tmp); got != body {
			t.Errorf("%q: temporary file holds %q", dest, got)
		}
	}
	// A failed install (no passwordless sudo, exit 1) is ErrCopyFailed and
	// the temporary file goes.
	e, c, seed, _, _ := copyEnv(t, 1)
	err := e.s.CopyFile(t.Context(), e.oper, e.ws, c, "/etc/a", "0644", true, 1, strings.NewReader("x"), time.Minute)
	if !errors.Is(err, ErrCopyFailed) {
		t.Fatalf("failed install: %v", err)
	}
	if l := leftovers(t, seed, filesHome); len(l) != 0 {
		t.Fatalf("temporary files left: %v", l)
	}
}

func TestShellQuote(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{"": `''`, "a": `'a'`, "a'b": `'a'\''b'`, "$(id)": `'$(id)'`, "'": `''\'''`} {
		if got := ShellQuote(in); got != want {
			t.Errorf("ShellQuote(%q) = %s, want %s", in, got, want)
		}
	}
	if _, ok := parseCopyMode("0777"); !ok {
		t.Error("0777 refused")
	}
	if m, ok := parseCopyMode("0000"); !ok || m != 0 || os.FileMode(0).String() == "" {
		t.Error("0000 refused")
	}
}
