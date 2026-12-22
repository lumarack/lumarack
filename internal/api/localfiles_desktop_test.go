//go:build desktop

package api

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pkg/sftp"

	"github.com/lumarack/lumarack/internal/localfs"
	"github.com/lumarack/lumarack/internal/transfer"
)

// fakeLocalFiles is one folder of this computer, opened as if the user had
// chosen it.
type fakeLocalFiles struct {
	l       *localfs.FS
	folder  LocalFolder
	closed  int
	entries []LocalEntry
}

func (f *fakeLocalFiles) Choose(context.Context, string) (LocalFolder, bool, error) {
	return f.folder, true, nil
}
func (f *fakeLocalFiles) Folders() []LocalFolder { return []LocalFolder{f.folder} }
func (f *fakeLocalFiles) Remove(string)          {}
func (f *fakeLocalFiles) CloseAll()              { f.closed++ }
func (f *fakeLocalFiles) Entries(string, string) ([]LocalEntry, bool, error) {
	return f.entries, false, nil
}
func (f *fakeLocalFiles) Mkdir(ctx context.Context, _, dir, name string) error {
	return f.l.Mkdir(ctx, dir, name)
}
func (f *fakeLocalFiles) Rename(_, dir, name, to string) error { return f.l.Rename(dir, name, to) }
func (f *fakeLocalFiles) Delete(_ context.Context, _, _, dir, name string, recursive bool) error {
	return f.l.Delete(dir, name, recursive)
}
func (f *fakeLocalFiles) FS(id string) (transfer.FS, error) {
	if id != f.folder.ID {
		return nil, localfs.ErrNoFolder
	}
	return f.l, nil
}
func (f *fakeLocalFiles) Code(error) string { return "" }

// Files go between a folder of this computer and a host, both ways, and
// nothing of it works while the vault is locked (R0.11, T126).
func TestDesktopFileTransfers(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	folders := localfs.New("")
	t.Cleanup(folders.CloseAll)
	opened, err := folders.Add(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	l, err := folders.FS(opened.ID)
	if err != nil {
		t.Fatal(err)
	}
	local := &fakeLocalFiles{l: l, folder: LocalFolder(opened)}
	th := newTerminalHarness(t)
	dt := newDesktopTerminalAs(t, th, th.root, func(c *Config) { c.LocalFiles = local })
	seal := func(sealed bool) {
		d := dt.s.cfg.Desktop.(*fakeDesktop)
		d.mu.Lock()
		defer d.mu.Unlock()
		d.unsealed = !sealed
	}
	rec := dt.call(t, http.MethodGet, "/api/desktop/files/folders", "")
	if rec.Code != http.StatusLocked {
		t.Fatalf("sealed: %d %s", rec.Code, rec.Body)
	}
	seal(false)
	if rec = dt.call(t, http.MethodPost, "/api/desktop/files/folders", "{}"); rec.Code != http.StatusCreated {
		t.Fatalf("choose: %d %s", rec.Code, rec.Body)
	}

	// The host's files.
	seed := newSeed(t, th.shell.files)
	for _, d := range []string{"/home", "/home/root"} {
		if err := seed.Mkdir(d); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "up.txt"), []byte("from here"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := "/api/workspaces/" + th.a.ID + "/hosts/" + th.host.ID + "/endpoints/" + th.ep.ID + "/sftp/transfers"
	run := func(body string) jobJSON {
		t.Helper()
		rec := dt.call(t, http.MethodPost, base, body)
		var job jobJSON
		if rec.Code != http.StatusAccepted || json.Unmarshal(rec.Body.Bytes(), &job) != nil {
			t.Fatalf("start: %d %s", rec.Code, rec.Body)
		}
		for range 500 {
			rec = dt.call(t, http.MethodGet, "/api/workspaces/"+th.a.ID+"/transfers", "")
			var out struct{ Transfers []jobJSON }
			if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			for _, j := range out.Transfers {
				if j.ID == job.ID && j.State != "queued" && j.State != "running" {
					return j
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("the transfer did not finish")
		return job
	}
	peer := `"peer":{"folder":"` + opened.ID + `","dir":""},"conflict":"skip"`
	if j := run(`{"dir":"/home/root","names":["up.txt"],"receive":true,` + peer + `}`); j.State != "done" || j.BytesDone != 9 {
		t.Fatalf("to the host: %+v", j)
	}
	f, err := seed.Create("/home/root/down.txt")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(f, "from there")
	_ = f.Close()
	if j := run(`{"dir":"/home/root","names":["down.txt"],` + peer + `}`); j.State != "done" {
		t.Fatalf("from the host: %+v", j)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "down.txt")); err != nil || string(b) != "from there" { // #nosec G304
		t.Fatalf("%q %v", b, err)
	}
	if j := run(`{"dir":"/home/root","names":["gone"],` + peer + `}`); j.State != "failed" || j.Failures[0].Code != "no_such_file" {
		t.Fatalf("missing: %+v", j)
	}

	dt.s.endLocal("x")
	if local.closed == 0 {
		t.Error("lock left the folders open")
	}
}

// newSeed is an SFTP client on h without SSH.
func newSeed(t *testing.T, h sftp.Handlers) *sftp.Client {
	t.Helper()
	a, b := net.Pipe()
	srv := sftp.NewRequestServer(a, h)
	go func() { _ = srv.Serve() }()
	c, err := sftp.NewClientPipe(b, b)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(); _ = srv.Close() })
	return c
}
