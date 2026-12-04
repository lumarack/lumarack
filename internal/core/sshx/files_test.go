package sshx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"strings"
	"testing"

	"github.com/pkg/sftp"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

const filesHome = "/home/root"

// filesEnv serves an in-memory SFTP file system on the env's pinned
// endpoint, with filesHome as the home directory.
func filesEnv(t *testing.T) (*env, *sftp.Client) {
	t.Helper()
	h := sftp.InMemHandler()
	e, _ := terminalEnv(t, &device{files: &h, home: filesHome})
	seed := direct(t, h)
	for _, d := range []string{"/home", filesHome, "/etc"} {
		if err := seed.Mkdir(d); err != nil {
			t.Fatal(err)
		}
	}
	return e, seed
}

// direct is an SFTP client on h without SSH, to seed and inspect files.
func direct(t *testing.T, h sftp.Handlers) *sftp.Client {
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

func writeFile(t *testing.T, c *sftp.Client, p, content string) {
	t.Helper()
	f, err := c.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(f, content); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func (e *env) files(t *testing.T, actor string) *Files {
	t.Helper()
	f, err := e.s.OpenFiles(t.Context(), actor, e.ws, e.host.ID, e.ep.ID)
	if err != nil {
		t.Fatalf("open files: %v", err)
	}
	t.Cleanup(func() { _ = f.Close(EndClientClosed) })
	return f
}

func download(t *testing.T, f *Files, p string) (string, string, error) {
	t.Helper()
	var buf bytes.Buffer
	var name string
	_, err := f.Download(t.Context(), p, func(n string, _ int64) (io.Writer, error) {
		name = n
		return &buf, nil
	})
	return name, buf.String(), err
}

// One connection serves a listing, an upload and a download; every event
// carries its connection ID, and none carries file contents or entries.
func TestFilesRoundTrip(t *testing.T) {
	t.Parallel()
	e, seed := filesEnv(t)
	writeFile(t, seed, filesHome+"/notes.txt", "hi")
	if err := seed.Symlink("/etc", filesHome+"/conf"); err != nil {
		t.Fatal(err)
	}
	seq := e.lastSeq(t)
	f := e.files(t, e.oper)
	if f.Home != filesHome {
		t.Fatalf("home %q", f.Home)
	}
	l, err := f.List(t.Context(), "")
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if l.Path != filesHome || len(l.Entries) != 2 || l.Truncated {
		t.Fatalf("listing %+v", l)
	}
	if c := l.Entries[0]; c.Name != "conf" || c.Kind != "link" || c.Target != "/etc" || c.TargetKind != "dir" {
		t.Errorf("link %+v", c)
	}
	if n := l.Entries[1]; n.Name != "notes.txt" || n.Kind != "file" || n.Size != 2 {
		t.Errorf("file %+v", n)
	}
	// Following the link lists the directory it points to, by its path.
	if l, err := f.List(t.Context(), filesHome+"/conf"); err != nil || l.Path != "/etc" {
		t.Fatalf("via link: %+v, %v", l, err)
	}

	const marker = "MARKER-5d2a"
	p, n, err := f.Upload(t.Context(), filesHome, "up.bin", int64(len(marker)), false, strings.NewReader(marker))
	if err != nil || p != filesHome+"/up.bin" || n != int64(len(marker)) {
		t.Fatalf("upload: %q %d %v", p, n, err)
	}
	name, got, err := download(t, f, p)
	if err != nil || name != "up.bin" || got != marker {
		t.Fatalf("download: %q %q %v", name, got, err)
	}
	if err := f.Close(EndIdle); err != nil {
		t.Fatal(err)
	}

	evs := e.eventsAfter(t, seq)
	want := []string{ActionConnect, ActionFiles, ActionList, ActionList, ActionUpload, ActionDownload, ActionFiles}
	if len(evs) != len(want) {
		t.Fatalf("events %+v", evs)
	}
	for i, ev := range evs {
		if ev.action != want[i] || ev.result != "success" {
			t.Errorf("event %d: %s %s", i, ev.action, ev.result)
		}
		if ev.details["connection"] != f.Connection {
			t.Errorf("%s: connection %v", ev.action, ev.details["connection"])
		}
		if strings.Contains(ev.raw, marker) || strings.Contains(ev.raw, "notes.txt") {
			t.Errorf("%s leaks content or entries: %s", ev.action, ev.raw)
		}
	}
	if d := evs[3].details; d["path"] != filesHome+"/conf" || d["resolved"] != "/etc" {
		t.Errorf("list event %v", d)
	}
	if d := evs[4].details; d["path"] != p || d["size"] != float64(len(marker)) || d["bytes"] != float64(len(marker)) {
		t.Errorf("upload event %v", d)
	}
	end := evs[6].details
	if end["phase"] != "end" || end["reason"] != "idle" || end["lists"] != float64(2) || end["uploads"] != float64(1) ||
		end["downloads"] != float64(1) {
		t.Errorf("end event %v", end)
	}
}

func TestValidPath(t *testing.T) {
	t.Parallel()
	good := []string{"/", "/etc", "/home/root/a b.txt", "/über/ü", "/a/.hidden", "/a/...", "/" + strings.Repeat("a", 255)}
	for _, p := range good {
		if err := ValidPath(p); err != nil {
			t.Errorf("%q refused", p)
		}
	}
	bad := []string{"", "etc", "./etc", "/etc/", "//etc", "/etc//x", "/etc/..", "/../etc", "/./etc", "/a\x00b",
		"/a\nb", "/a\x1b[31m", "/a\x7f", "/a\u0085", "/a\u202eb", "/a\u200bb", "/\xff", "/" + strings.Repeat("a", 256),
		"/" + strings.Repeat("a/", MaxPathBytes/2)}
	for _, p := range bad {
		if err := ValidPath(p); !errors.Is(err, ErrBadPath) {
			t.Errorf("%q accepted", p)
		}
	}
	for _, n := range []string{"a/b", "..", ".", ""} {
		if err := ValidName(n); err == nil {
			t.Errorf("name %q accepted", n)
		}
	}
}

func FuzzValidPath(f *testing.F) {
	for _, s := range []string{"/", "/etc", "/a/../b", "/a\x00"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		if ValidPath(p) != nil {
			return
		}
		for _, c := range strings.Split(p, "/")[1:] {
			if p != "/" && (c == "" || c == "." || c == "..") {
				t.Fatalf("accepted %q", p)
			}
		}
		if strings.ContainsAny(p, "\x00\n\r") || len(p) > MaxPathBytes {
			t.Fatalf("accepted %q", p)
		}
	})
}

// Bad paths are refused and audited before any SFTP session opens.
func TestFilesBadPaths(t *testing.T) {
	t.Parallel()
	e, _ := filesEnv(t)
	f := e.files(t, e.oper)
	seq := e.lastSeq(t)
	if _, err := f.List(t.Context(), "/etc/../root"); !errors.Is(err, ErrBadPath) {
		t.Errorf("list: %v", err)
	}
	if _, _, err := download(t, f, "/"); !errors.Is(err, ErrBadPath) {
		t.Errorf("download /: %v", err)
	}
	if _, _, err := f.Upload(t.Context(), filesHome, "../x", 1, false, strings.NewReader("x")); !errors.Is(err, ErrBadPath) {
		t.Errorf("upload name: %v", err)
	}
	if _, _, err := f.Upload(t.Context(), filesHome, "x", MaxUploadSize+1, false, strings.NewReader("x")); !errors.Is(err, ErrUploadSize) {
		t.Errorf("upload size: %v", err)
	}
	evs := e.eventsAfter(t, seq)
	if len(evs) != 4 {
		t.Fatalf("events %+v", evs)
	}
	for i, code := range []string{"bad_path", "bad_path", "bad_path", "too_large"} {
		if evs[i].result != "failure" || evs[i].details["error"] != code {
			t.Errorf("event %d: %s %v", i, evs[i].result, evs[i].details)
		}
	}
	if !strings.Contains(evs[2].raw, `\"`) && !strings.Contains(evs[2].details["path"].(string), `"`) {
		t.Errorf("invalid path not quoted: %v", evs[2].details["path"])
	}
}

// Only regular files download; links are followed to them.
func TestFilesDownloadRegularOnly(t *testing.T) {
	t.Parallel()
	e, seed := filesEnv(t)
	writeFile(t, seed, "/etc/passwd", "root:x:0:0")
	if err := seed.Symlink("/etc/passwd", filesHome+"/pw"); err != nil {
		t.Fatal(err)
	}
	if err := seed.Symlink("/etc", filesHome+"/conf"); err != nil {
		t.Fatal(err)
	}
	f := e.files(t, e.oper)
	if name, got, err := download(t, f, filesHome+"/pw"); err != nil || name != "pw" || got != "root:x:0:0" {
		t.Fatalf("via link: %q %q %v", name, got, err)
	}
	for _, p := range []string{"/etc", filesHome + "/conf"} {
		if _, _, err := download(t, f, p); !errors.Is(err, ErrNotRegular) {
			t.Errorf("%s: %v", p, err)
		}
	}
	if _, _, err := download(t, f, "/nope"); !errors.Is(err, ErrNoSuchFile) {
		t.Errorf("missing: %v", err)
	}
	if _, err := f.List(t.Context(), "/etc/passwd"); !errors.Is(err, ErrNotDirectory) {
		t.Errorf("list a file: %v", err)
	}
}

// An existing name needs overwrite, only a regular file is overwritten,
// and a short upload removes the file it created.
func TestFilesUploadRules(t *testing.T) {
	t.Parallel()
	e, seed := filesEnv(t)
	writeFile(t, seed, filesHome+"/a.txt", "old")
	if err := seed.Symlink("/etc", filesHome+"/conf"); err != nil {
		t.Fatal(err)
	}
	f := e.files(t, e.oper)
	if _, _, err := f.Upload(t.Context(), filesHome, "a.txt", 3, false, strings.NewReader("new")); !errors.Is(err, ErrExists) {
		t.Fatalf("no overwrite: %v", err)
	}
	if _, _, err := f.Upload(t.Context(), filesHome, "a.txt", 3, true, strings.NewReader("new")); err != nil {
		t.Fatalf("overwrite: %v", err)
	}
	if _, got, _ := download(t, f, filesHome+"/a.txt"); got != "new" {
		t.Errorf("content %q", got)
	}
	if _, _, err := f.Upload(t.Context(), filesHome, "conf", 1, true, strings.NewReader("x")); !errors.Is(err, ErrNotRegular) {
		t.Errorf("overwrite a link: %v", err)
	}
	seq := e.lastSeq(t)
	if _, _, err := f.Upload(t.Context(), filesHome, "short", 10, false, strings.NewReader("abc")); !errors.Is(err, ErrShortUpload) {
		t.Fatalf("short: %v", err)
	}
	if _, err := seed.Lstat(filesHome + "/short"); err == nil {
		t.Error("partial file left")
	}
	ev := e.eventsAfter(t, seq)[0]
	if ev.result != "failure" || ev.details["error"] != "short" || ev.details["removed"] != true {
		t.Errorf("event %v", ev.details)
	}
	// An empty file uploads.
	if _, n, err := f.Upload(t.Context(), "/", "empty", 0, false, strings.NewReader("")); err != nil || n != 0 {
		t.Errorf("empty: %d %v", n, err)
	}
}

// Unsafe remote names are flagged and shown without control characters.
func TestFilesUnsafeNames(t *testing.T) {
	t.Parallel()
	e, seed := filesEnv(t)
	writeFile(t, seed, filesHome+"/evil\x1b[31m\u202e.txt", "x")
	f := e.files(t, e.oper)
	l, err := f.List(t.Context(), filesHome)
	if err != nil || len(l.Entries) != 1 {
		t.Fatalf("list %+v %v", l, err)
	}
	en := l.Entries[0]
	if !en.Unsafe || strings.ContainsAny(en.Name, "\x1b\u202e") || !strings.HasPrefix(en.Name, "evil") {
		t.Errorf("entry %+v", en)
	}
}

// A listing stops at its byte bound and says it was truncated.
func TestFilesListBound(t *testing.T) {
	t.Parallel()
	e, seed := filesEnv(t)
	for i := range 1000 {
		writeFile(t, seed, fmt.Sprintf("%s/f%05d", filesHome, i), "")
	}
	e.s.listBytes = 30 << 10
	f := e.files(t, e.oper)
	l, err := f.List(t.Context(), filesHome)
	if err != nil || !l.Truncated || len(l.Entries) == 0 || len(l.Entries) >= 1000 {
		t.Fatalf("listing %d entries, truncated %v, %v", len(l.Entries), l.Truncated, err)
	}
}

// Closing aborts a running upload with the close reason, removes nothing
// it cannot reach, and later operations get ErrFilesClosed.
func TestFilesCloseAbortsTransfer(t *testing.T) {
	t.Parallel()
	e, _ := filesEnv(t)
	f := e.files(t, e.oper)
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	done := make(chan error, 1)
	go func() {
		_, _, err := f.Upload(t.Context(), filesHome, "big", 1<<20, false, pr)
		done <- err
	}()
	if _, err := pw.Write(make([]byte, 64<<10)); err != nil {
		t.Fatal(err)
	}
	seq := e.lastSeq(t)
	if err := f.Close(EndAccessRevoked); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil {
		t.Fatal("upload survived close")
	}
	evs := e.eventsAfter(t, seq)
	if len(evs) != 2 || evs[0].action != ActionUpload || evs[0].details["error"] != "access_revoked" ||
		evs[1].action != ActionFiles || evs[1].details["reason"] != "access_revoked" {
		t.Fatalf("events %+v", evs)
	}
	if _, err := f.List(t.Context(), ""); !errors.Is(err, ErrFilesClosed) {
		t.Errorf("after close: %v", err)
	}
}

// lostReply creates the files it is asked to open for writing, then holds
// the reply to an open of lostName until release closes.
type lostReply struct {
	sftp.FileWriter
	created, release chan struct{}
	content          string // written to the file before the reply is held
}

const lostName = "lost"

func (l lostReply) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	w, err := l.FileWriter.Filewrite(r)
	if path.Base(r.Filepath) == lostName {
		if err == nil && l.content != "" {
			_, _ = w.WriteAt([]byte(l.content), 0)
		}
		close(l.created)
		<-l.release
	}
	return w, err
}

// An upload whose open created the file but whose reply was lost treats
// the file as a failed transfer's: removed while the connection runs,
// kept once it closed or once it is no longer empty, and recorded either
// way.
func TestFilesUploadLostOpenReply(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name            string
		closeConn, kept bool
		content         string
	}{
		{"running", false, false, ""},
		{"closed", true, true, ""},
		{"not empty", false, true, "someone else's"},
	} {
		closeConn := tc.closeConn
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := sftp.InMemHandler()
			seed := direct(t, h)
			for _, d := range []string{"/home", filesHome} {
				if err := seed.Mkdir(d); err != nil {
					t.Fatal(err)
				}
			}
			l := lostReply{FileWriter: h.FilePut, created: make(chan struct{}), release: make(chan struct{}), content: tc.content}
			t.Cleanup(func() { close(l.release) })
			dh := h
			dh.FilePut = l
			e, _ := terminalEnv(t, &device{files: &dh, home: filesHome})
			f := e.files(t, e.oper)
			seq := e.lastSeq(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				_, _, err := f.Upload(ctx, filesHome, lostName, 1, false, strings.NewReader("x"))
				done <- err
			}()
			<-l.created
			want := "cancelled"
			if closeConn {
				want = string(EndAccessRevoked)
				if err := f.Close(EndAccessRevoked); err != nil {
					t.Fatal(err)
				}
			} else {
				cancel()
			}
			if err := <-done; err == nil {
				t.Fatal("upload succeeded")
			}
			ev := e.eventsAfter(t, seq)[0]
			if ev.action != ActionUpload || ev.details["error"] != want || ev.details["removed"] != !tc.kept {
				t.Errorf("event %v", ev.details)
			}
			if _, err := seed.Lstat(filesHome + "/" + lostName); (err == nil) != tc.kept {
				t.Errorf("file left %v, want %v", err == nil, tc.kept)
			}
		})
	}
}

// Recheck refuses once the user lost connect or a pin was reset.
func TestFilesRecheck(t *testing.T) {
	t.Parallel()
	e, _ := filesEnv(t)
	f := e.files(t, e.oper)
	if err := f.Recheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := e.rbac.SetMembership(t.Context(), "actor", e.oper, e.ws, rbac.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if err := f.Recheck(t.Context()); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer: %v", err)
	}
	if err := e.s.ResetHostKey(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.s.recheck(t.Context(), e.admin, e.ws, f.client); !errors.Is(err, ErrPinRevoked) {
		t.Fatalf("after reset: %v", err)
	}
}

// A viewer cannot open, and a device without SFTP is refused and audited.
func TestFilesRefusals(t *testing.T) {
	t.Parallel()
	e, _ := filesEnv(t)
	if _, err := e.s.OpenFiles(t.Context(), e.viewer, e.ws, e.host.ID, e.ep.ID); !errors.Is(err, rbac.ErrForbidden) {
		t.Errorf("viewer: %v", err)
	}
	e2, _ := terminalEnv(t, &device{})
	if _, err := e2.s.OpenFiles(t.Context(), e2.oper, e2.ws, e2.host.ID, e2.ep.ID); !errors.Is(err, ErrSFTPRefused) {
		t.Fatalf("no sftp: %v", err)
	}
	ev := e2.wantEvent(t, ActionFiles, "failure")
	if ev.details["error"] != ErrSFTPRefused.Error() {
		t.Errorf("event %v", ev.details)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := e.s.OpenFiles(ctx, e.oper, e.ws, e.host.ID, e.ep.ID); err == nil {
		t.Error("cancelled open succeeded")
	}
}

func TestFilesFormatsAsIDs(t *testing.T) {
	t.Parallel()
	e, _ := filesEnv(t)
	f := e.files(t, e.oper)
	if s := f.String(); !strings.Contains(s, f.Connection) || strings.Contains(s, "client") {
		t.Errorf("String %q", s)
	}
}

// A device's error status keeps only its code, never its text (X4).
func TestFileErrorDropsDeviceText(t *testing.T) {
	t.Parallel()
	err := fileError(&sftp.StatusError{Code: 4})
	if !errors.Is(err, ErrRemoteFailure) || strings.Contains(err.Error(), "sftp:") {
		t.Fatalf("%v", err)
	}
	if c := errorCode(t.Context(), err); c != "remote_failure" {
		t.Errorf("code %q", c)
	}
}
