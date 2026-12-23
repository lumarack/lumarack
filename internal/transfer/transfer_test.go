package transfer

import (
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// mem is a file system in memory: paths to contents, folders end in "/".
type mem struct {
	mu    sync.Mutex
	files map[string]string
	// block makes every download wait for its context.
	block bool
	fail  map[string]error
}

func newMem(files map[string]string) *mem { return &mem{files: files} }

func (m *mem) Join(dir, name string) string { return path.Join(dir, name) }

func (m *mem) List(_ context.Context, dir string) ([]Entry, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	prefix := strings.TrimSuffix(dir, "/") + "/"
	var out []Entry
	for p, c := range m.files {
		rest, ok := strings.CutPrefix(p, prefix)
		if !ok || rest == "" || strings.Contains(strings.TrimSuffix(rest, "/"), "/") {
			continue
		}
		e := Entry{Name: rest, Kind: KindFile, Size: int64(len(c))}
		if n, dir := strings.CutSuffix(rest, "/"); dir {
			e = Entry{Name: n, Kind: KindDir}
		}
		if c == "->" {
			e.Kind = "link"
		}
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b Entry) int { return strings.Compare(a.Name, b.Name) })
	return out, false, nil
}

func (m *mem) Mkdir(_ context.Context, dir, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files[path.Join(dir, name)+"/"] = ""
	return nil
}

func (m *mem) Download(ctx context.Context, dir, name string, open func(int64) (io.Writer, error)) error {
	if m.block {
		<-ctx.Done()
		return ctx.Err()
	}
	m.mu.Lock()
	c, ok := m.files[path.Join(dir, name)]
	err := m.fail[name]
	m.mu.Unlock()
	if !ok {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	w, err := open(int64(len(c)))
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, c)
	return err
}

func (m *mem) Upload(_ context.Context, dir, name string, size int64, overwrite bool, r io.Reader) error {
	p := path.Join(dir, name)
	m.mu.Lock()
	_, exists := m.files[p]
	err := m.fail["to:"+name]
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if exists && !overwrite {
		return ErrExists
	}
	var b bytes.Buffer
	if n, err := io.Copy(&b, io.LimitReader(r, size)); err != nil || n != size {
		return errors.Join(err, io.ErrUnexpectedEOF)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files[p] = b.String()
	return nil
}

func source() *mem {
	return newMem(map[string]string{
		"/s/a.txt": "new a", "/s/empty": "", "/s/dir/": "", "/s/dir/b": strings.Repeat("b", 1<<20),
		"/s/dir/sub/": "", "/s/dir/sub/c": "c", "/s/dir/link": "->", "/s/link": "->",
	})
}

func TestRun(t *testing.T) {
	t.Parallel()
	tests := []struct {
		conflict Conflict
		want     map[string]string
		skipped  int
		done     int
	}{
		{Overwrite, map[string]string{"/d/a.txt": "new a"}, 2, 4},
		{Skip, map[string]string{"/d/a.txt": "old a"}, 3, 3},
		{KeepBoth, map[string]string{"/d/a.txt": "old a", "/d/a (2).txt": "new a"}, 2, 4},
	}
	for _, tc := range tests {
		t.Run(string(tc.conflict), func(t *testing.T) {
			t.Parallel()
			from, to := source(), newMem(map[string]string{"/d/a.txt": "old a"})
			var last Progress
			p, err := Run(t.Context(), Request{From: from, FromDir: "/s", To: to, ToDir: "/d", Conflict: tc.conflict,
				Names: []string{"a.txt", "empty", "dir", "link"}}, func(p Progress) { last = p })
			if err != nil || p.Failed != 0 {
				t.Fatalf("%+v %v", p, err)
			}
			maps.Copy(tc.want, map[string]string{"/d/empty": "", "/d/dir/": "", "/d/dir/sub/": "", "/d/dir/sub/c": "c",
				"/d/dir/b": from.files["/s/dir/b"]})
			if !maps.Equal(to.files, tc.want) {
				t.Errorf("files %q", slices.Collect(maps.Keys(to.files)))
			}
			if p.Skipped != tc.skipped || p.FilesDone != tc.done || p.BytesDone != p.Bytes || last.FilesDone != tc.done {
				t.Errorf("progress %+v", p)
			}
		})
	}
}

// A file that cannot be copied is named, and the rest are copied.
func TestRunFailures(t *testing.T) {
	t.Parallel()
	from, to := source(), newMem(map[string]string{"/d/dir": "a file"})
	refused := errors.New("refused")
	from.fail = map[string]error{"a.txt": refused}
	to.fail = map[string]error{"to:c": refused}
	p, err := Run(t.Context(), Request{From: from, FromDir: "/s", To: to, ToDir: "/d", Conflict: Skip,
		Names: []string{"a.txt", "dir", "empty", "gone"}}, func(Progress) {})
	if err != nil || p.Failed != 3 || p.FilesDone != 1 {
		t.Fatalf("%+v %v", p, err)
	}
	p, err = Run(t.Context(), Request{From: from, FromDir: "/s", To: to, ToDir: "/e", Conflict: Skip,
		Names: []string{"dir", "a.txt"}, Fatal: func(err error) bool { return errors.Is(err, refused) }}, func(Progress) {})
	if !errors.Is(err, refused) || p.FilesDone != 1 {
		t.Fatalf("fatal: %+v %v", p, err)
	}
}

func TestRunTooDeep(t *testing.T) {
	t.Parallel()
	files := map[string]string{}
	p := "/s"
	for range MaxDepth + 2 {
		p += "/d"
		files[p+"/"] = ""
	}
	_, err := Run(t.Context(), Request{From: newMem(files), FromDir: "/s", To: newMem(map[string]string{}), ToDir: "/d",
		Conflict: Skip, Names: []string{"d"}}, func(Progress) {})
	if !errors.Is(err, ErrTooMany) {
		t.Fatal(err)
	}
}

func TestJobs(t *testing.T) {
	t.Parallel()
	q := NewJobs(nil)
	me := Owner{Session: "s", User: "u", Workspace: "w"}
	blocked := source()
	blocked.block = true
	add := func(o Owner) Job {
		j, err := q.Add(t.Context(), o, Request{From: blocked, FromDir: "/s", To: newMem(map[string]string{}), ToDir: "/d",
			Conflict: Skip, Names: []string{"a.txt"}}, "info")
		if err != nil {
			t.Fatal(err)
		}
		return j
	}
	first, second, third := add(me), add(me), add(me)
	if third.State != StateQueued || first.ID == second.ID {
		t.Fatalf("%+v", third)
	}
	other := Owner{Session: "s2", User: "u", Workspace: "w"}
	if len(q.List(other)) != 0 || q.Cancel(other, first.ID) {
		t.Fatal("another login reaches the job")
	}
	for _, j := range []Job{third, first} {
		if !q.Cancel(me, j.ID) {
			t.Fatal("not cancelled")
		}
	}
	for range 500 {
		if l := q.List(me); l[0].State == StateCancelled && l[2].State == StateCancelled {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	q.Clear(me)
	if l := q.List(me); len(l) != 1 || l[0].ID != second.ID || l[0].State != StateRunning {
		t.Fatalf("after clear: %+v", l)
	}
	q.EndSession("s")
	if len(q.List(me)) != 0 {
		t.Fatal("the session's jobs stayed")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	q.Close(ctx)
	if ctx.Err() != nil {
		t.Fatal("jobs did not end")
	}
	if _, err := q.Add(t.Context(), me, Request{}, nil); !errors.Is(err, ErrQueueFull) {
		t.Fatal(err)
	}
}

// Many folders that exist on both sides count against the job's limit, and
// two names that are one on the destination do not replace each other.
func TestRunBounds(t *testing.T) {
	t.Parallel()
	from, to := map[string]string{"/s/d/": ""}, map[string]string{"/d/d/": ""}
	for i := range MaxItems + 1 {
		from["/s/d/"+strconv.Itoa(i)+"/"], to["/d/d/"+strconv.Itoa(i)+"/"] = "", ""
	}
	if _, err := Run(t.Context(), Request{From: newMem(from), FromDir: "/s", To: newMem(to), ToDir: "/d", Conflict: Skip,
		Names: []string{"d"}}, func(Progress) {}); !errors.Is(err, ErrTooMany) {
		t.Error(err)
	}
	dst := newMem(map[string]string{})
	p, err := Run(t.Context(), Request{From: newMem(map[string]string{"/s/a": "1", "/s/A": "2"}), FromDir: "/s",
		To: folding{dst}, ToDir: "/d", Conflict: Overwrite, Names: []string{"a", "A"}}, func(Progress) {})
	if err != nil || p.FilesDone != 1 || p.Failed != 1 {
		t.Errorf("%+v %v", p, err)
	}
}

type folding struct{ *mem }

func (folding) Key(name string) string { return strings.ToUpper(name) }
