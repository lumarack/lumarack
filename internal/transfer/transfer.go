// Package transfer copies files and folders between two file systems, such
// as two hosts over SFTP or a host and a folder of this computer (R0.11,
// T129, T130). Data is streamed through memory. It knows nothing about
// HTTP, permissions or auditing: the file systems it is given do their own.
package transfer

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
	"time"
)

// Limits of one job.
const (
	// MaxItems is the most files and folders one job copies.
	MaxItems = 10000
	// MaxDepth is how deep a job follows folders.
	MaxDepth = 32
	// maxListed bounds the entries of all listings of one job, both sides.
	maxListed = 10 * MaxItems
	// MaxJobBytes is the most one job copies, as listed at its start.
	MaxJobBytes = 64 << 30
	// grownAllowance is how much larger than listed a file may be when it
	// is read.
	grownAllowance = 64 << 20
	// listAfter bounds one listing or new folder, planAfter all of the
	// walk before the copy.
	listAfter = 60 * time.Second
	planAfter = 10 * time.Minute
	// maxFailures is how many failed names a job keeps.
	maxFailures = 20
	// stallAfter ends a file that moved no data for this long.
	stallAfter = 60 * time.Second
	// fileMax bounds one file.
	fileMax = 2 * time.Hour
	// keepBothTries bounds the search for a free name.
	keepBothTries = 100
)

// Kinds of an Entry.
const (
	KindFile = "file"
	KindDir  = "dir"
)

// Conflict is what happens when the destination has a file of that name.
// Folders are always merged.
type Conflict string

// The conflict policies.
const (
	Overwrite Conflict = "overwrite"
	Skip      Conflict = "skip"
	KeepBoth  Conflict = "keep_both"
)

// Valid reports whether c is a known policy.
func (c Conflict) Valid() bool { return c == Overwrite || c == Skip || c == KeepBoth }

var (
	// ErrExists is returned by Mkdir and Upload for a name that is taken.
	ErrExists = errors.New("a file with that name exists")
	// ErrTooMany is a job over MaxItems or MaxDepth.
	ErrTooMany = errors.New("too many files or folders for one transfer")
	// ErrNotFound is a source name that is not there.
	ErrNotFound = errors.New("no such file or folder")
	// ErrChanged is a source file that is far larger than it was listed.
	ErrChanged = errors.New("the file changed while it was copied")
	errStalled = errors.New("the transfer stalled")
)

// Entry is one file or folder. Unsafe marks a name that may not be used:
// its Name is for showing only.
type Entry struct {
	Name   string
	Kind   string // "file", "dir", "link" or "other"
	Size   int64
	Unsafe bool
}

// FS is one side of a transfer. Directories are named as the file system
// names them; Join makes the name of a folder below one.
type FS interface {
	List(ctx context.Context, dir string) (entries []Entry, truncated bool, err error)
	Join(dir, name string) string
	// Mkdir makes a folder, or returns ErrExists.
	Mkdir(ctx context.Context, dir, name string) error
	// Download writes the file's contents to the writer that open returns
	// for its size.
	Download(ctx context.Context, dir, name string, open func(size int64) (io.Writer, error)) error
	// Upload writes size bytes of r as the file. Without overwrite it
	// returns ErrExists for a name that is taken.
	Upload(ctx context.Context, dir, name string, size int64, overwrite bool, r io.Reader) error
}

// Folder is implemented by a file system on which different names are one
// name, such as Windows' own.
type Folder interface {
	Key(name string) string
}

func (j *run) key(name string) string {
	if f, ok := j.req.To.(Folder); ok {
		return f.Key(name)
	}
	return name
}

// Failure is one file or folder that was not copied.
type Failure struct {
	Name string
	Err  error
}

// Progress is how far a job is.
type Progress struct {
	Files, FilesDone int
	Bytes, BytesDone int64
	// Skipped counts files left alone: by the conflict policy, and links,
	// special files and names that may not be used.
	Skipped int
	// Failed counts what failed; Failures keeps the first of them.
	Failed   int
	Failures []Failure
	// Current is the name being copied.
	Current string
}

// Request is one job: Names in FromDir are copied into ToDir.
type Request struct {
	From    FS
	FromDir string
	Names   []string
	To      FS
	ToDir   string
	// Conflict says what happens to a file that is there already.
	Conflict Conflict
	// Fatal says that an error ends the job: the connection is gone.
	Fatal func(error) bool
}

type item struct {
	fromDir, toDir string
	name, toName   string
	dir            bool
	size           int64
	overwrite      bool
}

type run struct {
	req Request
	// report is told the progress after every change.
	report func(Progress)
	p      Progress
	items  []item
	// taken holds the names of destination folders that were listed.
	taken map[string]map[string]Entry
	// mine holds the destination names this job itself writes.
	mine map[string]bool
	// seen counts the source entries visited, listed all entries listed.
	seen, listed int
}

// list is one bounded listing.
func (j *run) list(ctx context.Context, side FS, dir string) ([]Entry, bool, error) {
	lctx, cancel := context.WithTimeout(ctx, listAfter)
	defer cancel()
	entries, truncated, err := side.List(lctx, dir)
	if j.listed += len(entries) + 1; j.listed > maxListed {
		return nil, false, ErrTooMany
	}
	return entries, truncated, err
}

// Run copies what r names and reports progress. It returns the final
// progress, and an error when the job ended early.
func Run(ctx context.Context, r Request, report func(Progress)) (Progress, error) {
	j := &run{req: r, report: report, taken: map[string]map[string]Entry{}, mine: map[string]bool{}}
	pctx, cancel := context.WithTimeout(ctx, planAfter)
	err := j.plan(pctx)
	cancel()
	if err == nil {
		j.tell()
		err = j.copyAll(ctx)
	}
	j.p.Current = ""
	j.tell()
	return j.p, err
}

func (j *run) tell() {
	p := j.p
	p.Failures = append([]Failure(nil), j.p.Failures...)
	j.report(p)
}

func (j *run) fail(name string, err error) {
	j.p.Failed++
	if len(j.p.Failures) < maxFailures {
		j.p.Failures = append(j.p.Failures, Failure{Name: name, Err: err})
	}
}

func (j *run) fatal(ctx context.Context, err error) bool {
	return ctx.Err() != nil || j.req.Fatal != nil && j.req.Fatal(err)
}

// plan walks the source and decides every name before anything is copied.
func (j *run) plan(ctx context.Context) error {
	entries, truncated, err := j.list(ctx, j.req.From, j.req.FromDir)
	if err != nil {
		return fmt.Errorf("listing the source: %w", err)
	}
	byName := map[string]Entry{}
	for _, e := range entries {
		if !e.Unsafe {
			byName[e.Name] = e
		}
	}
	for _, n := range j.req.Names {
		e, ok := byName[n]
		if !ok {
			if truncated {
				return ErrTooMany
			}
			j.fail(n, ErrNotFound)
			continue
		}
		if err := j.add(ctx, j.req.FromDir, j.req.ToDir, e, 0); err != nil {
			return err
		}
	}
	return nil
}

// existing is the destination folder's names, listed once.
func (j *run) existing(ctx context.Context, dir string) (map[string]Entry, error) {
	if m, ok := j.taken[dir]; ok {
		return m, nil
	}
	entries, truncated, err := j.list(ctx, j.req.To, dir)
	if err != nil {
		return nil, err
	}
	if truncated {
		return nil, ErrTooMany
	}
	m := map[string]Entry{}
	for _, e := range entries {
		m[j.key(e.Name)] = e
	}
	j.taken[dir] = m
	return m, nil
}

func (j *run) add(ctx context.Context, fromDir, toDir string, e Entry, depth int) error {
	// Every entry counts, whatever becomes of it.
	if j.seen++; j.seen > MaxItems || depth > MaxDepth {
		return ErrTooMany
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Links are never followed: they could lead anywhere, or back here.
	if e.Unsafe || e.Kind != KindFile && e.Kind != KindDir {
		j.p.Skipped++
		return nil
	}
	there, err := j.existing(ctx, toDir)
	if err != nil {
		if j.fatal(ctx, err) || errors.Is(err, ErrTooMany) {
			return err
		}
		j.fail(e.Name, err)
		return nil
	}
	old, exists := there[j.key(e.Name)]
	it := item{fromDir: fromDir, toDir: toDir, name: e.Name, toName: e.Name, dir: e.Kind == KindDir, size: max(e.Size, 0)}
	if it.dir {
		if exists && old.Kind != KindDir {
			j.fail(e.Name, ErrExists)
			return nil
		}
		from, to := j.req.From.Join(fromDir, e.Name), j.req.To.Join(toDir, e.Name)
		children, truncated, err := j.list(ctx, j.req.From, from)
		if err != nil {
			if j.fatal(ctx, err) {
				return err
			}
			j.fail(e.Name, err)
			return nil
		}
		if truncated {
			return ErrTooMany
		}
		if !exists {
			there[j.key(e.Name)] = Entry{Name: e.Name, Kind: KindDir}
			j.items = append(j.items, it)
			j.taken[to] = map[string]Entry{}
		}
		for _, c := range children {
			if err := j.add(ctx, from, to, c, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	// Two source names that are one name on the destination do not
	// overwrite each other.
	twice := exists && j.mine[j.req.To.Join(toDir, j.key(e.Name))]
	if twice && j.req.Conflict != KeepBoth {
		j.fail(e.Name, ErrExists)
		return nil
	}
	if exists {
		switch {
		case j.req.Conflict == Skip:
			j.p.Skipped++
			return nil
		case j.req.Conflict == KeepBoth:
			name, ok := freeName(there, e.Name, j.key)
			if !ok {
				j.fail(e.Name, ErrExists)
				return nil
			}
			it.toName = name
		case old.Kind != KindFile:
			j.fail(e.Name, ErrExists)
			return nil
		default:
			it.overwrite = true
		}
	}
	there[j.key(it.toName)] = Entry{Name: it.toName, Kind: KindFile}
	j.mine[j.req.To.Join(toDir, j.key(it.toName))] = true
	j.items = append(j.items, it)
	j.p.Files++
	if j.p.Bytes += it.size; j.p.Bytes > MaxJobBytes || it.size > MaxJobBytes {
		return ErrTooMany
	}
	return nil
}

// freeName is "name (2).ext" and so on.
func freeName(taken map[string]Entry, name string, key func(string) string) (string, bool) {
	ext := path.Ext(name)
	if ext == name { // a name such as ".profile"
		ext = ""
	}
	stem := strings.TrimSuffix(name, ext)
	for n := 2; n < 2+keepBothTries; n++ {
		c := stem + " (" + strconv.Itoa(n) + ")" + ext
		if _, ok := taken[key(c)]; !ok {
			return c, true
		}
	}
	return "", false
}

func (j *run) copyAll(ctx context.Context) error {
	// Folders that could not be made: nothing is copied into them.
	broken := map[string]bool{}
	for _, it := range j.items {
		if err := ctx.Err(); err != nil {
			return err
		}
		if broken[it.toDir] {
			if it.dir {
				broken[j.req.To.Join(it.toDir, it.name)] = true
			} else {
				j.fail(it.name, ErrNotFound)
			}
			continue
		}
		j.p.Current = it.toName
		j.tell()
		var err error
		if it.dir {
			mctx, cancel := context.WithTimeout(ctx, listAfter)
			if err = j.req.To.Mkdir(mctx, it.toDir, it.toName); errors.Is(err, ErrExists) {
				err = nil
			}
			cancel()
			if err != nil {
				broken[j.req.To.Join(it.toDir, it.toName)] = true
			}
		} else {
			err = j.copyFile(ctx, it)
		}
		switch {
		case err == nil && !it.dir:
			j.p.FilesDone++
		case err == nil:
		case j.fatal(ctx, err):
			return err
		default:
			j.fail(it.name, err)
		}
		j.tell()
	}
	return nil
}

// copyFile streams one file through a pipe.
func (j *run) copyFile(parent context.Context, it item) error {
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	limit := time.AfterFunc(fileMax, func() { cancel(errStalled) })
	defer limit.Stop()
	stall := time.AfterFunc(stallAfter, func() { cancel(errStalled) })
	defer stall.Stop()

	pr, pw := io.Pipe()
	stop := context.AfterFunc(ctx, func() {
		_ = pr.CloseWithError(context.Cause(ctx))
		_ = pw.CloseWithError(context.Cause(ctx))
	})
	defer stop()

	base := j.p.BytesDone
	var moved int64
	var last time.Time
	count := writerFunc(func(b []byte) (int, error) {
		n, err := pw.Write(b)
		moved += int64(n)
		stall.Reset(stallAfter)
		// The download's goroutine is the only one that changes the
		// progress while a file is copied.
		j.p.BytesDone = base + moved
		if time.Since(last) >= 200*time.Millisecond {
			last = time.Now()
			j.tell()
		}
		return n, err
	})
	sized := make(chan int64, 1)
	down := make(chan error, 1)
	go func() {
		err := j.req.From.Download(ctx, it.fromDir, it.name, func(size int64) (io.Writer, error) {
			sized <- size
			return count, nil
		})
		_ = pw.CloseWithError(err) // nil is the end of the file
		down <- err
	}()
	var size int64
	select {
	case size = <-sized:
	case err := <-down:
		select {
		case size = <-sized: // an empty file may be done already
			down <- err
		default:
			if err == nil {
				err = io.ErrUnexpectedEOF
			}
			return cause(ctx, err)
		}
	}
	if size > it.size+grownAllowance {
		_ = pr.CloseWithError(io.ErrClosedPipe)
		// The download ends with the closed pipe.
		return errors.Join(ErrChanged, <-down)
	}
	uerr := j.req.To.Upload(ctx, it.toDir, it.toName, size, it.overwrite, pr)
	// An upload that ended early must not leave the download blocked.
	_ = pr.CloseWithError(io.ErrClosedPipe)
	derr := <-down
	switch {
	case uerr != nil && derr != nil && !errors.Is(derr, io.ErrClosedPipe):
		return cause(ctx, derr)
	case uerr != nil:
		return cause(ctx, uerr)
	case derr != nil && !errors.Is(derr, io.ErrClosedPipe):
		return cause(ctx, derr)
	}
	// The file may have grown or shrunk since it was listed.
	j.p.Bytes += moved - it.size
	return nil
}

func cause(ctx context.Context, err error) error {
	if errors.Is(context.Cause(ctx), errStalled) {
		return fmt.Errorf("%w: %w", errStalled, err)
	}
	return err
}

// Stalled reports whether err is a file that moved no data.
func Stalled(err error) bool { return errors.Is(err, errStalled) }

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }
