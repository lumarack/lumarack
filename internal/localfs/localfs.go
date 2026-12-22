package localfs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/transfer"
)

// Limits.
const (
	// MaxFolders is how many folders may be open at once.
	MaxFolders = 8
	// MaxListEntries bounds one listing.
	MaxListEntries = 10000
	maxDirBytes    = 4096
	maxNameBytes   = 255
)

var (
	// ErrBadName is a name or path that may not be used.
	ErrBadName = errors.New("the name is not allowed")
	// ErrNoFolder is a folder that is not open.
	ErrNoFolder = errors.New("that folder is not open")
	// ErrLimit is too many open folders.
	ErrLimit = errors.New("too many folders are open")
	// ErrNotRegular is something that is not a plain file.
	ErrNotRegular = errors.New("not a regular file")
	// ErrNotEmpty is a folder with something in it.
	ErrNotEmpty = errors.New("the folder is not empty")
	// ErrProtected is Lumarack's own data folder, which the file view never
	// reaches: what is in it decides what the app may do.
	ErrProtected = errors.New("the app's own folder cannot be opened or changed")
)

// ValidName reports whether name is one path element that may be used on
// this computer. Names are refused, never changed (T127).
func ValidName(name string) bool { return validName(name, runtime.GOOS == "windows") }

func validName(name string, windows bool) bool {
	if name == "" || name == "." || name == ".." || len(name) > maxNameBytes || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if r == '/' || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
		if windows && strings.ContainsRune(`<>:"\|?*`, r) {
			return false
		}
	}
	if !windows {
		return true
	}
	if strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return false
	}
	return !reserved(name)
}

// reserved reports a Windows device name, which also counts with an
// extension.
func reserved(name string) bool {
	stem, _, _ := strings.Cut(name, ".")
	stem = strings.ToUpper(strings.TrimRight(stem, " "))
	switch stem {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$":
		return true
	}
	if rest, ok := strings.CutPrefix(stem, "COM"); ok {
		return portDigit(rest)
	}
	if rest, ok := strings.CutPrefix(stem, "LPT"); ok {
		return portDigit(rest)
	}
	return false
}

func portDigit(s string) bool {
	r, n := utf8.DecodeRuneInString(s)
	return n == len(s) && (r >= '0' && r <= '9' || r == '¹' || r == '²' || r == '³')
}

// Folder is a folder the user opened.
type Folder struct {
	ID, Name, Path string
}

// Folders holds the folders the user opened in this run.
type Folders struct {
	mu    sync.Mutex
	open  []*FS
	limit int
	// closed counts CloseAll, so that a choice made before it is void.
	closed    uint64
	protected *protected
}

// New returns no open folders. data is the app's own directory, or "".
func New(data string) *Folders { return &Folders{limit: MaxFolders, protected: protect(data)} }

// protected is a directory and the folders above it, compared as files, so
// that no other spelling of its name reaches it.
type protected struct {
	self  os.FileInfo
	above []os.FileInfo
}

func protect(dir string) *protected {
	p := &protected{}
	if dir == "" {
		return p
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return p
	}
	if p.self, err = os.Stat(abs); err != nil {
		p.self = nil
		return p
	}
	// The folders above its name, and above where links put it.
	for _, start := range spellings(abs) {
		for d := filepath.Dir(start); ; d = filepath.Dir(d) {
			if fi, err := os.Stat(d); err == nil {
				p.above = append(p.above, fi)
			}
			if d == filepath.Dir(d) {
				break
			}
		}
	}
	return p
}

// spellings is path and, when links lead elsewhere, where they lead.
func spellings(path string) []string {
	target, err := realPath(path)
	if err != nil || target == path {
		return []string{path}
	}
	return []string{path, target}
}

func (p *protected) is(fi os.FileInfo) bool { return p.self != nil && os.SameFile(fi, p.self) }

func (p *protected) holds(fi os.FileInfo) bool {
	return p.is(fi) || slices.ContainsFunc(p.above, func(a os.FileInfo) bool { return os.SameFile(fi, a) })
}

// inside reports whether dir is the protected directory or in it.
func (p *protected) inside(dir string) bool {
	for _, start := range spellings(dir) {
		for d := start; ; d = filepath.Dir(d) {
			if fi, err := os.Stat(d); err == nil && p.is(fi) {
				return true
			}
			if d == filepath.Dir(d) {
				break
			}
		}
	}
	return false
}

// Generation changes with every CloseAll.
func (f *Folders) Generation() uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

// Add opens dir, which the user chose in a native dialog that was opened at
// generation. A CloseAll since then makes the choice void.
func (f *Folders) Add(dir string, generation uint64) (Folder, error) {
	if !filepath.IsAbs(dir) {
		return Folder{}, ErrBadName
	}
	dir = filepath.Clean(dir)
	if f.protected.inside(dir) {
		return Folder{}, ErrProtected
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if generation != f.closed {
		return Folder{}, ErrNoFolder
	}
	for _, o := range f.open {
		if o.folder.Path == dir {
			return o.folder, nil
		}
	}
	if len(f.open) >= f.limit {
		return Folder{}, ErrLimit
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return Folder{}, fmt.Errorf("opening the folder: %w", err)
	}
	var b [12]byte
	_, _ = rand.Read(b[:])
	name := filepath.Base(dir)
	if name == string(filepath.Separator) || name == "." {
		name = dir
	}
	o := &FS{folder: Folder{ID: hex.EncodeToString(b[:]), Name: name, Path: dir}, root: root, protected: f.protected}
	f.open = append(f.open, o)
	return o.folder, nil
}

// All returns the open folders.
func (f *Folders) All() []Folder {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []Folder{}
	for _, o := range f.open {
		out = append(out, o.folder)
	}
	return out
}

// FS is the open folder id.
func (f *Folders) FS(id string) (*FS, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, o := range f.open {
		if o.folder.ID == id {
			return o, nil
		}
	}
	return nil, ErrNoFolder
}

// Remove closes the folder id.
func (f *Folders) Remove(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.open = slices.DeleteFunc(f.open, func(o *FS) bool {
		if o.folder.ID != id {
			return false
		}
		_ = o.root.Close()
		return true
	})
}

// CloseAll closes every folder: lock, logout and quit.
func (f *Folders) CloseAll() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, o := range f.open {
		_ = o.root.Close()
	}
	f.open = nil
	f.closed++
}

// FS is one open folder. Directories below it are slash-separated relative
// paths; "" is the folder itself.
type FS struct {
	folder    Folder
	root      *os.Root
	protected *protected
}

// guard refuses a root-relative path into the app's own directory. With
// moving, it also refuses one that would take that directory along.
func (l *FS) guard(p string, moving bool) error {
	if p == "." {
		return nil
	}
	parts := strings.Split(p, string(filepath.Separator))
	for i := range parts {
		at := filepath.Join(parts[:i+1]...)
		fi, err := l.root.Lstat(at)
		if err != nil {
			return nil // what is not there protects nothing and holds nothing
		}
		if l.protected.is(fi) || moving && i == len(parts)-1 && l.protected.holds(fi) {
			return ErrProtected
		}
		// A link inside the folder is followed by what comes after it.
		if to, err := l.root.Stat(at); err == nil && l.protected.is(to) {
			return ErrProtected
		}
	}
	return nil
}

// path is at with the guard.
func (l *FS) path(dir, name string, moving bool) (string, error) {
	p, err := at(dir, name)
	if err != nil {
		return "", err
	}
	return p, l.guard(p, moving)
}

// Folder is what FS is rooted at.
func (l *FS) Folder() Folder { return l.folder }

// at is the root-relative path of name in dir; name "" is dir itself.
func at(dir, name string) (string, error) {
	if len(dir) > maxDirBytes {
		return "", ErrBadName
	}
	var parts []string
	if dir != "" {
		parts = strings.Split(dir, "/")
	}
	if name != "" {
		parts = append(parts, name)
	}
	for _, p := range parts {
		if !ValidName(p) {
			return "", ErrBadName
		}
	}
	if len(parts) == 0 {
		return ".", nil
	}
	return filepath.Join(parts...), nil
}

// Join names the folder name below dir.
func (l *FS) Join(dir, name string) string { return path.Join(dir, name) }

// Key folds names as the file system does, so that "a" and "A" are one
// name on Windows.
func (l *FS) Key(name string) string {
	if runtime.GOOS == "windows" {
		return strings.ToUpper(name)
	}
	return name
}

// Entry is one file or folder with what the view shows of it.
type Entry struct {
	transfer.Entry
	Modified time.Time
	Hidden   bool
}

// Entries lists dir, folders first.
func (l *FS) Entries(dir string) ([]Entry, bool, error) {
	p, err := l.path(dir, "", false)
	if err != nil {
		return nil, false, err
	}
	d, err := l.root.Open(p)
	if err != nil {
		return nil, false, mapErr(err)
	}
	defer func() { _ = d.Close() }()
	list, err := d.ReadDir(MaxListEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, false, mapErr(err)
	}
	truncated := len(list) > MaxListEntries
	list = list[:min(len(list), MaxListEntries)]
	out := make([]Entry, 0, len(list))
	for _, de := range list {
		fi, err := de.Info()
		if err != nil {
			continue // gone meanwhile
		}
		e := Entry{Entry: transfer.Entry{Name: de.Name(), Kind: kindOf(fi.Mode())}, Modified: fi.ModTime().UTC(),
			Hidden: hidden(de.Name(), fi)}
		if e.Kind == transfer.KindFile {
			e.Size = fi.Size()
		}
		if !ValidName(e.Name) {
			e.Unsafe = true
			e.Name = strings.Map(func(r rune) rune {
				if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
					return utf8.RuneError
				}
				return r
			}, strings.ToValidUTF8(e.Name, "�"))
		}
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b Entry) int {
		if (a.Kind == transfer.KindDir) != (b.Kind == transfer.KindDir) {
			if a.Kind == transfer.KindDir {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out, truncated, nil
}

// List is Entries for a transfer.
func (l *FS) List(_ context.Context, dir string) ([]transfer.Entry, bool, error) {
	es, truncated, err := l.Entries(dir)
	if err != nil {
		return nil, false, err
	}
	out := make([]transfer.Entry, len(es))
	for i, e := range es {
		out[i] = e.Entry
	}
	return out, truncated, nil
}

// kindOf calls a junction or other reparse point "other": it is never
// entered.
func kindOf(m fs.FileMode) string {
	switch {
	case m&fs.ModeSymlink != 0:
		return "link"
	case m&fs.ModeIrregular != 0:
		return "other"
	case m.IsDir():
		return transfer.KindDir
	case m.IsRegular():
		return transfer.KindFile
	}
	return "other"
}

func mapErr(err error) error {
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%w: %w", transfer.ErrExists, err)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("%w: %w", transfer.ErrNotFound, err)
	}
	return err
}

// Mkdir makes the folder name in dir.
func (l *FS) Mkdir(_ context.Context, dir, name string) error {
	p, err := l.path(dir, name, false)
	if err == nil && name == "" {
		err = ErrBadName
	}
	if err != nil {
		return err
	}
	return mapErr(l.root.Mkdir(p, 0o755))
}

// Rename renames name in dir. A name that is taken is refused.
func (l *FS) Rename(dir, name, newName string) error {
	from, err := l.path(dir, name, true)
	if err != nil {
		return err
	}
	to, err := l.path(dir, newName, true)
	if err != nil {
		return err
	}
	if name == "" || newName == "" {
		return ErrBadName
	}
	// Only the file system knows whether two names are one file.
	if there, err := l.root.Lstat(to); err == nil {
		if here, err := l.root.Lstat(from); err != nil || !os.SameFile(here, there) {
			return transfer.ErrExists
		}
	}
	return mapErr(l.root.Rename(from, to))
}

// Delete removes name in dir. A link or junction is removed itself, never
// what it points at. A folder with something in it needs recursive.
func (l *FS) Delete(dir, name string, recursive bool) error {
	p, err := l.path(dir, name, true)
	if err == nil && name == "" {
		err = ErrBadName
	}
	if err != nil {
		return err
	}
	fi, err := l.root.Lstat(p)
	if err != nil {
		return mapErr(err)
	}
	if kindOf(fi.Mode()) != transfer.KindDir {
		return mapErr(l.root.Remove(p))
	}
	if recursive {
		return mapErr(l.root.RemoveAll(p))
	}
	if err := l.root.Remove(p); err != nil {
		if es, _, lerr := l.Entries(path.Join(dir, name)); lerr == nil && len(es) > 0 {
			return ErrNotEmpty
		}
		return mapErr(err)
	}
	return nil
}

// Download reads the file into the writer that open returns.
func (l *FS) Download(ctx context.Context, dir, name string, open func(size int64) (io.Writer, error)) error {
	p, err := l.path(dir, name, false)
	if err == nil && name == "" {
		err = ErrBadName
	}
	if err != nil {
		return err
	}
	fi, err := l.root.Lstat(p)
	if err != nil {
		return mapErr(err)
	}
	if !fi.Mode().IsRegular() {
		return ErrNotRegular
	}
	fh, err := l.root.Open(p)
	if err != nil {
		return mapErr(err)
	}
	defer func() { _ = fh.Close() }()
	if fi, err = fh.Stat(); err != nil || !fi.Mode().IsRegular() {
		return ErrNotRegular
	}
	w, err := open(fi.Size())
	if err != nil {
		return err
	}
	_, err = io.CopyN(w, ctxReader{ctx, fh}, fi.Size())
	if errors.Is(err, io.EOF) {
		return io.ErrUnexpectedEOF // it shrank
	}
	return err
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// markOfTheWeb tells Windows that a file came from the network (T128).
const markOfTheWeb = "[ZoneTransfer]\r\nZoneId=3\r\n"

// Upload writes a file that came from a server: under a temporary name,
// without execute rights, on Windows with the Mark of the Web, and moved
// into place only when it is whole.
func (l *FS) Upload(ctx context.Context, dir, name string, size int64, overwrite bool, r io.Reader) (err error) {
	p, err := l.path(dir, name, true)
	if err == nil && (name == "" || size < 0) {
		err = ErrBadName
	}
	if err != nil {
		return err
	}
	mode := fs.FileMode(0o644)
	fi, err := l.root.Lstat(p)
	switch {
	case err == nil && !overwrite:
		return transfer.ErrExists
	case err == nil && !fi.Mode().IsRegular():
		return ErrNotRegular
	case err != nil && !errors.Is(err, fs.ErrNotExist):
		return mapErr(err)
	case err == nil:
		// The new file is no more open than the one it replaces.
		mode = fi.Mode().Perm() &^ 0o111
	}
	var b [16]byte
	_, _ = rand.Read(b[:])
	d, err := at(dir, "")
	if err != nil {
		return err
	}
	tmp := filepath.Join(d, ".lumarack-"+hex.EncodeToString(b[:])+".part")
	fh, err := l.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return mapErr(err)
	}
	defer func() {
		// Nothing is left of a file that did not arrive.
		if rerr := l.root.Remove(tmp); rerr != nil && !errors.Is(rerr, fs.ErrNotExist) && err == nil {
			err = fmt.Errorf("removing the temporary file: %w", rerr)
		}
	}()
	n, err := io.Copy(fh, ctxReader{ctx, io.LimitReader(r, size)})
	if err == nil && n < size {
		err = io.ErrUnexpectedEOF
	}
	if err == nil {
		err = finish(fh, mode)
	}
	if cerr := fh.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if overwrite {
		return mapErr(l.root.Rename(tmp, p))
	}
	// A link fails when the name was taken meanwhile; a file system
	// without links gets a last look and a rename.
	switch err := l.root.Link(tmp, p); {
	case err == nil:
		return nil
	case errors.Is(err, fs.ErrExist):
		return transfer.ErrExists
	}
	if _, err := l.root.Lstat(p); err == nil {
		return transfer.ErrExists
	}
	return mapErr(l.root.Rename(tmp, p))
}
