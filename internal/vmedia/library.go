package vmedia

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"time"
)

// imageName is the only shape of image file name the library lists and
// the listener serves (T9.9 Decision 2).
var imageName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.(iso|img)$`)

// ValidImageName reports whether name is a name the library can list.
func ValidImageName(name string) bool { return imageName.MatchString(name) }

const (
	// MaxImageSize is the largest image listed: 64 GiB.
	MaxImageSize = 64 << 30
	// maxDirEntries bounds how many entries of one directory are read.
	maxDirEntries = 10_000
	// MaxImages bounds the listed images across all directories.
	MaxImages = 1_000
	// hashWorkers bounds concurrent SHA-256 computations.
	hashWorkers = 2
)

// Image is one image of the library. SHA256 is empty until its background
// hash is done; HashFailed is set when the hash could not be computed.
type Image struct {
	Name       string
	Size       int64
	ModTime    time.Time
	SHA256     string
	HashFailed bool
	dir        string
}

// file identifies one version of an image: its directory, name, size and
// modification time. A changed size or time is a new version.
type file struct {
	dir, name string
	size      int64
	mtime     int64 // UnixNano
}

func (im Image) file() file {
	return file{dir: im.dir, name: im.Name, size: im.Size, mtime: im.ModTime.UnixNano()}
}

// hashState is a file's SHA-256: pending, done or failed.
type hashState struct {
	sum    string
	failed bool
}

// Images lists the library: regular files directly inside each configured
// directory whose names match the image pattern, at most MaxImageSize
// bytes. Links, subdirectories, devices and other names are skipped. A
// name found in more than one directory is listed once, from the first.
// Images whose SHA-256 is not known yet are queued for hashing.
func (s *Service) Images(ctx context.Context) ([]Image, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var out []Image
	seen := map[string]bool{}
	for _, dir := range s.dirs {
		list, err := scanDir(dir)
		if err != nil {
			// One unreadable directory hides only its own images.
			s.logger.Warn("virtual media: reading an image directory", "dir", dir, "err", err)
			continue
		}
		for _, im := range list {
			if seen[im.Name] || len(out) >= MaxImages {
				continue
			}
			seen[im.Name] = true
			out = append(out, im)
		}
	}
	s.hashMu.Lock()
	live := make(map[file]bool, len(out))
	for i := range out {
		f := out[i].file()
		live[f] = true
		st, ok := s.hashes[f]
		if !ok {
			s.hashes[f] = hashState{}
			s.queueHash(f)
			continue
		}
		out[i].SHA256, out[i].HashFailed = st.sum, st.failed
	}
	// Forget versions that are no longer listed, so the cache stays bounded.
	for f := range s.hashes {
		if !live[f] && !s.hashing[f] {
			delete(s.hashes, f)
		}
	}
	s.hashMu.Unlock()
	slices.SortFunc(out, func(a, b Image) int {
		switch {
		case a.Name < b.Name:
			return -1
		case a.Name > b.Name:
			return 1
		}
		return 0
	})
	return out, nil
}

// image finds name in the library as Images would list it, without
// queueing a hash.
func (s *Service) image(name string) (Image, bool) {
	if !ValidImageName(name) {
		return Image{}, false
	}
	for _, dir := range s.dirs {
		info, err := os.Lstat(filepath.Join(dir, name))
		if err != nil || !listable(info) {
			// Skipped here as in Images, so a later directory's file of
			// that name is the one listed.
			continue
		}
		im := Image{Name: name, Size: info.Size(), ModTime: info.ModTime(), dir: dir}
		s.hashMu.Lock()
		st := s.hashes[im.file()]
		s.hashMu.Unlock()
		im.SHA256, im.HashFailed = st.sum, st.failed
		return im, true
	}
	return Image{}, false
}

// listable reports whether an lstat result is an image file the library
// lists: a regular file (not a link or reparse point) of 1 byte to
// MaxImageSize that, on Unix, group and others cannot write, as for the
// directory (T9).
func listable(info fs.FileInfo) bool {
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
		return false
	}
	return info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= MaxImageSize
}

// scanDir lists the image files directly inside dir.
func scanDir(dir string) ([]Image, error) {
	d, err := os.Open(dir) // #nosec G304 -- an operator-configured directory
	if err != nil {
		return nil, fmt.Errorf("opening: %w", err)
	}
	defer func() { _ = d.Close() }()
	entries, err := d.ReadDir(maxDirEntries)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("listing: %w", err)
	}
	var out []Image
	for _, e := range entries {
		// The type bits come from the directory entry, without following
		// links: anything but a regular file is skipped before Info.
		if !e.Type().IsRegular() || !ValidImageName(e.Name()) {
			continue
		}
		info, err := e.Info() // lstat
		if err != nil || !listable(info) {
			continue
		}
		out = append(out, Image{Name: e.Name(), Size: info.Size(), ModTime: info.ModTime(), dir: dir})
	}
	return out, nil
}

// queueHash starts hashing f in the background, at most hashWorkers at a
// time. Called with hashMu held.
func (s *Service) queueHash(f file) {
	if s.hashing[f] {
		return
	}
	s.hashing[f] = true
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		select {
		case s.hashSem <- struct{}{}:
		case <-s.ctx.Done():
			s.finishHash(f, hashState{}, false)
			return
		}
		sum, err := hashFile(s.ctx, f)
		<-s.hashSem
		if err != nil {
			if s.ctx.Err() == nil {
				s.logger.Warn("virtual media: hashing an image", "image", f.name, "err", err)
			}
			s.finishHash(f, hashState{failed: s.ctx.Err() == nil}, s.ctx.Err() == nil)
			return
		}
		s.finishHash(f, hashState{sum: sum}, true)
	}()
}

// finishHash records a hash result; when keep is false the entry is
// dropped so a later listing tries again.
func (s *Service) finishHash(f file, st hashState, keep bool) {
	s.hashMu.Lock()
	defer s.hashMu.Unlock()
	delete(s.hashing, f)
	if keep {
		s.hashes[f] = st
	} else {
		delete(s.hashes, f)
	}
}

// hashFile computes the SHA-256 of one image version, opened without
// following links. A file that changed since it was listed fails.
func hashFile(ctx context.Context, f file) (string, error) {
	fh, err := openImage(f)
	if err != nil {
		return "", err
	}
	defer func() { _ = fh.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, ctxReader{ctx: ctx, r: io.LimitReader(fh, f.size+1)})
	if err != nil {
		return "", fmt.Errorf("reading: %w", err)
	}
	// A file written to while it was read (a copy still in progress) must
	// not get a hash under the version it was listed as.
	if after, err := fh.Stat(); n != f.size || err != nil || after.Size() != f.size || after.ModTime().UnixNano() != f.mtime {
		return "", errChanged
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ctxReader stops a long read when ctx ends.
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

// errChanged reports that an image file is no longer the version a token
// or listing was bound to: replaced, linked, grown or touched.
var errChanged = errors.New("image file changed")

// openImage opens f read-only, inside its directory, without following
// links: the name must lstat as a regular file, the opened descriptor must
// be that same file (so a swap to a link between the two is caught on
// every platform), and its size and modification time must match.
func openImage(f file) (*os.File, error) {
	if !ValidImageName(f.name) {
		return nil, errChanged
	}
	path := filepath.Join(f.dir, f.name)
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() {
		return nil, errChanged
	}
	fh, err := openNoFollow(path)
	if err != nil {
		return nil, errChanged
	}
	after, err := fh.Stat()
	if err != nil || !listable(after) || !os.SameFile(before, after) ||
		after.Size() != f.size || after.ModTime().UnixNano() != f.mtime {
		_ = fh.Close()
		return nil, errChanged
	}
	return fh, nil
}
